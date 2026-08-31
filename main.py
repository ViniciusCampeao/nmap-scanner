"""
Nmap Web Console — backend Flask
=================================

Diferenças pro projeto original:
  - Parsing via XML do nmap (-oX), nada de regex frágil em cima do texto.
  - Scan assíncrono em thread; o front acompanha o progresso por polling.
  - Progresso real lido do stderr do nmap (--stats-every).
  - Perfis de scan prontos + flags customizadas (com sanitização).
  - Saída estruturada em JSON: portas, serviços, OS, scripts NSE, traceroute.
  - Download em XML / TXT / JSON. Histórico em memória.

Rodar:
    pip install -r requirements.txt
    sudo venv/bin/gunicorn -w 4 -b 0.0.0.0:5000 --timeout 600 main:app
  (root é necessário pra -sS, -O, -sU, -A)
"""

import os
import re
import uuid
import json
import shlex
import socket
import tempfile
import threading
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from collections import OrderedDict

from flask import Flask, request, jsonify, render_template, Response, abort

app = Flask(__name__)

# Onde ficam os arquivos de saída de cada scan (xml/normal)
WORK_DIR = os.path.join(tempfile.gettempdir(), "nmap_web_console")
os.makedirs(WORK_DIR, exist_ok=True)

# Caminho do binário nmap (deixa detectar pelo PATH)
NMAP_BIN = "nmap"

# ---------------------------------------------------------------------------
# Perfis de scan. As flags de saída (-oX/-oN) são adicionadas pelo runner,
# não coloque aqui. "root" indica que o perfil precisa de privilégio.
# ---------------------------------------------------------------------------
SCAN_PROFILES = OrderedDict([
    ("quick",      {"label": "Quick",            "flags": ["-Pn", "-T4", "--top-ports", "100"],                         "root": False, "desc": "Top 100 portas TCP, rápido"}),
    ("standard",   {"label": "Standard",         "flags": ["-Pn", "-T4", "--top-ports", "1000"],                        "root": False, "desc": "Top 1000 portas TCP"}),
    ("service",    {"label": "Service / Version", "flags": ["-Pn", "-T4", "-sV", "--top-ports", "1000"],                 "root": False, "desc": "Detecção de serviço e versão (-sV)"}),
    ("os",         {"label": "OS Detection",     "flags": ["-Pn", "-T4", "-O", "--top-ports", "1000"],                  "root": True,  "desc": "Fingerprint de sistema operacional (-O)"}),
    ("aggressive", {"label": "Aggressive",       "flags": ["-Pn", "-T4", "-A"],                                         "root": True,  "desc": "-A: OS + versão + scripts + traceroute"}),
    ("full_tcp",   {"label": "Full TCP",         "flags": ["-Pn", "-T4", "-p-"],                                        "root": False, "desc": "Todas as 65535 portas TCP (lento)"}),
    ("udp",        {"label": "UDP Top",          "flags": ["-Pn", "-T4", "-sU", "--top-ports", "50"],                   "root": True,  "desc": "Top 50 portas UDP (-sU)"}),
    ("vuln",       {"label": "Vuln Scripts",     "flags": ["-Pn", "-T4", "-sV", "--script", "vuln", "--top-ports", "1000"], "root": False, "desc": "Scripts NSE de vulnerabilidade"}),
    ("discovery",  {"label": "Host Discovery",   "flags": ["-sn"],                                                      "root": False, "desc": "Só descobre hosts vivos, sem portas"}),
])

# Estado dos scans em memória: scan_id -> dict
SCANS = {}
SCANS_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Validação de alvo. Aceita IP, hostname, CIDR e range (1.1.1.1-50).
# Como o subprocess usa forma de lista (sem shell), não há injeção possível,
# mas validar evita erros do nmap e uso indevido.
# ---------------------------------------------------------------------------
_IPV4 = r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
RE_IP        = re.compile(rf'^{_IPV4}(?:\.{_IPV4}){{3}}$')
RE_CIDR      = re.compile(rf'^{_IPV4}(?:\.{_IPV4}){{3}}/(?:[0-9]|[12]\d|3[0-2])$')
RE_RANGE     = re.compile(rf'^{_IPV4}(?:\.{_IPV4}){{3}}-(?:\d{{1,3}})$')
RE_HOSTNAME  = re.compile(r'^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')


def is_valid_target(target: str) -> bool:
    if not target or len(target) > 255:
        return False
    return bool(
        RE_IP.match(target) or RE_CIDR.match(target)
        or RE_RANGE.match(target) or RE_HOSTNAME.match(target)
    )


def sanitize_custom_flags(raw: str):
    """Divide flags customizadas com shlex e remove flags de saída (-oX/-oN/-oG/-oA)
    pra não sobrescrever os arquivos que a gente controla."""
    if not raw:
        return []
    try:
        tokens = shlex.split(raw)
    except ValueError:
        return []
    cleaned, skip_next = [], False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-oX", "-oN", "-oG", "-oS", "-oA"):
            skip_next = True   # pula o argumento de arquivo que vem depois
            continue
        if tok.startswith("-oA") or tok.startswith("-oX") or tok.startswith("-oN"):
            continue
        cleaned.append(tok)
    return cleaned


# ---------------------------------------------------------------------------
# Parser do XML do nmap -> dict estruturado
# ---------------------------------------------------------------------------
def parse_nmap_xml(xml_path: str) -> dict:
    if not os.path.exists(xml_path):
        return {"hosts": [], "runstats": {}}
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return {"hosts": [], "runstats": {}, "parse_error": True}

    root = tree.getroot()
    result = {
        "args": root.get("args", ""),
        "version": root.get("version", ""),
        "start": root.get("startstr", ""),
        "hosts": [],
        "runstats": {},
    }

    for host in root.findall("host"):
        h = {
            "state": "", "state_reason": "",
            "addresses": [], "ipv4": None, "mac": None, "vendor": None,
            "hostnames": [], "ports": [], "extraports": [],
            "os_matches": [], "os_fingerprint": None,
            "hostscripts": [], "traceroute": [],
            "uptime": None, "distance": None,
        }

        status = host.find("status")
        if status is not None:
            h["state"] = status.get("state", "")
            h["state_reason"] = status.get("reason", "")

        for addr in host.findall("address"):
            a = {"addr": addr.get("addr"), "type": addr.get("addrtype"), "vendor": addr.get("vendor")}
            h["addresses"].append(a)
            if a["type"] == "ipv4":
                h["ipv4"] = a["addr"]
            elif a["type"] == "mac":
                h["mac"] = a["addr"]
                h["vendor"] = a["vendor"]

        for hn in host.findall("hostnames/hostname"):
            h["hostnames"].append({"name": hn.get("name"), "type": hn.get("type")})

        # Portas
        ports_el = host.find("ports")
        if ports_el is not None:
            for ep in ports_el.findall("extraports"):
                h["extraports"].append({"state": ep.get("state"), "count": ep.get("count")})
            for port in ports_el.findall("port"):
                p = {
                    "portid": int(port.get("portid")),
                    "protocol": port.get("protocol"),
                    "state": "", "reason": "", "reason_ttl": "",
                    "service": {}, "scripts": [],
                }
                st = port.find("state")
                if st is not None:
                    p["state"] = st.get("state", "")
                    p["reason"] = st.get("reason", "")
                    p["reason_ttl"] = st.get("reason_ttl", "")
                svc = port.find("service")
                if svc is not None:
                    p["service"] = {
                        "name": svc.get("name", ""),
                        "product": svc.get("product", ""),
                        "version": svc.get("version", ""),
                        "extrainfo": svc.get("extrainfo", ""),
                        "ostype": svc.get("ostype", ""),
                        "method": svc.get("method", ""),
                        "conf": svc.get("conf", ""),
                        "tunnel": svc.get("tunnel", ""),
                        "cpe": [c.text for c in svc.findall("cpe")],
                    }
                for scr in port.findall("script"):
                    p["scripts"].append({"id": scr.get("id"), "output": scr.get("output", "")})
                h["ports"].append(p)

        # Sistema operacional
        os_el = host.find("os")
        if os_el is not None:
            for m in os_el.findall("osmatch"):
                match = {"name": m.get("name"), "accuracy": m.get("accuracy"), "classes": []}
                for c in m.findall("osclass"):
                    match["classes"].append({
                        "type": c.get("type"), "vendor": c.get("vendor"),
                        "osfamily": c.get("osfamily"), "osgen": c.get("osgen"),
                        "accuracy": c.get("accuracy"),
                        "cpe": [x.text for x in c.findall("cpe")],
                    })
                h["os_matches"].append(match)
            fp = os_el.find("osfingerprint")
            if fp is not None:
                h["os_fingerprint"] = fp.get("fingerprint")

        # Uptime / distância
        up = host.find("uptime")
        if up is not None:
            h["uptime"] = {"seconds": up.get("seconds"), "lastboot": up.get("lastboot")}
        dist = host.find("distance")
        if dist is not None:
            h["distance"] = dist.get("value")

        # Scripts de host (NSE nível host)
        for scr in host.findall("hostscript/script"):
            h["hostscripts"].append({"id": scr.get("id"), "output": scr.get("output", "")})

        # Traceroute
        trace = host.find("trace")
        if trace is not None:
            for hop in trace.findall("hop"):
                h["traceroute"].append({
                    "ttl": hop.get("ttl"), "ipaddr": hop.get("ipaddr"),
                    "rtt": hop.get("rtt"), "host": hop.get("host", ""),
                })

        result["hosts"].append(h)

    rs = root.find("runstats")
    if rs is not None:
        fin = rs.find("finished")
        hs = rs.find("hosts")
        result["runstats"] = {
            "elapsed": fin.get("elapsed") if fin is not None else None,
            "summary": fin.get("summary") if fin is not None else None,
            "exit": fin.get("exit") if fin is not None else None,
            "hosts_up": hs.get("up") if hs is not None else None,
            "hosts_down": hs.get("down") if hs is not None else None,
            "hosts_total": hs.get("total") if hs is not None else None,
        }
    return result


# ---------------------------------------------------------------------------
# Runner do scan (roda em thread separada)
# ---------------------------------------------------------------------------
RE_PROGRESS = re.compile(r'About\s+([\d.]+)%\s+done')


def run_scan(scan_id: str, target: str, flags: list):
    xml_path = os.path.join(WORK_DIR, f"{scan_id}.xml")
    txt_path = os.path.join(WORK_DIR, f"{scan_id}.txt")

    cmd = [NMAP_BIN] + flags + [
        "--stats-every", "2s",     # imprime progresso a cada 2s no stderr
        "-oX", xml_path,           # XML pra parsing
        "-oN", txt_path,           # texto normal pro download
        target,
    ]

    with SCANS_LOCK:
        SCANS[scan_id]["command"] = " ".join(shlex.quote(c) for c in cmd)
        SCANS[scan_id]["status"] = "running"

    log_lines = []
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        with SCANS_LOCK:
            SCANS[scan_id]["pid"] = proc.pid

        for line in proc.stdout:
            line = line.rstrip("\n")
            if not line:
                continue
            log_lines.append(line)
            m = RE_PROGRESS.search(line)
            with SCANS_LOCK:
                if m:
                    SCANS[scan_id]["progress"] = float(m.group(1))
                # mantém só as últimas 60 linhas de log na memória
                SCANS[scan_id]["log"] = log_lines[-60:]

        proc.wait()
        parsed = parse_nmap_xml(xml_path)

        with SCANS_LOCK:
            s = SCANS[scan_id]
            s["returncode"] = proc.returncode
            s["result"] = parsed
            s["progress"] = 100.0
            s["finished_at"] = datetime.now(timezone.utc).isoformat()
            if proc.returncode == 0:
                s["status"] = "done"
            else:
                s["status"] = "error"
                s["error"] = f"nmap saiu com código {proc.returncode}"
            # resumo rápido pro histórico
            open_ports = 0
            for host in parsed.get("hosts", []):
                open_ports += sum(1 for p in host["ports"] if p["state"] == "open")
            s["summary"] = {
                "hosts_up": parsed.get("runstats", {}).get("hosts_up"),
                "open_ports": open_ports,
                "elapsed": parsed.get("runstats", {}).get("elapsed"),
            }

    except FileNotFoundError:
        with SCANS_LOCK:
            SCANS[scan_id]["status"] = "error"
            SCANS[scan_id]["error"] = "nmap não encontrado no PATH."
    except Exception as e:
        with SCANS_LOCK:
            SCANS[scan_id]["status"] = "error"
            SCANS[scan_id]["error"] = str(e)
            SCANS[scan_id]["log"] = log_lines[-60:]


# ---------------------------------------------------------------------------
# Rotas
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
    return render_template("index.html", profiles=SCAN_PROFILES, is_root=is_root)


@app.route("/api/profiles")
def api_profiles():
    return jsonify({
        k: {"label": v["label"], "desc": v["desc"], "root": v["root"], "flags": v["flags"]}
        for k, v in SCAN_PROFILES.items()
    })


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or request.form
    target = (data.get("target") or "").strip()
    profile = (data.get("profile") or "standard").strip()
    custom = (data.get("custom") or "").strip()

    if not is_valid_target(target):
        return jsonify({"error": "Alvo inválido. Use IP, hostname, CIDR (1.1.1.0/24) ou range (1.1.1.1-50)."}), 400

    if profile == "custom":
        flags = sanitize_custom_flags(custom)
        if not flags:
            return jsonify({"error": "Flags customizadas vazias ou inválidas."}), 400
    else:
        prof = SCAN_PROFILES.get(profile)
        if not prof:
            return jsonify({"error": "Perfil desconhecido."}), 400
        flags = list(prof["flags"])
        # se o usuário juntou flags extras num perfil pronto, anexa (sanitizadas)
        if custom:
            flags += sanitize_custom_flags(custom)

    scan_id = uuid.uuid4().hex[:12]
    with SCANS_LOCK:
        SCANS[scan_id] = {
            "id": scan_id, "target": target, "profile": profile,
            "flags": flags, "status": "queued", "progress": 0.0,
            "log": [], "result": None, "error": None,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    t = threading.Thread(target=run_scan, args=(scan_id, target, flags), daemon=True)
    t.start()
    return jsonify({"scan_id": scan_id})


@app.route("/api/scan/<scan_id>/status")
def api_status(scan_id):
    with SCANS_LOCK:
        s = SCANS.get(scan_id)
        if not s:
            return jsonify({"error": "Scan não encontrado."}), 404
        # devolve tudo menos o result completo enquanto roda (economiza banda)
        payload = {
            "id": s["id"], "target": s["target"], "profile": s["profile"],
            "flags": s["flags"], "status": s["status"], "progress": s["progress"],
            "log": s["log"], "error": s["error"], "command": s.get("command"),
            "created_at": s["created_at"],
        }
        if s["status"] in ("done", "error"):
            payload["result"] = s["result"]
            payload["summary"] = s.get("summary")
            payload["returncode"] = s.get("returncode")
            payload["finished_at"] = s.get("finished_at")
        return jsonify(payload)


@app.route("/api/scan/<scan_id>/cancel", methods=["POST"])
def api_cancel(scan_id):
    with SCANS_LOCK:
        s = SCANS.get(scan_id)
        if not s:
            return jsonify({"error": "Scan não encontrado."}), 404
        pid = s.get("pid")
    if pid:
        try:
            subprocess.run(["kill", "-TERM", str(pid)], check=False)
        except Exception:
            pass
    with SCANS_LOCK:
        if SCANS.get(scan_id, {}).get("status") == "running":
            SCANS[scan_id]["status"] = "cancelled"
    return jsonify({"ok": True})


@app.route("/api/history")
def api_history():
    with SCANS_LOCK:
        items = []
        for s in SCANS.values():
            items.append({
                "id": s["id"], "target": s["target"], "profile": s["profile"],
                "status": s["status"], "created_at": s["created_at"],
                "summary": s.get("summary"),
            })
    items.sort(key=lambda x: x["created_at"], reverse=True)
    return jsonify(items[:50])


@app.route("/api/scan/<scan_id>/download/<fmt>")
def api_download(scan_id, fmt):
    with SCANS_LOCK:
        s = SCANS.get(scan_id)
    if not s:
        abort(404)
    target = s["target"].replace("/", "_").replace(":", "_")

    if fmt == "xml":
        path = os.path.join(WORK_DIR, f"{scan_id}.xml")
        if not os.path.exists(path):
            abort(404)
        with open(path, encoding="utf-8") as f:
            body = f.read()
        return Response(body, mimetype="application/xml",
                        headers={"Content-Disposition": f'attachment; filename="scan_{target}.xml"'})

    if fmt == "txt":
        path = os.path.join(WORK_DIR, f"{scan_id}.txt")
        if not os.path.exists(path):
            abort(404)
        with open(path, encoding="utf-8") as f:
            body = f.read()
        return Response(body, mimetype="text/plain",
                        headers={"Content-Disposition": f'attachment; filename="scan_{target}.txt"'})

    if fmt == "json":
        body = json.dumps(s.get("result") or {}, indent=2, ensure_ascii=False)
        return Response(body, mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="scan_{target}.json"'})

    abort(400)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
