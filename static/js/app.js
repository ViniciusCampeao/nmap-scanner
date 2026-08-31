/* =========================================================================
   nmap console — lógica do front
   Fluxo: dispara scan -> POST /api/scan -> polling em /status até done/error
   ========================================================================= */

const $  = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

const state = {
  profile: "standard",
  scanId: null,
  poll: null,
  startTs: null,
  timer: null,
  rawMode: "txt",   // txt | xml — controla a aba Raw
  lastResult: null,
};

// ---------------------------------------------------------------------------
// Descrições dos perfis (carregadas da API)
// ---------------------------------------------------------------------------
let PROFILES = {};
fetch("/api/profiles").then(r => r.json()).then(p => {
  PROFILES = p;
  updateProfileDesc();
});

function updateProfileDesc() {
  const el = $("#profile-desc");
  if (state.profile === "custom") {
    el.textContent = "Modo custom — só as flags que você digitar são usadas.";
    return;
  }
  const p = PROFILES[state.profile];
  if (p) {
    el.textContent = p.desc + "  →  nmap " + p.flags.join(" ");
  }
}

// ---------------------------------------------------------------------------
// Seleção de perfil
// ---------------------------------------------------------------------------
$("#profiles").addEventListener("click", (e) => {
  const chip = e.target.closest(".chip");
  if (!chip) return;
  $$(".chip").forEach(c => c.classList.remove("chip-active"));
  chip.classList.add("chip-active");
  state.profile = chip.dataset.profile;
  $("#advanced").classList.toggle("show", true); // flags extras sempre disponíveis
  updateProfileDesc();
});

// Mostra o campo de flags já de cara (útil pra todos os perfis)
$("#advanced").classList.add("show");

// ---------------------------------------------------------------------------
// Disparar scan
// ---------------------------------------------------------------------------
$("#run-btn").addEventListener("click", startScan);
$("#target").addEventListener("keydown", (e) => { if (e.key === "Enter") startScan(); });

async function startScan() {
  const target = $("#target").value.trim();
  const hint = $("#target-hint");
  if (!target) {
    hint.textContent = "Digite um alvo.";
    hint.classList.add("hint-error");
    return;
  }
  hint.classList.remove("hint-error");
  hint.textContent = "IP, hostname, CIDR (1.1.1.0/24) ou range (1.1.1.1-50)";

  const body = {
    target,
    profile: state.profile,
    custom: $("#custom-flags").value.trim(),
  };

  $("#run-btn").disabled = true;
  $("#results-panel").classList.add("hidden");

  let resp;
  try {
    resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(r => r.json());
  } catch (err) {
    hint.textContent = "Falha ao contatar o servidor.";
    hint.classList.add("hint-error");
    $("#run-btn").disabled = false;
    return;
  }

  if (resp.error) {
    hint.textContent = resp.error;
    hint.classList.add("hint-error");
    $("#run-btn").disabled = false;
    return;
  }

  state.scanId = resp.scan_id;
  beginProgress(target);
  state.poll = setInterval(pollStatus, 1200);
  pollStatus();
}

// ---------------------------------------------------------------------------
// Progresso
// ---------------------------------------------------------------------------
function beginProgress(target) {
  $("#progress-panel").classList.remove("hidden");
  $("#progress-target").textContent = target;
  $("#log").textContent = "";
  $("#cmd-line").textContent = "";
  $("#sweep-fill").style.width = "0%";
  $("#sweep-pct").textContent = "iniciando…";
  $(".sweep").classList.add("indeterminate");

  state.startTs = Date.now();
  state.timer = setInterval(() => {
    const s = ((Date.now() - state.startTs) / 1000).toFixed(1);
    $("#progress-elapsed").textContent = s + "s";
  }, 100);
}

async function pollStatus() {
  if (!state.scanId) return;
  let s;
  try {
    s = await fetch(`/api/scan/${state.scanId}/status`).then(r => r.json());
  } catch { return; }

  if (s.command) $("#cmd-line").textContent = "$ " + s.command;
  if (s.log && s.log.length) {
    const log = $("#log");
    log.textContent = s.log.join("\n");
    log.scrollTop = log.scrollHeight;
  }

  // Barra de progresso
  const sweep = $(".sweep");
  if (s.progress && s.progress > 0) {
    sweep.classList.remove("indeterminate");
    $("#sweep-fill").style.width = s.progress + "%";
    $("#sweep-pct").textContent = s.progress.toFixed(1) + "%";
  }

  if (s.status === "done" || s.status === "error" || s.status === "cancelled") {
    finishScan(s);
  }
}

function finishScan(s) {
  clearInterval(state.poll); state.poll = null;
  clearInterval(state.timer); state.timer = null;
  $("#run-btn").disabled = false;
  $(".sweep").classList.remove("indeterminate");

  if (s.status === "error") {
    $("#sweep-fill").style.width = "100%";
    $("#sweep-fill").style.background = "rgba(240,85,78,0.4)";
    $("#sweep-fill").style.borderRight = "2px solid var(--red)";
    $("#sweep-pct").textContent = "erro";
    $("#log").textContent += "\n\n[!] " + (s.error || "Erro desconhecido");
    loadHistory();
    return;
  }
  if (s.status === "cancelled") {
    $("#sweep-pct").textContent = "cancelado";
    loadHistory();
    return;
  }

  // done
  $("#sweep-fill").style.width = "100%";
  $("#sweep-pct").textContent = "concluído";
  state.lastResult = s.result;
  renderResults(s);
  loadHistory();
}

// Cancelar
$("#cancel-btn").addEventListener("click", async () => {
  if (!state.scanId) return;
  await fetch(`/api/scan/${state.scanId}/cancel`, { method: "POST" });
});

// ---------------------------------------------------------------------------
// Renderização dos resultados
// ---------------------------------------------------------------------------
function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, m => (
    { "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m]
  ));
}

function renderResults(s) {
  const res = s.result || {};
  const hosts = res.hosts || [];
  const host = hosts[0] || {};   // foco no primeiro host (comum ser 1 alvo)
  const rs = res.runstats || {};

  // -------- Resumo --------
  const openCount = (host.ports || []).filter(p => p.state === "open").length;
  const ip = host.ipv4 || s.target;
  const summary = [
    { label: "Alvo",     value: esc(s.target), cls: "mono" },
    { label: "IP",       value: esc(ip), cls: "mono v-info" },
    { label: "Status",   value: host.state === "up" ? "up" : (host.state || "—"), cls: host.state === "up" ? "v-up" : "" },
    { label: "Portas abertas", value: openCount, cls: "v-open" },
    { label: "Tempo",    value: (rs.elapsed ? rs.elapsed + "s" : "—"), cls: "mono" },
  ];
  if (host.vendor) summary.push({ label: "Vendor (MAC)", value: esc(host.vendor), cls: "mono" });
  if (host.distance) summary.push({ label: "Hops", value: esc(host.distance), cls: "mono" });

  $("#result-summary").innerHTML = summary.map(st => `
    <div class="stat">
      <div class="stat-label">${st.label}</div>
      <div class="stat-value ${st.cls || ""}">${st.value}</div>
    </div>`).join("");

  renderPorts(host);
  renderOS(host);
  renderScripts(host);
  renderTrace(host);
  renderRaw(s);
  renderDownloads(s.id);

  $("#results-panel").classList.remove("hidden");
  // reset das abas
  $$(".tab").forEach(t => t.classList.remove("tab-active"));
  $$(".tab-pane").forEach(p => p.classList.remove("tab-pane-active"));
  $('.tab[data-tab="ports"]').classList.add("tab-active");
  $("#pane-ports").classList.add("tab-pane-active");
}

function renderPorts(host) {
  const ports = host.ports || [];
  if (!ports.length) {
    $("#pane-ports").innerHTML = `<div class="empty">Nenhuma porta reportada (host pode estar filtrando tudo, ou foi só host discovery).</div>`;
    return;
  }
  const stateClass = (st) => {
    if (!st) return "state-closed";
    if (st.includes("open")) return "state-open";
    if (st.includes("filtered")) return "state-filtered";
    return "state-closed";
  };
  const rows = ports.map(p => {
    const svc = p.service || {};
    const ver = [svc.product, svc.version, svc.extrainfo].filter(Boolean).join(" ");
    const tunnel = svc.tunnel ? `<span class="svc-ver">${esc(svc.tunnel)}/</span>` : "";
    const stateCls = stateClass(p.state);
    return `<tr>
      <td class="port-id">${p.portid}<span class="svc-ver">/${esc(p.protocol)}</span></td>
      <td><span class="state-tag ${stateCls}">${esc(p.state)}</span></td>
      <td>${tunnel}<span class="svc-name">${esc(svc.name || "—")}</span></td>
      <td class="svc-ver">${esc(ver) || "—"}</td>
      <td class="svc-ver">${esc(p.reason || "")}</td>
    </tr>`;
  }).join("");

  let extra = "";
  if (host.extraports && host.extraports.length) {
    extra = `<div class="hint" style="margin-top:12px">` +
      host.extraports.map(e => `${e.count} portas ${esc(e.state)} não mostradas`).join(" · ") + `</div>`;
  }

  $("#pane-ports").innerHTML = `
    <table class="ptable">
      <thead><tr><th>Porta</th><th>Estado</th><th>Serviço</th><th>Versão / Produto</th><th>Razão</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>${extra}`;
}

function renderOS(host) {
  const matches = host.os_matches || [];
  let html = "";
  if (matches.length) {
    html = matches.map(m => {
      const acc = parseInt(m.accuracy || "0", 10);
      const cls = (m.classes || []).map(c =>
        [c.vendor, c.osfamily, c.osgen, `(${c.type})`].filter(Boolean).join(" ")
      ).join(" · ");
      const cpe = (m.classes || []).flatMap(c => c.cpe || []).filter(Boolean);
      return `<div class="os-match">
        <div class="os-name">${esc(m.name)} <span class="svc-ver">${acc}%</span></div>
        <div class="acc-bar"><div class="acc-fill" style="width:${acc}%"></div></div>
        <div class="os-class">${esc(cls)}</div>
        ${cpe.length ? `<div class="os-class" style="margin-top:4px;color:var(--faint)">${esc(cpe.join("  "))}</div>` : ""}
      </div>`;
    }).join("");
  } else {
    html = `<div class="empty">Sem match exato de OS. ${host.os_fingerprint ? "Fingerprint coletado abaixo." : "Rode um perfil com -O ou -A pra tentar detectar."}</div>`;
  }
  if (host.os_fingerprint) {
    html += `<div class="os-fp">${esc(host.os_fingerprint)}</div>`;
  }
  if (host.uptime && host.uptime.lastboot) {
    html += `<div class="os-class" style="margin-top:12px">Último boot: ${esc(host.uptime.lastboot)}</div>`;
  }
  $("#pane-os").innerHTML = html;
}

function renderScripts(host) {
  const items = [];
  (host.ports || []).forEach(p => {
    (p.scripts || []).forEach(sc => items.push({ ...sc, where: `${p.portid}/${p.protocol}` }));
  });
  (host.hostscripts || []).forEach(sc => items.push({ ...sc, where: "host" }));

  if (!items.length) {
    $("#pane-scripts").innerHTML = `<div class="empty">Nenhum script NSE executado. Use o perfil "Vuln Scripts", "-A", ou adicione --script nas flags.</div>`;
    return;
  }
  $("#pane-scripts").innerHTML = items.map(sc => `
    <div class="nse">
      <div class="nse-head">${esc(sc.id)}<span class="nse-port">${esc(sc.where)}</span></div>
      <div class="nse-body"><pre>${esc(sc.output.trim())}</pre></div>
    </div>`).join("");

  $$("#pane-scripts .nse-head").forEach(h => {
    h.addEventListener("click", () => h.parentElement.classList.toggle("open"));
  });
}

function renderTrace(host) {
  const hops = host.traceroute || [];
  if (!hops.length) {
    $("#pane-trace").innerHTML = `<div class="empty">Sem traceroute. Rode com -A ou --traceroute (precisa de root).</div>`;
    return;
  }
  $("#pane-trace").innerHTML = hops.map(h => `
    <div class="hop">
      <span class="hop-ttl">${esc(h.ttl)}</span>
      <span class="hop-node"></span>
      <span class="hop-ip">${esc(h.ipaddr)}</span>
      ${h.host ? `<span class="hop-host">${esc(h.host)}</span>` : ""}
      ${h.rtt ? `<span class="hop-rtt">${esc(h.rtt)} ms</span>` : ""}
    </div>`).join("");
}

function renderRaw(s) {
  const render = () => {
    if (state.rawMode === "json") {
      $("#raw-content").textContent = JSON.stringify(s.result || {}, null, 2);
    } else {
      // busca o txt/xml do servidor sob demanda
      fetch(`/api/scan/${s.id}/download/${state.rawMode}`)
        .then(r => r.text())
        .then(t => { $("#raw-content").textContent = t; });
    }
  };
  $("#pane-raw").innerHTML = `
    <div class="raw-toggle">
      <button class="raw-btn ${state.rawMode==='txt'?'active':''}" data-raw="txt">nmap normal</button>
      <button class="raw-btn ${state.rawMode==='xml'?'active':''}" data-raw="xml">XML</button>
      <button class="raw-btn ${state.rawMode==='json'?'active':''}" data-raw="json">JSON</button>
    </div>
    <pre class="raw-out" id="raw-content">carregando…</pre>`;
  $$("#pane-raw .raw-btn").forEach(b => b.addEventListener("click", () => {
    state.rawMode = b.dataset.raw;
    $$("#pane-raw .raw-btn").forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    render();
  }));
  render();
}

function renderDownloads(id) {
  $("#downloads").innerHTML = `
    <a class="dl" href="/api/scan/${id}/download/txt" download>↓ TXT</a>
    <a class="dl" href="/api/scan/${id}/download/xml" download>↓ XML</a>
    <a class="dl" href="/api/scan/${id}/download/json" download>↓ JSON</a>`;
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------
$("#tabs").addEventListener("click", (e) => {
  const tab = e.target.closest(".tab");
  if (!tab) return;
  $$(".tab").forEach(t => t.classList.remove("tab-active"));
  $$(".tab-pane").forEach(p => p.classList.remove("tab-pane-active"));
  tab.classList.add("tab-active");
  $(`#pane-${tab.dataset.tab}`).classList.add("tab-pane-active");
});

// ---------------------------------------------------------------------------
// Histórico
// ---------------------------------------------------------------------------
async function loadHistory() {
  let items;
  try { items = await fetch("/api/history").then(r => r.json()); }
  catch { return; }

  if (!items.length) {
    $("#history").innerHTML = `<div class="empty">Nenhum scan ainda.</div>`;
    return;
  }
  $("#history").innerHTML = items.map(it => {
    const sum = it.summary || {};
    const meta = it.status === "done"
      ? `${sum.open_ports ?? 0} portas · ${sum.elapsed ?? "?"}s`
      : it.status;
    return `<div class="hist-item" data-id="${it.id}">
      <div class="hist-top">
        <span class="hist-target">${esc(it.target)}</span>
        <span class="hist-dot d-${it.status}"></span>
      </div>
      <div class="hist-meta">${esc(it.profile)} · ${esc(meta)}</div>
    </div>`;
  }).join("");

  $$("#history .hist-item").forEach(el => {
    el.addEventListener("click", () => reloadScan(el.dataset.id));
  });
}

async function reloadScan(id) {
  const s = await fetch(`/api/scan/${id}/status`).then(r => r.json());
  if (s.status === "done") {
    state.scanId = id;
    state.lastResult = s.result;
    renderResults(s);
    $("#results-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

loadHistory();
setInterval(loadHistory, 5000);   // atualiza status de scans em andamento
