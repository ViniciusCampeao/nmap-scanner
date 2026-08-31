# nmap console

Front + back pra rodar o nmap pelo navegador, com parsing estruturado (via XML),
scan assíncrono, progresso em tempo real, perfis prontos e flags customizadas.

## Por que é melhor que a versão original

| Original | Aqui |
|---|---|
| Parsing por regex em cima do texto (quebra fácil) | Parsing do **XML** do nmap (`-oX`) — estruturado e confiável |
| Scan bloqueante (worker timeout no gunicorn) | Scan **assíncrono** em thread + polling |
| Avisos "requires root" hardcoded no HTML | Mostra os dados reais: portas, versões, OS, scripts, traceroute |
| 1 comando fixo | 9 perfis + flags customizadas sanitizadas |
| Sem progresso | Barra de progresso lida do stderr do nmap (`--stats-every`) |
| Só download .txt | Download **TXT / XML / JSON** + histórico |

## Estrutura

```
nmap-scanner/
├── main.py                 # backend Flask: API, runner assíncrono, parser XML
├── requirements.txt
├── templates/
│   └── index.html          # shell da página (SPA)
└── static/
    ├── css/style.css       # identidade visual (console de instrumentação)
    └── js/app.js           # scan, polling, renderização
```

## Como rodar

```bash
cd nmap-scanner
cp .env.example .env        # ajuste a PORT se quiser
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# root é necessário pra -sS, -O, -sU, -A funcionarem de verdade
sudo venv/bin/gunicorn -w 4 -b 0.0.0.0:5000 --timeout 600 main:app
```

Acesse em `http://SEU_IP:5000`. O `--timeout 600` evita que scans longos
(Full TCP, vuln scripts) sejam mortos pelo gunicorn.

Rodando direto com `python3 main.py` (sem gunicorn), a porta é lida da
variável de ambiente `PORT` (padrão 5000).

## Endpoints da API

- `POST /api/scan` — `{target, profile, custom}` → `{scan_id}`
- `GET  /api/scan/<id>/status` — status + progresso + resultado quando pronto
- `POST /api/scan/<id>/cancel` — mata o processo nmap
- `GET  /api/scan/<id>/download/<txt|xml|json>`
- `GET  /api/history`
- `GET  /api/profiles`

## Segurança do próprio app

- Alvos validados (IP / hostname / CIDR / range).
- `subprocess` em forma de lista, sem `shell=True` → sem injeção de comando.
- Flags customizadas passam por `shlex` e têm as flags de saída (`-oX/-oN/...`)
  removidas pra não sobrescrever os arquivos do app.

⚠️ Rode isto **só na sua rede**. É uma ferramenta que executa nmap como root e
não tem autenticação — não exponha na internet aberta sem colocar auth/reverse
proxy na frente.

## Licença

MIT — veja [LICENSE](LICENSE).
