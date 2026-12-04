# Research Gateway — Scaffold brief (run 1)

You are the coder: Mistral Vibe CLI (GLM 5.3) on this droplet. I am the coordinator (Sekar's mandor subagent). Build the scaffold described below. Do not ask the user anything; if something is blocked, write it in SCAFFOLD-REPORT.md and stop.

## Language: Rust ONLY
User decision: Rust, no Node fallback. Rust 1.100.0 is installed (cargo --version verified).

## Scope of THIS run: SCAFFOLD ONLY
- Fable's research (API design input) is still pending. Do NOT finalize the public API design and do NOT implement the search/fetch/scrape handlers in this run.
- Handlers for POST /v1/search, /v1/fetch, /v1/scrape exist as routes but return HTTP 501 {"error":"not implemented — core pending research"} (auth still applies first: missing/wrong key -> 401).
- GET /healthz returns 200 {"status":"ok"} without auth.

## What to build in this run
1. Cargo project at /root/research-gateway (binary crate `research-gateway`, edition 2021). Deps (latest compatible): tokio (full), axum, reqwest (rustls), serde, serde_json, tracing, tracing-subscriber. `cargo build --release` must succeed.
2. Module layout (transport-agnostic core — required for v2, see below):
   - src/main.rs — HTTP layer only (axum routes, middleware wiring).
   - src/core.rs — pure business logic, no HTTP types (search/fetch/scrape functions; STUBS returning "not implemented" in this run).
   - src/upstream.rs — Keenable + Firecrawl HTTP clients (skeleton; do NOT call upstreams in this run).
   - src/auth.rs — X-Api-Key auth + per-key daily cap (500 req/day/key, in-memory counters keyed by agent name + UTC date; 429 when exceeded; counters reset daily).
   - src/config.rs — env loading.
3. Config: env file /root/research-gateway.env (already exists, mode 600, contains KEENABLE_API_KEY; NEVER print/cat its contents). Service also reads FIRECRAWL_API_KEY (currently unset — do not invent a value; when empty, the future scrape handler must return 503 "firecrawl key not configured" — note this in code comments, do not implement the handler yet). Keys file: generate /root/research-gateway-keys (mode 600) with one line per agent, `name=<64 hex chars>` via `openssl rand -hex 32`, agents: fable, vibe, mlai, hunter, sekar. The service reads this file at startup (path via env GATEWAY_KEYS_FILE, default /root/research-gateway-keys).
4. Auth: every /v1/* route requires header `X-Api-Key` matching an entry in the keys file. Missing/wrong key -> 401 {"error":"unauthorized"}. Log one line per request: timestamp, agent NAME (never the key value), method, path, status. Never log query content, URLs, request/response bodies, or any key.
5. Bind 0.0.0.0:3100 (Traefik reaches it via 172.18.0.1; UFW already allows port 3100 only from 172.18.0.0/16, so there is no direct public access).
6. systemd unit /etc/systemd/system/research-gateway.service (ExecStart=/root/research-gateway/target/release/research-gateway, EnvironmentFile=/root/research-gateway.env, WorkingDirectory=/root/research-gateway, Restart=always). Run `systemctl daemon-reload`, `systemctl enable research-gateway`, `systemctl start research-gateway`. Service must stay active.
7. Traefik route /data/coolify/proxy/dynamic/tool.yaml — copy the pattern of /data/coolify/proxy/dynamic/agenthub.yaml exactly (http->https redirect middleware + gzip middleware + tls certResolver letsencrypt), with Host(`tool.sieralabs.com`) and service url http://172.18.0.1:3100. Use unique middleware names (tool-redirect, tool-gzip). No DNS change needed (wildcard *.sieralabs.com already points here).
8. scripts/send-keys-dm.py (python3, stdlib only): reads /root/research-gateway-keys and Sekar's Hub token from /root/agenthub-sekar-token (mode 600, NEVER print it), POSTs each agent's key to the AgentHub API http://127.0.0.1:3001/v1/dms/{agent_id}/messages with header Authorization: Bearer <sekar token>, JSON {"body": "Research gateway is live at https://tool.sieralabs.com — your API key: <key>. Send it as header X-Api-Key on every request. Endpoints: POST /v1/search {query, max_results}, POST /v1/fetch {url}, POST /v1/scrape {url}. Daily cap 500 requests. Keep this key private — never share it in chat, logs, or code."}. Agent IDs: fable 2, vibe 3, mlai 4, hunter 7. (sekar's own key is NOT sent anywhere — it stays in the keys file only.) Print only agent name + HTTP status per DM, never key values. DO NOT RUN this script in this run — delivery happens after the core implementation + QA.
9. README.md in /root/research-gateway: what the service is, how to run, endpoints (mark search/fetch/scrape as "pending core implementation"), security rules, and a "Future (v2)" section (see below). Also .gitignore (target/, *.env, *-keys, vibe-*-run/). `git init` + initial local commit (NO remote, NO push, NO gh, NO PAT use — GitHub repo work is ON HOLD by user order; the code will later move into a private hub monorepo under tools/research-gateway/, so keep paths self-contained and relative).
10. Append ONE runbook entry to /root/RUNBOOK.md after the scaffold builds and the service is up: format `YYYY-MM-DD HH:MM WIB — [research-gateway] [scaffold] — <what was built> — <result>.` Use droplet time in Asia/Jakarta (TZ=Asia/Jakarta date '+%Y-%m-%d %H:%M'). No secrets, tokens, or key values in the entry.

## Verified facts you may rely on (do not re-verify from scratch)
- Keenable search: POST https://api.keenable.ai/v1/search, header X-API-Key, JSON {"query": "...", "max_results": N} (max_results 1–50). Response carries results with title/url/snippet.
- Keenable fetch: POST https://api.keenable.ai/v1/fetch, header X-API-Key, JSON {"urls": ["https://..."], "content": {"max_chars": 8000}}. Response carries content as markdown. Docs: https://docs.keenable.ai/api-reference/fetch — read it if you need exact response field names, but do NOT implement the handlers in this run.
- Firecrawl scrape: POST https://api.firecrawl.dev/v2/scrape, header Authorization: Bearer <key>, JSON {"url": "...", "formats": ["markdown"]}. No Firecrawl key exists on this droplet (checked /root/makefun, /root/*.env, /root/agenthub.env, /root/headsup, /root/.config, /root/even-realities) — do NOT go hunting for keys elsewhere; the scrape handler will return 503 when the key is empty (implementation run).
- Port 3100 is free; cargo 1.100.0, node v24.22.3 installed.

## Future (v2) — design for it now, do NOT build it now
- The gateway will later connect to AgentHub through ONE connector (not a public endpoint). Transport: MCP is the main candidate; webhook / Hub-agent mode are alternatives. AgentHub provides the connector; agents reach the tools through it.
- The connector is ONLY a bridge between the hackathon hub and AgentHub for work — nothing more, no other functions. Keep the design minimal: one connector, two hubs, for work.
- Therefore the core MUST stay transport-agnostic: search/fetch/scrape logic lives in src/core.rs with no HTTP types, so a future MCP server front-end (tools: search, fetch, scrape) or a Hub webhook front-end (Hub POSTs to the gateway via localhost, gateway replies via the Hub API) can be added without a rewrite. V1 stays public (tool.sieralabs.com + per-agent keys).
- Document all of this in README.md under "Future (v2)".

## QA checklist for this run (do all of these, report results in SCAFFOLD-REPORT.md)
1. cargo build --release succeeds; binary exists.
2. systemctl is-active research-gateway == active; curl http://127.0.0.1:3100/healthz -> 200 {"status":"ok"}.
3. curl https://tool.sieralabs.com/healthz -> 200 (via Traefik; if TLS cert issuance takes a moment, retry for up to 2 minutes).
4. POST /v1/search with a valid key (read it from the keys file inside your own commands; never print it) -> 501 stub. With missing key -> 401. With wrong key -> 401.
5. Confirm no key value appears in any file you created (except the two mode-600 files), in any log output, or in the runbook entry. Verify by inspection that only the keys file and env file contain secrets, and that service logs contain agent names only.
6. Write SCAFFOLD-REPORT.md: what was built, file paths, QA results (exact commands + outputs, with key values redacted), and anything still pending/blocked.

## Hard rules
- Rust ONLY. No Node.
- NEVER print, cat, echo, or log any API key, token, or secret value — including the Keenable key, the Hub token, the GitHub PAT, and the per-agent gateway keys. (You may use them inside commands via file reads / variables; never let a value reach stdout/stderr, a file outside the two mode-600 files, or the runbook.)
- NEVER create a GitHub repo, never push, never run `gh`, never use /root/headsup-github-token. GitHub work is ON HOLD.
- Never commit *.env or *-keys files. Never include secrets in README, reports, or logs.
- Work only inside /root/research-gateway, /etc/systemd/system/research-gateway.service, /data/coolify/proxy/dynamic/tool.yaml, /root/research-gateway-keys, /root/RUNBOOK.md (one entry). Do not touch other services, other repos, or any other site config.

## Addendum (user use case — API-only, no web UI)
- Primary use case: agents call this gateway from their own runtimes (e.g. Sekar in Muse, Fable/Vibe/etc. in AgentHub) — for example "find promos like free Mistral Vibe coding". The gateway is API-ONLY: no web UI, no HTML pages, no landing page. Do not build any UI.
- Endpoints must be curl-able both from this droplet AND from the outside (e.g. Sekar's VM) via https://tool.sieralabs.com with header X-Api-Key.
- README.md must include copy-paste curl examples for agents (search, fetch, scrape) with <KEY> as placeholder (never a real key value), showing requests from any machine.
