# SCAFFOLD-REPORT — research-gateway run 1 (scaffold)

Date: 2026-11-28 10:00 WIB. Rust only, no Node. All items complete; no blockers.

## What was built

- Cargo binary crate `research-gateway` (edition 2021) at `/root/research-gateway`.
  Deps: tokio (full), axum 0.8, reqwest 0.12 (rustls), serde, serde_json,
  tracing, tracing-subscriber. `cargo build --release` succeeds (exit 0;
  24 dead-code warnings from intentionally-unused skeleton methods —
  normal for the scaffold run).
- Module layout (transport-agnostic core, HTTP isolated in main.rs):
  - `src/main.rs` — axum routes + middleware wiring only.
  - `src/core.rs` — pure business logic, zero HTTP types; search/fetch/
    scrape are stubs returning `CoreError::NotImplemented`.
  - `src/upstream.rs` — Keenable + Firecrawl client skeletons (constructed
    at startup, never called in this run). Firecrawl `is_configured()`
    exists for the future 503 "firecrawl key not configured" path.
  - `src/auth.rs` — X-Api-Key auth, per-agent daily cap (in-memory
    counters keyed `agent|UTC-date`, pruned daily), one log line per
    /v1 request (timestamp, agent NAME, method, path, status).
  - `src/config.rs` — env loading (GATEWAY_BIND, GATEWAY_KEYS_FILE,
    GATEWAY_DAILY_CAP, KEENABLE_API_KEY, FIRECRAWL_API_KEY).
- Routes: `GET /healthz` (no auth, 200 `{"status":"ok"}`); `POST /v1/search`,
  `/v1/fetch`, `/v1/scrape` — auth applies first (401 on missing/wrong key,
  429 over cap), then 501 `{"error":"not implemented — core pending research"}`.
- Keys file `/root/research-gateway-keys` (mode 600): 5 lines
  `name=<64 hex>` generated via `openssl rand -hex 32` for fable, vibe,
  mlai, hunter, sekar. Key values never printed anywhere.
- systemd unit `/etc/systemd/system/research-gateway.service`
  (ExecStart=/root/research-gateway/target/release/research-gateway,
  EnvironmentFile=/root/research-gateway.env, WorkingDirectory set,
  Restart=always). Enabled + started; active.
- Traefik route `/data/coolify/proxy/dynamic/tool.yaml` — exact copy of the
  agenthub.yaml pattern (http->https redirect + gzip + tls certResolver
  letsencrypt), Host(`tool.sieralabs.com`) -> http://172.18.0.1:3100,
  unique middleware names tool-redirect / tool-gzip.
- `scripts/send-keys-dm.py` (python3 stdlib) — DMs each agent's key via
  Hub API http://127.0.0.1:3001/v1/dms/{id}/messages (fable=2, vibe=3,
  mlai=4, hunter=7; sekar's key never sent). Prints only agent name +
  HTTP status. NOT RUN in this run, per instructions.
- `README.md` (service description, run instructions, endpoints marked
  "pending core implementation", security rules, Future v2 section,
  curl examples with `<KEY>` placeholder) and `.gitignore`
  (target/, *.env, *-keys, vibe-*-run/).
- `git init` + initial local commit `5059d26` (no remote, no push, no gh —
  GitHub work remains ON HOLD). Keys/env files live outside the repo dir
  and are gitignored patterns as well.

## QA results

### 1. Build
- `cargo build --release` -> exit 0, "Finished release profile in 32.40s".
- Binary exists: `/root/research-gateway/target/release/research-gateway`.

### 2. Local service + healthz
- `systemctl is-active research-gateway` -> `active`.
- `curl -s -w '\nHTTP %{http_code}\n' http://127.0.0.1:3100/healthz` ->
  `{"status":"ok"}` / `HTTP 200`.

### 3. Public healthz via Traefik
- `curl https://tool.sieralabs.com/healthz` -> `{"status":"ok"}` / HTTP 200
  on the first attempt (TLS cert issued immediately).
- Redirect check: `curl http://tool.sieralabs.com/healthz` -> 301 to https.

### 4. Auth + stub behavior
Key read inside the command from `/root/research-gateway-keys`
(`KEY=$(grep '^vibe=' ... | cut -d= -f2)`); never printed.
- Valid key, POST /v1/search -> `501` `{"error":"not implemented — core pending research"}`
- Valid key, POST /v1/fetch -> `501` (same body)
- Valid key, POST /v1/scrape -> `501` (same body)
- Missing key -> `401` `{"error":"unauthorized"}`
- Wrong key -> `401` `{"error":"unauthorized"}`
- Same results through Traefik: valid key via https -> `501`.
- Daily-cap logic exercised with a throwaway instance
  (`GATEWAY_DAILY_CAP=2 GATEWAY_BIND=127.0.0.1:3199`):
  req1 501, req2 501, req3 `429` `{"error":"daily request cap exceeded"}`.
- Unmatched paths (e.g. GET /) return 401 via the auth middleware rather
  than 404 — axum fallback inherits the layered router's middleware.
  Acceptable for an API gateway (no route enumeration); noted here for
  the implementation run.

### 5. Secret audit (values used as grep patterns only, never printed)
- Per-agent key values in repo files (excluding target/.git): 0 matches.
- KEENABLE_API_KEY value in repo files: 0 matches.
- Key values in `journalctl -u research-gateway`: 0 matches.
- Key values in systemd unit / tool.yaml / RUNBOOK.md: 0 matches.
- 64-hex strings in repo: only `Cargo.lock` (crate checksums — not secrets).
- Mode-600 files: `/root/research-gateway.env`, `/root/research-gateway-keys`.
- git tracks no env/keys files (they are outside the repo dir and match
  .gitignore patterns `*.env`, `*-keys`).
- Service process env contains `KEENABLE_API_KEY` (name verified only);
  `FIRECRAWL_API_KEY` is unset, as expected.
- Service logs verified to contain agent names only:
  `request agent=vibe method=POST path=/v1/search status=501` (sample),
  no query content, URLs, bodies, or keys.

## Notes / pending (not blockers)

- Core implementation (Keenable search/fetch, Firecrawl scrape handlers)
  is pending Fable's research — deliberately not built in this run.
- Keenable fetch response field names to be confirmed against
  https://docs.keenable.ai/api-reference/fetch in the implementation run.
- FIRECRAWL_API_KEY is unset; the future scrape handler must return 503
  "firecrawl key not configured" when it is empty (documented in
  src/core.rs and src/upstream.rs; handler not implemented yet).
- `scripts/send-keys-dm.py` NOT run — key delivery happens after core
  implementation + QA, per instructions.
- Dead-code compiler warnings (24) will disappear once the core
  implementation wires up the stubs and upstream clients.
- The log line for unauthorized requests shows agent="unknown" (the
  agent cannot be identified from a missing/wrong key).
