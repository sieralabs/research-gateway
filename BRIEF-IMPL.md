# Research Gateway — Implementation brief (run 2, FINAL design)

You are the coder: Mistral Vibe CLI (GLM 5.3). I am the coordinator. Implement the core of the service in /root/research-gateway per the FINAL design below (based on Fable's research, verified by the coordinator). The scaffold from run 1 is complete — read SCAFFOLD-REPORT.md and the existing code first; build on it, do not start over. Do not ask the user anything; if blocked, write it in IMPL-REPORT.md and stop.

## Language: Rust ONLY. No Node.

## Final API contract (this REPLACES the scaffold's /v1/search, /v1/fetch, /v1/scrape routes — DELETE those routes)
- GET /healthz -> 200 {"status":"ok"} (no auth; keep from scaffold).
- POST /v1/research/search — JSON body {query (required, non-empty string), limit? (default 5, max 10), site? (bare domain), published_after? (YYYY-MM-DD or ISO 8601)}. Response 200: {request_id, provider, results:[{url, title, snippet, published_at?}]}. No auto-fetch. Validation errors -> 400 with the error shape below.
- POST /v1/research/fetch — JSON body {url (required, absolute http/https URL)}. Response 200: {request_id, provider, url, title?, markdown, truncated, cached}. markdown max 20,000 chars (truncate, set truncated=true). Flow: SQLite cache first (TTL 24h) -> Keenable -> Firecrawl ONLY if Keenable content is inadequate (empty, or under 200 chars after trim, or Keenable error) AND Firecrawl quota allows AND the URL passes the fallback allowlist (below). provider is one of "cache" | "keenable-public" | "keenable-keyed" | "firecrawl".
- Error shape (all errors): {request_id, error:{code, message, retry_after_s?}}. Codes: 400 bad input, 401/403 auth, 429 rate/quota (include retry_after_s when known), 502/504 upstream failure/timeout.
- request_id: random UUID v4 (or 128-bit hex) generated per request, present in every response including errors.

## Upstreams (verified by coordinator — do not re-derive, but read the docs pages if you need exact field names)
- Keenable search PUBLIC (no key): POST https://api.keenable.ai/v1/search/public, header X-Keenable-Title: SIERA Research Gateway, JSON {"query", "max_results"}. Free 10 req/sec + 1,000/hour per IP. Response: {"results":[{"title","url","snippet","published_at?", ...}]}. Verified live by coordinator 2026-11-28.
- Keenable search KEYED: POST https://api.keenable.ai/v1/search, header X-API-Key: <KEENABLE_API_KEY>, same body. ~100,000 free units/month, then $4/1,000 units.
- Keenable fetch PUBLIC: POST https://api.keenable.ai/v1/fetch/public, header X-Keenable-Title: SIERA Research Gateway, JSON {"urls": [url], "content": {"max_chars": 20000}}. Response: {"results":[{"url","title","content","truncated","total_chars", ...}]}. Verified live by coordinator.
- Keenable fetch KEYED: POST https://api.keenable.ai/v1/fetch, header X-API-Key, same body.
- Strategy: use the PUBLIC endpoint first (it costs nothing and quota is ample for 5 agents). On HTTP 429 from the public endpoint, retry once with the KEYED endpoint (key from the credential file, see Config). Report the actually-used provider in the response.
- Firecrawl v2 scrape (FALLBACK ONLY): POST https://api.firecrawl.dev/v2/scrape, header Authorization: Bearer <FIRECRAWL_API_KEY>, JSON {"url", "formats": ["markdown"]}. Free tier: 1,000 credits/monthly cycle, 10 scrapes/min, 2 parallel browsers, HTTP 402 when exhausted, ~1 credit/document. NO Firecrawl key exists on this droplet (FIRECRAWL_API_KEY is unset) — so in this build the fallback path must exist in code but never fire (guard on key presence). When the key is empty, skip Firecrawl entirely and return the Keenable result as-is (never error just because Firecrawl is unconfigured).

## Auth (changes the scaffold)
- Accept Authorization: Bearer <per-agent key> (canonical) AND X-Api-Key: <per-agent key> (compatibility). Keys from /root/research-gateway-keys (mode 600, generated in run 1 — do NOT regenerate; do NOT print values). Missing/wrong -> 401 with the error shape. The key identifies the agent (for logging + quota); log the agent NAME only, never the key.
- Provider keys (Keenable, Firecrawl) are held ONLY by the gateway process: switch the systemd unit from EnvironmentFile to systemd LoadCredential — LoadCredential=gateway-env:/root/research-gateway.env — and read the key values from $CREDENTIALS_DIRECTORY/gateway-env (fall back to /root/research-gateway.env only for local non-systemd runs). Never forward the agent Bearer token to any upstream. Never log provider keys.

## Quota + safety (Fable's design — implement as specified)
- Per agent per route: 10 req/min (fixed 60s windows are fine). Exceeded -> 429 with retry_after_s.
- Keenable global: 5 req/sec + 800/hour PER ENDPOINT (search and fetch counted separately). Enforce in-process (shared counters). Exceeded -> 429 (do not call upstream).
- Firecrawl: 5 req/min, max 2 parallel scrapes, 150 credits/agent + 900 total per billing cycle. Reserve 1 credit ATOMICALLY in SQLite BEFORE calling Firecrawl (decrement-and-check in a single transaction; if the reservation fails, return 429 without calling). Never retry after HTTP 402. Respect Retry-After from upstreams (honor it, surface retry_after_s to the caller).
- SQLite (add rusqlite with bundled SQLite): DB at /var/lib/research-gateway/gateway.db (systemd StateDirectory=research-gateway). Tables: fetch_cache(url_hash TEXT PRIMARY KEY, url TEXT, title TEXT, markdown TEXT, provider TEXT, fetched_at INTEGER) and firecrawl_credits(agent TEXT PRIMARY KEY, cycle TEXT, used INTEGER). Cache TTL 24h (stale entries are ignored; a cache hit returns cached=true).
- SSRF protection on fetch: only absolute http/https URLs. Resolve the host and REJECT if any resolved IP is private, loopback, or link-local (10/8, 172.16/12, 192.168/16, 127/8, ::1, fe80::/10, 169.254/16). Reject on DNS failure. (Do the resolution check in code before calling any upstream.)
- Firecrawl fallback allowlist: fallback ONLY for HTML pages. Skip the fallback (return Keenable's result as-is) when: URL path ends in .pdf, host is x.com / twitter.com / linkedin.com / *.linkedin.com, or the URL is not http/https. (Keenable itself may return anything; the restriction applies to the Firecrawl fallback only.)
- Response size: search results max 10, snippet as returned; fetch markdown max 20,000 chars.

## Module changes (keep the transport-agnostic layout from run 1)
- src/core.rs: implement search/fetch orchestration (cache -> Keenable -> Firecrawl) as pure functions taking explicit params (no HTTP types). This is the core that a future MCP server front-end (tools: search, fetch, scrape) or Hub webhook front-end will reuse — keep it HTTP-free.
- src/upstream.rs: real Keenable (public + keyed) and Firecrawl clients. No handler code here.
- src/auth.rs: Bearer + X-Api-Key, per-route per-agent 10/min, global Keenable caps, 429s.
- src/store.rs (new): SQLite cache + credit reservations.
- src/config.rs: LoadCredential-aware env loading.
- src/main.rs: routes POST /v1/research/search, POST /v1/research/fetch, GET /healthz. DELETE the old /v1/search, /v1/fetch, /v1/scrape routes (with a valid key they must return 404). Keep the request logging (agent name, method, path, status — no query content, no URLs, no bodies, no keys).
- Update scripts/send-keys-dm.py message text to the new endpoints + Bearer auth (still DO NOT RUN it — delivery after QA).
- Update README.md: final endpoints + copy-paste curl examples for agents (search + fetch, from any machine, <KEY> placeholder, never a real key), quota/fallback/cache policy, and keep the "Future (v2)" MCP section (MCP server is the main connector candidate; the connector is ONLY a bridge between the hackathon hub and AgentHub for work — nothing else; one connector, two hubs). The gateway is API-ONLY: no web UI, no HTML pages, no landing page.

## QA checklist (do all, report in IMPL-REPORT.md)
1. cargo build --release succeeds; systemctl restart research-gateway; service active.
2. GET /healthz 200 locally + via https://tool.sieralabs.com.
3. POST /v1/research/search (valid key, query "Mistral Vibe coding free", limit 3) -> 200, real results, provider keenable-public (or keenable-keyed on overflow), request_id present. Repeat with limit 11 -> 400. Missing query -> 400.
4. POST /v1/research/fetch {url:"https://example.com"} -> 200, markdown present, provider keenable-public, truncated=false, cached=false. Same URL again -> cached=true.
5. Missing key -> 401; wrong key -> 401. Both Bearer and X-Api-Key accepted.
6. POST /v1/research/fetch {url:"http://127.0.0.1:3001/"} -> 400 (SSRF). {url:"ftp://example.com/x"} -> 400. Old routes /v1/search, /v1/scrape with a valid key -> 404.
7. Confirm no key value in any file you changed (except the two mode-600 files), in logs, or in the runbook entry. Confirm the Firecrawl fallback never fires without a key (no outbound Firecrawl call when FIRECRAWL_API_KEY is empty).
8. Write IMPL-REPORT.md (what changed, file paths, QA results with exact commands + outputs, keys redacted, pending items).
9. Append ONE runbook entry to /root/RUNBOOK.md: `YYYY-MM-DD HH:MM WIB — [research-gateway] [implementasi] — <isi> — <hasil>.` (TZ=Asia/Jakarta date). No secrets.

## Hard rules (same as run 1)
- Rust ONLY. No Node.
- NEVER print/cat/echo/log any key/token/secret value. NEVER create a GitHub repo, push, run `gh`, or use /root/headsup-github-token. GitHub work is ON HOLD (hub monorepo name pending; code will move to tools/research-gateway/ later).
- Never commit *.env or *-keys files. Work only inside /root/research-gateway, /etc/systemd/system/research-gateway.service, /data/coolify/proxy/dynamic/tool.yaml, /root/research-gateway-keys, /var/lib/research-gateway, /root/RUNBOOK.md (one entry). Local git commits are fine (no remote, no push).
