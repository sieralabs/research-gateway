# IMPL-REPORT — research-gateway run 2 (FINAL design implementation)

Date: 2026-11-28 10:15 WIB. Rust only, no Node. All QA items done; one
behavior bug found and fixed during QA (documented below). Keys redacted.

## What changed (file paths)

- `Cargo.toml` — version 0.2.0; added `rusqlite` (bundled SQLite),
  `sha2` (cache URL hashing), `uuid` (v4 request ids).
- `src/config.rs` — LoadCredential-aware loading: reads
  `$CREDENTIALS_DIRECTORY/gateway-env` (systemd), falls back to
  `/root/research-gateway.env` for local non-systemd runs; plain env vars
  take precedence. New `db_path` (default
  `/var/lib/research-gateway/gateway.db`, `GATEWAY_DB_PATH` override).
  No Debug derive (never prints secrets).
- `src/store.rs` (NEW) — SQLite: `fetch_cache(url_hash PK, url, title,
  markdown, provider, fetched_at)` with 24h TTL (stale entries ignored,
  replaced on next fetch) and `firecrawl_credits(agent PK, cycle, used)`.
  `reserve_firecrawl_credit()` does check-and-increment in a single
  IMMEDIATE transaction: 150/agent + 900 total per cycle (YYYY-MM);
  reservation failure -> caller returns 429 WITHOUT calling Firecrawl.
  Credits are not refunded after a call (conservative; documented).
- `src/upstream.rs` — real clients, no handler code. Keenable public
  (X-Keenable-Title: SIERA Research Gateway) + keyed (X-API-Key) for
  search and fetch; Firecrawl v2 scrape (Bearer, formats: markdown).
  Shared `UpstreamOutcome` enum maps HTTP reality: Ok / RateLimited
  (Retry-After parsed) / QuotaExhausted (402, never retried) / Status /
  Transport / Timeout. Provider key values never logged.
- `src/auth.rs` — Bearer (canonical) + X-Api-Key (compat) auth; keys from
  `/root/research-gateway-keys` identify the agent (NAME only in logs).
  Per-agent-per-route 10/min (fixed 60s windows) -> 429 + retry_after_s.
  In-process upstream limits: Keenable global 5/sec + 800/hour per
  endpoint (check-and-increment BEFORE any upstream call, single lock,
  atomic), Firecrawl 5/min + Semaphore(2 parallel). Middleware generates
  the request_id (UUID v4), builds the shared error shape, logs one line
  per request (agent name, method, path, status — no query content, URLs,
  bodies, or keys).
- `src/core.rs` — transport-agnostic orchestration, pure functions taking
  explicit `Deps` params, zero HTTP types:
  - search: validation (query non-empty; limit 1..=10 default 5; site =
    bare domain; published_after = YYYY-MM-DD or ISO 8601) -> Keenable
    global cap -> public search -> on 429/failure retry once keyed (keyed
    result reports `keenable-keyed`) -> map results (url, title, snippet,
    published_at?).
  - fetch: validate absolute http/https -> SQLite cache first (hit ->
    provider "cache", cached=true) -> SSRF resolve-and-reject (private /
    loopback / link-local v4+v6, DNS failure) -> Keenable global cap ->
    public fetch -> keyed retry on 429/failure -> adequacy check (>= 200
    chars after trim) -> Firecrawl fallback ONLY if inadequate AND
    `is_configured()` AND allowlist passes (skip .pdf, x.com, twitter.com,
    linkedin.com, *.linkedin.com) AND credit reserved atomically AND 5/min
    AND semaphore slot. Firecrawl 402 -> 429, never retried. Firecrawl
    error -> Keenable result returned as-is. No key configured ->
    Keenable result as-is, never an error. Markdown truncated at 20,000
    chars (truncated=true). Keenable pages that are returned as-is are also
    cached (saves quota; QA item 4 requires cached=true on repeat).
- `src/main.rs` — routes: `GET /healthz` (no auth), `POST
  /v1/research/search`, `POST /v1/research/fetch`. Old `/v1/search`,
  `/v1/fetch`, `/v1/scrape` routes DELETED -> 404 fallback (with the error
  shape + request_id). All responses carry request_id; errors use
  `{request_id, error:{code, message, retry_after_s?}}`; codes: bad_input
  400, unauthorized 401, not_found 404, rate_limited 429,
  upstream_error 502, upstream_timeout 504.
- `/etc/systemd/system/research-gateway.service` — EnvironmentFile
  REMOVED; `LoadCredential=gateway-env:/root/research-gateway.env` added;
  `StateDirectory=research-gateway` added.
- `scripts/send-keys-dm.py` — DM text updated to the new endpoints + Bearer
  auth + quotas. NOT RUN (delivery after QA), unchanged otherwise.
- `README.md` — rewritten: final endpoints, curl examples (<KEY>
  placeholder only), auth, quota/fallback/cache policy, error shape,
  security rules, Future (v2) MCP/connector section kept (API-only, no web
  UI).
- Keypad/env files: NOT regenerated, NOT printed, NOT modified.

## QA results (exact commands, keys read inside the command, values never
printed)

### 1. Build + service

- `cargo build --release` -> exit 0, "Finished release profile", ZERO
  warnings.
- `systemctl daemon-reload && systemctl restart research-gateway` ->
  `systemctl is-active research-gateway` -> `active`.
- `systemctl show research-gateway -p LoadCredential` ->
  `LoadCredential=[unprintable]` (systemd protects credential contents);
  `-p StateDirectory` -> `research-gateway`; EnvironmentFile unset.
- DB auto-created: `/var/lib/research-gateway/gateway.db` (+ -wal/-shm).

### 2. healthz

- `curl http://127.0.0.1:3100/healthz` -> `{"status":"ok"}` HTTP 200.
- `curl https://tool.sieralabs.com/healthz` -> `{"status":"ok"}` HTTP 200.

### 3. Search

- Valid key (Bearer), query "Mistral Vibe coding free", limit 3 -> HTTP
  200, `provider: keenable-public`, 3 real results (x.com/MistralAI,
  mistral.ai/products/vibe/code, github.com/mistralai/mistral-vibe),
  `request_id` present, `published_at` present on some results.
- limit 11 -> 400 `{"error":{"code":"bad_input","message":"limit must be
  between 1 and 10"}}` + request_id.
- Missing query -> 400 `invalid JSON body: missing field query`.
- Filters accepted: `site` + `published_after` pass through to Keenable
  (verified against docs.keenable.ai: body supports site/published_after/
  max_results/snippet_max_length).

### 4. Fetch

- `{"url":"https://example.com"}` #1 -> 200, `provider: keenable-public`,
  `truncated: false`, `cached: false`, title "Example Domain", markdown
  present (156 chars).
- Same URL #2 -> `provider: cache`, `cached: true`.
- Note: example.com's Keenable markdown is under the 200-char adequacy
  bar; with FIRECRAWL_API_KEY unset the fallback guard returns the
  Keenable result as-is and caches it — exactly the specified
  no-key behavior, and it is why repeat calls hit the cache.

### 5. Auth

- Missing key -> 401; wrong Bearer key -> 401; wrong X-Api-Key -> 401.
- Both `Authorization: Bearer <key>` and `X-Api-Key: <key>` accepted (all
  successful calls above used both forms across tests).

### 6. SSRF / schemes / old routes

- `{"url":"http://127.0.0.1:3001/"}` -> 400 `url points to a private or
  local address` (DNS resolve + private-range check in code, before any
  upstream call).
- `{"url":"ftp://example.com/x"}` -> 400 `url must be an absolute
  http/https URL`.
- Old routes with a valid key: `/v1/search` -> 404, `/v1/fetch` -> 404,
  `/v1/scrape` -> 404 (error shape + request_id).

### 7. Rate limits (local test instance, GATEWAY_BIND=127.0.0.1:3199,
GATEWAY_DB_PATH=/tmp/gwtest.db — stopped and removed after testing)

- Per-agent-per-route: 12 rapid searches -> `200 x10, 429, 429`; body
  `{"code":"rate_limited","message":"per-agent rate limit exceeded for
  this route (10/min)","retry_after_s":16}`.
- Keenable global 5/sec: 7 parallel searches from one agent (under the
  per-agent 10/min) -> 5x200 + 2x429 `keenable global rate limit
  exceeded, try again shortly`, `retry_after_s: 1`. No upstream call is
  made on a throttled request.
- Per-endpoint separation: search and fetch counters are independent
  (burst on search did not affect fetch).

### 8. Secret audit

- Per-agent key values in repo files (excluding target/.git/
  vibe-scaffold-run): 0 matches each (fable, vibe, mlai, hunter, sekar).
- KEENABLE_API_KEY value in repo files: 0 matches.
- Key values in `journalctl -u research-gateway`: 0 matches.
- Key values in systemd unit / tool.yaml / RUNBOOK.md: 0 matches.
- Service process environment (names only inspected): contains only
  `CREDENTIALS_DIRECTORY`, `STATE_DIRECTORY` + systemd vars —
  KEENABLE_API_KEY is NOT in the environment anymore (LoadCredential
  works); FIRECRAWL_API_KEY is unset, as before.
- Mode-600 files unchanged: `/root/research-gateway.env`,
  `/root/research-gateway-keys`.
- Request logs verified: agent NAME only (`request agent=vibe method=POST
  path=/v1/research/search status=200`), no query content, URLs, bodies,
  or keys.
- Firecrawl fallback never fires without a key: FIRECRAWL_API_KEY is
  absent from the credential file and the environment; the code path
  requires `is_configured()` before any reservation/scrape call. Exercised
  live with an inadequate-content URL (see QA 4 note): response was
  Keenable's result as-is, no firecrawl provider, no error.
- `scripts/send-keys-dm.py` NOT run.

## Bug found and fixed during QA

- Fetching a URL whose Keenable fetch call returns 200 but only per-URL
  error items (e.g. a nonexistent page) hit a `.expect()` panic
  ("no page implies a failure") — the connection died and the proxy
  surfaced a bare 502. Fixed: that case now produces a proper JSON 502
  `upstream_error` ("keenable fetch returned no usable page"). Re-verified
  locally and through Traefik directly.

## Known edges / pending items (not blockers)

- Cloudflare (proxied domain) replaces the BODY of 5xx responses with its
  own "error code: 5xx" page on `https://tool.sieralabs.com`; the status
  code is unchanged and 4xx bodies pass through untouched. Direct/local
  requests always get the full JSON error shape. Nothing the gateway can
  change; documented in README.
- Firecrawl fallback and credit reservation are implemented and guarded
  but UNEXERCISED against the real Firecrawl API (no key on this droplet
  by design). First run with a key should sanity-check the v2 scrape
  response parsing (`data.markdown`, `data.metadata.title`).
- Firecrawl credits are not refunded when a scrape fails after
  reservation (conservative by design; documented in store.rs).
- The per-route rate limit treats the literal path as the route key
  (only two authed routes exist, so this is exact).
- Billing cycle for Firecrawl credits = calendar month (YYYY-MM).
- Keenable keyed retry also fires on transport errors, not only on 429
  (public endpoint first either way; the actually-used provider is
  reported truthfully).

## Runbook

One entry appended to /root/RUNBOOK.md (no secrets).
