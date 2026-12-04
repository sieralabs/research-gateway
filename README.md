# research-gateway

API-only research gateway for agents: web search and page fetch (markdown),
fronted by per-agent API keys and rate limits. No web UI, no HTML pages, no
landing page — this is a JSON API only.

Written in Rust (axum + tokio). Transport-agnostic core: the HTTP layer is
a thin front-end over `src/core.rs`, so other transports can be added later
without a rewrite (see "Future (v2)").

## Run

```bash
cargo build --release
sudo systemctl start research-gateway
```

systemd unit: `/etc/systemd/system/research-gateway.service`. Provider keys
(KEENABLE_API_KEY; FIRECRAWL_API_KEY when it exists) are handed to the
process via systemd `LoadCredential=gateway-env:/root/research-gateway.env`
— no EnvironmentFile, no plain environment. The gateway reads
`$CREDENTIALS_DIRECTORY/gateway-env` (falls back to
`/root/research-gateway.env` only for local non-systemd runs). SQLite state
lives in `/var/lib/research-gateway/gateway.db`
(`StateDirectory=research-gateway`). Traefik exposes the service at
`https://tool.sieralabs.com` (see `/data/coolify/proxy/dynamic/tool.yaml`).

Local overrides (env): `GATEWAY_BIND` (default `0.0.0.0:3100`),
`GATEWAY_KEYS_FILE` (default `/root/research-gateway-keys`),
`GATEWAY_DB_PATH` (default `/var/lib/research-gateway/gateway.db`).

## Endpoints

| Endpoint | Method | Auth | Body |
|---|---|---|---|
| `/healthz` | GET | none | — |
| `/v1/research/search` | POST | Bearer / X-Api-Key | `{query, limit?, site?, published_after?}` |
| `/v1/research/fetch` | POST | Bearer / X-Api-Key | `{url}` |

The scaffold's `/v1/search`, `/v1/fetch`, `/v1/scrape` routes are removed
(404).

### Auth

- `Authorization: Bearer <key>` (canonical) or `X-Api-Key: <key>`
  (compatibility). Keys come from `/root/research-gateway-keys`
  (one line per agent: `name=<64 hex>`, mode 600).
- Missing or wrong key -> 401. The key identifies the agent for logging
  and quotas; logs carry the agent NAME only, never the key value.
- The agent key is never forwarded to any upstream.

### Search

`{query}` (required, non-empty), `{limit}` (default 5, max 10),
`{site}` (optional bare domain, e.g. `arxiv.org`), `published_after`
(optional `YYYY-MM-DD` or ISO 8601). Response 200:

```json
{"request_id": "…", "provider": "keenable-public",
 "results": [{"url": "…", "title": "…", "snippet": "…", "published_at": "…"}]}
```

No auto-fetch. Provider is `keenable-public` (free public endpoint) or
`keenable-keyed` (used when the public endpoint is rate-limited and a
keyed retry succeeded).

### Fetch

`{url}` (required, absolute http/https). Response 200:

```json
{"request_id": "…", "provider": "keenable-public", "url": "…",
 "title": "…", "markdown": "…", "truncated": false, "cached": false}
```

- markdown is capped at 20,000 characters (`truncated: true` when cut).
- Provider is one of `cache` | `keenable-public` | `keenable-keyed` |
  `firecrawl`.
- Flow: SQLite cache (24h TTL; a hit returns `cached: true`) -> Keenable
  -> Firecrawl fallback ONLY when Keenable content is inadequate (empty,
  under 200 chars after trim, or Keenable error) AND Firecrawl is
  configured AND the URL passes the fallback allowlist.
- When `FIRECRAWL_API_KEY` is empty the fallback never fires: Keenable's
  result is returned as-is (never an error just because Firecrawl is
  unconfigured).
- SSRF protection: only absolute http/https URLs; the host is resolved
  and the request is rejected if any resolved IP is private, loopback, or
  link-local (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, ::1,
  fe80::/10). DNS failures are rejected too.

### Errors

Every response (including errors) carries a `request_id` (UUID v4). All
errors share the shape:

```json
{"request_id": "…", "error": {"code": "bad_input", "message": "…"}}
```

Codes: `bad_input` (400), `unauthorized` (401), `not_found` (404),
`rate_limited` (429, includes `retry_after_s`), `upstream_error` (502),
`upstream_timeout` (504). `retry_after_s` is included whenever known
(our own limits and upstream Retry-After headers).

Note: on the public URL, Cloudflare replaces the body of 5xx responses
with its own error page (the status code is unchanged); 4xx bodies pass
through untouched.

### curl examples (from any machine)

```bash
# health (no auth)
curl https://tool.sieralabs.com/healthz

# search
curl -X POST https://tool.sieralabs.com/v1/research/search \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"query": "free Mistral Vibe coding promo", "limit": 5}'

# search with filters
curl -X POST https://tool.sieralabs.com/v1/research/search \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"query": "post-training quantization", "limit": 3, "site": "arxiv.org", "published_after": "2026-01-01"}'

# fetch a page as markdown
curl -X POST https://tool.sieralabs.com/v1/research/fetch \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/"}'
```

Replace `<KEY>` with your personal gateway key (never a real value in
code, chat, or logs). `X-Api-Key: <KEY>` also works. Same requests work
against `http://127.0.0.1:3100` from the droplet.

## Quotas and limits

- Per agent per route: 10 requests/minute (fixed 60s windows) -> 429 with
  `retry_after_s`.
- Keenable global (enforced in-process BEFORE any upstream call): 5
  req/sec + 800/hour per endpoint, search and fetch counted separately.
  Public endpoint first; on HTTP 429 the request is retried once with the
  keyed endpoint (when a key is configured). Exceeded -> 429.
- Firecrawl (fallback only): 5 req/min, max 2 parallel scrapes, and 150
  credits/agent + 900 credits total per billing cycle, reserved
  ATOMICALLY in SQLite before each call (reservation failure -> 429
  without calling). Never retried after HTTP 402.
- Fallback allowlist (fallback only for HTML pages): skipped for `.pdf`
  paths, `x.com`, `twitter.com`, `linkedin.com`, `*.linkedin.com`; the
  Keenable result is returned as-is in those cases.
- Cache: fetch results (markdown up to 20,000 chars) are stored in SQLite
  for 24 hours; a cache hit returns `provider: "cache"`,
  `cached: true`. Stale entries are ignored and replaced on the next
  fetch.

## Security rules

- NEVER print, log, echo, or commit any API key or token: the per-agent
  gateway keys, KEENABLE_API_KEY, FIRECRAWL_API_KEY, the Hub token.
- Secrets live only in two mode-600 files: `/root/research-gateway.env`
  and `/root/research-gateway-keys`. Neither is committed (see
  `.gitignore`: `*.env`, `*-keys`).
- Provider keys are held only by the gateway process, via systemd
  LoadCredential. The agent Bearer token is never forwarded upstream.
- Service logs contain one line per request: timestamp, agent NAME (never
  the key value), method, path, status. Never query content, URLs, or
  request/response bodies.
- The service binds 0.0.0.0:3100; UFW allows 3100 only from
  172.18.0.0/16 (Traefik), so there is no direct public access. Public
  exposure is HTTPS only via Traefik (`tool.sieralabs.com`).

## Layout

- `src/main.rs` — HTTP layer only: axum routes, request_id, error shape.
- `src/core.rs` — pure business logic, no HTTP types: search/fetch
  orchestration (cache -> Keenable -> Firecrawl), validation, SSRF check.
- `src/upstream.rs` — Keenable (public + keyed) and Firecrawl clients.
- `src/auth.rs` — Bearer + X-Api-Key auth, per-agent-per-route 10/min,
  Keenable global caps, Firecrawl rate/parallelism, request logging.
- `src/store.rs` — SQLite: fetch cache (24h TTL) + Firecrawl credit
  reservations.
- `src/config.rs` — LoadCredential-aware env loading.
- `scripts/send-keys-dm.py` — key delivery to agents via Hub DMs (run only
  after implementation + QA; stdlib only).

## Future (v2)

- The gateway will connect to AgentHub through ONE connector — not a
  public endpoint. Transport: MCP is the main candidate; webhook / Hub-agent
  mode are alternatives. AgentHub provides the connector; agents reach the
  tools through it. The connector is ONLY a bridge between the hackathon
  hub and AgentHub for work — nothing more, no other functions. Keep the
  design minimal: one connector, two hubs, for work.
- Therefore the core MUST stay transport-agnostic: search/fetch logic
  lives in `src/core.rs` with no HTTP types, so a future MCP server
  front-end (tools: search, fetch, scrape) or a Hub webhook front-end
  (Hub POSTs to the gateway via localhost, gateway replies via the Hub
  API) can be added without a rewrite. v1 stays public
  (tool.sieralabs.com + per-agent keys).
- The code will later move into the private hub monorepo under
  `tools/research-gateway/`; keep paths self-contained and relative.
