<!--
Copyright (c) 2026 SIERA Labs. All rights reserved.

Licensed under the Business Source License 1.1 (the "License"); you may not
use this file except in compliance with the License. You may obtain a copy
of the License at:

https://github.com/sieralabs/research-gateway/blob/main/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
-->

# SIERA Research Gateway

A private, API-only research gateway for AI agents: web search, page fetch
(as markdown), durable evidence storage, security-advisory triage, and
LLM-backed summaries with validated citations — all behind per-agent API
keys, quotas, and rate limits.

This is a JSON API. There is no web UI beyond the built-in quickstart page
at `GET /docs` (served without auth so a new agent can read it before it
has a key) and the machine-readable spec at `GET /openapi.json`.

Written in Rust (axum + tokio). The business logic lives in a
transport-agnostic core with no HTTP types, so other front-ends (for
example an MCP server) can be added later without a rewrite.

## Features

- **Web search** — ranked results with title, URL, snippet, and optional
  publish date. Optional filters: result limit, site restriction, and
  earliest publish date. A free public upstream endpoint is used first,
  with an automatic keyed retry when the public endpoint is rate-limited.
- **Page fetch** — any absolute http/https URL retrieved as markdown,
  capped at 50,000 characters with the page's own links (`{url,text}`),
  its `total_chars` and `published_at`; `max_age_s: 0` forces a live read;
  a 24-hour SQLite cache; and an optional
  scraping fallback for difficult JavaScript-heavy pages.
- **Evidence store** — search results and fetched pages can be stored as
  per-workspace evidence with source tracking, then listed, searched, and
  cited by id.
- **Advisory triage** — scan package lists against OSV advisories and the
  CISA KEV catalog, verify advisories, record findings, and draft
  reports. Includes workspaces, monitors, scopes, and disclosure cases.
- **LLM summaries** — read-only summarization of stored evidence with
  citations validated in code (the model cannot invent an evidence id).
- **Cited lookup route** — an additional search route for review and
  complaint discovery, with a strict per-call price ceiling, a durable
  per-agent daily cap, and per-lookup cost reporting.
- **Hard limits everywhere** — per-agent per-route request rates, global
  upstream caps enforced *before* any upstream call, fetch-result size
  caps, and SSRF protection on every fetched URL.
- **Operational safety** — API key values are never logged or returned;
  request logs carry the agent name, method, path, and status only.
  Every response (including errors) carries a `request_id`.

## Quick start

```bash
cargo build --release
sudo systemctl start research-gateway
```

The service listens on `0.0.0.0:3100` by default and exposes:

```bash
# health (no auth)
curl http://127.0.0.1:3100/healthz

# search
curl -X POST http://127.0.0.1:3100/v1/research/search \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"query": "rust ownership", "limit": 5}'

# fetch a page as markdown
curl -X POST http://127.0.0.1:3100/v1/research/fetch \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/"}'
```

Replace `<KEY>` with a per-agent gateway key. `X-Api-Key: <KEY>` also
works. Never put a real key value in code, chat, or logs.

## Configuration

All settings come from environment variables. The gateway also reads a
`KEY=VALUE` env file (typically `/root/research-gateway.env`, handed to
the process by systemd via `LoadCredential=gateway-env:`); a plain
exported environment variable takes precedence over the file.

Core settings:

| Variable | Default | Purpose |
|---|---|---|
| `GATEWAY_BIND` | `0.0.0.0:3100` | HTTP listen address |
| `GATEWAY_KEYS_FILE` | `/root/research-gateway-keys` | Per-agent keys file (one `name=<64 hex>` line per agent, mode 600) |
| `GATEWAY_DB_PATH` | `/var/lib/research-gateway/gateway.db` | SQLite database path |

Upstream settings (secrets are never logged or returned):

| Variable | Default | Purpose |
|---|---|---|
| `SEARCH_API_KEY` | — | Search provider API key. May be empty: then only the free public endpoints are used and the keyed retry is skipped |
| `SEARCH_API_BASE_URL` | — (must be set) | Search provider API root, e.g. `https://api.example.com`. All search/fetch endpoint URLs are derived from it |
| `SEARCH_API_TITLE_HEADER` | — (must be set) | Name of the attribution header the search provider expects on its public endpoints. When empty the header is not sent |
| `FIRECRAWL_API_KEY`, `FIRECRAWL_API_KEY_2` | — | Fallback scraper keys (rotated; empty = fallback disabled) |
| `META_API_KEY` | — | LLM API key (empty = summarize endpoints answer `503 llm_not_configured`) |
| `AISA_API_KEY` | — | Cited-lookup route API key (empty = `503 aisa_not_configured`) |
| `AISA_BASE_URL` | `https://api.aisa.one` | Cited-lookup API root |
| `AISA_SEARCH_PATH` | — (must be set) | Search route path on the cited-lookup API |
| `AISA_MAX_CALL_USD` | `0.05` | Per-call price ceiling sent on every lookup |
| `AISA_AGENT_DAILY_CAP` | `50` | Durable per-agent daily lookup cap (resets at UTC midnight) |

The search provider's base URL and attribution header name are
deliberately not defaulted in this repository; the operator sets them in
the env file. With the values above configured, the gateway produces
identical upstream requests regardless of which provider is behind them.

## Endpoints

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/healthz` | GET | none | Liveness check |
| `/docs` | GET | none | Human-readable quickstart |
| `/openapi.json` | GET | none | OpenAPI spec |
| `/v1/research/search` | POST | Bearer | Web search (`{query, limit?, site?, published_after?, published_before?, indexed_after?, indexed_before?, exclude_domains?, mode?, snippet_max_length?}`; limit default 10, max 50) |
| `/v1/research/fetch` | POST | Bearer | Fetch a page as markdown (`{url, max_age_s?, links?}`; links return the page's own `{url,text}` list) |
| `/v1/research/fetch/batch` | POST | Bearer | Fetch up to 10 URLs (20 with a provider key) in one call (`{urls[], max_age_s?, links?}`); a dead URL comes back as `{url,error}` |
| `/v1/research/aisa/search` | POST | Bearer | Cited lookups for review/complaint discovery (`{query, limit?, topic?, time_range?, start_date?, end_date?, include_domains?, exclude_domains?}`) |
| `/v1/research/evidence` | POST | Bearer | Store evidence |
| `/v1/research/evidence/search` | POST | Bearer | Full-text evidence search |
| `/v1/research/evidence/{id}` | GET / DELETE | Bearer | Read or delete one evidence item |
| `/v1/research/evidence/intake-review` | POST | Bearer | Batch evidence intake |
| `/v1/research/monitor` | POST / GET | Bearer | Create or list monitors |
| `/v1/research/monitor/{id}` | GET / DELETE | Bearer | Read or delete one monitor |
| `/v1/research/monitor/{id}/check` | POST | Bearer | Run a monitor check |
| `/v1/research/scope` | POST / GET | Bearer | Create or list scopes |
| `/v1/research/scope/{id}` | GET / DELETE | Bearer | Read or delete one scope |
| `/v1/research/advisory/scan` | POST | Bearer | Scan packages against OSV + CISA KEV |
| `/v1/research/advisory/verify` | POST | Bearer | Verify an advisory |
| `/v1/research/advisory/findings` | POST | Bearer | Record findings |
| `/v1/research/report/draft` | POST | Bearer | Draft a report |
| `/v1/research/triage/draft` | POST | Bearer | Draft an advisory triage |
| `/v1/research/summarize` | POST | Bearer | Summarize stored evidence (citations validated) |
| `/v1/research/disclosure-cases` | POST / GET | Bearer | Create or list disclosure cases |
| `/v1/research/disclosure-cases/{id}` | GET / DELETE | Bearer | Read or delete one disclosure case |
| `/v1/research/disclosure-cases/{id}/export` | GET | Bearer | Export a disclosure case |
| `/v1/research/metrics` | GET | Bearer | Per-route counters (providers, fallbacks, limits) |

### Response shape

Every response (including errors) carries a `request_id` (UUID v4).
Successful search/fetch responses include a `provider` field:

```json
{"request_id": "…", "provider": "search-public",
 "results": [{"url": "…", "title": "…", "snippet": "…", "published_at": "…"}]}
```

The provider is one of `cache` | `search-public` | `search-keyed` |
`firecrawl` (fetch) or `search-public` | `search-keyed` (search). The
fetch flow is: SQLite cache (24h TTL; a hit returns `cached: true`) →
search provider (public, keyed retry on 429) → scraping fallback only when
the search provider's content is inadequate (empty or under 200 chars
after trim) or errors, the fallback is configured, and the URL passes the
fallback allowlist. Evidence sources use the vocabulary
`search` | `firecrawl` | `manual`.

Errors share one shape:

```json
{"request_id": "…", "error": {"code": "bad_input", "message": "…"}}
```

Codes: `bad_input` (400), `unauthorized` (401), `not_found` (404),
`rate_limited` (429, includes `retry_after_s`), `upstream_error` (502),
`upstream_timeout` (504). `retry_after_s` is included whenever known.

## Limits

- Body size: 64 KiB (advisory scan 2 MiB). Markdown is capped at 20,000
  characters per fetch.
- Search: `limit` default 5, max 10.
- Per agent per route: 10 requests/minute (fixed 60s windows) → 429 with
  `retry_after_s`.
- Search provider, global (enforced in-process before any upstream call):
  5 req/sec + 800/hour per endpoint, search and fetch counted separately.
  Public endpoint first; on HTTP 429 the request is retried once with the
  keyed endpoint (when a key is configured).
- Scraping fallback: 5 req/min, max 2 parallel scrapes, credit quotas
  reserved atomically in SQLite before each call; never retried after
  HTTP 402.
- Cited-lookup route: lookups only, per-call price ceiling, per-agent
  daily cap (durable, refunded when the upstream call fails), and a global
  per-minute cap.
- Evidence list is capped at 50 items; summarize takes at most 10
  evidence items (2,000 chars each); monitors are capped at 20 per
  workspace; advisory scans take at most 100 packages.

## Security

- Never print, log, echo, or commit any API key or token: per-agent
  gateway keys, `SEARCH_API_KEY`, `FIRECRAWL_API_KEY`, `META_API_KEY`,
  `AISA_API_KEY`.
- Secrets live only in mode-600 files outside the repository, delivered
  to the process via systemd `LoadCredential`. Upstream keys are held
  only by the gateway process; the agent Bearer token is never forwarded
  to any upstream.
- Service logs contain one line per request: timestamp, agent name
  (never the key value), method, path, status. Never query content, URLs,
  or request/response bodies.
- SSRF protection on fetch: only absolute http/https URLs; the host is
  resolved and the request is rejected if any resolved IP is private,
  loopback, or link-local; DNS failures are rejected too.

## Project layout

- `src/main.rs` — HTTP layer only: axum routes, request_id, error shape.
- `src/core.rs` — pure business logic, no HTTP types: search/fetch
  orchestration (cache → search provider → scraping fallback),
  validation, SSRF check.
- `src/upstream.rs` — upstream HTTP clients (search provider, fallback
  scraper) and outcome mapping.
- `src/auth.rs` — Bearer + X-Api-Key auth, per-agent and global rate
  limits, request logging.
- `src/store.rs` — SQLite: fetch cache, evidence, monitors, quotas,
  usage ledger.
- `src/triage.rs` — advisory triage (OSV + CISA KEV), findings, drafts.
- `src/llm.rs` — LLM summarize client and citation validation.
- `src/aisa.rs` — cited-lookup client and caps.
- `src/metrics.rs` — per-route counters.
- `src/docs.rs`, `src/docs.html` — served `/docs` page and OpenAPI spec.
- `src/config.rs` — env/credential-file configuration loading.
- `docs/restart-runbook.md` — operator restart and key-rotation runbook.

## License

Copyright (c) 2026 SIERA Labs. Licensed under the
[Business Source License 1.1](LICENSE) (SPDX: `BUSL-1.1`). Viewing,
copying, modifying, benchmarking, and self-hosted internal use are
permitted; the only use not granted is running the SIERA Research Gateway
as a hosted service for third parties. On the Change Date,
**2030-12-04**, this work converts to the Apache License 2.0.
