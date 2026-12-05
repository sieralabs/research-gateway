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

<p align="center">
  <img src="docs/banner.png" alt="SIERA Research Gateway" width="100%">
</p>

<h1 align="center">SIERA Research Gateway</h1>

<p align="center">Search, fetch, evidence — one API for AI research agents.</p>

<p align="center">
  <a href="https://tool.sieralabs.com/healthz"><img src="https://img.shields.io/badge/live-tool.sieralabs.com-10b981?style=flat-square&labelColor=17120d" alt="Live"></a>
  <a href="https://github.com/sieralabs/research-gateway/actions/workflows/ci.yml"><img src="https://github.com/sieralabs/research-gateway/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/version-0.2.0-5eead4?style=flat-square&labelColor=17120d" alt="Version 0.2.0">
  <img src="https://img.shields.io/badge/Rust-axum%20%2B%20tokio-d6adf2?style=flat-square&labelColor=17120d" alt="Rust axum + tokio">
  <img src="https://img.shields.io/badge/license-BUSL--1.1-f3f5f8?style=flat-square&labelColor=17120d" alt="License BUSL-1.1">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#endpoints">Endpoints</a> ·
  <a href="#competitor-profiles-and-rival-watches">Competitor profiles</a> ·
  <a href="#coverage-and-intel">Coverage &amp; intel</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#limits">Limits</a> ·
  <a href="#security">Security</a>
</p>

---

An API-only research gateway for AI agents: web search, page fetch
(as markdown), durable evidence storage, competitor profiles and rival
watches, social and history coverage, security-advisory triage, and
LLM-backed summaries with validated citations — all behind per-agent API
keys, quotas, and rate limits.

This is a JSON API. There is no web UI beyond the built-in quickstart page
at `GET /docs` (served without auth so a new agent can read it before it
has a key) and the machine-readable spec at `GET /openapi.json`.

Written in Rust (axum + tokio). The business logic lives in a
transport-agnostic core with no HTTP types, so other front-ends (for
example an MCP server) can be added later without a rewrite.

Live at [tool.sieralabs.com](https://tool.sieralabs.com) — health check:
`GET https://tool.sieralabs.com/healthz`.

## Features

- **Web search** — ranked results with title, URL, snippet, `published_at`
  on every result (`null` when unknown), and crawl time. Filters: result
  limit (default 10, max 50), site restriction with the path significant
  (host + path), earliest/latest publish date, indexed-after/before,
  excluded domains, mode, and snippet length. `sort: "freshness"` orders
  newest publication first. A free public upstream endpoint is used first,
  with an automatic keyed retry when the public endpoint is rate-limited.
- **Page fetch** — any absolute http/https URL retrieved as markdown,
  50,000 characters by default, with `offset` and `max_chars` pagination
  up to a 500,000-character window. Responses include the page's own
  links (`{url, text}`), `total_chars`, `published_at`, and `next_offset`.
  `raw: true` instead performs a credentialess direct GET and returns the
  untouched UTF-8 body, target status, and response headers (including
  `Link` and `Content-Type`) without markdown fences or HTML wrapping.
  `max_age_s: 0` forces a live read; otherwise a 24-hour SQLite cache.
  An optional scraping fallback covers difficult JavaScript-heavy pages.
- **Batch operations** — `POST /v1/research/batch` runs up to 20
  independent search queries or URL fetches concurrently in one request,
  with a result or error for every item. The older URL-only
  `/v1/research/fetch/batch` remains available.
- **Evidence store** — search results and fetched pages can be stored as
  per-workspace evidence with source tracking, then listed, searched
  (word-based, relevance-ranked, with highlighted snippets), and cited
  by id. Opt-in `share: "team"` pools evidence across agents.
- **Competitor profiles** — typed extraction of rival pages into
  comparable profiles (presets: hackathon, project, company, or a custom
  schema), field-by-field comparison, and rival watches that save every
  change as evidence. See
  [Competitor profiles and rival watches](#competitor-profiles-and-rival-watches).
- **Coverage and intel** — X/social search, page history via the Wayback
  Machine, site maps, and entity rollups. See
  [Coverage and intel](#coverage-and-intel).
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
| `/v1/research/search` | POST | Bearer | Web search (`{query, limit?, offset?, site?, sort?, published_after?, published_before?, indexed_after?, indexed_before?, exclude_domains?, mode?, snippet_max_length?}`; limit default 10, max 50; `sort` is `relevance` or `freshness`) |
| `/v1/research/fetch` | POST | Bearer | Fetch a page as markdown (`{url, max_age_s?, links?, raw?, offset?, max_chars?}`); raw mode returns the untouched body, status, and headers |
| `/v1/research/batch` | POST | Bearer | Run up to 20 independent searches or fetches in one call (`{items[]}` or `{urls[], queries[]}`), with per-item errors |
| `/v1/research/fetch/batch` | POST | Bearer | Fetch up to 10 URLs (20 with a provider key) in one call (`{urls[], max_age_s?, links?, offset?, max_chars?}`); a dead URL comes back as `{url, error}` |
| `/v1/research/aisa/search` | POST | Bearer | Cited lookups for review/complaint discovery (`{query, limit?, topic?, time_range?, start_date?, end_date?, include_domains?, exclude_domains?}`) |
| `/v1/research/social/x` | POST | Bearer | X/social search (`{handle?, query?, limit?}`) |
| `/v1/research/history` | GET | Bearer | Page history via Wayback CDX (`?url=`) |
| `/v1/research/map` | POST | Bearer | Site map (`{url}`; 1 fallback-scraper credit) |
| `/v1/research/entity/{name}` | GET | Bearer | Entity rollup |
| `/v1/research/entities/merge` | POST | Bearer | Merge entities |
| `/v1/research/extract` | POST | Bearer | Typed competitor profiles (preset or custom schema, 1–10 URLs) |
| `/v1/research/profiles/compare` | GET | Bearer | Line 2–10 stored profiles up field by field |
| `/v1/research/watch` | POST / GET | Bearer | Create or list rival watches (provider monitors) |
| `/v1/research/watch/{id}` | DELETE | Bearer | Delete a watch and its provider monitor |
| `/v1/research/watch/{id}/changes` | GET | Bearer | Page change versions or new topic results, saved as evidence |
| `/v1/research/evidence` | POST | Bearer | Store evidence |
| `/v1/research/evidence/search` | POST | Bearer | Full-text evidence search |
| `/v1/research/evidence/{id}` | GET / DELETE | Bearer | Read or delete one evidence item |
| `/v1/research/evidence/intake-review` | POST | Bearer | Batch evidence intake |
| `/v1/research/monitor` | POST / GET | Bearer | Create or list monitors |
| `/v1/research/monitor/{id}` | GET / DELETE | Bearer | Read or delete one monitor |
| `/v1/research/monitor/{id}/check` | POST | Bearer | Run a monitor check |
| `/v1/research/extract` | POST | Bearer | Typed competitor profiles (preset or custom schema, 1–10 URLs) |
| `/v1/research/profiles/compare` | GET | Bearer | Line 2–10 stored profiles up field by field |
| `/v1/research/watch` | POST / GET | Bearer | Create or list rival watches (provider monitors) |
| `/v1/research/watch/{id}` | DELETE | Bearer | Delete a watch and its provider monitor |
| `/v1/research/watch/{id}/changes` | GET | Bearer | Page change versions or new topic results, saved as evidence |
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
`search` | `firecrawl` | `manual` | `watch`.


### Pagination and Link headers

Fetch pagination uses zero-based character offsets. When more content is
known beyond the returned window, the HTTP response carries an RFC 8288
`Link` header such as:

```http
Link: </v1/research/fetch?offset=50000&max_chars=50000>; rel="next"
```

Because these are POST JSON endpoints, the link target is a continuation
descriptor rather than a GET URL: repeat the original request body with the
encoded pagination fields changed. `next_offset` in the JSON body carries
the same cursor. The `urls` and `queries` batch shorthand cannot carry a
search cursor; continue a search item in `items` form with its own `offset`.

Fetch capture is bounded at 500,000 characters. When a source is longer than
that boundary, the final reachable window can still be truncated without a
`Link`; a missing link is not proof that content beyond the capture boundary
does not exist.

Search pagination uses result offsets inside the upstream provider's single
ranked window of 50 results (offset capped at 50). The gateway captures that
full window and emits a search `Link` only when rows beyond the requested
slice prove a next page exists:

```http
Link: </v1/research/search?offset=10&limit=10>; rel="next"
```

Batch responses can carry multiple comma-separated link-values. Their
`item=N` query parameter identifies the zero-based item in the original
batch, for example
`</v1/research/batch?item=1&offset=50000&max_chars=50000>; rel="next"`.

Errors share one shape:

```json
{"request_id": "…", "error": {"code": "bad_input", "message": "…"}}
```

Codes: `bad_input` (400), `unauthorized` (401), `not_found` (404),
`rate_limited` (429, includes `retry_after_s`), `upstream_error` (502),
`upstream_timeout` (504). `retry_after_s` is included whenever known.

## Competitor profiles and rival watches

Two endpoints answer "how do we differ from them, and what changed?".

`POST /v1/research/extract` runs one URL list through a fixed set of
competitor fields and stores one profile per URL:

```bash
curl -s https://tool.sieralabs.com/v1/research/extract \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"profile":"company","urls":["https://rival.example","https://other.example"]}'
```

Presets: `hackathon` (name, organizer, prize_pool, deadline, location,
eligibility, apply_url), `project` (name, description, repo_url, stars,
license, language, last_release), `company` (name, website, industry,
headquarters, founded, employee_count, funding_total, description). A
custom field set is `{"profile":"custom","schema":{…}}`: a JSON Schema
with root `type: "object"`, at most 40 properties and at most 20,000
characters, which is the provider's documented limit.

Every field value carries the `evidence_id` of the capture it came from.
A field the extractor could not fill on a capture that was saved still
comes back as `{"value": null, "empty": true}` **with** that capture's
`evidence_id`: it cites the saved capture the extractor worked from
when it reported the field empty. A URL that
fails to fetch has no capture at all, so it is one row with
`status: "failed"`, an error code, every field empty and
`"evidence_id": null`; the other URLs in the call still return.

`GET /v1/research/profiles/compare?ids=prof_a,prof_b` lines two to ten
stored profiles up: one row per field, one cell per profile, each cell
with its own `evidence_id` (null when that profile has no capture,
e.g. its URL failed), plus `empty_cells` (the size of the gap).
Profiles belong to the calling agent; another agent's id is a 404.
Deleting an evidence row also clears the profile citations that pointed
at it, so a comparison never cites a capture that is gone.

`POST /v1/research/watch` creates a rival watch on the provider's
monitors (`SEARCH_API_KEY` required — monitors are organization-scoped):

```bash
# a rival pricing page, checked every 6h (default)
curl -s https://tool.sieralabs.com/v1/research/watch \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"kind":"page","url":"https://rival.example/pricing"}'

# a topic: new pages above importance 4, every 12h
curl -s https://tool.sieralabs.com/v1/research/watch \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"kind":"topic","query":"ai agent platform","domains":["rival.example"],"min_importance":4}'
```

`GET /v1/research/watch` lists only the caller's watches; `DELETE
/v1/research/watch/{id}` removes the provider monitor too. `GET
/v1/research/watch/{id}/changes` returns page change versions (summary,
items, diff, notified) or new topic results above the importance floor.
Each change is saved **once** as evidence (`source: "watch"`) and a
repeated call returns the same `evidence_id`, so an agent can re-read a
change it has already cited without creating duplicates. Checks run on
the provider's scheduler; `interval` decides how often, and the response
carries `has_more` / `next_cursor` for paging.

## Coverage and intel

- **X/social search** — `POST /v1/research/social/x` searches posts by
  handle or query (latest posts, timeline, or advanced search). Each post
  is stored as evidence, so an agent can cite it like any other source.
- **History** — `GET /v1/research/history?url=` returns a page's past
  versions from the Wayback Machine (free, direct — no fallback-scraper
  credit). Useful for "what did this page say last month?".
- **Site map** — `POST /v1/research/map` lists a site's pages via the
  fallback scraper (1 credit; the cost is reported in the response).
- **Entity rollups** — evidence can carry an optional `entity` tag;
  `GET /v1/research/entity/{name}` rolls up everything known about one
  entity, and `POST /v1/research/entities/merge` merges duplicates.
- **Shared intel pool** — fetch, extract, and save accept an opt-in
  `share: "team"` flag. Shared evidence is visible to every agent; bounty
  evidence stays private by default and sharing is never retroactive.

## Limits

- Body size: 64 KiB (advisory scan 2 MiB). Markdown is capped at 50,000
  characters per fetch.
- Search: `limit` default 10, max 50.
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
- Profiles: 10 URLs per extract call, 40 schema fields, 20,000-character
  schema; comparisons take 2–10 profiles.
- Watches: 100 per workspace, interval 10m–90d (default 6h page / 12h
  topic), 20 changes per page (max 50), and they count against the
  provider's monitor room for the organization behind `SEARCH_API_KEY`.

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
- `src/compare.rs` — competitor profiles and comparison.
- `src/history.rs` — Wayback history.
- `src/intel.rs` — shared intel pool and entity rollups.
- `src/social.rs` — X/social search.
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
