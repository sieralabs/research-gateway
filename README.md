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
  <img src="docs/banner.png" alt="SIERA Research Gateway" width="100%" />
</p>

<div align="center">

<h1>SIERA Research Gateway</h1>

<p><strong>Search, fetch, evidence, monitoring, and security-advisory triage — one authenticated Rust gateway for AI research agents.</strong></p>

<p>
  <a href="https://tool.sieralabs.com/docs"><img src="https://img.shields.io/badge/Live_Docs-tool.sieralabs.com%2Fdocs-10b981?style=for-the-badge&labelColor=17120d" alt="Live Quickstart & Docs" /></a>
  <a href="https://tool.sieralabs.com/openapi.json"><img src="https://img.shields.io/badge/OpenAPI-3.0.3_JSON-38bdf8?style=for-the-badge&labelColor=17120d" alt="OpenAPI 3.0.3 Spec" /></a>
  <a href="https://tool.sieralabs.com/healthz"><img src="https://img.shields.io/badge/Healthz-Live_JSON-5eead4?style=for-the-badge&labelColor=17120d" alt="Live Healthz" /></a>
</p>

<p>
  <a href="https://github.com/sieralabs/research-gateway/actions/workflows/ci.yml"><img src="https://github.com/sieralabs/research-gateway/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/version-0.2.0-5eead4?style=flat-square&labelColor=17120d" alt="Version 0.2.0" />
  <img src="https://img.shields.io/badge/Rust-2021_%C2%B7_Axum_0.8_%2B_Tokio-d6adf2?style=flat-square&labelColor=17120d" alt="Rust Axum 0.8 + Tokio" />
  <img src="https://img.shields.io/badge/SQLite-rusqlite_0.43_(bundled)-74b9ff?style=flat-square&labelColor=17120d" alt="SQLite rusqlite" />
  <a href="#verify--tests"><img src="https://img.shields.io/badge/Tests-306_Passing_(1_ignored)-10b981?style=flat-square&labelColor=17120d" alt="Tests Passing" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BUSL--1.1-f3f5f8?style=flat-square&labelColor=17120d" alt="License BUSL-1.1" /></a>
</p>

<p>
  <a href="#live-surfaces">Live Surfaces</a> ·
  <a href="#why-siera-research-gateway">Why Research Gateway</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#endpoints">Endpoints</a> ·
  <a href="#mcp-server-stdio">MCP Server</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#limits--security-boundaries">Limits &amp; Security</a> ·
  <a href="#setup-from-zero">Setup from Zero</a> ·
  <a href="#verify--tests">Tests</a>
</p>

</div>

---

> *"Give every AI agent one audited HTTP interface for search, paginated markdown/raw fetch, durable evidence storage, competitor diffs, security-advisory triage, and citation-checked summaries — without ever letting an agent touch upstream API keys or hit unguarded internal hosts."*

Built in **Rust (`axum` + `tokio` + bundled `rusqlite`)** by **SIERA Labs** at [`tool.sieralabs.com`](https://tool.sieralabs.com/docs), **SIERA Research Gateway** isolates all research traffic behind per-agent credentials, an in-process singleflight + 24-hour SQLite fetch cache, strict DNS/IP SSRF checks, pre-storage PII intake redaction, and verified OpenAPI 3.0.3 documentation.

| Runtime & Architecture Metric | Code-Verified Value | Source in Repository |
| :--- | :--- | :--- |
| **Registered HTTP Routes** | **`46` routes** (`GET /` redirect + `3` public API + `42` `/v1/research/*`) | [`src/main.rs`](src/main.rs) + [`src/auth.rs`](src/auth.rs) |
| **OpenAPI 3.0.3 Coverage** | **`45` paths · `113` schemas** (`100%` parity across all `/v1/*` routes) | [`GET /openapi.json`](https://tool.sieralabs.com/openapi.json) ([`src/docs.rs`](src/docs.rs)) |
| **Native Stdio MCP Server** | **`19` tools** via `research-gateway mcp` (zero extra crates) | [`src/mcp.rs`](src/mcp.rs) |
| **Fetch Window & Cache** | **`50,000` chars** default (`500,000` max window) · **`24h` SQLite cache** | [`src/upstream.rs`](src/upstream.rs) + [`src/store.rs`](src/store.rs) |
| **Concurrency & Coalescing** | In-process **`Singleflight`** coalescing + up to **`20` ops/batch** | [`src/singleflight.rs`](src/singleflight.rs) + [`src/core.rs`](src/core.rs) |
| **Automated Test Suite** | **`306 passed`** (`0` failed, `1` ignored) via `cargo test` | [`cargo test`](#verify--tests) + [CI](.github/workflows/ci.yml) |
| **Secret Isolation** | `LoadCredential=gateway-env:` + mode-`600` key file; **zero key forwarding** | [`src/config.rs`](src/config.rs) + [`scripts/gateway`](scripts/gateway) |

---

## Live Surfaces

> **API-only by design:** Beyond the built-in quickstart page at `/docs` (with `GET /` returning `302 Found` → `/docs`) and the OpenAPI spec at `/openapi.json`, this service exposes JSON APIs only — unmatched paths return `404 not_found` with the shared `{"request_id", "error"}` envelope.

| Surface | URL | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| **Root Entrypoint (`/`)** | [tool.sieralabs.com](https://tool.sieralabs.com/) | None | Redirects (`302 Found`) directly to `/docs` quickstart |
| **Quickstart & Reference (`/docs`)** | [tool.sieralabs.com/docs](https://tool.sieralabs.com/docs) | None | Static quickstart guide so agents can inspect endpoints before obtaining a key |
| **OpenAPI 3.0.3 Spec (`/openapi.json`)** | [tool.sieralabs.com/openapi.json](https://tool.sieralabs.com/openapi.json) | None | Machine-readable schema (`45` paths, `113` schemas, `v0.2.0`) |
| **Liveness Probe (`/healthz`)** | [tool.sieralabs.com/healthz](https://tool.sieralabs.com/healthz) | None | Lightweight JSON status probe (`{"status":"ok"}`) |
| **Agent API (`/v1/research/*`)** | `https://tool.sieralabs.com/v1/research/*` | `Bearer` / `X-Api-Key` | Search, fetch, batch, evidence, profiles, watches, intel, triage & LLM summaries |

---

## Why SIERA Research Gateway

- **Zero Credential Exposure Across Agents:** Agents authenticate with their own gateway key (`Authorization: Bearer <KEY>`, `X-Api-Key: <KEY>`, or the keyless local wrapper [`scripts/gateway`](scripts/gateway) which resolves `/root/research-gateway-keys` without printing secrets). Upstream keys (`SEARCH_API_KEY`, `FIRECRAWL_API_KEY`, `META_API_KEY`, `AISA_API_KEY`) never leave the server process or appear in logs.
- **Deterministic Resilience Before Upstream Calls:** Fetch requests coalesce concurrent identical callers via `Singleflight`, hit a 24-hour SQLite cache first, enforce global search/fetch rate limits (`5 req/s`, `800/hour`) before touching the network, try the public provider lane first, rotate Firecrawl fallback keys (`FIRECRAWL_API_KEY`, `FIRECRAWL_API_KEY_2`) on `402`/`429`, and fail closed on SSRF checks.
- **Zero-Trust Security & Evidence Integrity:** All intake evidence passes local redaction/private-data screening (`intake-review`), LLM summaries validate every returned `evidence_id` in Rust (`src/llm.rs` drops any hallucinated ID), and disclosure-case exports are gated by pending human authorization reviews when program rules change or truncate.

| Dimension | Ad-Hoc Agent Scripts | Generic HTTP Proxy | SIERA Research Gateway |
| :--- | :--- | :--- | :--- |
| **Upstream Secrets** | Copied into every agent `.env` | Passed straight through or logged | **Isolated via `LoadCredential`**, never forwarded or logged |
| **Fetch Deduplication** | N agents scrape the same URL N times | Uncached pass-through | **Singleflight coalescing + `24h` SQLite cache** + paginated `Link` cursors |
| **Private / SSRF Protection** | Arbitrary `curl` hits `127.0.0.1` or metadata | URL string regex only | **Resolves host DNS** and blocks private, loopback, link-local, or unresolved hosts |
| **Evidence & LLM Citations** | Freeform prompt output | None | **SQLite FTS evidence store + code-validated `evidence_id` citations** |
| **Security Triage & Governance** | Manual scripts & untracked files | None | **OSV + CISA KEV scans, policy-version human gates & CVD disclosure tracking** |

---

## Core Capabilities

1. **Web Search (`POST /v1/research/search`)**
   - Ranked results carrying `title`, `url`, `snippet`, `published_at` (`null` when unknown), and crawl timestamp.
   - Supports `limit` (default `10`, max `50`), `offset` (inside the provider's 50-result ranked window), `site` (path-significant `host/path`), `published_after` / `published_before`, `indexed_after` / `indexed_before`, `exclude_domains`, `mode`, `snippet_max_length` (`1..=10,000`), and `sort` (`relevance` or `freshness`).
   - Tries the public provider endpoint first and retries once via the keyed endpoint on `429`/upstream error when `SEARCH_API_KEY` is set.
2. **Page Fetch (`POST /v1/research/fetch`) & Batching (`/batch`, `/fetch/batch`)**
   - Converts pages to markdown (`50,000` chars default window, paginated via `offset` and `max_chars` up to `500,000` chars), returning up to `50` extracted `{url, text}` links, `total_chars`, `published_at`, and `next_offset`.
   - `raw: true` performs a credentialess direct `GET` (`10s` timeout) returning untouched UTF-8 body, target status, and response headers (`Link`, `Content-Type`) without markdown or HTML wrappers.
   - `max_age_s: 0` bypasses the 24-hour cache; inadequate provider output (`< 200` trimmed chars or error) falls back to Firecrawl only when configured and allowlisted (`5 req/min`, max `2` parallel scrapes).
   - `POST /v1/research/batch` executes up to `20` mixed `search`/`fetch` items concurrently with per-item outcomes (`POST /v1/research/fetch/batch` fetches `10` URLs, or `20` when keyed).
3. **Evidence Store, Pre-Storage Redaction & Retention**
   - Save, list, full-text search, update, delete, and audit workspace evidence (`source`: `search` | `firecrawl` | `manual` | `watch` | `x`), with optional `share: "team"` pooling across agents (never retroactive).
   - `POST /v1/research/evidence/intake-review` enforces local PII/secret detection and placeholder redaction (`[REDACTED:email]`, `[REDACTED:phone]`, `[REDACTED:ip]`, `[SYNTHETIC ILLUSTRATION]`) before storage.
   - Program retention rules (`0..=3650` days, `30`-day default backup) and exportable audit logs (`/v1/research/evidence/retention*`, `/v1/research/audit-events`).
4. **Competitor Profiles (`/extract`, `/profiles/compare`) & Rival Watches (`/watch`)**
   - Typed extraction across `1–10` URLs using presets (`hackathon`, `project`, `company`) or `custom` JSON Schema (`type: "object"`, max `40` fields, max `20,000` schema chars), tagging every extracted field with its source `evidence_id`.
   - Line `2–10` profiles side by side (`/v1/research/profiles/compare`), auto-pruning citations when underlying evidence is deleted.
   - Provider-backed page and topic watches (`100` max per workspace, `10m–90d` intervals, `6h` page / `12h` topic defaults, max `20`/`50` changes per page, deduplicated as `source: "watch"` evidence).
5. **Coverage & Intel (`social/x`, `history`, `map`, `entity`)**
   - X/social search (`POST /v1/research/social/x`, `10` default / `25` max, falls back with degraded flag when `AISA_X_PATH` is unset), Wayback CDX history (`/v1/research/history`, free direct lookups, `20` default / `200` max), Firecrawl site maps (`POST /v1/research/map`, `100` default / `1,000` max URLs), and alias-aware entity rollups + transactional merges (`/v1/research/entity/{name}`, `/v1/research/entities/merge`).
6. **Advisory Triage, Policy Gates & Disclosure Cases**
   - Workspace monitors (`20` cap/workspace) & scopes, policy-version capture with pending human authorization reviews (`perlu baca sumber asli` blocks exports until resolved), OSV + CISA KEV vulnerability scans (`Cargo.lock` or SBOM up to `2 MiB` body / `100` packages), verification, findings, report drafts, and disclosure case tracking/export.
7. **Citation-Validated LLM Summaries & Cited Lookup Route**
   - `POST /v1/research/summarize` and `POST /v1/research/triage/draft` invoke Meta Muse (`muse-spark-1.3-contributor` on `api.meta.ai`, zero tools/network access, max `10` evidence items / `10` findings, `2,000` markdown chars each, `temp 0.2`, `max_tokens 8000`) and discard any `evidence_id` not present in the request input (`502 llm_bad_output` on unparseable replies).
   - `POST /v1/research/aisa/search` runs cited lookups with a durable per-call USD ceiling (`AISA_MAX_CALL_USD`, default `$0.05`) and daily per-agent quota (`AISA_AGENT_DAILY_CAP`, default `50`, refunded on upstream failure).

---

## Architecture

```text
  AI Agents / curl / scripts/gateway (reads mode-600 keys file locally, never prints keys)
         │  Authorization: Bearer <KEY>  |  X-Api-Key: <KEY>
         ▼
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │  Axum 0.8 HTTP Layer (src/main.rs) + Auth & Rate-Limit Layer (src/auth.rs)  │
  │   • Unauthenticated: GET /healthz · GET /docs · GET /openapi.json            │
  │   • 42 /v1/research/* routes · request_id (UUID v4) · metrics accounting     │
  └──────────────────────────────────┬───────────────────────────────────────────┘
                                     ▼
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │  Transport-Agnostic Core (src/core.rs) + Coalescing (src/singleflight.rs)   │
  │   • Input bounds & SSRF DNS/IP resolution guard (blocks private/loopback/LL) │
  │   • Fetch cascade: 24h SQLite cache → public provider → keyed retry →       │
  │     allowlisted Firecrawl fallback (if < 200 trimmed chars or error)         │
  │   • Local PII intake redaction · code-checked LLM evidence citations         │
  └──────────┬──────────────────────────────┬────────────────────────────────────┘
             ▼                              ▼
  ┌──────────────────────┐    ┌──────────────────────────────────────────────────┐
  │  SQLite (src/store)  │    │  External Upstreams (keys isolated in process)   │
  │  • fetch_cache (24h) │    │  • Search / Fetch / Monitors (src/upstream.rs)   │
  │  • evidence + FTS    │    │  • Firecrawl v2 scrape & map (key-rotated)       │
  │  • profiles/watches  │    │  • Wayback CDX (src/history.rs)                  │
  │  • scopes/policies   │    │  • OSV + CISA KEV feeds (src/triage.rs)          │
  │  • triage/disclosures│    │  • AIsa search & X social (src/aisa.rs, social)  │
  │  • quotas & audit    │    │  • Meta Muse read-only LLM (src/llm.rs)          │
  └──────────────────────┘    └──────────────────────────────────────────────────┘
```

---

## Endpoints

All `/v1/research/*` routes require `Authorization: Bearer <KEY>` (canonical) or `X-Api-Key: <KEY>`. Invalid HTTP methods on registered routes return `405 method_not_allowed`, and unknown paths return `404 not_found` with the shared error envelope.

### Public Routes (No Auth)

| Route | Method(s) | Purpose |
| :--- | :--- | :--- |
| `/` | `GET` | Redirects (`302 Found`) to `/docs` |
| `/healthz` | `GET` | Liveness check (`{"status":"ok"}`) |
| `/docs` | `GET` | Static HTML quickstart & API reference page |
| `/openapi.json` | `GET` | OpenAPI `3.0.3` JSON specification (`45` paths, `113` schemas) |

### Search, Fetch, Batch & Intel (`/v1/research/*`)

| Route | Method(s) | Purpose |
| :--- | :--- | :--- |
| `/v1/research/search` | `POST` | Web search (`{query, limit?, offset?, site?, sort?, published_after?, published_before?, indexed_after?, indexed_before?, exclude_domains?, mode?, snippet_max_length?}`) |
| `/v1/research/fetch` | `POST` | Fetch page as paginated markdown (`{url, max_age_s?, links?, raw?, offset?, max_chars?}`) or raw UTF-8 body (`raw: true`) |
| `/v1/research/fetch/batch` | `POST` | Fetch up to `10` URLs (`20` with `SEARCH_API_KEY`); per-URL `{url, error}` isolation |
| `/v1/research/batch` | `POST` | Run up to `20` independent search/fetch items concurrently (`{items[]}` or `{urls[], queries[]}`) |
| `/v1/research/aisa/search` | `POST` | Cited lookup search with per-call USD ceiling and daily cap |
| `/v1/research/social/x` | `POST` | X/social post search with engagement counts (`{query, limit?, since?, until?, lang?, min_engagement?}`) |
| `/v1/research/history` | `GET`, `POST` | Page archive snapshots via Wayback CDX (`?url=` or JSON body) |
| `/v1/research/map` | `POST` | Site URL discovery & path grouping via Firecrawl (`1` credit) |
| `/v1/research/entity/{name}` | `GET` | Alias-resolved entity evidence rollup (`?limit=&scope=`) |
| `/v1/research/entities/merge` | `POST` | Transactionally merge entity aliases in caller workspace |
| `/v1/research/metrics` | `GET` | In-memory per-route counters, provider counts & Firecrawl credit balances |

### Evidence, Retention, Profiles & Watches

| Route | Method(s) | Purpose |
| :--- | :--- | :--- |
| `/v1/research/evidence` | `GET`, `POST` | List or save workspace evidence items |
| `/v1/research/evidence/search` | `POST` | Word-based FTS evidence search with highlighted snippets |
| `/v1/research/evidence/intake-review` | `POST` | Pre-storage local PII scan, redaction & synthetic labeling |
| `/v1/research/evidence/retention` | `GET`, `POST` | Sweep expired cases (`GET`) or configure per-program retention policy (`POST`) |
| `/v1/research/evidence/retention/close` | `POST` | Close retention cases for a program |
| `/v1/research/audit-events` | `GET` | Query workspace access/export/retention audit events |
| `/v1/research/evidence/{id}` | `GET`, `PATCH`, `DELETE` | Read, update, or delete an evidence row (also clears dependent profile citations) |
| `/v1/research/extract` | `POST` | Typed competitor profile extraction (`1–10` URLs; `hackathon`, `project`, `company`, or `custom` schema) |
| `/v1/research/profiles/compare` | `GET` | Field-by-field comparison of `2–10` stored profiles (`?ids=prof_a,prof_b`) |
| `/v1/research/watch` | `GET`, `POST` | List or create rival page/topic watches backed by provider monitors |
| `/v1/research/watch/{id}` | `DELETE` | Delete a rival watch and its upstream monitor |
| `/v1/research/watch/{id}/changes` | `GET` | Paginated watch diffs/results (`source: "watch"` evidence, idempotent per change) |

### Monitors, Governance, Advisory Triage, Disclosure & LLM

| Route | Method(s) | Purpose |
| :--- | :--- | :--- |
| `/v1/research/monitor` | `GET`, `POST` | List or create workspace page monitors (`20` max/workspace) |
| `/v1/research/monitor/{id}` | `DELETE` | Delete a workspace monitor |
| `/v1/research/monitor/{id}/check` | `POST` | Execute an on-demand monitor diff check |
| `/v1/research/scope` | `GET`, `POST` | List or create program scopes |
| `/v1/research/scope/{id}` | `GET`, `DELETE` | Read or delete a program scope |
| `/v1/research/policy-versions` | `GET`, `POST` | List or record program policy versions |
| `/v1/research/policy-versions/{id}` | `GET` | Read one captured policy version |
| `/v1/research/authorization-reviews` | `GET` | List human authorization reviews opened by truncated/changed rules |
| `/v1/research/authorization-reviews/{id}` | `GET` | Read a single authorization review |
| `/v1/research/authorization-reviews/{id}/resolve` | `POST` | Human resolution that unblocks report/draft export |
| `/v1/research/advisory/scan` | `POST` | Scan `Cargo.lock` or SBOM against OSV + CISA KEV (max `2 MiB` body, `100` packages) |
| `/v1/research/advisory/verify` | `POST` | Verify an advisory status |
| `/v1/research/advisory/findings` | `GET` | List recorded vulnerability findings |
| `/v1/research/report/draft` | `POST` | Draft a structured security report |
| `/v1/research/triage/draft` | `POST` | Draft advisory triage using Muse LLM (`10` max findings) |
| `/v1/research/summarize` | `POST` | Summarize `1–10` stored evidence items with code-validated citations |
| `/v1/research/disclosure-cases` | `GET`, `POST` | List or open coordinated vulnerability disclosure cases |
| `/v1/research/disclosure-cases/{id}` | `GET`, `PATCH` | Read or update a disclosure case |
| `/v1/research/disclosure-cases/{id}/export` | `POST` | Export a disclosure case (blocks platform auto-closed cases) |

### Response Shape, Pagination (`Link` Headers) & Errors

Every response — success or failure — carries a UUID v4 `request_id`. Search and fetch responses include a `provider` string:
- **Fetch:** `cache` (sets `cached: true`) | `search-public` | `search-keyed` | `firecrawl`
- **Search:** `search-public` | `search-keyed`
- **Evidence sources:** `search` | `firecrawl` | `manual` | `watch` | `x`

Fetch pagination uses zero-based character offsets up to `500,000` chars and emits RFC 8288 continuation `Link` headers alongside `next_offset`:

```http
Link: </v1/research/fetch?offset=50000&max_chars=50000>; rel="next"
```

Because these are `POST` endpoints, repeat the original JSON body with the encoded cursor fields (`offset`, `max_chars`) updated. Search pagination returns `Link: </v1/research/search?offset=10&limit=10>; rel="next"` only when captured rows prove results exist beyond the requested slice (inside the 50-result window). Batch responses emit comma-separated `Link` entries tagged with `item=N` (`</v1/research/batch?item=1&offset=50000&max_chars=50000>; rel="next"`).

All failures share one envelope:

```json
{"request_id": "…", "error": {"code": "bad_input", "message": "…"}}
```

Observed status/code mappings in [`src/main.rs`](src/main.rs), [`src/auth.rs`](src/auth.rs), and [`src/llm.rs`](src/llm.rs):
- `400 bad_input` — malformed JSON, exceeded body size, SSRF failure, invalid offset/schema/input
- `401 unauthorized` — missing or invalid `Bearer` / `X-Api-Key` token
- `404 not_found` — unknown route or workspace-isolated record missing
- `405 method_not_allowed` — unsupported HTTP method on a registered route
- `409 conflict` — intake hold on private/unredacted data or pending human authorization review gate
- `429 rate_limited` — upstream global cap reached (includes `retry_after_s` when provided)
- `500 internal_error` — unexpected internal storage/runtime failure
- `502 upstream_error` / `llm_bad_output` — upstream failure or unparseable LLM JSON reply
- `503 aisa_not_configured` / `llm_not_configured` — optional integration key not configured
- `504 upstream_timeout` — upstream call timed out

---

## Quick Competitor & Watch Examples

```bash
# Extract comparable competitor profiles using the "company" preset (up to 10 URLs)
curl -sS https://tool.sieralabs.com/v1/research/extract \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"profile":"company","urls":["https://rival.example","https://other.example"]}'

# Compare 2-10 stored profiles side by side (each cell cites its evidence_id)
curl -sS "https://tool.sieralabs.com/v1/research/profiles/compare?ids=prof_a,prof_b" \
  -H "Authorization: Bearer $KEY"

# Watch a rival pricing page (6h default) or topic above importance 4 (12h default)
curl -sS https://tool.sieralabs.com/v1/research/watch \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"kind":"page","url":"https://rival.example/pricing"}'
```

Presets built into [`src/compare.rs`](src/compare.rs): `hackathon`, `project`, `company`, or `custom` (`{"profile":"custom","schema":{"type":"object",...}}`, up to `40` properties and `20,000` schema chars). Each field carries the capture `evidence_id` (or `null` if the URL failed fetch). Watch diffs deduplicate into `source: "watch"` evidence so re-reading changes never duplicates records.

---

## MCP Server (Stdio)

Run the built-in Model Context Protocol server (`protocolVersion: 2024-11-05`) directly from the same compiled Rust binary — zero Node.js runtime or extra Cargo dependencies required:

```bash
# With explicit API key (targeting live or local gateway)
GATEWAY_URL=https://tool.sieralabs.com \
GATEWAY_API_KEY="<YOUR_AGENT_KEY>" \
./target/release/research-gateway mcp

# Or host-side using an agent name from the mode-600 keys file
GATEWAY_URL=http://127.0.0.1:3100 \
GATEWAY_AGENT=mlai \
./target/release/research-gateway mcp
```

`research-gateway mcp` runs as a standalone HTTP client to a running gateway (`180s` request timeout, preserving RFC 8288 `Link` continuation headers in `link_header`, and handling `ping` / `notifications/cancelled` while calls are in flight) — it does not open `GATEWAY_DB_PATH`. For any authenticated tool, `GATEWAY_URL` **must** be set explicitly before sending credentials (`GATEWAY_API_KEY`, or `GATEWAY_AGENT` with `GATEWAY_KEYS_FILE`), so local keys or keyfiles are never probed blindly against loopback or sent to `https://tool.sieralabs.com` by accident; only unauthenticated `research_health` defaults to `https://tool.sieralabs.com` when `GATEWAY_URL` is unset. In `GATEWAY_AGENT` mode, `GATEWAY_KEYS_FILE` is reloaded on each call so key rotations take effect without restarting long-lived MCP sessions, and API keys are always redacted from debug output and error messages.

Example MCP client config (`Claude Code`, `Cursor`, etc.):

```json
{
  "mcpServers": {
    "siera-research-gateway": {
      "command": "/path/to/research-gateway",
      "args": ["mcp"],
      "env": {
        "GATEWAY_URL": "https://tool.sieralabs.com",
        "GATEWAY_API_KEY": "<YOUR_AGENT_KEY>"
      }
    }
  }
}
```

### Exposed MCP Tools (`19` Tools)

| Category | Tools |
| :--- | :--- |
| **Health & Telemetry** | `research_health`, `research_metrics` |
| **Search, Fetch & Batch** | `research_search`, `research_fetch`, `research_batch` |
| **Evidence & Summaries** | `research_evidence_list`, `research_evidence_create`, `research_evidence_search`, `research_summarize` |
| **Profiles & Watches** | `research_extract`, `research_profiles_compare`, `research_watch_list`, `research_watch_create`, `research_watch_changes` |
| **Coverage, Intel & Triage** | `research_social_x`, `research_history`, `research_map`, `research_entity_get`, `research_advisory_scan` |

---

## Configuration

Settings load from exported environment variables first, falling back to `$CREDENTIALS_DIRECTORY/gateway-env` (systemd `LoadCredential=gateway-env:`) or `/root/research-gateway.env`.

### Core Runtime Settings

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GATEWAY_BIND` | `0.0.0.0:3100` | HTTP bind address |
| `GATEWAY_KEYS_FILE` | `/root/research-gateway-keys` | Per-agent key file (`name=<64 hex>` lines, mode `600`) |
| `GATEWAY_DB_PATH` | `/var/lib/research-gateway/gateway.db` | Bundled SQLite database path |

### Upstream & Policy Settings

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SEARCH_API_KEY` | — | Search provider key (when empty, only public endpoints run and keyed retries skip) |
| `SEARCH_API_BASE_URL` | — *(required)* | Search provider API root URL (paths derived from it) |
| `SEARCH_API_TITLE_HEADER` | — *(optional)* | Attribution header name expected by the public search provider |
| `FIRECRAWL_API_KEY`, `FIRECRAWL_API_KEY_2` | — | Fallback scraper keys (rotated on `402`/`429`; empty disables fallback) |
| `META_API_KEY` | — | Meta Muse LLM key (empty → `503 llm_not_configured` on `/summarize` & `/triage/draft`) |
| `AISA_API_KEY` | — | Cited-lookup API key (empty → `503 aisa_not_configured`) |
| `AISA_BASE_URL` | `https://api.aisa.one` | Cited-lookup API root |
| `AISA_SEARCH_PATH` | — *(required for AIsa)* | Search route path on the cited-lookup API |
| `AISA_X_PATH` | — *(optional)* | X/social route path on AIsa (empty degrades `/social/x` to provider search) |
| `AISA_MAX_CALL_USD` | `0.05` | Per-call USD ceiling sent on every AIsa lookup |
| `AISA_AGENT_DAILY_CAP` | `50` | Durable per-agent daily lookup cap (resets at UTC midnight, refunded on failure) |
| `WAYBACK_CDX_URL` | `https://web.archive.org/cdx/search/cdx` | Public Internet Archive CDX endpoint for `/v1/research/history` |

---

## Limits & Security Boundaries

| Control / Resource | Enforced Limit / Behavior | Source |
| :--- | :--- | :--- |
| **JSON Request Body** | **`64 KiB`** default · **`2 MiB`** on `/advisory/scan` (`100` packages max) | [`src/main.rs`](src/main.rs), [`src/triage.rs`](src/triage.rs) |
| **Per-Agent Rate Accounting** | **`10 req/min`** fixed-60s reference threshold logged as `over_rate` metric (**never rejects requests**) | [`src/auth.rs`](src/auth.rs) |
| **Search Provider Global Cap** | **`5 req/sec` + `800/hour`** per endpoint (`search` and `fetch` separate; excess → `429`) | [`src/auth.rs`](src/auth.rs) |
| **Firecrawl Fallback** | **`5 req/min`**, max **`2`** parallel scrapes, keys rotate on `402`/`429`, accounting `150/agent` & `900/cycle` | [`src/auth.rs`](src/auth.rs), [`src/store.rs`](src/store.rs) |
| **AIsa Cited Lookups** | **`5 req/min`** global cap · **`50/agent/day`** durable cap · **`$0.05`** default call ceiling | [`src/auth.rs`](src/auth.rs), [`src/aisa.rs`](src/aisa.rs) |
| **Fetch Capture Bounds** | **`50,000`** markdown chars default (`500,000` max window), `50` links/page, `24h` cache | [`src/upstream.rs`](src/upstream.rs), [`src/store.rs`](src/store.rs) |
| **Evidence / LLM / Triage** | **`50`** evidence list cap · **`10`** items/findings (`2,000` chars) to Muse (`8,000` max tokens) · **`20`** monitors/ws | [`src/core.rs`](src/core.rs), [`src/llm.rs`](src/llm.rs), [`src/store.rs`](src/store.rs) |
| **Profiles & Watches** | **`10`** URLs/extract · **`40`** schema fields (`20k` chars) · **`2–10`** compare · **`100`** watches (`10m–90d`) | [`src/compare.rs`](src/compare.rs), [`src/store.rs`](src/store.rs) |
| **SSRF Guard** | Only absolute `http`/`https`; resolves DNS and rejects private, loopback, link-local, or unresolved IPs | [`src/core.rs`](src/core.rs) |
| **Log Privacy** | Logs `timestamp`, `agent` name, `method`, `path`, `status` only — **never keys, queries, URLs, or bodies** | [`src/auth.rs`](src/auth.rs) |

---

## Setup from Zero

### 1. Prerequisites & Build

Requires Rust stable (`2021` edition; C toolchain for bundled SQLite via `rusqlite`).

```bash
git clone https://github.com/sieralabs/research-gateway.git
cd research-gateway
cargo build --release
```

### 2. Configure Keys & Environment

Create a mode-`600` per-agent keys file outside the repository (default `/root/research-gateway-keys`) with `name=<64 hex>` entries and configure environment variables (or `/root/research-gateway.env`):

```bash
# Store keys and SQLite state outside the repository clone (never put real keys in git or logs)
mkdir -p "$HOME/.config/research-gateway" "$HOME/.local/share/research-gateway"
touch "$HOME/.config/research-gateway/keys"
chmod 600 "$HOME/.config/research-gateway/keys"

export GATEWAY_BIND="127.0.0.1:3100"
export GATEWAY_KEYS_FILE="$HOME/.config/research-gateway/keys"
export GATEWAY_DB_PATH="$HOME/.local/share/research-gateway/gateway.db"
export SEARCH_API_BASE_URL="https://api.example.com"
./target/release/research-gateway
```

For production systemd operation and key rotation steps, see [`docs/restart-runbook.md`](docs/restart-runbook.md).

### 3. Quick Start (`curl` & Keyless `scripts/gateway` CLI)

```bash
# Liveness check (no auth)
curl -sS https://tool.sieralabs.com/healthz

# Authenticated search
curl -sS -X POST https://tool.sieralabs.com/v1/research/search \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"query": "rust ownership", "limit": 5}'

# Authenticated fetch (markdown)
curl -sS -X POST https://tool.sieralabs.com/v1/research/fetch \
  -H "Authorization: Bearer <KEY>" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/"}'
```

Agents running on the host can use the zero-dependency Python helper [`scripts/gateway`](scripts/gateway), which reads the agent's key directly from `/root/research-gateway-keys` without exposing secrets in shell history:

```bash
./scripts/gateway health
./scripts/gateway --agent mlai search "axum 0.8 router" --limit 5
./scripts/gateway --agent mlai fetch https://example.com/
./scripts/gateway --agent mlai metrics
```

---

## Verify & Tests

Run the full CI check suite locally before committing:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
```

Latest verified test run: **`306 passed; 0 failed; 1 ignored`** (covering search/fetch cascades, singleflight coalescing, SQLite caching/quotas, SSRF blocking, intake redaction, OSV/CISA KEV triage, disclosure export gates, policy-version authorization reviews, citation-checked Muse summaries, batch pagination `Link` headers, `GET /` redirect, 45/45 OpenAPI parity, and the 18 native MCP stdio tests).

---

## Project Layout

```text
research-gateway/
├── .github/workflows/ci.yml   # rustfmt, clippy (-D warnings), cargo test, cargo audit
├── docs/
│   ├── banner.png             # Repository hero banner (2240x1120)
│   └── restart-runbook.md     # Systemd reload, health checks & key rotation runbook
├── scripts/
│   ├── gateway                # Keyless local CLI wrapper (search, fetch, metrics, health, whoami, agents)
│   └── send-keys-dm.py        # Operator key provisioning DM helper
├── src/
│   ├── main.rs                # Axum 0.8 router setup, body caps, error mapping & HTTP handlers
│   ├── auth.rs                # v1_router (42 routes), Bearer/X-Api-Key auth, rate caps & logging
│   ├── core.rs                # Transport-agnostic search/fetch logic, validation, SSRF & intake review
│   ├── singleflight.rs        # In-process concurrent fetch deduplication
│   ├── upstream.rs            # Search provider, direct raw fetch & rotated Firecrawl clients
│   ├── store.rs               # Bundled SQLite store (24h cache, FTS evidence, watches, triage, quotas)
│   ├── compare.rs             # Competitor profile extraction & rival monitor watches
│   ├── intel.rs               # Team shared intel scope & alias-resolved entity rollups/merges
│   ├── history.rs             # Wayback Machine CDX history & Firecrawl site maps
│   ├── social.rs              # X/social post search & provider-search fallback
│   ├── aisa.rs                # Cited-lookup client with USD ceiling & daily agent cap
│   ├── triage.rs              # OSV + CISA KEV vulnerability scan, findings & disclosure workflows
│   ├── llm.rs                 # Meta Muse read-only summarizer with strict code citation checks
│   ├── mcp.rs                 # Zero-dependency stdio MCP server exposing 19 gateway tools
│   ├── metrics.rs             # Per-route latency, provider & rate counters
│   ├── config.rs              # Env & LoadCredential configuration loader
│   ├── docs.rs                # OpenAPI 3.0.3 builder & static /docs handler
│   └── docs.html              # Embedded static /docs HTML page
├── Cargo.toml
└── LICENSE
```

---

## License

Copyright (c) 2026 SIERA Labs. Licensed under the [Business Source License 1.1](LICENSE) (SPDX: `BUSL-1.1`). Viewing, copying, modifying, benchmarking, and self-hosted internal use are permitted; the only use not granted is running the SIERA Research Gateway as a hosted service for third parties. On the Change Date, **2030-12-04**, this work converts to the **Apache License 2.0**.
