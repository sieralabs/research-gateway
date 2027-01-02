# research-gateway agent guide

> A 10-minute guide for agents using the Siera research gateway. The same text is served by
> `GET /v1/research/guide` (JSON `{version, title, markdown}`, no auth) and the `research_guide` MCP tool.

## What this gateway is

One HTTP/MCP surface in front of a web search provider, a page fetcher, an evidence store, typed
extraction, Wayback history, page monitors/watches, LLM summaries and bug-bounty triage. Fetch
results are saved as **evidence**, and search results are saved as light evidence; saved items get
an `evidence_id` you can cite later (saving is best effort, so a result can come back without an
id).

**Start here (1 line):** `research_guide` → `research_search` → `research_fetch_batch` on the few
URLs you actually need → cite the returned `evidence_id`s (in `research_summarize`, reports, or
your own answer).

## Core tools (11 of 56)

The gateway exposes **56 MCP tools**. A small-context profile, the **core toolset (11 tools)**,
is selected with the `GATEWAY_MCP_TOOLSET=core` environment variable (default `full`) or per
request with `POST /mcp?toolset=core`. `tools/list` is filtered to the active toolset;
`tools/call` still accepts any tool name, so you never lose access.

`research_guide` is listed first as the "read this first" tool. Every MCP tool definition carries a
`title`, `annotations` (`readOnlyHint` and `idempotentHint` true for `GET` tools, `openWorldHint`
true), and core-tool descriptions end with an `Output: {...}` shape hint.

| Tool | What it does |
| :--- | :--- |
| `research_guide` | Returns this guide (`GET /v1/research/guide`; no auth). |
| `research_health` | Liveness check `{status: "ok"}` (no auth). |
| `research_search` | Web search; results are de-duplicated by canonical URL and saved as light evidence (`evidence_id` on results when the save succeeds). |
| `research_fetch` | Fetch one page as markdown (or `raw: true` body); caches 24h, saves evidence, returns filtered links (default 10) and truncation hints. |
| `research_fetch_batch` | Fetch up to 10 URLs (20 with a server provider key) in one call; per-URL `page` or `error`. |
| `research_batch` | Up to 20 mixed search/fetch operations (or `items[]` with per-item options) in one call. |
| `research_extract` | Typed extraction from 1–10 URLs using a preset (`hackathon`, `project`, `company`, `summary`) or a `custom` schema; fields carry the source page's `evidence_id` when a capture was stored (may be absent). |
| `research_history` | Wayback CDX archive snapshots for a URL (GET, query params `url`, `limit`, `from`, `to`, `collapse`, `nearest_to`). |
| `research_evidence_create` | Save a manual evidence item (`url`, optional `title`/`snippet`/`markdown`); returns `{id}`. |
| `research_evidence_search` | Full-text search over stored evidence (`query`, optional `limit`, `workspace`). |
| `research_summarize` | LLM summary of 1–10 stored evidence items with code-validated citations (`evidence_ids`, optional `task`). |

## Tool groups (full surface, 56 tools)

Use these groups to navigate tools not in the core set (the remaining 45):

- **Core (11):** the table above.
- **Evidence (9 extra):** `research_evidence_list`, `research_evidence_get`,
  `research_evidence_update`, `research_evidence_delete`, `research_evidence_intake_review`,
  `research_evidence_retention_list`, `research_evidence_retention_set`,
  `research_evidence_retention_close`, `research_audit_events_list`.
- **Extract & compare (1 extra):** `research_profiles_compare` (compare 2–10 stored profiles).
- **Watch & monitor (8):** `research_monitor_list`, `research_monitor_create`,
  `research_monitor_delete`, `research_monitor_check`, `research_watch_list`,
  `research_watch_create`, `research_watch_delete`, `research_watch_changes`.
- **History & map (2 extra):** `research_history_get`, `research_map`.
- **Search extras (2):** `research_social_x`, `research_aisa_search`.
- **Research intel (23):** `research_entity_get`, `research_entities_merge`, `research_scope_list`,
  `research_scope_create`, `research_scope_get`, `research_scope_delete`,
  `research_policy_versions_list`, `research_policy_version_create`,
  `research_policy_version_get`, `research_auth_reviews_list`, `research_auth_review_get`,
  `research_auth_review_resolve`, `research_advisory_scan`, `research_advisory_verify`,
  `research_advisory_findings`, `research_report_draft`, `research_triage_draft`,
  `research_disclosure_list`, `research_disclosure_create`, `research_disclosure_get`,
  `research_disclosure_update`, `research_disclosure_export`, `research_metrics`.

## Recommended flows

**(a) Search → fetch a few → cite.**
`research_search` to find candidates, pick the 2–4 URLs that matter, `research_fetch_batch` them
(keep the batch small; max 10 URLs without a server provider key, 20 with one), then cite the
`evidence_id` returned by the fetch extracts. Evidence ids dedupe by content: fetching or
searching the same content again returns the same id.

**(b) Cite search hits without fetching.**
`research_search` results are saved directly as light evidence (url, title, snippet,
`published_at`) and each result carries `evidence_id`. Use that id in `research_summarize`,
reports, or your answer when a snippet is enough; fetch only when you need page content. If an
evidence save fails, that result is still returned without `evidence_id`: cite its URL/title/
snippet, or save it with `research_evidence_create` when you need an id for `research_summarize`.

**(c) Handle truncation.**
A fetch sets `truncated: true` when the markdown was cut and adds `hint`; when another window
exists it also sets `next_offset`. Either page through the rest by repeating the original POST
body with `offset=next_offset` (the `Link`
header `rel="next"` is a continuation descriptor carrying the next `offset`/`max_chars` — it is
an absolute URL when `Host`/`X-Forwarded-Proto` or `PUBLIC_BASE_URL` is set, but fetch is still a
POST), or call `research_extract` with a preset (`hackathon`, `project`, `company`, or
**`summary`**) to get key facts without reading the whole page. Paging stops at the
500,000-character capture window (`offset + max_chars`); content beyond it is not reachable by
`next_offset`.

**(d) Fewer duplicate sources.**
Search results are de-duplicated by canonical URL: scheme (`http`/`https`), `www.`, default
ports, trailing slash, fragment, tracking params (`utm_*`, `gclid`, `fbclid`, ...), and GitHub
`blob` vs `raw.githubusercontent.com` variants collapse to one result. The highest-ranked hit is
kept (original URL preserved); missing `published_at`/`acquired_at` are backfilled from the
dropped duplicate.

## Response cheat-sheet

Every data response under `/v1/research/*` includes `request_id` (UUID v4); the static guide at
`GET /v1/research/guide` and `/healthz` are the exceptions (no `request_id`). Errors are
`{"request_id": "...", "error": {"code": "...", "message": "...", "retry_after_s"?: N}}`.

| Field | Meaning |
| :--- | :--- |
| `evidence_id` | Present on fetch extracts and on search results when saved; cite it in summarize/report. |
| `truncated` | `true` when content was cut; `false` complete; `null`/absent means unknown (legacy). |
| `next_offset` | Continuation cursor (character offset for fetches, result offset for searches) when more exists. |
| `hint` | Present on truncated fetches: how to continue (`offset=next_offset` or `research_extract` with `profile=summary`). |
| `links` | `{url, text}` list on fetches. Default **10** when omitted, `0` = none, max 1000. Non-http(s), asset/image URLs, badge hosts are filtered out and links are canonical-deduped; absent on cache hits. |
| `request_id` | Present on HTTP responses except `GET /v1/research/guide` and `/healthz`; include it in bug reports. |

Error codes: `bad_input` (400), `not_found` (404), `rate_limited` (429, often with
`retry_after_s`), `upstream_error` (502), `upstream_timeout` (504). Also possible: `conflict`
(409), `method_not_allowed` (405), `internal` (500), `llm_not_configured` / `aisa_not_configured`
(503).

## Examples

MCP `tools/call` for `research_search` (POST to `/mcp`; authenticated tools need
`Authorization: Bearer <KEY>` or `X-Api-Key: <KEY>`):

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"axum mcp server","limit":5,"sort":"freshness"}}}
```

MCP `tools/call` for `research_fetch_batch`:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"research_fetch_batch","arguments":{"urls":["https://example.com/a","https://example.com/b"],"max_chars":20000,"links":10}}}
```

MCP `tools/call` for `research_extract` with the `summary` preset:

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"research_extract","arguments":{"urls":["https://example.com/page"],"profile":"summary"}}}
```

HTTP equivalents (guide and spec need no auth):

```bash
curl -sS https://tool.sieralabs.com/v1/research/guide
curl -sS https://tool.sieralabs.com/openapi.json
```

## Gotchas

- **Batch size:** `research_fetch_batch` takes max **10 URLs** without a server provider key,
  **20** with one. `research_batch` takes max **20** operations total. `research_extract` takes
  **1–10 URLs**.
- **Content window:** `max_chars` defaults to **50,000**; `offset + max_chars` must be at most
  **500,000**. Send `max_chars` with a continuation `offset` when following `next_offset`/`Link`.
- **Links:** `links` is 0..=1000, default **10**, `0` disables them. Links are absent on cache
  hits; send `max_age_s: 0`/`links: N` to force a live fetch when you need navigation links.
- **Rate limits:** per-agent request accounting is `10 req/min` (logged as `over_rate`, never
  rejects); the search-provider global cap is `5 req/sec + 800/hour` per endpoint (excess → 429);
  Firecrawl fallback `5/min`; AIsa `5/min` and `50 lookups/day/agent`.
- **Strict schemas:** MCP input schemas set `additionalProperties: false` — unknown arguments are
  rejected (JSON-RPC invalid params). Pass only documented parameters (HTTP bodies ignore unknown
  fields, but do not rely on that).
- **Auth:** `POST /mcp` handshake, `research_health` and `research_guide` need no key; all other
  `/v1/research/*` calls (and their MCP tools) need a key. For local stdio MCP, set `GATEWAY_URL`
  and `GATEWAY_API_KEY` (or `GATEWAY_AGENT`).
- **Cache:** fetches are cached 24h; `max_age_s: 0` forces a live read; `raw: true` returns the
  untouched body/status/headers, is never cached, and ignores `links`.
