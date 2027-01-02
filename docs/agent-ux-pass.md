# Agent UX pass — design & lane ownership contract

Status: implementation contract for the agent-UX pass. This PR is **docs-only** (no `.rs` edits,
no runtime changes). Every implementation lane follows the names, signatures and semantics below
verbatim; if a lane finds a genuine contradiction, it updates this file in its own PR and notes it
in the PR description.

Implementation status: design contract merged in #28; `summary` extract preset in #29; absolute
`Link` headers + `GET /v1/research/guide` route/tool in #30; core lane (links default 10, canonical
search dedupe, search `evidence_id`, truncation `hint`) and mcp lane (toolset, tool metadata,
OpenAPI/schema surfaces) PRs in flight; README/guide consistency in the docs PR. This document
remains the contract regardless of implementation progress.

- Base: `main` @ `3489dd3` (`feat(search): rotate fallback API keys from key files (#25)`).
- Guide served at runtime: [`docs/agent-guide.md`](agent-guide.md) (item 5, 7).

## 1. Scope

User-feedback items bundled into eight implementation items plus docs:

| Item | Change | Lane |
| :--- | :--- | :--- |
| 1 | Fetch `links` default **50 → 10**; central link filter (scheme, asset/badge, canonical dedupe, cap) | core |
| 2 | Search results de-duplicated by canonical URL key | core |
| 3 | `SearchResult.evidence_id` on search responses (light evidence id) | core |
| 4 | Absolute pagination `Link` headers (`request_origin`) | http |
| 5 | `GET /v1/research/guide` + `research_guide` MCP tool + OpenAPI | http (route/handler), mcp (tool/OpenAPI) |
| 6 | MCP `GATEWAY_MCP_TOOLSET=core|full` profile + `title`/`annotations`/`output_hint` metadata | mcp |
| 7 | `research_extract` `summary` preset | extract (mcp/docs for enums) |
| 8 | `FetchOutcome.hint` on truncated fetches | core |
| 9 | README + guide + OpenAPI + `docs.html` consistency | docs, mcp |
| 10 | Lane ownership + merge order | this document |

Non-goals: new endpoints beyond the guide; new crates/dependencies; auth model changes; cache
format/schema changes; changing `research_map` link behavior (out of scope — link filtering
applies to fetch links only).

## 2. Verified baseline (main @ 3489dd3)

Facts lanes build on (line numbers are from `3489dd3`; re-verify after rebase):

| Fact | Location |
| :--- | :--- |
| `MAX_MARKDOWN_CHARS = 50_000`, `MAX_FETCH_CHARS = 500_000`, `FETCH_LINKS_PER_PAGE = 50` | `src/upstream.rs:116-122` |
| `FetchRequest.links: Option<u32>`; `None => Some(FETCH_LINKS_PER_PAGE)`, `Some(0) => None`, `Some(n <= 1000) => Some(n)` | `src/core.rs:128-132`, `1711-1719` (fetch), `2205-2213` (fetch_batch) |
| `Page { …, links: Vec<FetchLink> }`; built in `provider_page` from `ProviderFetchLink` | `src/core.rs:1290-1300`, `1355-1375` |
| `Page.links` → `FetchOutcome.links` in `page_as_outcome`; call sites | `src/core.rs:1465-1505`; `1944`, `1972`, `2079`, `2432`; tests `4340+` |
| `FetchOutcome` (no `hint`) | `src/core.rs:276-335` |
| `SearchResult` (no `evidence_id`); `shape_search_results`; `shape_search_page_for_request` | `src/core.rs:90-105`, `1153-1166`, `1133-1150` |
| `save_search_evidence(deps, &[SearchResult])`; public/keyed call sites; `evidence_put -> Result<String, String>` (content-hash dedupe) | `src/core.rs:2815-2836`, `1071`, `1101`; `src/store.rs:1128` |
| `fetch_pagination_link` / `search_pagination_link`; `ok_with_pagination_links`; handlers `handle_search`, `handle_fetch`, `handle_fetch_batch`, `handle_batch` | `src/main.rs:1722`, `1739`, `1703`; `472`, `517`, `566`, `626` |
| Existing `Link` assertions in tests | `src/main.rs:6456-6458`, `6486-6488`, `6567-6569`, `6687-6691`; unit tests `6498-6506` |
| Routers: `docs_router` (`/`, `/docs`, `/openapi.json`), `internal_router` (`/healthz` + `v1_router`), `mcp_router` (`/mcp`) | `src/main.rs:86-109` |
| Router ↔ OpenAPI parity test (scans `auth::v1_router` + `build_app` routes vs `docs::openapi_json()` paths; comment says 46-path doc) | `src/main.rs:3952` |
| MCP ↔ OpenAPI parity test (`all_tools().len() == 55`); `tools_list` count 55; `evidence_list_and_all_55_tools_map_cleanly` | `src/mcp/tests.rs:431`, `489`, `713`, `720`, `1416` |
| MCP tool catalog: `ToolKind`, `TOOLS: &[ToolSpec]`, `McpToolDef { name, description, input_schema }`, `tool_definitions()`, `schema_for` | `src/mcp/tools.rs:9-476`, `80-86`, `490`, `534` |
| MCP HTTP handler `handle_mcp(Extension<Arc<McpHttpState>>, Request)`; stdio `McpServer::dispatch_request`; HTTP tests in `src/mcp/http.rs` `mod tests` | `src/mcp/http.rs:129`, `499+`; `src/mcp/mod.rs:391` |
| Extract presets (`PRESET_HACKATHON/PROJECT/COMPANY/CUSTOM`), `preset_schema`, `resolve_schema` messages | `src/compare.rs:82-85`, `282-337`, `339-380` (`365`, `374`) |
| Preset enums/summaries in MCP + OpenAPI + `docs.html` + README | `src/mcp/tools.rs:784`; `src/docs.rs:414`, `1963`; `src/docs.html:233`; `README.md:122,210,293` |
| OpenAPI: `openapi_json()`, search result schema, fetch request/response schemas, `links` default 50 | `src/docs.rs:17`, `1023`, `1073-1095`, `746`, `758`, `789`, `1963` |
| README counts: `55` tools, `46` paths; limits `50 links/page`; MCP tool table | `README.md:67-68`, `85`, `113`, `181`, `299-365`, `409` |
| MCP stdio `McpConfig` from env (`GATEWAY_URL`, `GATEWAY_API_KEY`, `GATEWAY_AGENT`, `GATEWAY_KEYS_FILE`) | `src/mcp/mod.rs:109-163` |

## 3. Contract decisions

### 3.1 Item 1 — Fetch links default 10 + core filtering (lane `core`)

**Constant** (`src/upstream.rs`):
```rust
/// Most links the provider returns per page by default (1..=1000 range).
/// Requested on every fetch so callers can follow nav and reference pages
/// without a second call.
pub const FETCH_LINKS_PER_PAGE: u32 = 10;
```
`FETCH_LINKS_PER_PAGE` must be **10** (was 50). The three-way validation in `fetch` and
`fetch_batch` stays unchanged (`None => Some(FETCH_LINKS_PER_PAGE)`, `Some(0) => None`,
`Some(n) if n <= 1_000 => Some(n)`, else `bad_input "links must be between 0 and 1000"`).
Update the `FetchRequest.links` doc comment (`src/core.rs:128-132`) to say "Absent = 10".
Update any test fixtures/assertions that hard-code "default 50" (search `core.rs` tests and
`upstream.rs`; `grep -n "50" src/core.rs` near links tests).

**Filtering/dedupe helper** (`src/core.rs`, shared with item 2):
```rust
pub(crate) const FETCH_LINK_ASSET_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".css", ".js",
];
pub(crate) const FETCH_LINK_BADGE_HOSTS: &[&str] = &[
    "img.shields.io", "shields.io", "badgen.net", "badge.fury.io",
    "camo.githubusercontent.com", "github.githubassets.com",
];

/// Keep only usable page links: http(s) only, no asset/badge links,
/// canonical-deduped (first wins), capped to the requested count.
pub(crate) fn shape_fetch_links(links: Vec<FetchLink>, requested: Option<u32>) -> Vec<FetchLink>
```
Rules, in order:
1. `requested == None` (caller sent `links: 0`) → return `Vec::new()`. Otherwise `cap = requested`
   as `usize`.
2. Trim each `url`; skip empty. Keep only URLs starting with `http://` or `https://`
   (case-insensitive scheme).
3. Host = substring after `://` up to the first `/`, `?`, or `#`; strip optional `userinfo@`;
   strip `:port`; lowercase; strip a leading `www.` only for the badge-host comparison. Drop when
   host is in `FETCH_LINK_BADGE_HOSTS` (exact match).
4. Path = substring after the host up to `?`/`#`; lowercase it; drop when it ends with any string in
   `FETCH_LINK_ASSET_EXTENSIONS` (extension check on the path only, not query params).
5. Canonical-dedupe using `canonical_url_key` (§3.2) — keep the **first** occurrence (original
   `url` and `text` preserved).
6. Truncate to `cap` and return.

**Application point.** `Page.links` becomes `FetchOutcome.links` only in `page_as_outcome`:
```rust
fn page_as_outcome(
    page: Page,
    url: String,
    window: FetchWindow,
    links_requested: Option<u32>,
) -> FetchOutcome
```
Set `links: shape_fetch_links(links, links_requested)` inside. Update the four production call
sites (`src/core.rs:1944`, `1972`, `2079`, `2432`) to pass the resolved `links` value already in
scope in `fetch` / `fetch_batch`, and update unit-test call sites. Firecrawl/direct/cache-hit
outcomes already emit `links: Vec::new()`. Do not change `research_map` (its `links` are site URL
inventory, not page links).

**Tests (core).** `shape_fetch_links` unit tests: drops relative/non-http(s) and asset extensions
(case-insensitive, `.html` kept, query `?file=a.png` kept), drops every badge host, canonical
dedupe keeps first with original URL/text, caps to `requested`, `Some(0)`/`None` returns empty;
`FETCH_LINKS_PER_PAGE == 10`; fetch still passes `None` to provider for `links: 0`.

### 3.2 Item 2 — Search canonical-URL dedupe (lane `core`)

**Key function** (`src/core.rs`, no new crate; manual parsing like `parse_http_url`):
```rust
/// Canonical identity of an absolute http(s) URL for de-duplication.
/// Returns the trimmed input unchanged when it is not an absolute http(s) URL.
pub(crate) fn canonical_url_key(raw: &str) -> String
```
Key format: `<host>[:<port>]/<path>[?<sorted-query>]` (scheme omitted so http/https collapse).

Algorithm:
1. Trim `raw`. Require `http://` or `https://` (case-insensitive) and a non-empty host; otherwise
   return the trimmed string as the key.
2. Remember the URL scheme (`http`/`https`) for default-port stripping; lowercase the host.
3. Strip a leading `www.` from the host (once, after lowercasing). Strip `:80` when the URL scheme
   was `http`, `:443` when it was `https`. Keep any other explicit port as `:<port>`.
4. Strip the fragment (`#…`).
5. Path: substring after host up to `?`/`#`; empty path becomes `/`; preserve path case and
   percent-encoding as-is; strip trailing `/` characters unless the path is `/` (contract
   decision; tradeoff: servers that serve different content for `/report` vs `/report/` collapse
   to one key — accepted for this pass).
6. Query: split on `&`; for each non-empty segment key = text before first `=` (lowercased for
   comparison), value = remainder. Drop segments whose key starts with `utm_` or is one of
   `gclid`, `fbclid`, `msclkid`, `dclid`, `ref`, `ref_src`, `mc_cid`, `mc_eid`, `_hsenc`, `_hsmi`,
   `igshid`. Keep original segment text for surviving params; sort by lowercased key ascending
   with a **stable** sort so repeated keys keep their original relative order (never reorder values
   of the same key, since `?sort=price&sort=date` != `?sort=date&sort=price`); rejoin with `&`,
   prefixed with `?` only when non-empty. Keep this list in one
   constant (`URL_TRACKING_PARAMS`) so it is easy to tune. Known tradeoff: `ref` is on the list by
   product decision (common campaign parameter), so sites that use `ref` as a real identifier
   (`/report?ref=alpha` vs `/report?ref=beta`) collapse to one result; accepted for this pass.
7. GitHub raw equivalence (after step 3): if host is `raw.githubusercontent.com` and the path has
   at least four segments (`<owner>/<repo>/<ref>/<rest…>`), rewrite host to `github.com` and path
   to `/<owner>/<repo>/blob/<ref>/<rest…>` (preserve case). This makes it equal to
   `github.com/<owner>/<repo>/blob/<ref>/<rest…>`. (Refs containing `/` are ambiguous and use the
   first segment after `<repo>` as `<ref>`; documented limitation.)

Examples (assert in tests):
- `http://www.Example.com:80/a/?utm_source=x&b=2&a=1#top` and `https://example.com/a?a=1&b=2`
  → same key `example.com/a?a=1&b=2`.
- `https://example.com/` and `https://example.com` → `example.com/`.
- `https://raw.githubusercontent.com/o/r/main/docs/x.md` and
  `https://github.com/o/r/blob/main/docs/x.md` → `github.com/o/r/blob/main/docs/x.md`.
- Path case differs (`/A` vs `/a`) → different keys.

**Dedupe in `shape_search_results`** (`src/core.rs:1153`): keep the existing order
`map_search_items` → site filter → `sort_results_by_freshness` (if requested) → **dedupe**.
Dedupe iterates results in that final order, keeps the first (highest-ranked, or newest-first when
`sort=freshness`) occurrence per `canonical_url_key(&r.url)`, and for each dropped duplicate
backfills `published_at` and `acquired_at` on the kept row when the kept row's value is `None`
and the duplicate has `Some`. The kept row's `url`, `title`, `snippet`, `evidence_id` are
untouched (original URL preserved in output). `shape_search_page_for_request` then computes
`next_offset` from the deduped length and slices the page as today.

**Pagination invariant (dedupe never hides a distinct result).** The upstream call captures the
provider's full 50-result window (`capture_limit`), dedupe runs on the whole captured window
before the `offset`/`limit` slice, and `next_offset` is derived from the deduped length
(`shaped.len() > offset + limit`). Therefore a duplicate in the window never makes
`next_offset` disappear while a distinct result remains: e.g. upstream `[A, A', B, C]` with
`limit: 2` shapes to `[A, B, C]`, page 1 (offset 0) returns `[A, B]` with `next_offset: 2`, and
page 2 returns `[C]`. With `limit: 1`, page 1 returns `[A]` with `next_offset: 1` (pointing at
`B`). Add a unit test for exactly this case (`[A, A', B, C]`, `limit: 1` and `limit: 2`).

**Tests (core).** Key normalization table above; dedupe keeps first and backfills
`published_at`/`acquired_at`; duplicate sources reduced and original URL preserved; dedupe with
`sort=freshness` keeps the newest; site filter unaffected; duplicate-then-distinct pagination
case above (`next_offset` still reaches `B`/`C`).

### 3.3 Item 3 — Search result `evidence_id` (lane `core`)

`src/core.rs`:
```rust
#[derive(Debug, Clone, Serialize)]
pub struct SearchResult {
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquired_at: Option<String>,
    /// Light evidence row saved for this result (url + title + snippet +
    /// published_at); absent when it could not be saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}
```
- `map_search_items` initializes `evidence_id: None`.
- Signature becomes:
  ```rust
  fn save_search_evidence(deps: &Deps<'_>, results: &mut [SearchResult])
  ```
  For each result call `deps.store.evidence_put(...)` as today; on `Ok(id)` set
  `r.evidence_id = Some(id)`; on `Err(e)` keep `None` and log the existing `warn!` (best effort —
  a save failure never fails the search). Note `evidence_put` dedupes by content hash, so repeated
  searches return the same id.
- Both search paths (public `src/core.rs:1071`, keyed `:1101`) change
  `let (results, next_offset) = …` to `let (mut results, next_offset) = …` and call
  `save_search_evidence(deps, &mut results);`.
- Update every `SearchResult { … }` literal in tests (`src/core.rs:4619…`, `5031…`,
  `save_search_evidence` tests) with `evidence_id: None`.

**Tests (core).** `search_results_saved_as_light_evidence` (and a keyed-path equivalent) asserts
`results[i].evidence_id` is `Some` and equals the stored evidence row id; JSON omits
`evidence_id` when `None`; repeated search yields the same id (content-hash dedupe); evidence
save failure leaves `None` without failing the search.

### 3.4 Item 4 — Absolute pagination `Link` headers (lane `http`)

New helpers in `src/main.rs` (next to the pagination helpers):
```rust
/// Request origin (`scheme://host`) for absolute Link headers.
fn request_origin(req: &Request) -> Option<String>;

/// Pure inner form so tests do not have to mutate the process environment.
fn request_origin_with(req: &Request, public_base_url: Option<&str>) -> Option<String>;

fn fetch_pagination_link(
    path: &str,
    item: Option<usize>,
    next_offset: u64,
    max_chars: u32,
    origin: Option<&str>,
) -> String;

fn search_pagination_link(
    path: &str,
    item: Option<usize>,
    next_offset: u64,
    limit: u32,
    origin: Option<&str>,
) -> String;
```
`request_origin_with` resolution order:
1. `public_base_url`: trim; accept only an origin of the form `http://host[:port]` or
   `https://host[:port]` with an optional single trailing `/` (non-empty host, valid host
   characters, no path, no query/Fragment, no `user@`, no whitespace). Valid → return
   `scheme://host[:port]` (trailing `/` removed). Invalid env value is ignored (fall through to
   step 2).
2. Scheme: first comma-separated token of the `X-Forwarded-Proto` header, trimmed + lowercased, if
   it is exactly `http` or `https`; else `req.uri().scheme_str()` if `http`/`https`; else `http`
   (per contract; behind a TLS-terminating proxy that sends neither `X-Forwarded-Proto` nor
   `PUBLIC_BASE_URL`, the link uses `http://host` — operators behind TLS should set
   `PUBLIC_BASE_URL` or `X-Forwarded-Proto`).
3. Host: `Host` header (first comma-separated token, trimmed, lowercased) or
   `req.uri().authority()`; must be non-empty, contain at least one ASCII alphanumeric, and every
   byte must be in `[A-Za-z0-9.\-:\[\]]` (IPv6 brackets/colon and port allowed). Invalid or
   missing host → `None`.
4. Return `Some(format!("{scheme}://{host}"))`.

`request_origin(req)` reads `std::env::var("PUBLIC_BASE_URL").ok()` at call time and delegates to
`request_origin_with(req, value.as_deref())`. `None` → `origin.unwrap_or("")` in the link helpers,
so Link headers stay relative (backward compatible; MCP in-process dispatch has no Host/authority,
so MCP `link_header` stays relative and existing MCP tests keep passing).

Link format when `origin = Some("https://tool.example.com")`:
`<https://tool.example.com/v1/research/fetch?offset=50000&max_chars=50000>; rel="next"` — no
duplicate slash (origin has no trailing `/`, `path` starts with `/`).

**Continuation descriptor, not a GET URL.** Fetch/search/batch are POST endpoints, so the `Link`
target carries no source URL and is not meant to be fetched with a bare GET. The client repeats
the original JSON POST body with the cursor fields taken from the link query (`offset` +
`max_chars` for fetch, `offset` + `limit` for search; batch links also carry `item=N`). The
absolute form only qualifies the origin so the descriptor can be resolved (this matches the
existing README note: "Because these are `POST` endpoints, repeat the original JSON body with the
encoded cursor fields updated").

**Handler wiring.** In `handle_search`, `handle_fetch`, `handle_fetch_batch`, `handle_batch`,
capture `let origin = request_origin(&req);` **before** `parse_json_body` consumes `req`, and pass
`origin.as_deref()` to every `fetch_pagination_link` / `search_pagination_link` call (including all
batch item links). `ok_with_pagination_links` is unchanged.

**Tests (http).** Unit tests for `request_origin_with`: `PUBLIC_BASE_URL` wins (trimmed, trailing
slash removed; invalid value ignored); `X-Forwarded-Proto: https, http` + `Host: x` → `https://x`;
missing proto falls back to URI scheme or `http`; invalid host characters → `None`; URI authority
fallback; IPv6 host accepted. Integration tests over the test server: absolute `Link` header for
fetch, fetch_batch, search, batch (assert `format!("{base}/v1/research/...")`). Update existing
assertions that expect relative links (`src/main.rs:6456-6458`, `6486-6488`, `6567-6569`,
`6687-6691`, and the direct helper unit tests `6498-6506` which pass `None`). Keep one test
asserting relative links when `request_origin_with(..., None)` yields no Host/authority.

### 3.5 Item 5 — Guide endpoint + MCP tool (lanes `http` and `mcp`)

**Route** (lane `http`, `src/main.rs`): `GET /v1/research/guide`, no auth, mounted in both
`docs_router` and `internal_router`:
```rust
const AGENT_GUIDE_MD: &str = include_str!("../docs/agent-guide.md");

async fn research_guide() -> Response {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "version": 1,
            "title": "research-gateway agent guide",
            "markdown": AGENT_GUIDE_MD,
        })),
    )
        .into_response()
}
```
Mount `.route("/v1/research/guide", get(research_guide))` on `docs_router` (served to HTTP
clients; `docs_router` bypasses auth) and on `internal_router` (so the MCP tool reaches it via
`oneshot`). Response body is exactly `{version, title, markdown}` — no `request_id` (static,
like `/healthz`). `docs/agent-guide.md` content is embedded at compile time.

**MCP tool** (lane `mcp`; landed as a companion edit by the `http` PR per §3.10):
```rust
ToolKind::Guide,

ToolSpec {
    name: "research_guide",
    description: "Read this first: 10-minute usage guide for the research gateway (GET /v1/research/guide, no authentication required).",
    method: HttpMethod::Get,
    route_template: "/v1/research/guide",
    kind: ToolKind::Guide,
},
```
- Place the `research_guide` spec **first** in `TOOLS` (it is the "start here" tool).
- `schema_for(ToolKind::Guide) => empty_object_schema()` (add to the empty-schema match arm).
- `dispatch::build_gateway_request`: `ToolKind::Guide => GatewayRequest { method: HttpMethod::Get,
  path_and_query: "/v1/research/guide".into(), requires_auth: false, json_body: None }` (can share
  the `Health` arm).
- `output_hint(ToolKind::Guide)` returns `" Output: {version, title, markdown}."` (§3.6).

**OpenAPI** (lane `mcp`, `src/docs.rs`): add path
```json
"/v1/research/guide": {
    "get": {
        "tags": ["public"],
        "summary": "Agent guide: 10-minute usage guide for agents (contents of docs/agent-guide.md)",
        "security": [],
        "responses": {
            "200": {
                "description": "{version, title, markdown} — guide contents (no request_id)",
                "content": { "application/json": {} }
            }
        }
    }
}
```
Update the top-level `info.description` to mention `GET /v1/research/guide` (no auth).

**Parity counts.** MCP tool count 55 → **56** (`src/mcp/tests.rs:489` and `:720`; the expected
name set gains `"research_guide"`; rename test names mentioning `55` or keep names and update
counts — either is fine). Router/OpenAPI parity (`src/main.rs:3952`) requires the guide path in
OpenAPI; update its "46-path" comment to 47. README mentions of `46 paths`/`55 tools` move to
`47`/`56` (lane `docs`, verify counts from the running spec).

**Atomic landing requirement.** Both parity tests are bidirectional and cover `/v1/research/*`:
`router_and_openapi_routes_are_in_strict_parity` (main.rs) fails if a route exists without the
OpenAPI path (or vice versa), and `openapi_route_and_method_parity_is_exact` (mcp/tests.rs) fails
if an OpenAPI path exists without its MCP tool (or vice versa). Item 5 therefore lands as **one
PR** containing all three pieces: the route/handler in `src/main.rs`, the OpenAPI path in
`src/docs.rs`, and the `research_guide` tool (ToolKind::Guide, spec, schema, dispatch arm, test
counts 56) in `src/mcp/**`. To keep the stated lane order (`core` → `extract` → `http` → `mcp` →
`docs`), the `http` lane PR carries the guide route/handler plus those two minimal companion
edits (`docs.rs` guide path + `mcp` guide tool/count), and the `mcp` lane rebases on it and skips
re-adding the guide (see §3.10).

**Tests.** `http`: `GET /v1/research/guide` returns 200 without auth, JSON `version == 1`,
`title == "research-gateway agent guide"`, `markdown` contains `# research-gateway agent guide`
and is non-empty; `POST /v1/research/guide` → 405 envelope. `mcp`: `research_guide` is in
`tools/list`, its spec has `GET` + `requires_auth: false`, call maps to `GET /v1/research/guide`
with no JSON body and no key needed; OpenAPI parity holds at 56 tools.

### 3.6 Item 6 — Toolset profile + MCP tool metadata (lane `mcp`)

**Toolset** (`src/mcp/tools.rs`):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Toolset {
    #[default]
    Full,
    Core,
}

impl Toolset {
    /// `"core"` → Core, `"full"` → Full, anything else → None.
    pub fn parse(raw: &str) -> Option<Self>;
    /// `GATEWAY_MCP_TOOLSET`; unset/empty/invalid → Full.
    pub fn from_env() -> Self;
}

/// The 11-tool small-context profile, in `tools/list` order.
pub const CORE_TOOL_NAMES: &[&str] = &[
    "research_guide",
    "research_health",
    "research_search",
    "research_fetch",
    "research_fetch_batch",
    "research_batch",
    "research_extract",
    "research_history",
    "research_evidence_create",
    "research_evidence_search",
    "research_summarize",
];

pub fn is_core_tool(name: &str) -> bool;
pub fn tool_definitions_for(toolset: Toolset) -> Vec<Value>;
```
`tools/list` filtering:
- stdio (`src/mcp/mod.rs:396`): `"tools": tool_definitions_for(Toolset::from_env())`.
- HTTP (`src/mcp/http.rs`): `handle_mcp` reads `req.uri().query()` **before** `into_body`.
  ```rust
  fn toolset_from_query(query: Option<&str>) -> Option<Toolset>;
  ```
  parses `toolset=core|full` (case-insensitive value; unknown value → `None`). Effective toolset =
  query value if valid, else `Toolset::from_env()`. Pass `toolset: Toolset` into
  `dispatch_http_request(...)`; its `"tools/list"` branch returns `tool_definitions_for(toolset)`.
  `POST /mcp?toolset=core` overrides `GATEWAY_MCP_TOOLSET` per request.
- `tools/call` is **never** filtered: `find_tool` still resolves all 56 tools, so any tool works
  under either toolset.
- `tool_definitions()` (keep as public helper) returns the full list (equivalent to
  `tool_definitions_for(Toolset::Full)`).

**Tool metadata** (`src/mcp/tools.rs`):
```rust
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpToolDef {
    name: &'static str,
    title: String,
    description: String,
    input_schema: Value,
    annotations: ToolAnnotations,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolAnnotations {
    read_only_hint: bool,
    idempotent_hint: bool,
    open_world_hint: bool,
}
```
- `title`: humanized tool name via `fn tool_title(name: &str) -> String`: strip leading
  `research_`, replace `_` with space, uppercase the first ASCII letter, lowercase the rest
  (`research_fetch_batch` → `"Fetch batch"`, `research_guide` → `"Guide"`, `research_health` →
  `"Health"`, `research_evidence_create` → `"Evidence create"`).
- `description`: `format!("{}{}", spec.description, output_hint(spec.kind))`.
- `annotations`: `read_only_hint = matches!(spec.method, HttpMethod::Get)`,
  `idempotent_hint = matches!(spec.method, HttpMethod::Get)`, `open_world_hint = true`.
  (JSON keys: `readOnlyHint`, `idempotentHint`, `openWorldHint`.)

`output_hint(kind: ToolKind) -> &'static str` returns `""` for non-core kinds and the following
exact strings (leading space included) for the 11 core kinds:
- `Guide`: `" Output: {version, title, markdown}."`
- `Health`: `" Output: {status: \"ok\"} (no request_id)."`
- `Search`: `" Output: {provider, results:[{url, title, snippet, published_at (string|null), acquired_at?, evidence_id?}], offset, limit, next_offset?, request_id}."`
- `Fetch`: `" Output: {provider, url, final_url?, title?, markdown, truncated, cached, links:[{url, text}]?, total_chars?, published_at?, status?, headers?, body?, offset, max_chars, next_offset?, hint?, evidence_id?, fetched_at, served_at, request_id}."`
- `FetchBatch`: `" Output: {provider, results:[{url, page?, error?}], request_id}."`
- `Batch`: `" Output: {results:[{index, kind, url?, query?, search?, page?, error?}], request_id}."`
- `Extract`: `" Output: {profile, ok, failed, profiles:[{profile_id, url, status, evidence_id?, error?, fields:[{name, value, empty, evidence_id?}]}], request_id}."`
- `History`: `" Output: {url, snapshots:[{timestamp, iso, url, status?, digest?, mime?, wayback_url}], total, truncated, nearest?, collapse, source, request_id}."`
- `EvidenceCreate`: `" Output: {id, request_id}."`
- `EvidenceSearch`: `" Output: {workspace, query, total, results:[{id, url, title?, snippet?, fetched_at, published_at?}], request_id}."`
- `Summarize`: `" Output: {ringkasan, evidence_ids, belum_diketahui, claims:[{text, evidence_id, quote?}], model, usage?, processed, skipped:[{evidence_id, reason}], request_id}."`

**Description updates** (base `spec.description`, before `output_hint` is appended):
- `research_search`: `"Search the web via the gateway (POST /v1/research/search). Results are de-duplicated by canonical URL and each result carries an evidence_id when its light-evidence save succeeds (absent if saving fails)."`
- `research_fetch`: `"Fetch and extract a single web page as markdown or raw body (POST /v1/research/fetch). Saves evidence (evidence_id); links default to 10; truncated pages return next_offset and hint."`
- `research_fetch_batch`: `"Fetch up to 10 URLs (20 with a provider key) in one call with per-URL cache reuse and errors (POST /v1/research/fetch/batch). Links default to 10."`
- `research_extract`: `"Extract typed fields from 1-10 URLs using a preset (hackathon, project, company, summary) or a custom JSON schema (POST /v1/research/extract)."` (verify the current text and keep the rest of the wording; ensure `summary` is listed.)

**Schema updates** (`src/mcp/tools.rs`):
- `ToolKind::Fetch`, `ToolKind::FetchBatch`, `ToolKind::Batch` (item fetch + top-level `links`):
  add `"default": 10` and description `"Maximum links to return (default 10, 0 for none; image/badge/asset links are filtered out and links are canonical-deduped)."` (per-page wording for FetchBatch).
- `ToolKind::Extract`: `profile` enum `["hackathon", "project", "company", "summary", "custom"]`, description `"Extraction preset ('hackathon', 'project', 'company', 'summary') or 'custom' (with schema)."`
- `ToolKind::Guide` empty object schema.

**OpenAPI schema updates** (`src/docs.rs`):
- `FetchRequest.links`, `FetchBatchRequest.links`, `BatchRequest.links` (and item fetch `links`):
  `"default": 10`, description updated as above (`default 10`, filtered/canonical-deduped).
- `SearchResultItem`: add optional `"evidence_id": { "type": "string", "description": "light evidence item saved for this search result (absent when it could not be saved)" }`; keep it out of `required` (`published_at` stays required/nullable).
- `FetchResponse` and fetch page schema inside `BatchResponse`: add `"hint": { "type": "string", "description": "present when truncated=true: how to continue (offset=next_offset or research_extract with profile=summary)" }`; update `links` description (default 10, filtered, deduped).
- `ExtractRequest.profile` enum add `"summary"`; `/v1/research/extract` summary text lists `summary`; `info.description` mentions the guide endpoint and updated link default.
- `docs.html` (if needed): update `55` → `56`, `50` links limit → `10` default, extract preset list + `summary`, guide endpoint and toolset mention.

**Tests (mcp).** Toolset parse/env/query parsing; `tool_definitions_for(Core).len() == 11` with
exact names; `tool_definitions_for(Full).len() == 56`; HTTP `POST /mcp?toolset=core` `tools/list`
returns 11 while `tools/call` for a non-core tool (`research_metrics`) still succeeds; metadata
tests assert every def has non-empty `title`, `annotations.readOnlyHint == (method == GET)`,
`annotations.idempotentHint == (method == GET)`, `annotations.openWorldHint == true`, core
descriptions end with `" Output: "` hints and non-core ones do not; schema tests assert links
`default == 10`; parity tests at 56.

### 3.7 Item 7 — `research_extract` `summary` preset (lane `extract`; enums in `mcp`/`docs`)

`src/compare.rs`:
```rust
pub const PRESET_SUMMARY: &str = "summary";
```
Add a `PRESET_SUMMARY => vec![ … ]` arm in `preset_schema` with all-nullable-string fields (same
`{"type": ["string", "null"], "description": …}` shape as the other presets):

| Field | Description |
| :--- | :--- |
| `summary` | Short plain-language summary of the page |
| `key_facts` | Most important facts stated on the page, as a short list |
| `entities` | People, organizations, products, and places named on the page |
| `dates` | Dates, deadlines, and time ranges stated on the page |
| `open_questions` | Questions the page leaves unanswered |

Update `resolve_schema` error messages (`src/compare.rs:365`, `:374`) and the doc comments
(`compare.rs:8`, `:97`) to include `summary`:
- `"unknown profile \"{}\"; use one of hackathon, project, company, summary, custom"`
- `` "`profile` is required: one of hackathon, project, company, summary, custom (with `schema`)" ``

Enum/description updates (lane `mcp`): `src/mcp/tools.rs:784` enum + description, `src/docs.rs`
`ExtractRequest.profile` enum (`:1963`) and `/v1/research/extract` summary (`:414`), `docs.html`
(`:233`); README/guide (lane `docs`). No other preset-specific code paths exist (`grep -rn
"PRESET_" src/`); extraction flows through `preset_schema` generically, so no runtime branch is
needed beyond the new arm.

**Tests (extract).** Include `PRESET_SUMMARY` in the preset schema validity loop
(`compare.rs:2490`) and assert its five fields are nullable strings; `resolve_schema` accepts
`profile: "summary"` and returns `("summary", schema)`; unknown-profile error text includes
`summary`; missing-profile error text includes `summary`.

### 3.8 Item 8 — Fetch truncation hint (lane `core`)

`src/core.rs`:
```rust
pub(crate) const FETCH_TRUNCATED_HINT: &str = "Content truncated: continue with offset=next_offset (see Link header rel=next), or call research_extract with profile=summary for key facts.";

fn truncation_hint(truncated: Option<bool>) -> Option<String> {
    (truncated == Some(true)).then(|| FETCH_TRUNCATED_HINT.to_string())
}
```
`FetchOutcome` gains (insert after `next_offset`):
```rust
/// Actionable continuation hint when `truncated` is true.
#[serde(skip_serializing_if = "Option::is_none")]
pub hint: Option<String>,
```
Set `hint: truncation_hint(truncated)` in **every** `FetchOutcome` constructor:
`page_as_outcome` (`:1487`), the raw/direct fetch outcome (`:2035`), the cache-hit outcome in
`fetch` (`:1760`), the cache-hit outcome in `fetch_batch` (`:2264`), and the test fixture
`fake_fetch` (`:5645`). Upstream/batch pages reuse `page_as_outcome`, so they are covered. `None`
when `truncated` is `None` or `Some(false)`. Note: at the 500,000-character capture cap `truncated`
can be `true` with `next_offset: None` (no further window); the contract still emits the fixed hint
string above, and `research_extract` with `profile=summary` remains the terminal-window fallback. Cache storage is content-only, so `hint` is derived
at response time and never cached/stored.

OpenAPI (lane `mcp`): add optional `hint` to fetch response schemas (§3.6). Guide/README mention
it (already in `docs/agent-guide.md`).

**Tests (core).** Truncated page (`truncated: Some(true)`) carries `hint == Some(FETCH_TRUNCATED_HINT)`
and serializes `hint`; non-truncated and unknown (`None`) omit `hint`; cached truncated hit also
carries the hint; raw truncated fetch carries the hint.

### 3.9 Item 9 — Documentation consistency

- `README.md` (lane `docs`): `55` → `56` tools everywhere (`:67`, `:85`, `:181`, `:299-365`,
  `:501`, `:536`), `46` → `47` OpenAPI paths (verify from `/openapi.json` or parity test; update
  schema count only if it changed), public route row for `GET /v1/research/guide`, search
  description (canonical dedupe + `evidence_id`), fetch description (links default 10 + filtering,
  `hint`), extract presets include `summary` (`:122`, `:210`, `:293`), MCP tool table adds
  `research_guide` and the core toolset (`GATEWAY_MCP_TOOLSET=core`, `POST /mcp?toolset=core`),
  config table adds `GATEWAY_MCP_TOOLSET` and `PUBLIC_BASE_URL`, limits table updates `50` →
  `10` links/page (`:113`, `:409`), MCP tool metadata (title/annotations/output hints) note.
- `docs/agent-guide.md`: keep it the single source of truth for agents; update alongside any
  contract drift (it already documents items 1–8 as designed). This design PR adds a short
  "Status note" saying the features are planned; the `docs` lane (which runs after the code
  lanes) removes that note once the implementation PRs have merged.
- `src/docs.rs` (lane `mcp`): OpenAPI schemas/descriptions per §3.5–§3.8; `info.description`
  mentions the guide, links default 10, dedupe, evidence_id on search.
- `src/docs.html` (lane `mcp`, if needed): tool count `55` → `56` (`:50`, `:417`), fetch response
  row (`:212`) updates `links` default to 10 and adds `hint`, `Link` example (`:188`) shows the
  absolute form when the origin is known, extract preset list adds `summary` (`:233`), mention
  `GET /v1/research/guide` and the core toolset.
- `.env.example` (optional, lane `docs` extension): comment/document `PUBLIC_BASE_URL` and
  `GATEWAY_MCP_TOOLSET` (doc-only; no code impact).

### 3.10 Item 10 — Lane ownership & merge order

Each lane = one branch off `main` (after this design PR merges) + one PR, exclusive file
ownership, CI green (`cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test`, `cargo audit`), and CodeRabbit CLI (`coderabbit review --agent --base main --gate
major`) run and addressed.

| Lane | Suggested branch | Exclusive files | Items | Primary tests |
| :--- | :--- | :--- | :--- | :--- |
| `core` | `agent-ux/1-core` | `src/core.rs`, `src/upstream.rs` | 1, 2, 3, 8 | unit tests in `core.rs` / `upstream.rs`; update `SearchResult` / `FetchOutcome` literals and 50-link expectations |
| `extract` | `agent-ux/2-extract` | `src/compare.rs` | 7 | preset schema/validation tests, error-message tests |
| `mcp` | `agent-ux/3-mcp` | `src/mcp/**`, `src/docs.rs`, `src/docs.html` | 6, schema surfaces for 1/2/3/7/8 (the guide tool + guide OpenAPI path have already landed with the `http` PR; do not re-add them) | metadata/toolset/schema tests in `src/mcp/tests.rs` + `src/mcp/http.rs`; keep count 56 |
| `http` | `agent-ux/4-http` | `src/main.rs` (+ minimal companion edits in `src/docs.rs` and `src/mcp/**` for atomic item 5) | 4, 5 (route/handler, guide OpenAPI path, `research_guide` tool + count 56) | `request_origin_with` unit tests, absolute Link integration tests, guide route tests, update existing Link assertions, router parity comment, guide tool mapping test |
| `docs` | `agent-ux/5-docs` | `README.md`, `docs/**` (optional `.env.example`) | 9 | README/guide consistency (no code tests); remove the guide "Status note" after code lanes merge |

**Merge order:** `core` → `extract` → `http` → `mcp` → `docs`.

Dependency note (item 5 atomic landing): both parity tests are bidirectional.
`router_and_openapi_routes_are_in_strict_parity` (main.rs) compares `build_app`/`v1_router` routes
with `docs::openapi_json()`, and `openapi_route_and_method_parity_is_exact` (mcp/tests.rs)
compares OpenAPI paths with `all_tools()` for every `/v1/research/*` path. Consequently neither
the route alone nor the OpenAPI path/tool alone can be green: adding only the route fails the
main.rs parity test, adding only the OpenAPI path fails both tests (route missing, tool missing),
adding only the tool fails the mcp parity test (OpenAPI path missing). The guide slice must land
as one PR. To hold the stated order, the `http` lane PR includes `src/main.rs` (route, handler,
item 4) **plus** the companion edits `/v1/research/guide` in `src/docs.rs` and `ToolKind::Guide` /
`research_guide` / count 56 in `src/mcp/**`; the `mcp` lane then rebases on that PR and builds
item 6 plus the remaining schema updates on top (it must not re-add the guide). Equivalent
alternative if `mcp` goes first: the `mcp` PR carries the guide route/handler in `src/main.rs`
and the `http` lane rebases for item 4 — either way, record the split in the PR description.
`core` and `extract` are independent (disjoint files) and can run in parallel; `http` and `mcp`
are sequential because the guide slice touches both file sets; `docs` runs last (or in parallel,
doc edits only).

## 4. Resolved ambiguities (non-contradicting clarifications)

1. **Dedupe order vs freshness sort:** dedupe runs *after* `sort_results_by_freshness`, so
   "first/ranked occurrence" means provider relevance order normally and newest-first when
   `sort=freshness`; `next_offset` is computed from the deduped list.
2. **Invalid `PUBLIC_BASE_URL`:** ignored (falls through to `X-Forwarded-Proto`/`Host`); only a
   valid `http://`/`https://` value is used. Invalid `X-Forwarded-Proto` falls back to URI scheme
   or `http`. Missing/invalid host → `None` (relative links).
3. **Toolset fallback:** invalid query `toolset` value falls back to `Toolset::from_env()`; invalid
   or unset `GATEWAY_MCP_TOOLSET` falls back to `Full`. `tools/call` never filters.
4. **`output_hint` formatting:** hint strings start with one space (`" Output: …"`), end with a
   period, and are appended only for the 11 core kinds; non-core kinds get `""`.
5. **Guide response shape:** exact `{version, title, markdown}` with `version: 1` (number), no
   `request_id`, served identically by HTTP and the MCP tool.
6. **MCP `title` humanization:** `research_fetch_batch` → `"Fetch batch"` (strip prefix, `_` →
   space, capitalize first letter, lowercase the rest).
7. **`hint` derivation:** derived at every `FetchOutcome` construction (including cache hits and
   raw fetches) from the final `truncated` value; never stored in cache/evidence.
8. **Link dedupe key:** fetch links reuse `canonical_url_key` (same normalization as search
   dedupe), while link filtering adds scheme/asset/badge rules first; original link URLs/text are
   preserved.
9. **Guide tool description:** `"Read this first: 10-minute usage guide for the research gateway (GET /v1/research/guide, no authentication required)."` plus the `output_hint` suffix `" Output: {version, title, markdown}."`; exact `version`/`title` values are fixed in §3.5.
10. **No schema component added for the guide:** the guide response is described inline in OpenAPI
    (`content: {application/json: {}}`), so the OpenAPI `components.schemas` count stays unchanged
    unless `mcp` lane adds one (then README count follows).
11. **Guide slice atomicity:** both parity tests are bidirectional, so item 5's route, OpenAPI path
    and MCP tool land in one PR (`http` lane carries the companion edits; see §3.5/§3.10).
12. **`ref` tracking tradeoff:** `ref` stays in the tracking-parameter drop list per the contract
    even though some sites use it as a meaningful identifier; the list lives in one constant
    (`URL_TRACKING_PARAMS`) so it can be narrowed later.
13. **Strict unknown-parameter behavior:** MCP schemas reject unknown arguments
    (`additionalProperties: false` + `reject_unknown_keys`); HTTP JSON bodies use serde defaults
    and ignore unknown fields. The guide states this accurately (no contract change).
14. **Trailing-slash tradeoff:** stripping trailing `/` is a contract decision; sites where
    `/report` and `/report/` differ collapse to one search/link key.
15. **Unknown scheme fallback:** per contract the origin scheme falls back to `http` when neither
    `PUBLIC_BASE_URL`, `X-Forwarded-Proto`, nor the URI supplies one; operators behind TLS should
    set `PUBLIC_BASE_URL` or `X-Forwarded-Proto` to avoid `http://` links.
16. **POST continuation semantics:** `rel="next"` links are origin-qualified descriptors for
    repeating the POST body with updated cursor fields, not independently dereferenceable GET URLs.
