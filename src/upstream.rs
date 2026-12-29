//! Upstream HTTP clients: the search provider (public + keyed, search +
//! fetch) and Firecrawl (v2 scrape, FALLBACK ONLY). No handler code here.
//!
//! The search provider's API root is NOT hardcoded: the operator sets
//! SEARCH_API_BASE_URL (no default in this repo) and every endpoint URL
//! below is derived from it. Verified endpoint facts (checked against the
//! provider's API docs):
//!   Public search:  POST {base}/v1/search/public
//!     attribution header (name via SEARCH_API_TITLE_HEADER, value
//!     "SIERA Research Gateway"; no key)
//!     JSON {"query", "site"?, "published_after"?, "max_results"}
//!     response {"results":[{"title","url","snippet","published_at?",...}]}
//!   Keyed search:   POST {base}/v1/search  (X-API-Key)
//!   Public fetch:   POST {base}/v1/fetch/public
//!     JSON {"urls":[url], "content":{"max_chars":N}}
//!     response {"results":[{"url","title","content","truncated",
//!                "total_chars", ...}]} (per-URL failure: {"url","error"})
//!   Keyed fetch:    POST {base}/v1/fetch   (X-API-Key)
//!   Firecrawl:      POST https://api.firecrawl.dev/v2/scrape
//!     Authorization: Bearer <one of the ROTATING Firecrawl keys
//!     (FIRECRAWL_API_KEY, FIRECRAWL_API_KEY_2)>, JSON (see
//!     FirecrawlScrapeBody — MAXIMAL
//!     Free-tier settings so the fallback can open difficult JS-heavy
//!     pages; verified against docs.firecrawl.dev scrape reference):
//!     {url, formats:["markdown"], onlyMainContent:false, maxAge:0,
//!      waitFor:5000, timeout:120000, blockAds:true,
//!      removeBase64Images:true, proxy:"auto"}
//!     All of these are plain scrape options with no credit surcharge
//!     (scrape = 1 credit/page on every plan, incl. Free; enhanced/auto
//!     proxies bill at the regular cost per the docs). NO `actions` —
//!     read-only scraping, nothing is clicked, typed, or submitted.
//!     402 when credits are exhausted (never retry after 402).
//!
//! Provider key values are held only by these clients; never logged, never
//! returned, never forwarded from the agent's Bearer token.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

/// Search provider endpoint paths, appended to the configured base URL
/// (SEARCH_API_BASE_URL).
pub const SEARCH_PUBLIC_SEARCH_PATH: &str = "/v1/search/public";
pub const SEARCH_KEYED_SEARCH_PATH: &str = "/v1/search";
pub const SEARCH_PUBLIC_FETCH_PATH: &str = "/v1/fetch/public";
pub const MONITORS_PATH: &str = "/v1/monitors";
pub const SEARCH_KEYED_FETCH_PATH: &str = "/v1/fetch";
/// Value sent as the attribution header on public endpoints (the header
/// NAME comes from SEARCH_API_TITLE_HEADER).
pub const SEARCH_PROVIDER_TITLE: &str = "SIERA Research Gateway";
pub const FIRECRAWL_SCRAPE_URL: &str = "https://api.firecrawl.dev/v2/scrape";
/// Site map endpoint (Item 7). Same key rotation and billing as scrape.
pub const FIRECRAWL_MAP_URL: &str = "https://api.firecrawl.dev/v2/map";
/// Firecrawl-side map timeout in ms (API range 1,000–300,000). A map
/// walk is cheaper than a scrape, so it gets a shorter bound.
pub const FIRECRAWL_MAP_TIMEOUT_MS: u32 = 60_000;

/// Firecrawl map request body (v2 map reference). `sitemap` is "include"
/// (default walk) or "only" (sitemap URLs only), which is the sitemap-only
/// variant of POST /v1/research/map.
#[derive(Serialize)]
struct FirecrawlMapBody {
    url: String,
    limit: u32,
    #[serde(rename = "includeSubdomains")]
    include_subdomains: bool,
    #[serde(rename = "ignoreQueryParameters")]
    ignore_query_parameters: bool,
    sitemap: String,
    /// Firecrawl-side timeout in ms.
    timeout: u32,
}

/// Map response. `links` holds strings on older deployments and
/// {url, title, description} objects on newer ones; both are accepted.
#[derive(Deserialize)]
struct FirecrawlMapResponse {
    #[serde(default)]
    links: Vec<serde_json::Value>,
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

/// Result of one map call: absolute URLs, deduped, in upstream order.
#[derive(Debug, Clone, Default)]
pub struct FirecrawlMapResult {
    pub links: Vec<String>,
    /// True when the upstream returned at least `limit` links, i.e. the
    /// list may be cut short by the limit we sent.
    pub hit_limit: bool,
}

/// Firecrawl-side scrape timeout in ms (API range 1,000–300,000).
/// Long enough for slow, JS-heavy pages to fully render.
pub const FIRECRAWL_SCRAPE_TIMEOUT_MS: u32 = 120_000;

/// Extra wait after page load in ms, for JS/lazy-loaded content.
/// This is on top of Firecrawl's built-in smart wait; API max is 60,000.
pub const FIRECRAWL_WAIT_FOR_MS: u32 = 5_000;

/// Local reqwest timeout for the Firecrawl client: the Firecrawl-side
/// timeout (120 s) plus transfer margin, so the gateway never cuts the
/// connection before Firecrawl answers.
pub const FIRECRAWL_CLIENT_TIMEOUT_SECS: u64 = 150;

/// Fetch markdown defaults to 50,000 characters per page, the search
/// provider's own HTTP default (`content.max_chars`). Callers can ask for
/// a larger window; MAX_FETCH_CHARS bounds the total capture window
/// (offset + max_chars) so one request cannot exhaust gateway memory.
pub const MAX_MARKDOWN_CHARS: usize = 50_000;
pub const MAX_FETCH_CHARS: usize = 500_000;
/// Direct raw fetch client timeout. Slow upstreams may still time out,
/// but HTTP error responses are returned as soon as they arrive rather
/// than falling through to the scraper retry path.
pub const DIRECT_FETCH_TIMEOUT_SECS: u64 = 10;

/// Most links the provider returns per page (`content.links` range is
/// 1..=1,000). Requested on every fetch so callers can follow nav and
/// reference pages without a second call.
pub const FETCH_LINKS_PER_PAGE: u32 = 50;

// ---------------------------------------------------------------------------
// Call outcomes (shared by both clients)
// ---------------------------------------------------------------------------

/// The result of one upstream call, mapped from HTTP / transport reality.
#[derive(Debug)]
pub enum UpstreamOutcome<T> {
    /// 2xx with a parsed body.
    Ok(T),
    /// HTTP 429. `retry_after_s` from the Retry-After header when present.
    RateLimited { retry_after_s: Option<u64> },
    /// HTTP 402 — upstream credit quota exhausted. NEVER retry after this.
    QuotaExhausted,
    /// Any other non-2xx status. The parsed error body is kept when the
    /// provider sent JSON; several endpoints use the body to distinguish
    /// a page failure from a request or credential failure.
    Status {
        status: u16,
        error: Option<serde_json::Value>,
    },
    /// Network / protocol error (connection refused, TLS, invalid body...).
    Transport(String),
    /// The request timed out.
    Timeout,
}

impl<T> UpstreamOutcome<T> {
    /// Transform the Ok payload, passing failures through unchanged.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> UpstreamOutcome<U> {
        match self {
            UpstreamOutcome::Ok(v) => UpstreamOutcome::Ok(f(v)),
            UpstreamOutcome::RateLimited { retry_after_s } => {
                UpstreamOutcome::RateLimited { retry_after_s }
            }
            UpstreamOutcome::QuotaExhausted => UpstreamOutcome::QuotaExhausted,
            UpstreamOutcome::Status { status, error } => UpstreamOutcome::Status { status, error },
            UpstreamOutcome::Transport(e) => UpstreamOutcome::Transport(e),
            UpstreamOutcome::Timeout => UpstreamOutcome::Timeout,
        }
    }
}

fn retry_after_secs(resp: &reqwest::Response) -> Option<u64> {
    resp.headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// Read a small optional error JSON body with a lane-specific bound so a
/// stalled or oversized error response cannot dominate the failure path.
async fn error_body_json(resp: reqwest::Response, wait: Duration) -> Option<serde_json::Value> {
    use futures_util::StreamExt;

    let read = async move {
        let mut stream = resp.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.ok()?;
            let remaining = 16 * 1024usize + 1 - bytes.len();
            if remaining == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
            if bytes.len() > 16 * 1024 {
                break;
            }
        }
        serde_json::from_slice::<serde_json::Value>(&bytes[..bytes.len().min(16 * 1024)]).ok()
    };
    tokio::time::timeout(wait, read).await.ok().flatten()
}

async fn send_json_impl<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: reqwest::header::HeaderMap,
    body: &impl Serialize,
    error_body_wait: Option<Duration>,
) -> UpstreamOutcome<T> {
    let resp = match http.post(url).headers(headers).json(body).send().await {
        Ok(r) => r,
        Err(e) if e.is_timeout() => return UpstreamOutcome::Timeout,
        Err(e) => return UpstreamOutcome::Transport(e.to_string()),
    };
    let status = resp.status().as_u16();
    if status == 429 {
        let retry_after_s = retry_after_secs(&resp);
        return UpstreamOutcome::RateLimited { retry_after_s };
    }
    if status == 402 {
        return UpstreamOutcome::QuotaExhausted;
    }
    if !(200..300).contains(&status) {
        let error = match error_body_wait {
            Some(wait) => error_body_json(resp, wait).await,
            None => None,
        };
        return UpstreamOutcome::Status { status, error };
    }
    match resp.json::<T>().await {
        Ok(parsed) => UpstreamOutcome::Ok(parsed),
        Err(e) if e.is_timeout() => UpstreamOutcome::Timeout,
        Err(e) => UpstreamOutcome::Transport(format!("invalid upstream body: {}", e)),
    }
}

/// Send one JSON POST and map HTTP/transport reality to an outcome.
/// Shared by the search provider, Firecrawl and Meta LLM clients; the request
/// body (which can contain prompt content) is never logged.
pub(crate) async fn send_json<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: reqwest::header::HeaderMap,
    body: &impl Serialize,
) -> UpstreamOutcome<T> {
    send_json_impl(http, url, headers, body, None).await
}

/// Extraction can turn provider target errors into per-URL rows, so that
/// lane preserves enough time to read the details used for classification.
async fn send_json_reading_errors<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: reqwest::header::HeaderMap,
    body: &impl Serialize,
) -> UpstreamOutcome<T> {
    send_json_reading_errors_with_timeout(http, url, headers, body, Duration::from_millis(750))
        .await
}

/// Plain fetch only uses the status for control flow; a missing optional
/// detail body degrades the message, never the retry/fallback decision.
/// Cap that read tighter than extraction, where the body classifies errors.
async fn send_json_reading_error_status<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: reqwest::header::HeaderMap,
    body: &impl Serialize,
) -> UpstreamOutcome<T> {
    send_json_reading_errors_with_timeout(http, url, headers, body, Duration::from_millis(250))
        .await
}

async fn send_json_reading_errors_with_timeout<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: reqwest::header::HeaderMap,
    body: &impl Serialize,
    error_body_wait: Duration,
) -> UpstreamOutcome<T> {
    send_json_impl(http, url, headers, body, Some(error_body_wait)).await
}

// ---------------------------------------------------------------------------
// Search provider wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ProviderSearchBody {
    pub query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_before: Option<String>,
    /// Provider field name for "indexed at/after"; the gateway's public
    /// parameter is `indexed_after` but the wire field is `acquired_after`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquired_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquired_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet_max_length: Option<u32>,
    pub max_results: u32,
}

#[derive(Debug, Serialize)]
struct ProviderFetchBody {
    urls: Vec<String>,
    content: ProviderFetchContent,
    #[serde(skip_serializing_if = "Option::is_none")]
    retrieval: Option<ProviderFetchRetrieval>,
}

#[derive(Debug, Serialize)]
struct ProviderFetchContent {
    max_chars: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    links: Option<u32>,
    /// Typed-extraction JSON schema. Absent on a plain fetch, so the wire
    /// body there is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<serde_json::Value>,
    /// Natural-language extraction instruction. Absent unless the caller
    /// supplied one.
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt: Option<String>,
}

/// `max_age_hours` 0 reads the page live from its source; the field is
/// omitted when the caller did not ask for freshness, which lets the
/// provider serve a usable indexed copy.
#[derive(Debug, Serialize)]
struct ProviderFetchRetrieval {
    max_age_hours: u8,
}

/// Per-call fetch options shared by the single and batch paths.
#[derive(Debug, Clone, Copy)]
pub struct ProviderFetchOptions {
    pub max_chars: u32,
    /// `Some(0)` = force a live read; `None` = accept the indexed copy.
    pub max_age_hours: Option<u8>,
    /// Most links to return per page; `None` = no links.
    pub links: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct ProviderSearchResponse {
    #[serde(default)]
    results: Vec<ProviderSearchItem>,
}

#[derive(Debug, Deserialize)]
pub struct ProviderSearchItem {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub snippet: String,
    #[serde(default, alias = "publishedAt", alias = "published_date")]
    pub published_at: Option<String>,
    /// When the provider's copy of the page was acquired. This is what
    /// `indexed_after` / `indexed_before` filter on, and it is the only
    /// honest answer to "how old is this snippet".
    #[serde(default)]
    pub acquired_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProviderFetchResponse {
    #[serde(default)]
    results: Vec<ProviderFetchItem>,
}

#[derive(Debug, Deserialize)]
pub struct ProviderFetchLink {
    #[serde(default)]
    pub url: String,
    /// Null for links the provider could not label (bare nav links).
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug)]
pub struct ProviderFetchItem {
    /// The URL this item's content was actually fetched from (final URL
    /// after redirects, when the search provider reports one).
    pub url: Option<String>,
    pub title: Option<String>,
    pub content: String,
    /// Length of the page as the provider measured it before `max_chars`
    /// was applied; equal to `content` length means nothing was cut.
    pub total_chars: Option<u64>,
    pub published_at: Option<String>,
    pub links: Vec<ProviderFetchLink>,
    pub truncated: bool,
    /// Per-URL failure object ({"url":..., "error":{...}}) — the call itself
    /// still returns 200 when a single page fails.
    pub error: Option<serde_json::Value>,
    /// Typed extraction result when the request carried a schema. Planned
    /// failure modes (input too long, no content, schema mismatch) arrive in
    /// `answer_error`, not in `error`, because the page itself was fetched
    /// fine.
    pub structured: Option<serde_json::Value>,
    pub answer_error: Option<ProviderAnswerError>,
}

#[derive(Deserialize)]
struct ProviderFetchItemWire {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    content: String,
    #[serde(default)]
    total_chars: Option<u64>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    links: Vec<ProviderFetchLink>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    error: Option<serde_json::Value>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    structured: Option<serde_json::Value>,
    #[serde(default)]
    answer_error: Option<ProviderAnswerError>,
}

/// Keenable documents a flat failure row beside the older nested shape:
/// `error` may be the short string while `code` and `message` are siblings.
/// Fold those siblings into the value handed to the extraction layer so the
/// specific failure survives deserialization.
fn fold_fetch_error(
    error: Option<serde_json::Value>,
    code: Option<String>,
    message: Option<String>,
) -> Option<serde_json::Value> {
    match error {
        Some(serde_json::Value::Object(mut obj)) => {
            if let Some(code) = code {
                obj.entry("code".to_string()).or_insert_with(|| code.into());
            }
            if let Some(message) = message {
                obj.entry("message".to_string())
                    .or_insert_with(|| message.into());
            }
            Some(serde_json::Value::Object(obj))
        }
        Some(value) => {
            if code.is_none() && message.is_none() {
                Some(value)
            } else {
                Some(serde_json::json!({
                    "error": value,
                    "code": code,
                    "message": message,
                }))
            }
        }
        None => {
            if code.is_none() && message.is_none() {
                None
            } else {
                Some(serde_json::json!({
                    "code": code,
                    "message": message,
                }))
            }
        }
    }
}

impl<'de> Deserialize<'de> for ProviderFetchItem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = ProviderFetchItemWire::deserialize(deserializer)?;
        Ok(Self {
            url: wire.url,
            title: wire.title,
            content: wire.content,
            total_chars: wire.total_chars,
            published_at: wire.published_at,
            links: wire.links,
            truncated: wire.truncated,
            error: fold_fetch_error(wire.error, wire.code, wire.message),
            structured: wire.structured,
            answer_error: wire.answer_error,
        })
    }
}

/// The extraction failure object: {"code", "message"}.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ProviderAnswerError {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

// ---------------------------------------------------------------------------
// Search provider client
// ---------------------------------------------------------------------------

pub struct SearchProviderClient {
    /// Public endpoints: ordinary redirects are followed.
    http: reqwest::Client,
    /// Keyed endpoints: redirects are never followed, because the API key
    /// rides in a header and reqwest only strips Authorization-style
    /// headers on a cross-host hop (x-api-key would travel with it).
    http_keyed: reqwest::Client,
    /// API root of the search provider (SEARCH_API_BASE_URL; operator
    /// set, no default in this repo). All endpoint URLs are derived
    /// from it. Not a secret.
    base_url: String,
    /// Name of the attribution header the provider expects on its public
    /// endpoints (SEARCH_API_TITLE_HEADER; operator set). Empty = the
    /// header is not sent. Not a secret.
    title_header: String,
    /// Secrets; never log. Rotation order: primary SEARCH_API_KEY, then
    /// fallback keys from SEARCH_API_KEY_2_FILE / SEARCH_API_KEY_3_FILE.
    /// Empty = keyed endpoints unavailable.
    api_keys: Vec<String>,
    /// Rotation state, mirroring FirecrawlClient: which key is active
    /// and which keys are cooling down after a 402. Unlike Firecrawl's
    /// monthly credits, search-provider credit can be topped up at any
    /// time, so exhaustion is bounded: a 402 key is skipped for
    /// SEARCH_KEY_EXHAUSTED_COOLDOWN_SECS, then probed again. Keeping
    /// the active key sticky also helps organization-scoped monitors:
    /// after rotating, later monitor calls start from the same key.
    state: std::sync::Mutex<SearchKeyState>,
}

struct SearchKeyState {
    cycle: String,
    active: usize,
    /// Per-key instant until which a 402-exhausted key is skipped.
    exhausted_until: Vec<Option<std::time::Instant>>,
}

/// How long a 402-exhausted search key is skipped before it is probed
/// again (credit may have been topped up meanwhile). One wasted 402
/// per cooldown per key is the cost of automatic recovery.
pub const SEARCH_KEY_EXHAUSTED_COOLDOWN_SECS: u64 = 900;

impl SearchProviderClient {
    fn cleartext_key_forbidden(base_url: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(base_url.trim()) else {
            return false;
        };
        if url.scheme() != "http" {
            return false;
        }
        let Some(host) = url.host_str() else {
            return true;
        };
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        !loopback
    }

    /// Single-key convenience constructor (tests / call-site compat).
    #[cfg(test)]
    pub fn new(base_url: String, title_header: String, api_key: String) -> Self {
        Self::new_with_keys(base_url, title_header, vec![api_key])
    }

    /// `api_keys` is in rotation order (primary first, then fallbacks).
    /// Empty entries and duplicates are dropped; a key is never sent
    /// over cleartext HTTP to a non-loopback host (all keys disabled).
    pub fn new_with_keys(base_url: String, title_header: String, api_keys: Vec<String>) -> Self {
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        let mut keys: Vec<String> = Vec::new();
        if Self::cleartext_key_forbidden(&base_url) {
            if api_keys.iter().any(|k| !k.trim().is_empty()) {
                tracing::warn!(event = "search_provider_insecure_key_transport", "upstream");
            }
        } else {
            for key in api_keys {
                let key = key.trim().to_string();
                if !key.is_empty() && !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        let n = keys.len();
        Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .expect("reqwest client"),
            http_keyed: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest keyed client"),
            base_url,
            title_header: title_header.trim().to_string(),
            api_keys: keys,
            state: std::sync::Mutex::new(SearchKeyState {
                cycle: String::new(),
                active: 0,
                exhausted_until: vec![None; n],
            }),
        }
    }

    /// True when the keyed retry path is available.
    pub fn has_key(&self) -> bool {
        !self.api_keys.is_empty()
    }

    /// Number of configured keys (primary + fallbacks). Count only;
    /// key values never leave this client.
    #[cfg(test)]
    pub fn key_count(&self) -> usize {
        self.api_keys.len()
    }

    fn with_key_state<R>(&self, f: impl FnOnce(&mut SearchKeyState) -> R) -> R {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cycle = crate::auth::utc_year_month();
        if st.cycle != cycle {
            st.cycle = cycle;
            for e in st.exhausted_until.iter_mut() {
                *e = None;
            }
        }
        f(&mut st)
    }

    /// Next untried, non-cooling-down key, starting from the active
    /// key; makes it the active key. Returns the index with the cycle
    /// token the request belongs to, so a late 402 from a previous
    /// cycle cannot exhaust the key in the new cycle. None when no
    /// usable key remains.
    fn next_key_index(&self, tried: &[bool]) -> Option<(usize, String)> {
        let n = self.api_keys.len();
        if n == 0 {
            return None;
        }
        let now = std::time::Instant::now();
        self.with_key_state(|st| {
            for k in 0..n {
                let k = (st.active + k) % n;
                let cooling = st.exhausted_until[k].is_some_and(|until| until > now);
                if !tried[k] && !cooling {
                    st.active = k;
                    return Some((k, st.cycle.clone()));
                }
            }
            None
        })
    }

    fn mark_key_exhausted(&self, idx: usize, cycle: &str) {
        self.with_key_state(|st| {
            if st.cycle != cycle {
                return;
            }
            if let Some(e) = st.exhausted_until.get_mut(idx) {
                *e = Some(
                    std::time::Instant::now()
                        + Duration::from_secs(SEARCH_KEY_EXHAUSTED_COOLDOWN_SECS),
                );
            }
        });
    }

    /// Key rotation core for keyed search/fetch/extract, mirroring
    /// FirecrawlClient::rotate: 402 marks the key exhausted for a
    /// bounded cooldown and tries the next key; 429 tries the next
    /// key at once
    /// (separate rate bucket) and, when every key is rate limited,
    /// returns the FIRST observed Retry-After. Other outcomes are
    /// key-independent and returned without rotating.
    async fn rotate_keyed<T, F, Fut>(&self, attempt: F) -> UpstreamOutcome<T>
    where
        F: Fn(usize) -> Fut,
        Fut: std::future::Future<Output = UpstreamOutcome<T>>,
    {
        let n = self.api_keys.len();
        if n == 0 {
            return UpstreamOutcome::QuotaExhausted;
        }
        let mut first_rate_limited: Option<Option<u64>> = None;
        let mut tried = vec![false; n];
        while let Some((idx, cycle)) = self.next_key_index(&tried) {
            tried[idx] = true;
            match attempt(idx).await {
                UpstreamOutcome::Ok(v) => return UpstreamOutcome::Ok(v),
                UpstreamOutcome::QuotaExhausted => self.mark_key_exhausted(idx, &cycle),
                UpstreamOutcome::RateLimited { retry_after_s } => {
                    if first_rate_limited.is_none() {
                        first_rate_limited = Some(retry_after_s);
                    }
                }
                other => return other,
            }
        }
        match first_rate_limited {
            Some(retry_after_s) => UpstreamOutcome::RateLimited { retry_after_s },
            None => UpstreamOutcome::QuotaExhausted,
        }
    }

    /// Same rotation for monitor calls, whose outcome type differs:
    /// rotate on 429 and on a 402 rejection (marking that key
    /// exhausted). A 404 also tries the next key: monitors are
    /// organization-scoped, so "not found" under one key's
    /// organization may exist under another's. Every other rejection
    /// is returned as-is. When all keys fail, the first Retry-After
    /// wins, else the last 402 rejection (with the provider's own
    /// message), else the last 404. Configured-but-exhausted keys
    /// report quota, never "no key configured".
    async fn rotate_monitor<T, F, Fut>(&self, attempt: F) -> MonitorCall<T>
    where
        F: Fn(usize) -> Fut,
        Fut: std::future::Future<Output = MonitorCall<T>>,
    {
        let n = self.api_keys.len();
        let mut first_rate_limited: Option<Option<u64>> = None;
        let mut last_quota: Option<MonitorCall<T>> = None;
        let mut last_not_found: Option<MonitorCall<T>> = None;
        let mut tried = vec![false; n];
        while let Some((idx, cycle)) = self.next_key_index(&tried) {
            tried[idx] = true;
            match attempt(idx).await {
                MonitorCall::Ok(v) => return MonitorCall::Ok(v),
                MonitorCall::RateLimited { retry_after_s } => {
                    if first_rate_limited.is_none() {
                        first_rate_limited = Some(retry_after_s);
                    }
                }
                rejected @ MonitorCall::Rejected { status: 402, .. } => {
                    self.mark_key_exhausted(idx, &cycle);
                    last_quota = Some(rejected);
                }
                rejected @ MonitorCall::Rejected { status: 404, .. } => {
                    last_not_found = Some(rejected);
                }
                other => return other,
            }
        }
        if let Some(retry_after_s) = first_rate_limited {
            return MonitorCall::RateLimited { retry_after_s };
        }
        if let Some(quota) = last_quota {
            return quota;
        }
        if let Some(not_found) = last_not_found {
            return not_found;
        }
        if n == 0 {
            MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            }
        } else {
            // Keys are configured but every one is cooling down after
            // a 402; say so instead of claiming no key is configured.
            MonitorCall::Rejected {
                status: 402,
                code: "provider_quota".to_string(),
                message: "provider credits are exhausted for all configured keys".to_string(),
            }
        }
    }

    /// Full endpoint URL: configured base URL + endpoint path.
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn public_headers(&self) -> reqwest::header::HeaderMap {
        let mut h = reqwest::header::HeaderMap::new();
        // Header name is operator configured; a malformed name is skipped
        // rather than panicking. The value is a static title, never a key.
        if !self.title_header.is_empty() {
            if let Ok(name) = reqwest::header::HeaderName::from_bytes(self.title_header.as_bytes())
            {
                h.insert(
                    name,
                    reqwest::header::HeaderValue::from_static(SEARCH_PROVIDER_TITLE),
                );
            }
        }
        h
    }

    fn keyed_headers_for(&self, idx: usize) -> reqwest::header::HeaderMap {
        let mut h = reqwest::header::HeaderMap::new();
        // Key value never logged; HeaderValue::from_str cannot leak it.
        if let Some(key) = self.api_keys.get(idx) {
            if let Ok(v) = reqwest::header::HeaderValue::from_str(key) {
                h.insert("x-api-key", v);
            }
        }
        h
    }

    pub async fn search_public(
        &self,
        body: &ProviderSearchBody,
    ) -> UpstreamOutcome<Vec<ProviderSearchItem>> {
        let out: UpstreamOutcome<ProviderSearchResponse> = send_json(
            &self.http,
            &self.url(SEARCH_PUBLIC_SEARCH_PATH),
            self.public_headers(),
            body,
        )
        .await;
        out.map(|r| r.results)
    }

    pub async fn search_keyed(
        &self,
        body: &ProviderSearchBody,
    ) -> UpstreamOutcome<Vec<ProviderSearchItem>> {
        let out: UpstreamOutcome<ProviderSearchResponse> = self
            .rotate_keyed(|idx| {
                let headers = self.keyed_headers_for(idx);
                let url = self.url(SEARCH_KEYED_SEARCH_PATH);
                async move { send_json(&self.http_keyed, &url, headers, body).await }
            })
            .await;
        out.map(|r| r.results)
    }

    pub async fn fetch_public(
        &self,
        urls: &[String],
        opts: ProviderFetchOptions,
    ) -> UpstreamOutcome<Vec<ProviderFetchItem>> {
        let body = ProviderFetchBody {
            urls: urls.to_vec(),
            content: ProviderFetchContent {
                max_chars: opts.max_chars,
                links: opts.links,
                schema: None,
                prompt: None,
            },
            retrieval: opts
                .max_age_hours
                .map(|max_age_hours| ProviderFetchRetrieval { max_age_hours }),
        };
        let out: UpstreamOutcome<ProviderFetchResponse> = send_json_reading_error_status(
            &self.http,
            &self.url(SEARCH_PUBLIC_FETCH_PATH),
            self.public_headers(),
            &body,
        )
        .await;
        out.map(|r| r.results)
    }

    pub async fn fetch_keyed(
        &self,
        urls: &[String],
        opts: ProviderFetchOptions,
    ) -> UpstreamOutcome<Vec<ProviderFetchItem>> {
        let body = ProviderFetchBody {
            urls: urls.to_vec(),
            content: ProviderFetchContent {
                max_chars: opts.max_chars,
                links: opts.links,
                schema: None,
                prompt: None,
            },
            retrieval: opts
                .max_age_hours
                .map(|max_age_hours| ProviderFetchRetrieval { max_age_hours }),
        };
        let out: UpstreamOutcome<ProviderFetchResponse> = self
            .rotate_keyed(|idx| {
                let headers = self.keyed_headers_for(idx);
                let url = self.url(SEARCH_KEYED_FETCH_PATH);
                let body = &body;
                async move {
                    send_json_reading_error_status(&self.http_keyed, &url, headers, body).await
                }
            })
            .await;
        out.map(|r| r.results)
    }

    pub async fn extract_public(
        &self,
        urls: &[String],
        schema: &serde_json::Value,
        max_chars: u32,
    ) -> UpstreamOutcome<Vec<ProviderFetchItem>> {
        let body = ProviderFetchBody {
            urls: urls.to_vec(),
            content: ProviderFetchContent {
                max_chars,
                links: None,
                schema: Some(schema.clone()),
                prompt: None,
            },
            retrieval: None,
        };
        let out: UpstreamOutcome<ProviderFetchResponse> = send_json_reading_errors(
            &self.http,
            &self.url(SEARCH_PUBLIC_FETCH_PATH),
            self.public_headers(),
            &body,
        )
        .await;
        out.map(|r| r.results)
    }

    /// Typed extraction on the keyed endpoint (same schema contract).
    pub async fn extract_keyed(
        &self,
        urls: &[String],
        schema: &serde_json::Value,
        max_chars: u32,
    ) -> UpstreamOutcome<Vec<ProviderFetchItem>> {
        let body = ProviderFetchBody {
            urls: urls.to_vec(),
            content: ProviderFetchContent {
                max_chars,
                links: None,
                schema: Some(schema.clone()),
                prompt: None,
            },
            retrieval: None,
        };
        let out: UpstreamOutcome<ProviderFetchResponse> = self
            .rotate_keyed(|idx| {
                let headers = self.keyed_headers_for(idx);
                let url = self.url(SEARCH_KEYED_FETCH_PATH);
                let body = &body;
                async move { send_json_reading_errors(&self.http_keyed, &url, headers, body).await }
            })
            .await;
        out.map(|r| r.results)
    }

    /// Create a provider monitor (watch). Keyed only: monitors live in the
    /// organization behind the key. The provider honors Idempotency-Key
    /// for 24 hours, so an uncertain create can be retried safely.
    pub async fn monitor_create(
        &self,
        body: &MonitorCreateBody,
        idempotency_key: &str,
    ) -> MonitorCall<MonitorWire> {
        if !self.has_key() {
            return MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            };
        }
        self.rotate_monitor(|idx| {
            let mut req = self
                .http_keyed
                .post(self.monitor_url(""))
                .headers(self.keyed_headers_for(idx))
                .json(body);
            if !idempotency_key.trim().is_empty() {
                req = req.header("Idempotency-Key", idempotency_key);
            }
            async move { monitor_json(req).await }
        })
        .await
    }

    /// Find monitors carrying one exact metadata value. Used to recover a
    /// monitor whose create response timed out, including after the
    /// provider's 24-hour idempotency window has expired.
    pub async fn monitor_list_by_metadata(
        &self,
        key: &str,
        value: &str,
    ) -> MonitorCall<MonitorList> {
        if !self.has_key() {
            return MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            };
        }
        let filter = format!("metadata[{}]", key);
        self.rotate_monitor(|idx| {
            let req = self
                .http_keyed
                .get(self.monitor_url(""))
                .headers(self.keyed_headers_for(idx))
                .query(&[(filter.as_str(), value), ("limit", "100")]);
            async move { monitor_json(req).await }
        })
        .await
    }

    /// Pause a monitor without deleting its accumulated provider history.
    /// Keenable documents PATCH /v1/monitors/{id} with {"status":"paused"}.
    pub async fn monitor_pause(&self, id: &str) -> MonitorCall<MonitorWire> {
        if !self.has_key() {
            return MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            };
        }
        self.rotate_monitor(|idx| {
            let req = self
                .http_keyed
                .patch(self.monitor_url(&format!("/{}", encode_seg(id))))
                .headers(self.keyed_headers_for(idx))
                .json(&serde_json::json!({"status": "paused"}));
            async move { monitor_json(req).await }
        })
        .await
    }

    pub async fn monitor_delete(&self, id: &str) -> MonitorCall<()> {
        if !self.has_key() {
            return MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            };
        }
        self.rotate_monitor(|idx| {
            let req = self
                .http_keyed
                .delete(self.monitor_url(&format!("/{}", encode_seg(id))))
                .headers(self.keyed_headers_for(idx));
            async move { monitor_unit(req).await }
        })
        .await
    }

    /// Page watches: one entry per detected change version, newest first.
    pub async fn monitor_versions(
        &self,
        id: &str,
        limit: u32,
        cursor: Option<&str>,
    ) -> MonitorCall<MonitorVersionList> {
        if !self.has_key() {
            return MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            };
        }
        let mut url = format!(
            "{}?limit={}",
            self.monitor_url(&format!("/{}/versions", encode_seg(id))),
            limit
        );
        if let Some(c) = cursor {
            url.push_str("&cursor=");
            url.push_str(&encode_seg(c));
        }
        self.rotate_monitor(|idx| {
            let req = self
                .http_keyed
                .get(url.clone())
                .headers(self.keyed_headers_for(idx));
            async move { monitor_json(req).await }
        })
        .await
    }

    /// Topic watches: one entry per new page the monitor found.
    pub async fn monitor_results(
        &self,
        id: &str,
        min_importance: Option<u8>,
        limit: u32,
        cursor: Option<&str>,
    ) -> MonitorCall<MonitorResultList> {
        if !self.has_key() {
            return MonitorCall::Unavailable {
                message: WATCH_NEEDS_KEY.to_string(),
            };
        }
        let mut url = format!(
            "{}?limit={}",
            self.monitor_url(&format!("/{}/results", encode_seg(id))),
            limit
        );
        if let Some(m) = min_importance {
            url.push_str("&min_importance=");
            url.push_str(&m.to_string());
        }
        if let Some(c) = cursor {
            url.push_str("&cursor=");
            url.push_str(&encode_seg(c));
        }
        self.rotate_monitor(|idx| {
            let req = self
                .http_keyed
                .get(url.clone())
                .headers(self.keyed_headers_for(idx));
            async move { monitor_json(req).await }
        })
        .await
    }

    fn monitor_url(&self, path: &str) -> String {
        self.url(&format!("{}{}", MONITORS_PATH, path))
    }
}

// ---------------------------------------------------------------------------
// Provider monitors (rival tracking) — wire types and call plumbing
// ---------------------------------------------------------------------------

/// Monitors are organization-scoped: without an API key there is nothing
/// to attach them to, and the gateway never creates them anonymously.
pub const WATCH_NEEDS_KEY: &str =
    "watches need the keyed search provider (no SEARCH_API_KEY or fallback key configured)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorPageTarget {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_for: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorSearchTarget {
    pub query: String,
    /// The provider calls it `include_domains`; a bare `domains` field is
    /// rejected as an unsupported option.
    #[serde(rename = "include_domains", skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorSchedule {
    /// The provider takes `cron`, `interval` or `once`; the gateway only
    /// ever asks for an interval.
    #[serde(rename = "type")]
    pub kind: String,
    /// How often a run happens, e.g. `6h`. The unit lives inside the value
    /// (`10m`..`90d`); a separate `interval` field is rejected upstream.
    pub value: String,
}

impl MonitorSchedule {
    pub fn interval(value: impl Into<String>) -> Self {
        Self {
            kind: "interval".to_string(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorCreateBody {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<MonitorPageTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<MonitorSearchTarget>,
    pub schedule: MonitorSchedule,
    /// Opaque recovery tag, echoed by the provider and queryable through
    /// the monitor list endpoint when a create response is uncertain.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorWire {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorVersion {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub fetched_at: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub items: Vec<String>,
    #[serde(default)]
    pub diff: Option<serde_json::Value>,
    #[serde(default)]
    pub notified: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorResult {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub importance: Option<i64>,
    #[serde(default)]
    pub matched_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorList {
    #[serde(default)]
    pub data: Vec<MonitorWire>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorVersionList {
    #[serde(default)]
    pub data: Vec<MonitorVersion>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorResultList {
    #[serde(default)]
    pub data: Vec<MonitorResult>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

/// One provider monitor call. Deliberately separate from UpstreamOutcome:
/// the provider's rejection text says WHICH rule failed (interval too
/// short, monitor room full, bad query), and flattening it into "400"
/// would hide that from the agent.
#[derive(Debug)]
pub enum MonitorCall<T> {
    Ok(T),
    Rejected {
        status: u16,
        code: String,
        message: String,
    },
    RateLimited {
        retry_after_s: Option<u64>,
    },
    Unavailable {
        message: String,
    },
}

fn provider_error_of(body: &str) -> (String, String) {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        let err = v.get("error");
        let code = err
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_str())
            .or_else(|| v.get("code").and_then(|c| c.as_str()))
            .unwrap_or("upstream_rejected");
        let message = err
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .or_else(|| v.get("message").and_then(|m| m.as_str()))
            .or_else(|| v.get("detail").and_then(|d| d.as_str()))
            .or_else(|| err.and_then(|e| e.as_str()))
            .unwrap_or("provider rejected the request");
        return (code.to_string(), message.to_string());
    }
    let trimmed: String = body.trim().chars().take(200).collect();
    if trimmed.is_empty() {
        (
            "upstream_rejected".to_string(),
            "provider rejected the request".to_string(),
        )
    } else {
        ("upstream_rejected".to_string(), trimmed)
    }
}

async fn monitor_json<T: serde::de::DeserializeOwned>(
    req: reqwest::RequestBuilder,
) -> MonitorCall<T> {
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) if e.is_timeout() => {
            return MonitorCall::Unavailable {
                message: "provider monitor call timed out".to_string(),
            }
        }
        Err(e) => {
            return MonitorCall::Unavailable {
                message: format!("provider monitor call failed: {}", e),
            }
        }
    };
    let status = resp.status().as_u16();
    if status == 429 {
        return MonitorCall::RateLimited {
            retry_after_s: retry_after_secs(&resp),
        };
    }
    let body = resp.text().await.unwrap_or_default();
    if status == 402 {
        // Keep what the provider actually said about the quota instead of
        // flattening every 402 into one fixed sentence.
        let (provider_code, provider_message) = provider_error_of(&body);
        let generic = provider_code == "upstream_rejected";
        let code = if generic {
            "provider_quota".to_string()
        } else {
            provider_code
        };
        // The provider's own sentence survives whenever it actually said
        // something; the fixed quota line is only the no-message fallback.
        let message = if provider_message != "provider rejected the request" {
            provider_message
        } else {
            "provider credits are exhausted for this organization".to_string()
        };
        return MonitorCall::Rejected {
            status,
            code,
            message,
        };
    }
    if !(200..300).contains(&status) {
        let (code, message) = provider_error_of(&body);
        return MonitorCall::Rejected {
            status,
            code,
            message,
        };
    }
    match serde_json::from_str::<T>(&body) {
        Ok(v) => MonitorCall::Ok(v),
        Err(e) => MonitorCall::Unavailable {
            message: format!("provider monitor body is not the documented JSON: {}", e),
        },
    }
}

async fn monitor_unit(req: reqwest::RequestBuilder) -> MonitorCall<()> {
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) if e.is_timeout() => {
            return MonitorCall::Unavailable {
                message: "provider monitor call timed out".to_string(),
            }
        }
        Err(e) => {
            return MonitorCall::Unavailable {
                message: format!("provider monitor call failed: {}", e),
            }
        }
    };
    let status = resp.status().as_u16();
    if status == 429 {
        return MonitorCall::RateLimited {
            retry_after_s: retry_after_secs(&resp),
        };
    }
    let body = resp.text().await.unwrap_or_default();
    if (200..300).contains(&status) {
        return MonitorCall::Ok(());
    }
    let (code, message) = provider_error_of(&body);
    MonitorCall::Rejected {
        status,
        code,
        message,
    }
}

/// Percent-encode one path segment / query value (RFC 3986 unreserved
/// set kept verbatim). No dependency: ids and cursors are short ASCII.
fn encode_seg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Direct raw HTTP client (raw:true fetch lane)
// ---------------------------------------------------------------------------

/// One raw HTTP response. The body is bounded by the caller's pagination
/// window before it is materialized; no API key or agent credential is
/// ever sent on this lane.
#[derive(Debug)]
pub struct DirectHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
    /// True when the bounded read stopped before the upstream body ended.
    pub body_incomplete: bool,
}

pub struct DirectFetchClient {
    http: reqwest::Client,
}

impl DirectFetchClient {
    fn builder() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(DIRECT_FETCH_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("SIERA-Research-Gateway/0.2")
    }

    pub fn new() -> Self {
        Self {
            http: Self::builder().build().expect("reqwest direct client"),
        }
    }

    /// GET one URL without following redirects. Redirects are followed by
    /// the core layer so every hop passes the same public-target check as
    /// the original URL. When `pinned_addrs` is present it is the exact
    /// validated DNS answer set for this hop; building a pinned client for
    /// the request closes the DNS-check/connect time-of-check/time-of-use
    /// gap while preserving the URL host for Host and TLS SNI.
    pub async fn get(
        &self,
        url: &str,
        max_bytes: usize,
        pinned_addrs: Option<&[std::net::SocketAddr]>,
    ) -> UpstreamOutcome<DirectHttpResponse> {
        use futures_util::StreamExt;

        let pinned_client;
        let client = if let Some(addrs) = pinned_addrs {
            let host = reqwest::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            let Some(host) = host else {
                return UpstreamOutcome::Transport("invalid direct fetch URL".to_string());
            };
            pinned_client = Self::builder()
                .resolve_to_addrs(&host, addrs)
                .build()
                .expect("reqwest pinned direct client");
            &pinned_client
        } else {
            &self.http
        };

        let resp = match client
            .get(url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return UpstreamOutcome::Timeout,
            Err(e) => return UpstreamOutcome::Transport(e.to_string()),
        };
        let status = resp.status().as_u16();
        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in resp.headers() {
            headers
                .entry(name.as_str().to_ascii_lowercase())
                .or_default()
                .push(String::from_utf8_lossy(value.as_bytes()).into_owned());
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        let mut body_incomplete = false;
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) if e.is_timeout() => return UpstreamOutcome::Timeout,
                Err(e) => return UpstreamOutcome::Transport(e.to_string()),
            };
            let remaining = max_bytes.saturating_sub(body.len());
            if remaining == 0 {
                body_incomplete = true;
                break;
            }
            if chunk.len() > remaining {
                body.extend_from_slice(&chunk[..remaining]);
                body_incomplete = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        UpstreamOutcome::Ok(DirectHttpResponse {
            status,
            headers,
            body,
            body_incomplete,
        })
    }
}

impl Default for DirectFetchClient {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Firecrawl client (FALLBACK ONLY; guarded on key presence)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FirecrawlScrapeResponse {
    #[serde(default)]
    data: Option<FirecrawlScrapeData>,
}

#[derive(Debug, Deserialize, Default)]
struct FirecrawlScrapeData {
    #[serde(default)]
    markdown: String,
    #[serde(default)]
    metadata: Option<FirecrawlScrapeMetadata>,
}

#[derive(Debug, Deserialize)]
struct FirecrawlScrapeMetadata {
    #[serde(default)]
    title: Option<String>,
    /// The URL the scraper actually landed on (after redirects).
    #[serde(default, rename = "sourceURL")]
    source_url: Option<String>,
}

pub struct FirecrawlScrapeResult {
    pub markdown: String,
    pub title: Option<String>,
    /// Final URL after redirects, when Firecrawl reported one.
    pub final_url: Option<String>,
}

pub struct FirecrawlClient {
    http: reqwest::Client,
    /// Non-empty API keys in rotation order (FIRECRAWL_API_KEY, then
    /// FIRECRAWL_API_KEY_2). Secrets; never log values. Empty vec =
    /// fallback disabled entirely.
    keys: Vec<String>,
    /// Rotation state (which key is active; which are 402-exhausted for
    /// the current billing cycle). Cycle-scoped: a 402 key is never
    /// retried within its cycle, and flags reset when the cycle (YYYY-MM)
    /// changes or the process restarts.
    state: std::sync::Mutex<FirecrawlKeyState>,
}

struct FirecrawlKeyState {
    /// Billing cycle the exhausted flags belong to (YYYY-MM).
    cycle: String,
    /// Index of the key rotation prefers first.
    active: usize,
    /// Per-key 402-exhausted flags for `cycle`.
    exhausted: Vec<bool>,
}

/// Request body for POST /v2/scrape. MAXIMAL Free-tier settings (verified
/// against docs.firecrawl.dev, scrape endpoint reference):
///   - formats: ["markdown"] ONLY (guardrail).
///   - onlyMainContent: false — keep the full page, not just the main
///     content region, so slow/lazy pages with content outside <main>
///     still yield useful text.
///   - maxAge: 0 — never serve a stale cached scrape; always fetch fresh.
///   - waitFor: 5,000 ms — extra wait after load for JS/lazy content.
///   - timeout: 120,000 ms — Firecrawl-side ceiling for slow pages.
///   - blockAds / removeBase64Images: true — cut noise and payload size.
///   - proxy: "auto" — basic first, automatic enhanced-proxy retry on
///     anti-bot sites; the docs state enhanced carries NO credit
///     surcharge (regular cost billed either way).
///
/// None of these add credits on any plan. NO `actions` field: scraping
/// is strictly read-only.
#[derive(Debug, Serialize)]
struct FirecrawlScrapeBody {
    url: String,
    formats: Vec<String>,
    #[serde(rename = "onlyMainContent")]
    only_main_content: bool,
    /// Cache max-age in ms; 0 = always fresh scrape.
    #[serde(rename = "maxAge")]
    max_age: u32,
    /// Extra post-load wait in ms.
    #[serde(rename = "waitFor")]
    wait_for: u32,
    /// Firecrawl-side timeout in ms.
    timeout: u32,
    #[serde(rename = "blockAds")]
    block_ads: bool,
    /// NOTE: the API field is `removeBase64Images` (not "removeBase64").
    #[serde(rename = "removeBase64Images")]
    remove_base64_images: bool,
    /// "basic" | "enhanced" | "auto" — see struct docs.
    proxy: String,
}

impl FirecrawlScrapeBody {
    /// The maximal body sent for every fallback scrape.
    fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            formats: vec!["markdown".to_string()],
            only_main_content: false,
            max_age: 0,
            wait_for: FIRECRAWL_WAIT_FOR_MS,
            timeout: FIRECRAWL_SCRAPE_TIMEOUT_MS,
            block_ads: true,
            remove_base64_images: true,
            proxy: "auto".to_string(),
        }
    }
}

impl FirecrawlClient {
    /// `keys` may contain empty entries (unconfigured vars); they are
    /// filtered out. Key order = rotation preference.
    pub fn new(keys: Vec<String>) -> Self {
        let keys: Vec<String> = keys.into_iter().filter(|k| !k.trim().is_empty()).collect();
        let n = keys.len();
        Self {
            http: reqwest::Client::builder()
                // Covers the 120 s Firecrawl-side timeout + margin; see
                // FIRECRAWL_CLIENT_TIMEOUT_SECS.
                .timeout(Duration::from_secs(FIRECRAWL_CLIENT_TIMEOUT_SECS))
                .build()
                .expect("reqwest client"),
            keys,
            state: std::sync::Mutex::new(FirecrawlKeyState {
                cycle: String::new(),
                active: 0,
                exhausted: vec![false; n],
            }),
        }
    }

    /// True only when at least one Firecrawl key is configured. The
    /// fallback path never fires when this is false; the search provider result
    /// is returned as-is instead.
    pub fn is_configured(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Rotation status for the metrics endpoint: (active key index when
    /// configured, per-key 402-exhausted flags). Callers derive labels
    /// (e.g. "firecrawl-1"); key VALUES never leave this client.
    pub fn key_status(&self) -> (Option<usize>, Vec<bool>) {
        if self.keys.is_empty() {
            return (None, Vec::new());
        }
        self.with_state(|s| (Some(s.active), s.exhausted.clone()))
    }

    /// Access the rotation state, resetting 402-exhausted flags when the
    /// billing cycle (YYYY-MM) changed since they were set.
    fn with_state<R>(&self, f: impl FnOnce(&mut FirecrawlKeyState) -> R) -> R {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cycle = crate::auth::utc_year_month();
        if st.cycle != cycle {
            st.cycle = cycle;
            for e in st.exhausted.iter_mut() {
                *e = false;
            }
        }
        f(&mut st)
    }

    /// Key rotation core (revised #2): run `attempt(key_index)` against
    /// keys until one succeeds or no usable key remains, so agents never
    /// stop while another key works.
    /// - 402 (credits exhausted): the key is marked exhausted for the
    ///   billing cycle and the NEXT key is tried. The SAME key is never
    ///   retried after its 402 until the cycle changes (original
    ///   "never retry a 402" guardrail, per key).
    /// - 429 (rate limited): the next key is tried immediately (separate
    ///   rate bucket). When ALL keys are rate limited, the FIRST
    ///   observed Retry-After is returned — upstream Retry-After is
    ///   always honored, never ignored.
    /// - Timeout/transport/status errors are key-independent: returned
    ///   as-is without rotating.
    async fn rotate<T, F, Fut>(&self, attempt: F) -> UpstreamOutcome<T>
    where
        F: Fn(usize) -> Fut,
        Fut: std::future::Future<Output = UpstreamOutcome<T>>,
    {
        let n = self.keys.len();
        if n == 0 {
            // Unconfigured; core never calls scrape in this state.
            return UpstreamOutcome::QuotaExhausted;
        }
        let mut first_rate_limited: Option<Option<u64>> = None;
        let mut tried = vec![false; n];
        for _ in 0..n {
            let idx = self.with_state(|s| {
                for k in 0..n {
                    let k = (s.active + k) % n;
                    if !tried[k] && !s.exhausted[k] {
                        s.active = k;
                        return Some(k);
                    }
                }
                None
            });
            let Some(idx) = idx else { break };
            tried[idx] = true;
            match attempt(idx).await {
                UpstreamOutcome::Ok(v) => return UpstreamOutcome::Ok(v),
                UpstreamOutcome::QuotaExhausted => {
                    self.with_state(|s| s.exhausted[idx] = true);
                }
                UpstreamOutcome::RateLimited { retry_after_s } => {
                    if first_rate_limited.is_none() {
                        first_rate_limited = Some(retry_after_s);
                    }
                }
                other => return other,
            }
        }
        match first_rate_limited {
            Some(retry_after_s) => UpstreamOutcome::RateLimited { retry_after_s },
            None => UpstreamOutcome::QuotaExhausted,
        }
    }

    pub async fn scrape(&self, url: &str) -> UpstreamOutcome<FirecrawlScrapeResult> {
        let out: UpstreamOutcome<FirecrawlScrapeResponse> = self
            .rotate(|idx| {
                let mut headers = reqwest::header::HeaderMap::new();
                if let Ok(v) =
                    reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.keys[idx]))
                {
                    headers.insert("authorization", v);
                }
                let body = FirecrawlScrapeBody::new(url);
                async move { send_json(&self.http, FIRECRAWL_SCRAPE_URL, headers, &body).await }
            })
            .await;
        out.map(|r| {
            let data = r.data.unwrap_or_default();
            let (title, final_url) = match data.metadata {
                Some(m) => (m.title, m.source_url),
                None => (None, None),
            };
            FirecrawlScrapeResult {
                markdown: data.markdown,
                title,
                final_url,
            }
        })
    }

    /// Map one site (Item 7): every URL Firecrawl's crawler/sitemap walk
    /// reports, with the same rotation, 402 and 429 handling as scrape.
    /// `limit` is bounded by the caller; `sitemap_only` selects the
    /// sitemap-only variant.
    pub async fn map(
        &self,
        url: &str,
        limit: u32,
        sitemap_only: bool,
    ) -> UpstreamOutcome<FirecrawlMapResult> {
        let out: UpstreamOutcome<FirecrawlMapResponse> = self
            .rotate(|idx| {
                let mut headers = reqwest::header::HeaderMap::new();
                if let Ok(v) =
                    reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.keys[idx]))
                {
                    headers.insert("authorization", v);
                }
                let body = FirecrawlMapBody {
                    url: url.to_string(),
                    limit,
                    include_subdomains: false,
                    ignore_query_parameters: true,
                    sitemap: if sitemap_only { "only" } else { "include" }.to_string(),
                    timeout: FIRECRAWL_MAP_TIMEOUT_MS,
                };
                async move { send_json(&self.http, FIRECRAWL_MAP_URL, headers, &body).await }
            })
            .await;
        out.map(|r| {
            if r.success == Some(false) {
                if let Some(err) = &r.error {
                    tracing::warn!(event = "firecrawl_map_rejected", detail = %err, "map");
                }
            }
            let mut seen = std::collections::HashSet::new();
            let links: Vec<String> = r
                .links
                .into_iter()
                .filter_map(|l| match l {
                    serde_json::Value::String(s) => Some(s),
                    serde_json::Value::Object(o) => {
                        o.get("url").and_then(|v| v.as_str()).map(str::to_string)
                    }
                    _ => None,
                })
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                .filter(|s| seen.insert(s.clone()))
                .collect();
            FirecrawlMapResult {
                hit_limit: links.len() >= limit as usize,
                links,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// The maximal scrape body must serialize with the exact Firecrawl v2
    /// field names, markdown-only formats, maximal Free-tier values, and
    /// NO `actions` key (read-only scraping guardrail).
    #[test]
    fn firecrawl_scrape_body_is_maximal_and_read_only() {
        let json = serde_json::to_value(FirecrawlScrapeBody::new("https://example.com/a"))
            .expect("serialize scrape body");
        let obj = json.as_object().expect("body is a JSON object");

        // Exact field set — nothing extra (no actions, no steers, nothing).
        let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "blockAds",
                "formats",
                "maxAge",
                "onlyMainContent",
                "proxy",
                "removeBase64Images",
                "timeout",
                "url",
                "waitFor",
            ]
        );

        // Markdown ONLY — the gateway's format guardrail.
        assert_eq!(json["formats"], serde_json::json!(["markdown"]));
        // Full page (not main-content-only), fresh fetch, no cache reads.
        assert_eq!(json["url"], serde_json::json!("https://example.com/a"));
        assert_eq!(json["onlyMainContent"], serde_json::json!(false));
        assert_eq!(json["maxAge"], serde_json::json!(0));
        // Slow/JS-heavy pages: extra post-load wait + long Firecrawl-side
        // timeout (API bounds: waitFor <= 60000, timeout <= 300000).
        assert_eq!(json["waitFor"], serde_json::json!(FIRECRAWL_WAIT_FOR_MS));
        assert_eq!(
            json["timeout"],
            serde_json::json!(FIRECRAWL_SCRAPE_TIMEOUT_MS)
        );
        assert!(json["waitFor"].as_u64().unwrap() <= 60_000);
        assert!(json["timeout"].as_u64().unwrap() <= 300_000);
        assert!(json["timeout"].as_u64().unwrap() >= 1_000);
        // Noise/size reduction.
        assert_eq!(json["blockAds"], serde_json::json!(true));
        assert_eq!(json["removeBase64Images"], serde_json::json!(true));
        // Proxy: documented as no-credit-surcharge ("auto" retries with
        // enhanced proxies on anti-bot sites, regular cost either way).
        assert_eq!(json["proxy"], serde_json::json!("auto"));
    }

    /// QA for revised #2 (rotation): key 1 returns 402 — the gateway
    /// must switch to key 2 and the caller sees SUCCESS, no error.
    #[tokio::test]
    async fn rotation_switches_key_on_402_without_error() {
        let c = FirecrawlClient::new(vec!["k-one".into(), "k-two".into()]);
        assert!(c.is_configured());
        let calls: Arc<std::sync::Mutex<Vec<usize>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let out: UpstreamOutcome<u32> = c
            .rotate(|idx| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(idx);
                    if idx == 0 {
                        UpstreamOutcome::QuotaExhausted
                    } else {
                        UpstreamOutcome::Ok(7)
                    }
                }
            })
            .await;
        assert!(matches!(out, UpstreamOutcome::Ok(7)));
        assert_eq!(*calls.lock().unwrap(), vec![0, 1]);
        // Key 1 is now marked exhausted for the cycle; the next call goes
        // straight to key 2, and key 1 is never retried after its 402.
        let out2: UpstreamOutcome<u32> = c
            .rotate(|idx| async move { UpstreamOutcome::Ok(idx as u32) })
            .await;
        assert!(matches!(out2, UpstreamOutcome::Ok(1)));
        let (active, exhausted) = c.key_status();
        assert_eq!(active, Some(1));
        assert_eq!(exhausted, vec![true, false]);
    }

    /// All keys 402 -> QuotaExhausted (every key marked, agent told the
    /// quota is gone — nothing is hammered afterwards).
    #[tokio::test]
    async fn rotation_all_keys_402_reports_quota_exhausted() {
        let c = FirecrawlClient::new(vec!["k-one".into(), "k-two".into()]);
        let out: UpstreamOutcome<u32> = c
            .rotate(|_idx| async move { UpstreamOutcome::QuotaExhausted })
            .await;
        assert!(matches!(out, UpstreamOutcome::QuotaExhausted));
        assert_eq!(c.key_status().1, vec![true, true]);
    }

    #[test]
    fn non_loopback_http_disables_keyed_provider_transport() {
        let insecure = SearchProviderClient::new(
            "http://provider.example".to_string(),
            String::new(),
            "secret".to_string(),
        );
        assert!(!insecure.has_key());
        let loopback = SearchProviderClient::new(
            "http://127.0.0.1:8080".to_string(),
            String::new(),
            "secret".to_string(),
        );
        assert!(loopback.has_key());
        let tls = SearchProviderClient::new(
            "https://provider.example".to_string(),
            String::new(),
            "secret".to_string(),
        );
        assert!(tls.has_key());
        let ipv6_loopback = SearchProviderClient::new(
            "http://[::1]:8080".to_string(),
            String::new(),
            "secret".to_string(),
        );
        assert!(ipv6_loopback.has_key());
    }

    /// 429 rotates to the next key; when ALL keys are rate limited the
    /// FIRST observed Retry-After is returned (never ignored).
    #[tokio::test]
    async fn rotation_respects_retry_after_when_all_keys_rate_limited() {
        let c = FirecrawlClient::new(vec!["k-one".into(), "k-two".into()]);
        // Key 1 rate limited, key 2 fine -> success via key 2.
        let out: UpstreamOutcome<u32> = c
            .rotate(|idx| async move {
                if idx == 0 {
                    UpstreamOutcome::RateLimited {
                        retry_after_s: Some(30),
                    }
                } else {
                    UpstreamOutcome::Ok(1)
                }
            })
            .await;
        assert!(matches!(out, UpstreamOutcome::Ok(1)));

        // Fresh client: both keys rate limited -> RateLimited with the
        // first Retry-After (30), honoring upstream.
        let c2 = FirecrawlClient::new(vec!["k-one".into(), "k-two".into()]);
        let out2: UpstreamOutcome<u32> = c2
            .rotate(|idx| async move {
                UpstreamOutcome::RateLimited {
                    retry_after_s: Some(if idx == 0 { 30 } else { 90 }),
                }
            })
            .await;
        assert!(matches!(
            out2,
            UpstreamOutcome::RateLimited {
                retry_after_s: Some(30)
            }
        ));
    }

    /// Key-independent failures (transport/timeout/status) do NOT rotate:
    /// the error is surfaced immediately, no key is burned.
    #[tokio::test]
    async fn rotation_does_not_rotate_on_transport_errors() {
        let c = FirecrawlClient::new(vec!["k-one".into(), "k-two".into()]);
        let calls: Arc<std::sync::Mutex<Vec<usize>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let out: UpstreamOutcome<u32> = c
            .rotate(|idx| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(idx);
                    UpstreamOutcome::Transport("boom".into())
                }
            })
            .await;
        assert!(matches!(out, UpstreamOutcome::Transport(_)));
        assert_eq!(*calls.lock().unwrap(), vec![0]);
    }

    /// No keys configured -> unconfigured (fallback never fires), and an
    /// (unreachable-in-core) rotate reports QuotaExhausted, not a hang.
    #[tokio::test]
    async fn rotation_with_no_keys_is_unconfigured() {
        let c = FirecrawlClient::new(vec![String::new(), "  ".into()]);
        assert!(!c.is_configured());
        assert_eq!(c.key_status(), (None, Vec::new()));
        let out: UpstreamOutcome<u32> =
            c.rotate(|_idx| async move { UpstreamOutcome::Ok(1) }).await;
        assert!(matches!(out, UpstreamOutcome::QuotaExhausted));
    }

    /// The local client timeout must cover the Firecrawl-side timeout
    /// plus margin, so the gateway never times out first.
    #[test]
    fn firecrawl_client_timeout_covers_scrape_timeout() {
        let scrape_secs = FIRECRAWL_SCRAPE_TIMEOUT_MS as u64 / 1_000;
        assert!(FIRECRAWL_CLIENT_TIMEOUT_SECS > scrape_secs);
        assert!(FIRECRAWL_CLIENT_TIMEOUT_SECS - scrape_secs >= 25);
    }

    #[test]
    fn monitor_result_accepts_null_timestamp_and_keeps_id() {
        let wire: MonitorResultList = serde_json::from_str(
            r#"{"data":[{"id":"res_null","url":"https://x.example","matched_at":null},{"id":"res_time","url":"https://y.example","matched_at":"2026-12-04T01:00:00Z"}],"has_more":false}"#,
        )
        .unwrap();
        assert_eq!(wire.data[0].id, "res_null");
        assert!(wire.data[0].matched_at.is_none());
        assert_eq!(
            wire.data[1].matched_at.as_deref(),
            Some("2026-12-04T01:00:00Z")
        );
    }

    fn search_client(keys: Vec<&str>) -> SearchProviderClient {
        SearchProviderClient::new_with_keys(
            "https://provider.example".to_string(),
            String::new(),
            keys.into_iter().map(str::to_string).collect(),
        )
    }

    /// Primary key 402 -> fallback key succeeds; the exhausted primary
    /// is skipped during its cooldown (next call starts at fallback),
    /// then probed again once the cooldown has passed (top-up recovery).
    #[tokio::test]
    async fn search_rotation_switches_key_on_402() {
        let c = search_client(vec!["k-primary", "k-fallback"]);
        assert_eq!(c.key_count(), 2);
        let calls: Arc<std::sync::Mutex<Vec<usize>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let out: UpstreamOutcome<u32> = c
            .rotate_keyed(|idx| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(idx);
                    if idx == 0 {
                        UpstreamOutcome::QuotaExhausted
                    } else {
                        UpstreamOutcome::Ok(7)
                    }
                }
            })
            .await;
        assert!(matches!(out, UpstreamOutcome::Ok(7)));
        assert_eq!(*calls.lock().unwrap(), vec![0, 1]);
        let out2: UpstreamOutcome<u32> = c
            .rotate_keyed(|idx| async move { UpstreamOutcome::Ok(idx as u32) })
            .await;
        assert!(matches!(out2, UpstreamOutcome::Ok(1)));
        // Cooldown expired: the primary is probed again. (Active is the
        // fallback, so force selection back to the primary first.)
        c.with_key_state(|st| {
            st.active = 0;
            st.exhausted_until[0] = Some(std::time::Instant::now() - Duration::from_secs(1));
        });
        let out3: UpstreamOutcome<u32> = c
            .rotate_keyed(|idx| async move { UpstreamOutcome::Ok(idx as u32) })
            .await;
        assert!(matches!(out3, UpstreamOutcome::Ok(0)));
    }

    /// All keys 402 -> QuotaExhausted; all 429 -> first Retry-After.
    #[tokio::test]
    async fn search_rotation_all_keys_quota_or_rate_limited() {
        let c = search_client(vec!["k-primary", "k-fallback"]);
        let out: UpstreamOutcome<u32> = c
            .rotate_keyed(|_idx| async move { UpstreamOutcome::QuotaExhausted })
            .await;
        assert!(matches!(out, UpstreamOutcome::QuotaExhausted));

        let c2 = search_client(vec!["k-primary", "k-fallback"]);
        let out2: UpstreamOutcome<u32> = c2
            .rotate_keyed(|idx| async move {
                UpstreamOutcome::RateLimited {
                    retry_after_s: Some(if idx == 0 { 30 } else { 90 }),
                }
            })
            .await;
        assert!(matches!(
            out2,
            UpstreamOutcome::RateLimited {
                retry_after_s: Some(30)
            }
        ));

        // 429 on primary, success on fallback.
        let c3 = search_client(vec!["k-primary", "k-fallback"]);
        let out3: UpstreamOutcome<u32> = c3
            .rotate_keyed(|idx| async move {
                if idx == 0 {
                    UpstreamOutcome::RateLimited {
                        retry_after_s: Some(30),
                    }
                } else {
                    UpstreamOutcome::Ok(1)
                }
            })
            .await;
        assert!(matches!(out3, UpstreamOutcome::Ok(1)));
    }

    /// Key-independent failures do not rotate; empty/duplicate keys are
    /// dropped; monitor rotation skips a 402 key the same way.
    #[tokio::test]
    async fn search_rotation_no_rotate_on_transport_and_monitor_402() {
        let c = search_client(vec!["k-primary", "", "k-primary", "k-fallback"]);
        assert_eq!(c.key_count(), 2);
        let calls: Arc<std::sync::Mutex<Vec<usize>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let out: UpstreamOutcome<u32> = c
            .rotate_keyed(|idx| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(idx);
                    UpstreamOutcome::Transport("boom".into())
                }
            })
            .await;
        assert!(matches!(out, UpstreamOutcome::Transport(_)));
        assert_eq!(*calls.lock().unwrap(), vec![0]);

        let m = search_client(vec!["k-primary", "k-fallback"]);
        let out: MonitorCall<u32> = m
            .rotate_monitor(|idx| async move {
                if idx == 0 {
                    MonitorCall::Rejected {
                        status: 402,
                        code: "provider_quota".to_string(),
                        message: "credits exhausted".to_string(),
                    }
                } else {
                    MonitorCall::Ok(3)
                }
            })
            .await;
        assert!(matches!(out, MonitorCall::Ok(3)));

        // 404 under one organization tries the next key (the monitor
        // may live under that key's organization).
        let m2 = search_client(vec!["k-primary", "k-fallback"]);
        let out: MonitorCall<u32> = m2
            .rotate_monitor(|idx| async move {
                if idx == 0 {
                    MonitorCall::Rejected {
                        status: 404,
                        code: "not_found".to_string(),
                        message: "monitor not found".to_string(),
                    }
                } else {
                    MonitorCall::Ok(4)
                }
            })
            .await;
        assert!(matches!(out, MonitorCall::Ok(4)));

        // All keys exhausted: the next call still reports quota, not
        // "no key configured".
        let m3 = search_client(vec!["k-primary", "k-fallback"]);
        let quota = |_idx| async move {
            MonitorCall::Rejected {
                status: 402,
                code: "provider_quota".to_string(),
                message: "credits exhausted".to_string(),
            }
        };
        let out: MonitorCall<u32> = m3.rotate_monitor(quota).await;
        assert!(matches!(out, MonitorCall::Rejected { status: 402, .. }));
        let out: MonitorCall<u32> = m3.rotate_monitor(quota).await;
        assert!(matches!(out, MonitorCall::Rejected { status: 402, .. }));

        let empty = search_client(vec!["", "  "]);
        assert!(!empty.has_key());
        let out: UpstreamOutcome<u32> = empty
            .rotate_keyed(|_idx| async move { UpstreamOutcome::Ok(1) })
            .await;
        assert!(matches!(out, UpstreamOutcome::QuotaExhausted));
    }

    #[test]
    fn provider_error_preserves_string_error_message() {
        let (_code, message) =
            provider_error_of(r#"{"error":"interval must be at least 10 minutes"}"#);
        assert_eq!(message, "interval must be at least 10 minutes");
    }
}
