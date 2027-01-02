//! Transport-agnostic core: search and fetch orchestration.
//!
//! NO HTTP types here (upstream API clients are fine; they are not the
//! front-end transport). This module must stay usable behind any
//! front-end: the axum HTTP layer in main.rs (v1, public endpoint) or a
//! future MCP server front-end (tools: search, fetch, scrape) or a Hub
//! webhook front-end (v2).
//!
//! Flows:
//!   search: validate -> search provider global cap -> public search ->
//!          on 429/error, retry once with the keyed endpoint (if a key
//!          is configured) -> map results.
//!   fetch:  validate URL -> SQLite cache (24h TTL) -> SSRF check ->
//!          search provider global cap -> public fetch -> keyed retry
//!          on 429/error -> Firecrawl ONLY if the search provider content is
//!          inadequate (empty, or under 200 chars after trim, or error)
//!          AND Firecrawl is configured AND the fallback allowlist
//!          passes (credit usage is recorded in SQLite — accounting
//!          only, never a block; revised #2). Firecrawl keys ROTATE on
//!          402/429 so agents never stop while a key remains.
//!          When Firecrawl is unconfigured, the search provider result is
//!          returned as-is (never an error just because Firecrawl is
//!          unconfigured).

use crate::auth::{utc_year_month, SearchEndpoint, UpstreamLimits};
use crate::metrics::{Metrics, ROUTE_FETCH, ROUTE_SEARCH};
use crate::singleflight::Singleflight;
use crate::store::{Store, CACHE_TTL_SECS};
use crate::upstream::{
    DirectFetchClient, FirecrawlClient, ProviderFetchOptions, ProviderSearchBody,
    SearchProviderClient, UpstreamOutcome, MAX_FETCH_CHARS, MAX_MARKDOWN_CHARS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Search provider content below this many chars (after trim) is "inadequate"
/// and triggers the Firecrawl fallback decision.
const MIN_ADEQUATE_CHARS: usize = 200;

// ---------------------------------------------------------------------------
// Request / result types (plain serde; no HTTP types)
// ---------------------------------------------------------------------------

/// Provider search limit: default and hard cap.
pub const SEARCH_MAX_LIMIT: u32 = 50;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SearchRequest {
    /// Required, non-empty.
    pub query: String,
    /// Default 10, max 50 (the provider's own range).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Optional domain or domain+path (e.g. "arxiv.org/list/cs.AI").
    #[serde(default)]
    pub site: Option<String>,
    /// Optional YYYY-MM-DD or ISO 8601 datetime.
    #[serde(default)]
    pub published_after: Option<String>,
    /// Optional YYYY-MM-DD or ISO 8601 datetime.
    #[serde(default)]
    pub published_before: Option<String>,
    /// Optional YYYY-MM-DD or ISO 8601 datetime; filters on when the
    /// provider acquired its copy (wire field `acquired_after`).
    #[serde(default)]
    pub indexed_after: Option<String>,
    /// Optional YYYY-MM-DD or ISO 8601 datetime (`acquired_before`).
    #[serde(default)]
    pub indexed_before: Option<String>,
    /// Optional list of domains to drop from the results.
    #[serde(default)]
    pub exclude_domains: Option<Vec<String>>,
    /// Optional provider retrieval mode (e.g. "fast").
    #[serde(default)]
    pub mode: Option<String>,
    /// Optional snippet length in characters (provider range 1..=10,000).
    #[serde(default)]
    pub snippet_max_length: Option<u32>,
    /// Result ordering: "relevance" (provider order, default) or
    /// "freshness" (newest published_at first, undated results last).
    #[serde(default)]
    pub sort: Option<String>,
    /// Zero-based result offset. The provider exposes one ranked window of
    /// at most 50 results, so offset is capped at that boundary.
    #[serde(default)]
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResult {
    pub url: String,
    pub title: String,
    pub snippet: String,
    /// Always serialized (null when the provider does not know the
    /// publication time) so callers can check freshness without opening
    /// the page or guessing whether the field exists.
    pub published_at: Option<String>,
    /// When the provider's copy was acquired — the honest age of a
    /// snippet, and what `indexed_after` / `indexed_before` filter on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquired_at: Option<String>,
    /// Light evidence row saved for this result (url + title + snippet +
    /// published_at); absent when it could not be saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchOutcome {
    pub provider: String,
    pub results: Vec<SearchResult>,
    /// Result offset applied to this response.
    pub offset: u64,
    /// Result window requested for this response.
    pub limit: u32,
    /// Offset for the next result page when another result is known to be
    /// inside the provider's 50-result window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FetchRequest {
    /// Required, absolute http/https URL.
    pub url: String,
    /// Optional freshness bound in seconds: a cached entry is served only
    /// if it is younger than this. 0 = live fetch (skip the cache).
    /// Absent (default) = serve anything within the 24h TTL. Values above
    /// 86400 are rejected (the cache never holds anything older anyway).
    #[serde(default)]
    pub max_age_s: Option<u64>,
    /// Most links to return per page (1..=1000). Absent = 10 (the
    /// provider charges nothing for them). 0 = no links. Ignored when
    /// `raw` is true because a raw response is not rewritten as markdown.
    #[serde(default)]
    pub links: Option<u32>,
    /// Return the target response body without markdown extraction,
    /// markdown fences, or HTML wrapping, together with its status and
    /// response headers. Raw fetches use a direct credentialess GET and
    /// are never served from the markdown cache.
    #[serde(default)]
    pub raw: bool,
    /// Zero-based character offset into the fetched content. Combined
    /// with `max_chars` this pages beyond the default 50,000-character
    /// capture. The full window (offset + max_chars) is capped at 500,000.
    #[serde(default)]
    pub offset: u64,
    /// Characters to return in this response. Absent = 50,000; maximum
    /// is bounded by the 500,000-character total capture window.
    #[serde(default)]
    pub max_chars: Option<u32>,
}

/// One page in a batch fetch: either the page or the per-URL failure.
#[derive(Debug, Clone, Serialize)]
pub struct BatchFetchItem {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<FetchOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<BatchFetchError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchFetchError {
    pub code: String,
    pub message: String,
}

/// Batch fetch request: up to 10 URLs on the public endpoint, 20 with a
/// provider key. One bad URL never fails the batch.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BatchFetchRequest {
    pub urls: Vec<String>,
    #[serde(default)]
    pub max_age_s: Option<u64>,
    #[serde(default)]
    pub links: Option<u32>,
    /// Shared zero-based character offset for every URL in the batch.
    #[serde(default)]
    pub offset: u64,
    /// Shared character window for every URL in the batch.
    #[serde(default)]
    pub max_chars: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchFetchOutcome {
    pub provider: String,
    pub results: Vec<BatchFetchItem>,
}

/// Mixed batch request accepted by POST /v1/research/batch. `items` is
/// the expressive form; `urls` and `queries` are convenience shorthand.
/// At most 20 total operations per call.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BatchRequest {
    #[serde(default)]
    pub items: Option<Vec<BatchItemRequest>>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    #[serde(default)]
    pub queries: Option<Vec<String>>,
    /// Shared fetch defaults for URL shorthand and for items that do not
    /// override them.
    #[serde(default)]
    pub max_age_s: Option<u64>,
    #[serde(default)]
    pub links: Option<u32>,
    #[serde(default)]
    pub raw: bool,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub max_chars: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BatchItemRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    // Search options (used only for query items).
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub published_after: Option<String>,
    #[serde(default)]
    pub published_before: Option<String>,
    #[serde(default)]
    pub indexed_after: Option<String>,
    #[serde(default)]
    pub indexed_before: Option<String>,
    #[serde(default)]
    pub exclude_domains: Option<Vec<String>>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub snippet_max_length: Option<u32>,
    #[serde(default)]
    pub sort: Option<String>,
    // Fetch options (used only for URL items).
    #[serde(default)]
    pub max_age_s: Option<u64>,
    #[serde(default)]
    pub links: Option<u32>,
    #[serde(default)]
    pub raw: Option<bool>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub max_chars: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchItemOutcome {
    pub index: usize,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<SearchOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<FetchOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<BatchFetchError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchOutcome {
    pub results: Vec<BatchItemOutcome>,
}

pub(crate) const FETCH_TRUNCATED_HINT: &str = "Content truncated: continue with offset=next_offset (see Link header rel=next), or call research_extract with profile=summary for key facts.";

fn truncation_hint(truncated: Option<bool>) -> Option<String> {
    (truncated == Some(true)).then(|| FETCH_TRUNCATED_HINT.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchOutcome {
    pub provider: String,
    pub url: String,
    /// Final URL after redirects, when the upstream reported one
    /// (provenance, P0 #2 (b)).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub markdown: String,
    /// Whether the markdown was cut at the capture cap. None = UNKNOWN:
    /// a legacy capture stored before the flag existed, not verified
    /// until a forced (max_age_s=0) fetch — never claimed "false" (P1
    /// cache fetched_at fix).
    pub truncated: Option<bool>,
    pub cached: bool,
    /// The page's own links (nav, references, citations) as the provider
    /// reported them. Also stored on the evidence row.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<FetchLink>,
    /// Page length as the provider measured it before `max_chars`; equal
    /// to `markdown` length when nothing was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_chars: Option<u64>,
    /// Publication date the provider knew about, when it knew one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    /// Target HTTP status for `raw: true` direct fetches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Target response headers for `raw: true` direct fetches. Header
    /// names are lowercase and values are kept as separate strings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, Vec<String>>>,
    /// Untouched target body for `raw: true` direct fetches. When this
    /// is present the legacy `markdown` field is omitted from the JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Character offset applied to the returned content.
    pub offset: u64,
    /// Character window requested for the returned content.
    pub max_chars: u32,
    /// Convenience offset for the next page when `truncated` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    /// Actionable continuation hint when `truncated` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// The evidence row this fetch saved (or the existing row the
    /// content deduplicated to) in the CALLER's workspace — so every
    /// fetch result is immediately citable. None only when no evidence
    /// could be saved (e.g. empty markdown).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    /// When the content was ACTUALLY pulled from upstream. On a cache
    /// hit this is the ORIGINAL fetch time of the cached entry — a hit
    /// never advances it (P1 cache fetched_at fix).
    pub fetched_at: i64,
    /// When this response was served — "now" on every response,
    /// including cache hits. Moves independently of fetched_at.
    pub served_at: i64,
}

impl FetchOutcome {
    /// Text used for evidence storage: the untouched body on raw fetches,
    /// extracted markdown otherwise.
    fn evidence_text(&self) -> &str {
        self.body.as_deref().unwrap_or(&self.markdown)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchLink {
    pub url: String,
    pub text: String,
}

// ---------------------------------------------------------------------------
// Errors (transport-agnostic; mapped to HTTP by the front-end)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum CoreError {
    /// 400 bad_input.
    BadInput(String),
    /// 404 not_found.
    NotFound(String),
    /// 409 conflict (e.g. the monitor cap is reached).
    Conflict(String),
    /// 429 rate_limited.
    RateLimited {
        message: String,
        retry_after_s: Option<u64>,
    },
    /// 504 upstream_timeout / 502 upstream_error.
    Upstream {
        timeout: bool,
        message: String,
        retry_after_s: Option<u64>,
    },
}

impl CoreError {
    pub fn upstream(message: impl Into<String>) -> Self {
        CoreError::Upstream {
            timeout: false,
            message: message.into(),
            retry_after_s: None,
        }
    }
    pub fn timeout(message: impl Into<String>) -> Self {
        CoreError::Upstream {
            timeout: true,
            message: message.into(),
            retry_after_s: None,
        }
    }
    pub fn rate_limited(message: impl Into<String>, retry_after_s: Option<u64>) -> Self {
        CoreError::RateLimited {
            message: message.into(),
            retry_after_s,
        }
    }
}

/// Map an upstream failure to a CoreError (502/504, or 429 for rate
/// limits that have no fallback left).
fn upstream_error(outcome_retry: Option<u64>, timeout: bool, message: String) -> CoreError {
    if timeout {
        CoreError::Upstream {
            timeout: true,
            message,
            retry_after_s: outcome_retry,
        }
    } else {
        CoreError::Upstream {
            timeout: false,
            message,
            retry_after_s: outcome_retry,
        }
    }
}

// ---------------------------------------------------------------------------
// Dependencies passed explicitly to every core call
// ---------------------------------------------------------------------------

/// Coalesced-fetch handle type shared via AppState.
pub type FetchFlight = Singleflight<Result<FetchOutcome, CoreError>>;

pub struct Deps<'a> {
    pub search: &'a SearchProviderClient,
    pub firecrawl: &'a FirecrawlClient,
    pub direct: &'a DirectFetchClient,
    pub store: &'a Store,
    pub limits: &'a UpstreamLimits,
    /// In-memory metrics (cache hit/miss, providers, fallback reasons,
    /// upstream 429/402). Best-effort; never fails a request.
    pub metrics: &'a Metrics,
    /// Coalesces identical concurrent fetches (singleflight): one
    /// upstream fetch per URL at a time, result shared.
    pub singleflight: &'a FetchFlight,
    /// Authenticated agent name — used for Firecrawl credit reservations.
    /// Only the NAME travels here; never a key.
    pub agent: &'a str,
    /// Whether caller-supplied fetch targets must pass the public-address
    /// guard before they are handed to an upstream crawler.
    pub enforce_public_targets: bool,
}

/// Count upstream 429/402 in the metrics; other outcomes are ignored.
fn record_upstream_failure<T>(metrics: &Metrics, route: &str, outcome: &UpstreamOutcome<T>) {
    match outcome {
        UpstreamOutcome::RateLimited { .. } => metrics.record_upstream_429(route),
        UpstreamOutcome::QuotaExhausted => metrics.record_upstream_402(route),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn valid_date_ymd(y: i64, m: i64, d: i64) -> bool {
    if !(1900..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    d <= max_d
}

/// YYYY-MM-DD or ISO 8601 datetime (a valid date prefix, optionally
/// followed by T...). Anything else -> false.
fn valid_published_after(s: &str) -> bool {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 10
        || !bytes[..4].iter().all(|b| b.is_ascii_digit())
        || bytes[4] != b'-'
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
        || bytes[7] != b'-'
        || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let y: i64 = s[0..4].parse().unwrap_or(0);
    let m: i64 = s[5..7].parse().unwrap_or(0);
    let d: i64 = s[8..10].parse().unwrap_or(0);
    if !valid_date_ymd(y, m, d) {
        return false;
    }
    // Bare date is fine; otherwise require an ISO 8601 separator 'T'
    // (optionally lowercase 't') before a well-formed time part, so
    // "2025-01-01Tgarbage" is rejected instead of passed through.
    if bytes.len() == 10 {
        return true;
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return false;
    }
    valid_time_part(&s[11..])
}

/// `HH:MM[:SS[.fff]]`, optionally followed by `Z`, `+HH:MM`, `+HHMM`,
/// `-HH:MM` or `-HHMM`. Seconds may be 60 (leap second).
fn valid_time_part(t: &str) -> bool {
    let (core, offset) = match t.rfind(['Z', 'z', '+', '-']) {
        Some(i) if i > 0 => (&t[..i], Some(&t[i..])),
        // An offset with no time in front of it ("T-05:00").
        Some(_) => return false,
        None => (t, None),
    };
    if let Some(off) = offset {
        if !off.eq_ignore_ascii_case("Z") && !valid_offset(off) {
            return false;
        }
    }
    let parts: Vec<&str> = core.split(':').collect();
    match parts.as_slice() {
        [hh, mm] => two_digits_under(hh, 24) && two_digits_under(mm, 60),
        [hh, mm, ss] => {
            two_digits_under(hh, 24)
                && two_digits_under(mm, 60)
                && match ss.split_once('.') {
                    Some((secs, frac)) => {
                        two_digits_under(secs, 61)
                            && !frac.is_empty()
                            && frac.len() <= 9
                            && frac.bytes().all(|b| b.is_ascii_digit())
                    }
                    None => two_digits_under(ss, 61),
                }
        }
        _ => false,
    }
}

/// `+HH:MM`, `+HHMM`, `-HH:MM` or `-HHMM`.
fn valid_offset(off: &str) -> bool {
    let rest = match off.as_bytes().first() {
        Some(b'+') | Some(b'-') => &off[1..],
        _ => return false,
    };
    match rest.split_once(':') {
        Some((hh, mm)) => two_digits_under(hh, 24) && two_digits_under(mm, 60),
        None if rest.len() == 4 => {
            two_digits_under(&rest[..2], 24) && two_digits_under(&rest[2..], 60)
        }
        None => false,
    }
}

fn two_digits_under(s: &str, max_exclusive: u32) -> bool {
    s.len() == 2
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u32>().map(|v| v < max_exclusive).unwrap_or(false)
}

/// A "bare domain": non-empty, no scheme, path, port, userinfo, or spaces.
fn valid_site(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && !s.contains("://")
        && !s.contains('/')
        && !s.contains(':')
        && !s.contains('@')
        && !s.contains(char::is_whitespace)
}

/// A domain, optionally followed by a path ("arxiv.org/list/cs.AI"): the
/// provider accepts both and path-scoped site filters are the difference
/// between "somewhere on the site" and "in this section".
fn valid_site_or_path(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty()
        || s.contains("://")
        || s.contains('?')
        || s.contains('#')
        || s.contains(char::is_whitespace)
    {
        return false;
    }
    let (host, path) = match s.split_once('/') {
        Some((host, path)) => (host, Some(path)),
        None => (s, None),
    };
    // '@' only means userinfo inside the host part; a path such as
    // medium.com/@alice is a legitimate site filter.
    if host.is_empty() || host.contains(':') || host.contains('@') {
        return false;
    }
    path.map(|p| !p.contains("//")).unwrap_or(true)
}

/// True when a result URL belongs to a `site` filter. Host matching is
/// exact-or-subdomain; when the filter carries a path, the result path
/// must match that path exactly or descend from it. This local enforcement
/// is deliberate: even if an upstream treats `site` as host-only, the
/// gateway contract keeps the path significant.
fn result_matches_site(raw_url: &str, site: &str) -> bool {
    let Some(parsed) = parse_http_url(raw_url) else {
        return false;
    };
    let site = site.trim().trim_end_matches('/');
    let (site_host, site_path) = match site.split_once('/') {
        Some((host, path)) => (host, format!("/{}", path.trim_start_matches('/'))),
        None => (site, String::new()),
    };
    let site_host = site_host
        .to_ascii_lowercase()
        .strip_prefix("www.")
        .map(str::to_string)
        .unwrap_or_else(|| site_host.to_ascii_lowercase());
    let host = parsed
        .host
        .to_ascii_lowercase()
        .strip_prefix("www.")
        .map(str::to_string)
        .unwrap_or_else(|| parsed.host.to_ascii_lowercase());
    if host != site_host && !host.ends_with(&format!(".{}", site_host)) {
        return false;
    }
    if site_path.is_empty() || site_path == "/" {
        return true;
    }
    let path = parsed
        .path
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .to_string();
    path == site_path
        || (path.starts_with(&site_path)
            && (site_path.ends_with('/') || path.as_bytes().get(site_path.len()) == Some(&b'/')))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_prime = if month > 2 { month - 3 } else { month + 9 } as i64;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_fixed_u32(input: &str) -> Option<u32> {
    if input.is_empty() || !input.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    input.parse().ok()
}

/// Parse the provider's ISO-like publication timestamps well enough for
/// chronological ordering. Date-only values are midnight UTC; a missing
/// time-zone is treated as UTC. Malformed values return None and sort as
/// undated rather than masquerading as a timestamp.
fn published_unix_seconds(value: &str) -> Option<i64> {
    let value = value.trim();
    if value.len() < 10 {
        return None;
    }
    let year: i64 = value.get(0..4)?.parse().ok()?;
    if value.as_bytes().get(4) != Some(&b'-') || value.as_bytes().get(7) != Some(&b'-') {
        return None;
    }
    let month = parse_fixed_u32(value.get(5..7)?)?;
    let day = parse_fixed_u32(value.get(8..10)?)?;
    if !valid_date_ymd(year, month as i64, day as i64) {
        return None;
    }
    let mut hour = 0i64;
    let mut minute = 0i64;
    let mut second = 0i64;
    let mut offset_seconds = 0i64;
    if value.len() > 10 {
        if !matches!(
            value.as_bytes().get(10),
            Some(b'T') | Some(b't') | Some(b' ')
        ) {
            return None;
        }
        let time = value.get(11..)?;
        let zone_start = time
            .char_indices()
            .skip(1)
            .find(|(_, ch)| matches!(ch, 'Z' | 'z' | '+' | '-'))
            .map(|(idx, _)| idx)
            .unwrap_or(time.len());
        let (clock, zone) = time.split_at(zone_start);
        let parts: Vec<&str> = clock.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return None;
        }
        hour = i64::from(parse_fixed_u32(parts[0])?);
        minute = i64::from(parse_fixed_u32(parts[1])?);
        if parts.len() == 3 {
            let secs = parts[2].split_once('.').map(|(whole, frac)| {
                if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                    None
                } else {
                    parse_fixed_u32(whole)
                }
            });
            second = i64::from(match secs {
                Some(v) => v?,
                None => parse_fixed_u32(parts[2])?,
            });
        }
        if hour >= 24 || minute >= 60 || second >= 61 {
            return None;
        }
        if !zone.is_empty() {
            if zone.eq_ignore_ascii_case("z") {
                offset_seconds = 0;
            } else {
                let sign = if zone.starts_with('-') { -1 } else { 1 };
                let digits = &zone[1..];
                let (zh, zm) = if let Some((h, m)) = digits.split_once(':') {
                    (parse_fixed_u32(h)?, parse_fixed_u32(m)?)
                } else if digits.len() == 4 {
                    (
                        parse_fixed_u32(digits.get(..2)?)?,
                        parse_fixed_u32(digits.get(2..)?)?,
                    )
                } else {
                    return None;
                };
                if zh >= 24 || zm >= 60 {
                    return None;
                }
                offset_seconds = sign * (i64::from(zh) * 3600 + i64::from(zm) * 60);
            }
        }
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds)
}

/// Newest-first ordering for freshness searches. Undated or malformed
/// values sort last while preserving their relative provider order through
/// Rust's stable sort.
fn sort_results_by_freshness(results: &mut [SearchResult]) {
    results.sort_by(|a, b| {
        let a_ts = a.published_at.as_deref().and_then(published_unix_seconds);
        let b_ts = b.published_at.as_deref().and_then(published_unix_seconds);
        b_ts.cmp(&a_ts)
    });
}

// ---------------------------------------------------------------------------
// URL / SSRF helpers
// ---------------------------------------------------------------------------

pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Path (starts with '/'); used for the .pdf fallback check.
    pub path: String,
    /// Full URL string used for caching and upstream calls.
    pub url: String,
}

pub(crate) fn parse_http_url(raw: &str) -> Option<ParsedUrl> {
    // Minimal absolute-URL parser: scheme://host[:port]/path...
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        // A query or fragment with no path is still the site root; keeping
        // "example.com?x=1" as the host would make the DNS lookup fail.
        Some(i) => (&rest[..i], "/".to_string()),
        None => (rest, "/".to_string()),
    };
    // Strip userinfo if present (host is what matters for SSRF).
    let hostport = authority.rsplit('@').next()?;
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse::<u16>().ok()?)
        }
        _ => (
            hostport.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some(ParsedUrl {
        scheme,
        host,
        port,
        path,
        url: raw.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Canonical URL key + link shaping (search dedupe and fetch links)
// ---------------------------------------------------------------------------

/// Query parameters dropped from canonical URL keys (key names compared
/// case-insensitively). `utm_*` is dropped by prefix as well. Kept in one
/// place so the list is easy to tune.
pub(crate) const URL_TRACKING_PARAMS: &[&str] = &[
    "gclid", "fbclid", "msclkid", "dclid", "ref", "ref_src", "mc_cid", "mc_eid", "_hsenc", "_hsmi",
    "igshid",
];

pub(crate) const FETCH_LINK_ASSET_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif", ".woff", ".woff2",
    ".css", ".js",
];

pub(crate) const FETCH_LINK_BADGE_HOSTS: &[&str] = &[
    "img.shields.io",
    "shields.io",
    "badgen.net",
    "badge.fury.io",
    "camo.githubusercontent.com",
    "github.githubassets.com",
];

/// Split `host[:port]` (IPv6 brackets supported), returning the host and an
/// explicit all-digit port when present.
fn split_host_port(hostport: &str) -> (&str, Option<&str>) {
    if hostport.starts_with('[') {
        if let Some((host, after)) = hostport.split_once(']') {
            let port = after
                .strip_prefix(':')
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            // `host` includes the opening `[`; the closing `]` is one byte
            // after it.
            return (&hostport[..host.len() + 1], port);
        }
    }
    match hostport.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (hostport, None),
    }
}

/// Canonical identity of an absolute http(s) URL for de-duplication.
/// Returns the trimmed input unchanged when it is not an absolute http(s) URL.
///
/// Key format: `<host>[:<port>]/<path>[?<sorted-query>]`. The scheme is
/// omitted so http/https collapse; `www.`, default ports, fragments,
/// trailing slashes, tracking query parameters and query parameter order are
/// normalized away. Path case and percent-encoding are preserved.
pub(crate) fn canonical_url_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return trimmed.to_string();
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host_raw, port) = split_host_port(hostport);
    if host_raw.is_empty() {
        return trimmed.to_string();
    }
    let host_lower = host_raw.to_ascii_lowercase();
    let host_trimmed = host_lower.strip_prefix("www.").unwrap_or(&host_lower);
    if host_trimmed.is_empty() {
        return trimmed.to_string();
    }
    let mut host = host_trimmed.to_string();
    let port_suffix = match port {
        Some(p) if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") => {
            String::new()
        }
        Some(p) => format!(":{}", p),
        None => String::new(),
    };
    let after_authority = &rest[authority_end..];
    let without_fragment = after_authority.split('#').next().unwrap_or("");
    let (path_raw, query_raw) = match without_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (without_fragment, None),
    };
    let mut path = if path_raw.is_empty() {
        "/".to_string()
    } else {
        path_raw.to_string()
    };
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    // raw.githubusercontent.com/<owner>/<repo>/<ref>/<rest...> is the raw
    // form of github.com/<owner>/<repo>/blob/<ref>/<rest...>.
    if host == "raw.githubusercontent.com" {
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if segments.len() >= 4
            && segments[..3].iter().all(|s| !s.is_empty())
            && segments[3..].iter().any(|s| !s.is_empty())
        {
            host = "github.com".to_string();
            path = format!(
                "/{}/{}/blob/{}/{}",
                segments[0],
                segments[1],
                segments[2],
                segments[3..].join("/")
            );
        }
    }
    let mut query = String::new();
    if let Some(query_raw) = query_raw {
        let mut segments: Vec<(String, &str)> = Vec::new();
        for segment in query_raw.split('&').filter(|s| !s.is_empty()) {
            let (key_raw, _) = segment.split_once('=').unwrap_or((segment, ""));
            let key = key_raw.to_ascii_lowercase();
            if key.starts_with("utm_") || URL_TRACKING_PARAMS.contains(&key.as_str()) {
                continue;
            }
            segments.push((key, segment));
        }
        // Stable sort: repeated keys keep their original relative order, so
        // ?sort=price&sort=date never collapses into ?sort=date&sort=price.
        segments.sort_by(|a, b| a.0.cmp(&b.0));
        if !segments.is_empty() {
            query.push('?');
            query.push_str(
                &segments
                    .iter()
                    .map(|(_, segment)| *segment)
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }
    }
    format!("{}{}{}{}", host, port_suffix, path, query)
}

/// Keep only usable page links: http(s) only, no asset/badge links,
/// canonical-deduped (first wins), capped to the requested count.
pub(crate) fn shape_fetch_links(links: Vec<FetchLink>, requested: Option<u32>) -> Vec<FetchLink> {
    let Some(cap) = requested.map(|n| n as usize) else {
        return Vec::new();
    };
    if cap == 0 {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    let mut shaped = Vec::new();
    for mut link in links {
        let url = link.url.trim();
        if url.is_empty() {
            continue;
        }
        let Some((scheme, rest)) = url.split_once("://") else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            continue;
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let hostport = authority.rsplit('@').next().unwrap_or(authority);
        let (host_raw, _) = split_host_port(hostport);
        let host_lower = host_raw.to_ascii_lowercase();
        let badge_host = host_lower.strip_prefix("www.").unwrap_or(&host_lower);
        if FETCH_LINK_BADGE_HOSTS.contains(&badge_host) {
            continue;
        }
        let path = &rest[authority_end..];
        let path_end = path.find(['?', '#']).unwrap_or(path.len());
        let path_lower = path[..path_end].to_ascii_lowercase();
        if FETCH_LINK_ASSET_EXTENSIONS
            .iter()
            .any(|ext| path_lower.ends_with(ext))
        {
            continue;
        }
        let key = canonical_url_key(url);
        if !seen.insert(key) {
            continue;
        }
        link.url = url.to_string();
        shaped.push(link);
        if shaped.len() >= cap {
            break;
        }
    }
    shaped
}

/// True when the IP is private / loopback / link-local (SSRF guard).
/// Covers 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, ::1, fe80::/10.
fn ip_is_private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                || (o[0] == 192 && o[1] == 168)
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254)
                || o[0] == 0
                || o[0] >= 224 // multicast + reserved
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg == [0, 0, 0, 0, 0, 0, 0, 1] // ::1
                || (seg[0] & 0xFFC0) == 0xFE80 // link-local fe80::/10
                || (seg[0] & 0xFE00) == 0xFC00 // unique-local fc00::/7
                || seg[0] == 0xFF00 // multicast
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicTargetRejection {
    Invalid,
    Private,
    Unresolvable,
}

async fn ssrf_rejection(
    parsed: &ParsedUrl,
) -> Result<Vec<std::net::SocketAddr>, PublicTargetRejection> {
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|_| PublicTargetRejection::Unresolvable)?
            .collect();
    if addrs.is_empty() {
        return Err(PublicTargetRejection::Unresolvable);
    }
    for addr in &addrs {
        if ip_is_private(addr.ip()) {
            return Err(PublicTargetRejection::Private);
        }
    }
    Ok(addrs)
}

/// Classify target rejection without flattening temporary DNS failure into
/// a confirmed target-policy violation.
pub(crate) async fn classify_public_target(raw: &str) -> Result<(), PublicTargetRejection> {
    let parsed = parse_http_url(raw).ok_or(PublicTargetRejection::Invalid)?;
    ssrf_rejection(&parsed).await.map(|_| ())
}

/// Resolve the host and reject when ANY resolved IP is private/loopback/
/// link-local, or when resolution fails. Runs before any upstream call.
async fn ssrf_resolve(parsed: &ParsedUrl) -> Result<Vec<std::net::SocketAddr>, CoreError> {
    ssrf_rejection(parsed).await.map_err(|kind| match kind {
        PublicTargetRejection::Private => {
            CoreError::BadInput("url points to a private or local address".to_string())
        }
        PublicTargetRejection::Unresolvable => {
            CoreError::BadInput("url host does not resolve".to_string())
        }
        PublicTargetRejection::Invalid => {
            CoreError::BadInput("url must be an absolute http(s) URL".to_string())
        }
    })
}

/// Fetch-path target check. Production always enforces the DNS/IP guard;
/// tests may disable it so a local fixture server can be used without
/// weakening the deployed default.
async fn ssrf_check_for_deps(deps: &Deps<'_>, parsed: &ParsedUrl) -> Result<(), CoreError> {
    ssrf_resolve_for_deps(deps, parsed).await.map(|_| ())
}

/// Resolve and validate a direct-fetch hop. The socket addresses are
/// returned so the HTTP client can pin the connection to the exact
/// validated answers instead of resolving the host a second time.
async fn ssrf_resolve_for_deps(
    deps: &Deps<'_>,
    parsed: &ParsedUrl,
) -> Result<Option<Vec<std::net::SocketAddr>>, CoreError> {
    if deps.enforce_public_targets {
        ssrf_resolve(parsed).await.map(Some)
    } else {
        Ok(None)
    }
}

/// Public-address guard for a caller-supplied URL that is about to be handed
/// to an upstream crawler from the shared key pool (map): the same target
/// boundary the fetch path applies before it scrapes.
pub(crate) async fn guard_public_target(raw: &str) -> Result<(), CoreError> {
    classify_public_target(raw)
        .await
        .map_err(|kind| match kind {
            PublicTargetRejection::Invalid => {
                CoreError::BadInput("url must be an absolute http(s) URL".to_string())
            }
            PublicTargetRejection::Private => {
                CoreError::BadInput("url points to a private or local address".to_string())
            }
            PublicTargetRejection::Unresolvable => {
                CoreError::BadInput("url host does not resolve".to_string())
            }
        })
}

/// Firecrawl fallback allowlist: fallback ONLY for HTML pages. Skip for
/// .pdf paths, x.com / twitter.com / linkedin.com / *.linkedin.com hosts.
/// (The URL is already known to be http/https by this point.)
fn firecrawl_fallback_allowed(parsed_scheme: &str, host: &str, path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    if path.ends_with(".pdf") {
        return false;
    }
    let host = host.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if matches!(host, "x.com" | "twitter.com" | "linkedin.com") || host.ends_with(".linkedin.com") {
        return false;
    }
    parsed_scheme == "http" || parsed_scheme == "https"
}

/// Truncate to at most MAX_MARKDOWN_CHARS characters. Returns
/// (markdown, truncated).
fn truncate_chars(s: &str) -> (String, bool) {
    if s.chars().count() <= MAX_MARKDOWN_CHARS {
        return (s.to_string(), false);
    }
    (s.chars().take(MAX_MARKDOWN_CHARS).collect(), true)
}

// ---------------------------------------------------------------------------
// search
// ---------------------------------------------------------------------------

pub async fn search(deps: &Deps<'_>, req: &SearchRequest) -> Result<SearchOutcome, CoreError> {
    let query = req.query.trim();
    if query.is_empty() {
        return Err(CoreError::BadInput(
            "query is required (non-empty string)".into(),
        ));
    }
    let limit = match req.limit {
        None => 10,
        Some(l) if (1..=SEARCH_MAX_LIMIT).contains(&l) => l,
        Some(_) => {
            return Err(CoreError::BadInput(format!(
                "limit must be between 1 and {}",
                SEARCH_MAX_LIMIT
            )))
        }
    };
    if req.offset > u64::from(SEARCH_MAX_LIMIT) {
        return Err(CoreError::BadInput(format!(
            "offset must be at most {}",
            SEARCH_MAX_LIMIT
        )));
    }
    // The provider has no cursor or offset parameter. Capture its whole
    // ranked window on every page so local sorting/filtering sees the same
    // result set for each slice; a smaller lookahead could reorder freshness
    // pages or hide later site matches.
    let capture_limit = SEARCH_MAX_LIMIT;
    if let Some(site) = &req.site {
        if !valid_site_or_path(site) {
            return Err(CoreError::BadInput(
                "site must be a domain, optionally with a path (no scheme, port or query)".into(),
            ));
        }
    }
    for (name, value) in [
        ("published_after", req.published_after.as_deref()),
        ("published_before", req.published_before.as_deref()),
        ("indexed_after", req.indexed_after.as_deref()),
        ("indexed_before", req.indexed_before.as_deref()),
    ] {
        if let Some(v) = value {
            if !valid_published_after(v) {
                return Err(CoreError::BadInput(format!(
                    "{name} must be YYYY-MM-DD or an ISO 8601 datetime"
                )));
            }
        }
    }
    if let Some(exclude) = &req.exclude_domains {
        if exclude.len() > 20 {
            return Err(CoreError::BadInput(
                "exclude_domains accepts at most 20 domains".into(),
            ));
        }
        if let Some(bad) = exclude.iter().find(|d| !valid_site(d)) {
            return Err(CoreError::BadInput(format!(
                "exclude_domains entry must be a bare domain: {bad}"
            )));
        }
    }
    if let Some(mode) = &req.mode {
        if mode.trim().is_empty() {
            return Err(CoreError::BadInput("mode must not be blank".into()));
        }
    }
    if let Some(n) = req.snippet_max_length {
        if !(1..=10_000).contains(&n) {
            return Err(CoreError::BadInput(
                "snippet_max_length must be between 1 and 10000".into(),
            ));
        }
    }
    let freshness_sort = match req.sort.as_deref().map(str::trim) {
        None | Some("") | Some("relevance") => false,
        Some("freshness") => true,
        Some(other) => {
            return Err(CoreError::BadInput(format!(
                "sort must be relevance or freshness (got {})",
                other
            )))
        }
    };

    let body = ProviderSearchBody {
        query: query.to_string(),
        site: req.site.as_deref().map(|s| s.trim().to_string()),
        published_after: req.published_after.as_deref().map(|s| s.trim().to_string()),
        published_before: req
            .published_before
            .as_deref()
            .map(|s| s.trim().to_string()),
        acquired_after: req.indexed_after.as_deref().map(|s| s.trim().to_string()),
        acquired_before: req.indexed_before.as_deref().map(|s| s.trim().to_string()),
        exclude_domains: req.exclude_domains.as_ref().map(|domains| {
            domains
                .iter()
                .map(|d| d.trim().to_string())
                .collect::<Vec<_>>()
        }),
        mode: req.mode.as_deref().map(|s| s.trim().to_string()),
        snippet_max_length: req.snippet_max_length,
        max_results: capture_limit,
    };

    // Global search provider cap BEFORE any upstream call.
    if let Some(retry) = deps.limits.check_search_global(SearchEndpoint::Search) {
        return Err(CoreError::rate_limited(
            "search provider global rate limit exceeded, try again shortly",
            Some(retry),
        ));
    }

    match deps.search.search_public(&body).await {
        UpstreamOutcome::Ok(items) => {
            deps.metrics.record_provider(ROUTE_SEARCH, "search-public");
            let (mut results, next_offset) =
                shape_search_page_for_request(items, req, freshness_sort, limit);
            // Each search result is saved as LIGHT evidence (url, title,
            // snippet, published_at; no full fetch of the page — Fable's
            // auto-fetch ban).
            save_search_evidence(deps, &mut results);
            Ok(SearchOutcome {
                provider: "search-public".into(),
                results,
                offset: req.offset,
                limit,
                next_offset,
            })
        }
        public => {
            record_upstream_failure(deps.metrics, ROUTE_SEARCH, &public);
            // Public endpoint was rate-limited or failed: retry once with
            // the KEYED endpoint when a key is configured.
            if !deps.search.has_key() {
                return Err(public_failure(public));
            }
            if let Some(retry) =
                charge_search_budget_with_short_wait(deps.limits, SearchEndpoint::Search, 1).await
            {
                return Err(CoreError::rate_limited(
                    "search provider global rate limit exceeded, try again shortly",
                    Some(retry),
                ));
            }
            match deps.search.search_keyed(&body).await {
                UpstreamOutcome::Ok(items) => {
                    deps.metrics.record_provider(ROUTE_SEARCH, "search-keyed");
                    let (mut results, next_offset) =
                        shape_search_page_for_request(items, req, freshness_sort, limit);
                    // Light evidence for keyed results too (no auto-fetch).
                    save_search_evidence(deps, &mut results);
                    Ok(SearchOutcome {
                        provider: "search-keyed".into(),
                        results,
                        offset: req.offset,
                        limit,
                        next_offset,
                    })
                }
                keyed => {
                    record_upstream_failure(deps.metrics, ROUTE_SEARCH, &keyed);
                    Err(public_or_keyed_failure(public, keyed))
                }
            }
        }
    }
}

fn map_search_items(items: Vec<crate::upstream::ProviderSearchItem>) -> Vec<SearchResult> {
    items
        .into_iter()
        .map(|i| SearchResult {
            url: i.url,
            title: i.title,
            snippet: i.snippet,
            published_at: i.published_at.filter(|s| !s.is_empty()),
            acquired_at: i.acquired_at.filter(|s| !s.is_empty()),
            evidence_id: None,
        })
        .collect()
}

fn shape_search_page_for_request(
    items: Vec<crate::upstream::ProviderSearchItem>,
    req: &SearchRequest,
    freshness_sort: bool,
    limit: u32,
) -> (Vec<SearchResult>, Option<u64>) {
    let shaped = shape_search_results(items, req.site.as_deref(), freshness_sort);
    let end = req.offset.saturating_add(u64::from(limit));
    // The upstream call captures the provider's full 50-result window. A row
    // beyond `end` is positive proof of a next page; without it no cursor is
    // emitted because the provider exposes no cursor beyond that window.
    let next_offset = ((shaped.len() as u64) > end).then_some(end);
    let offset = usize::try_from(req.offset).unwrap_or(usize::MAX);
    let results = shaped
        .into_iter()
        .skip(offset)
        .take(limit as usize)
        .collect();
    (results, next_offset)
}

fn shape_search_results(
    items: Vec<crate::upstream::ProviderSearchItem>,
    site: Option<&str>,
    freshness_sort: bool,
) -> Vec<SearchResult> {
    let mut results = map_search_items(items);
    if let Some(site) = site.map(str::trim).filter(|s| !s.is_empty()) {
        results.retain(|r| result_matches_site(&r.url, site));
    }
    if freshness_sort {
        sort_results_by_freshness(&mut results);
    }
    dedupe_search_results(results)
}

/// Collapse search results that share a canonical URL key. Iterates in the
/// final response order and keeps the first (highest-ranked, or newest-first
/// on a freshness sort) occurrence; fills a missing `published_at` /
/// `acquired_at` on the kept row from dropped duplicates. The kept row's
/// `url`, `title`, `snippet` and `evidence_id` are untouched.
fn dedupe_search_results(results: Vec<SearchResult>) -> Vec<SearchResult> {
    let mut kept: Vec<SearchResult> = Vec::with_capacity(results.len());
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for result in results {
        let key = canonical_url_key(&result.url);
        if let Some(&index) = seen.get(&key) {
            let existing = &mut kept[index];
            if existing.published_at.is_none() {
                existing.published_at = result.published_at;
            }
            if existing.acquired_at.is_none() {
                existing.acquired_at = result.acquired_at;
            }
        } else {
            seen.insert(key, kept.len());
            kept.push(result);
        }
    }
    kept
}

/// Failure when only the public endpoint was tried (no key configured).
fn public_failure(public: UpstreamOutcome<Vec<crate::upstream::ProviderSearchItem>>) -> CoreError {
    match public {
        UpstreamOutcome::RateLimited { retry_after_s } => CoreError::rate_limited(
            "search provider public endpoint rate limited and no keyed retry available",
            retry_after_s,
        ),
        UpstreamOutcome::Timeout => CoreError::timeout("search provider timed out"),
        UpstreamOutcome::QuotaExhausted => CoreError::upstream("search provider quota exhausted"),
        UpstreamOutcome::Status { status, .. } => {
            CoreError::upstream(format!("search provider returned status {}", status))
        }
        UpstreamOutcome::Transport(e) => {
            CoreError::upstream(format!("search provider failed: {}", e))
        }
        UpstreamOutcome::Ok(_) => unreachable!("called only on failure"),
    }
}

/// Both endpoints failed: surface the more informative failure, honoring
/// any Retry-After.
fn public_or_keyed_failure(
    public: UpstreamOutcome<Vec<crate::upstream::ProviderSearchItem>>,
    keyed: UpstreamOutcome<Vec<crate::upstream::ProviderSearchItem>>,
) -> CoreError {
    let retry = match (&public, &keyed) {
        (UpstreamOutcome::RateLimited { retry_after_s: a }, _)
        | (_, UpstreamOutcome::RateLimited { retry_after_s: a }) => *a,
        _ => None,
    };
    let timeout =
        matches!(public, UpstreamOutcome::Timeout) || matches!(keyed, UpstreamOutcome::Timeout);
    let message = match keyed {
        UpstreamOutcome::RateLimited { .. } => {
            "search provider rate limited on both public and keyed endpoints".to_string()
        }
        UpstreamOutcome::QuotaExhausted => "search provider keyed quota exhausted".to_string(),
        UpstreamOutcome::Timeout => "search provider timed out".to_string(),
        UpstreamOutcome::Status { status, .. } => {
            format!("search provider returned status {}", status)
        }
        UpstreamOutcome::Transport(e) => format!("search provider failed: {}", e),
        UpstreamOutcome::Ok(_) => unreachable!("called only on keyed failure"),
    };
    upstream_error(retry, timeout, message)
}

// ---------------------------------------------------------------------------
// fetch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct FetchWindow {
    offset: u64,
    max_chars: u32,
    /// Characters the upstream is asked to capture. Because provider fetch
    /// has no offset parameter, an offset window is implemented by asking
    /// for offset + max_chars and slicing locally.
    capture_chars: u32,
}

fn validate_window_values(offset: u64, max_chars: Option<u32>) -> Result<FetchWindow, CoreError> {
    let max_chars = max_chars.unwrap_or(MAX_MARKDOWN_CHARS as u32);
    if max_chars == 0 || max_chars as usize > MAX_FETCH_CHARS {
        return Err(CoreError::BadInput(format!(
            "max_chars must be between 1 and {}",
            MAX_FETCH_CHARS
        )));
    }
    let end = offset.saturating_add(max_chars as u64);
    if end > MAX_FETCH_CHARS as u64 {
        return Err(CoreError::BadInput(format!(
            "offset + max_chars must be at most {}",
            MAX_FETCH_CHARS
        )));
    }
    Ok(FetchWindow {
        offset,
        max_chars,
        capture_chars: end as u32,
    })
}

fn validate_fetch_window(req: &FetchRequest) -> Result<FetchWindow, CoreError> {
    validate_window_values(req.offset, req.max_chars)
}

/// Slice a character window without splitting Unicode scalar values.
/// Returns (window, window_len, more_after_window).
/// A continuation cursor is useful only if it can begin a valid positive
/// window. At the capture boundary itself there is no valid next request,
/// so the response must omit the cursor rather than emit one validation
/// always rejects.
fn continuation_offset(offset: u64, window_len: u64, more: bool) -> Option<u64> {
    if !more || window_len == 0 {
        return None;
    }
    let next = offset.saturating_add(window_len);
    (next < MAX_FETCH_CHARS as u64).then_some(next)
}

fn slice_chars_window(
    content: &str,
    offset: u64,
    max_chars: u32,
    upstream_may_have_more: bool,
) -> (String, u64, bool) {
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let max_chars = max_chars as usize;
    let window: String = content.chars().skip(offset).take(max_chars).collect();
    let window_len = window.chars().count() as u64;
    let capture_len = content.chars().count() as u64;
    let consumed = (offset as u64).saturating_add(window_len);
    let more_within_capture = capture_len > consumed;
    (
        window,
        window_len,
        more_within_capture || upstream_may_have_more,
    )
}

/// A usable page pulled from the search provider.
struct Page {
    provider: String,
    /// Final URL after redirects, when the item reported one.
    final_url: Option<String>,
    title: Option<String>,
    content: String,
    truncated: bool,
    /// Page length the provider measured before `max_chars` was applied.
    total_chars: Option<u64>,
    published_at: Option<String>,
    links: Vec<FetchLink>,
}

/// What went wrong on the search provider leg (used to build the final error
/// when no page data and no fallback are available).
struct Failure {
    /// `Some(retry)` when the provider throttled us: the outer option marks
    /// the throttle (a 429 without a `Retry-After` still counts), the inner
    /// one carries the provider's hint when it sent one.
    rate_limited: Option<Option<u64>>,
    timeout: bool,
    message: String,
}

fn fetch_failure<T>(outcome: UpstreamOutcome<T>, what: &str) -> Failure {
    match outcome {
        UpstreamOutcome::RateLimited { retry_after_s } => Failure {
            rate_limited: Some(retry_after_s),
            timeout: false,
            message: format!("search provider {} rate limited", what),
        },
        UpstreamOutcome::Timeout => Failure {
            rate_limited: None,
            timeout: true,
            message: format!("search provider {} timed out", what),
        },
        UpstreamOutcome::QuotaExhausted => Failure {
            rate_limited: None,
            timeout: false,
            message: format!("search provider {} quota exhausted", what),
        },
        UpstreamOutcome::Status { status, .. } => Failure {
            rate_limited: None,
            timeout: false,
            message: format!("search provider {} returned status {}", what, status),
        },
        UpstreamOutcome::Transport(e) => Failure {
            rate_limited: None,
            timeout: false,
            message: format!("search provider {} failed: {}", what, e),
        },
        UpstreamOutcome::Ok(_) => unreachable!("called only on failure"),
    }
}

fn failure_to_core_error(f: Failure) -> CoreError {
    if let Some(retry) = f.rate_limited {
        CoreError::rate_limited(f.message, retry)
    } else {
        upstream_error(None, f.timeout, f.message)
    }
}

/// Extract the first usable page from a search provider fetch response.
/// A result item carrying an "error" object counts as no page data.
fn provider_page(items: Vec<crate::upstream::ProviderFetchItem>, provider: &str) -> Option<Page> {
    let item = items.into_iter().find(|i| i.error.is_none())?;
    let links: Vec<FetchLink> = item
        .links
        .into_iter()
        .filter(|l| !l.url.trim().is_empty())
        .map(|l| FetchLink {
            url: l.url,
            text: l.text.unwrap_or_default(),
        })
        .collect();
    Some(Page {
        provider: provider.to_string(),
        final_url: item.url.filter(|u| !u.is_empty()),
        title: item.title.filter(|t| !t.is_empty()),
        content: item.content,
        truncated: item.truncated,
        total_chars: item.total_chars,
        published_at: item.published_at.filter(|d| !d.is_empty()),
        links,
    })
}

/// Extract a target-side 4xx failure from the provider's per-URL error
/// object. The provider has emitted both nested {"error":{"code",
/// "message"}} and flat sibling shapes; accept both. These errors are
/// final — retrying the same dead/blocked page through the keyed endpoint
/// or the scraper historically turned a sub-second 404 into a 10-second
/// failure path.
fn terminal_target_4xx_message(error: &serde_json::Value) -> Option<String> {
    let nested = error.get("error").filter(|e| e.is_object());
    let obj = nested.unwrap_or(error);
    let code = obj
        .get("code")
        .or_else(|| error.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let message = obj
        .get("message")
        .or_else(|| error.get("message"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| error.get("error").and_then(serde_json::Value::as_str))
        .unwrap_or("target fetch failed");
    let status = ["status", "status_code", "http_status"]
        .iter()
        .find_map(|key| obj.get(*key).or_else(|| error.get(*key)))
        .and_then(serde_json::Value::as_u64)
        .map(|v| v as u16);
    let explicit_4xx = status.map(|s| (400..500).contains(&s)).unwrap_or(false);
    let coded_4xx = matches!(
        code,
        "page_not_found" | "target_blocked" | "target_paywalled"
    ) || (code == "target_http_error"
        && (explicit_4xx
            || message.contains(" 404")
            || message.contains("status 404")
            || message.contains("404 ")));
    if coded_4xx || explicit_4xx {
        Some(format!(
            "target returned a final HTTP client error ({}): {}",
            if code.is_empty() { "4xx" } else { code },
            message
        ))
    } else {
        None
    }
}

/// A whole-call provider 4xx is terminal for fetch: the endpoint exists,
/// and the documented target/page failures are not repaired by scraping
/// the same URL or repeating the call on another credential. Reading the
/// small provider error body preserves its specific message when present.
fn terminal_provider_status_failure<T>(outcome: &UpstreamOutcome<T>) -> Option<String> {
    let UpstreamOutcome::Status { status, error } = outcome else {
        return None;
    };
    if !(400..500).contains(status) {
        return None;
    }
    let detail = error
        .as_ref()
        .and_then(|body| {
            body.get("message")
                .and_then(serde_json::Value::as_str)
                .or_else(|| body.get("error").and_then(serde_json::Value::as_str))
        })
        .unwrap_or("upstream client error");
    Some(format!(
        "provider fetch returned a terminal HTTP {}: {}",
        status, detail
    ))
}

fn terminal_target_failure(items: &[crate::upstream::ProviderFetchItem]) -> Option<String> {
    items
        .iter()
        .filter_map(|item| item.error.as_ref())
        .find_map(terminal_target_4xx_message)
}

/// Current unix time in seconds. Used for response stamping
/// (served_at) and for the fetched_at of genuinely fresh upstream
/// fetches — cache hits reuse the ORIGINAL fetch time instead.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn page_as_outcome(
    page: Page,
    url: String,
    window: FetchWindow,
    links_requested: Option<u32>,
) -> FetchOutcome {
    let Page {
        provider,
        final_url,
        title,
        content,
        truncated,
        total_chars,
        published_at,
        links,
    } = page;
    let capture_len = content.chars().count() as u64;
    let upstream_may_have_more = truncated
        || total_chars
            .map(|total| total > capture_len)
            .unwrap_or(false);
    let (markdown, window_len, more) = slice_chars_window(
        &content,
        window.offset,
        window.max_chars,
        upstream_may_have_more,
    );
    let truncated = Some(more);
    FetchOutcome {
        provider,
        url,
        final_url,
        title,
        markdown,
        truncated,
        cached: false,
        links: shape_fetch_links(links, links_requested),
        total_chars,
        published_at,
        status: None,
        headers: None,
        body: None,
        offset: window.offset,
        max_chars: window.max_chars,
        next_offset: continuation_offset(window.offset, window_len, more),
        hint: truncation_hint(truncated),
        evidence_id: None, // set by fetch() after the evidence save
        fetched_at: now_secs(),
        served_at: 0, // stamped by fetch() at response time
    }
}

/// Cache a returned search provider page (used when the result is final: adequate
/// content, or content returned as-is because the Firecrawl fallback is
/// unavailable/disallowed). Caching the as-is result keeps repeated
/// requests for the same URL from burning search provider quota.
fn cache_page(deps: &Deps<'_>, hash: &str, outcome: &FetchOutcome) {
    deps.store.cache_put(
        hash,
        &outcome.url,
        outcome.final_url.as_deref(),
        outcome.title.as_deref(),
        &outcome.markdown,
        &outcome.provider,
        // cache_page runs only on FRESH captures, where the flag is
        // always known (Some); a hypothetical None never reaches here.
        outcome.truncated.unwrap_or(false),
    );
}

/// Is a provider page final, or does it need the Firecrawl fallback?
///
/// A 200 with content is a page the provider actually read. The old rule
/// ("under 200 characters is inadequate") sent complete short answers —
/// a 14-character bounty count, a one-line status — to Firecrawl, burning
/// credits and replacing a correct answer with a scrape of the same page.
/// Short pages are adequate when the provider's own `total_chars` says
/// nothing was cut; the 200-character floor stays for responses that do
/// not report `total_chars`.
fn page_is_adequate(page: &Page, capture_chars: u32) -> bool {
    let len = page.content.trim().chars().count();
    if len == 0 {
        return false;
    }
    // A caller-requested small window is not provider thinness. When the
    // capture fills that window, it is adequate for the request even if the
    // source page continues beyond it.
    let adequacy_floor = (MIN_ADEQUATE_CHARS as u64).min(u64::from(capture_chars)) as usize;
    if len >= adequacy_floor {
        return true;
    }
    match page.total_chars {
        // total_chars counts the whole page; content was not cut when it
        // is no longer than the content we hold and the provider did not
        // mark the item truncated.
        Some(total) => !page.truncated && (total as usize) <= page.content.chars().count(),
        None => false,
    }
}

/// Direct raw GET with manual redirect handling. Every redirect target is
/// parsed and checked against the SSRF guard before it is contacted; the
/// direct client itself never follows a redirect blindly.
async fn fetch_raw_uncached(
    deps: &Deps<'_>,
    parsed: ParsedUrl,
    url: String,
    window: FetchWindow,
) -> Result<FetchOutcome, CoreError> {
    // `parsed` established the URL shape before this lane was selected;
    // every actual hop (including the first) is re-parsed, resolved, and
    // pinned inside the redirect loop below.
    let _ = parsed;
    // Four bytes per character covers every valid UTF-8 character in the
    // requested window. The extra byte lets the bounded reader tell a
    // complete body from a cut one.
    let max_bytes = (window.capture_chars as usize)
        .saturating_mul(4)
        .saturating_add(1);
    let mut current_url = url.clone();
    let mut redirects = 0u8;
    let response = loop {
        let Some(current_parsed) = parse_http_url(&current_url) else {
            return Err(CoreError::upstream(
                "raw fetch URL is not an http/https URL",
            ));
        };
        let pinned_addrs = ssrf_resolve_for_deps(deps, &current_parsed).await?;
        let outcome = deps
            .direct
            .get(&current_url, max_bytes, pinned_addrs.as_deref())
            .await;
        let response = match outcome {
            UpstreamOutcome::Ok(r) => r,
            UpstreamOutcome::Timeout => return Err(CoreError::timeout("raw fetch timed out")),
            UpstreamOutcome::Transport(e) => {
                return Err(CoreError::upstream(format!("raw fetch failed: {}", e)))
            }
            UpstreamOutcome::RateLimited { retry_after_s } => {
                return Err(CoreError::rate_limited(
                    "raw fetch rate limited",
                    retry_after_s,
                ))
            }
            UpstreamOutcome::QuotaExhausted => {
                return Err(CoreError::upstream("raw fetch quota exhausted"))
            }
            UpstreamOutcome::Status { status, .. } => {
                return Err(CoreError::upstream(format!(
                    "raw fetch returned status {}",
                    status
                )))
            }
        };
        if !(300..400).contains(&response.status) {
            break response;
        }
        let Some(location) = response
            .headers
            .get("location")
            .and_then(|values| values.first())
            .filter(|v| !v.trim().is_empty())
        else {
            break response;
        };
        if redirects >= 5 {
            return Err(CoreError::upstream("raw fetch exceeded 5 redirects"));
        }
        redirects += 1;
        let joined = reqwest::Url::parse(&current_url)
            .and_then(|base| base.join(location))
            .map_err(|e| CoreError::upstream(format!("raw fetch redirect is invalid: {}", e)))?;
        let next_url = joined.to_string();
        if parse_http_url(&next_url).is_none() {
            return Err(CoreError::upstream(
                "raw fetch redirect is not an http/https URL",
            ));
        }
        current_url = next_url;
    };

    let complete_body = !response.body_incomplete;
    let mut bytes = response.body;
    let text = match std::str::from_utf8(&bytes) {
        Ok(_) => String::from_utf8(bytes).expect("validated utf8"),
        Err(err) if response.body_incomplete && err.error_len().is_none() => {
            bytes.truncate(err.valid_up_to());
            String::from_utf8(bytes).expect("truncated at a utf8 boundary")
        }
        Err(_) => {
            return Err(CoreError::upstream(
                "raw response body is not valid UTF-8; binary fetching is not supported",
            ))
        }
    };
    let (body, window_len, more) = slice_chars_window(
        &text,
        window.offset,
        window.max_chars,
        response.body_incomplete,
    );
    let final_url = if current_url == url {
        None
    } else {
        Some(current_url)
    };
    Ok(FetchOutcome {
        provider: "direct".into(),
        url,
        final_url,
        title: None,
        markdown: String::new(),
        truncated: Some(more),
        cached: false,
        links: Vec::new(),
        total_chars: if complete_body {
            Some(text.chars().count() as u64)
        } else {
            None
        },
        published_at: None,
        status: Some(response.status),
        headers: Some(response.headers),
        body: Some(body),
        offset: window.offset,
        max_chars: window.max_chars,
        next_offset: continuation_offset(window.offset, window_len, more),
        hint: truncation_hint(Some(more)),
        evidence_id: None,
        fetched_at: now_secs(),
        served_at: 0,
    })
}

pub async fn fetch(deps: &Deps<'_>, req: &FetchRequest) -> Result<FetchOutcome, CoreError> {
    let Some(parsed) = parse_http_url(&req.url) else {
        return Err(CoreError::BadInput(
            "url must be an absolute http/https URL".into(),
        ));
    };
    // Freshness control: max_age_s bounds the age of a cached entry we
    // may serve (0 = live fetch). Default (absent) = the 24h TTL.
    if let Some(max_age_s) = req.max_age_s {
        if max_age_s > CACHE_TTL_SECS {
            return Err(CoreError::BadInput(format!(
                "max_age_s must be between 0 and {} seconds",
                CACHE_TTL_SECS
            )));
        }
    }
    let url = parsed.url.clone();

    // Input validation happens before the cache lookup, so a bad `links`
    // value is rejected the same way whether the URL is cached or not.
    let links = match req.links {
        None => Some(crate::upstream::FETCH_LINKS_PER_PAGE),
        Some(0) => None,
        Some(n) if n <= 1_000 => Some(n),
        Some(_) => {
            return Err(CoreError::BadInput(
                "links must be between 0 and 1000".into(),
            ))
        }
    };

    let window = validate_fetch_window(req)?;
    let use_cache =
        !req.raw && window.offset == 0 && window.max_chars as usize == MAX_MARKDOWN_CHARS;

    // 1. SQLite cache (bounded by the 24h TTL, narrowed by max_age_s).
    // Raw responses and non-default pagination windows are never served
    // from the markdown cache: the cache has neither target headers nor
    // enough provenance to slice a different window honestly.
    let hash = Store::url_hash(&url);
    let effective_max_age = req.max_age_s.unwrap_or(CACHE_TTL_SECS);
    if use_cache && effective_max_age > 0 {
        if let Some(hit) = deps.store.cache_get(&hash, effective_max_age) {
            deps.metrics.record_cache(ROUTE_FETCH, true);
            deps.metrics.record_provider(ROUTE_FETCH, "cache");
            // Every successful fetch (cache or upstream) also saves the
            // evidence (dedup by content_hash — repeated fetches of the
            // same content return the SAME evidence id). P1 cache fix:
            // the hit preserves the ORIGINAL fetch time — the evidence
            // row's fetched_at never advances on a cache hit; served_at
            // records that the response was served now.
            let evidence_id = save_fetch_evidence(
                deps,
                &hit.url,
                hit.final_url.as_deref(),
                hit.title.as_deref(),
                evidence_source_from_provider(&hit.provider),
                &hit.markdown,
                hit.truncated,
                None,
                Some(hit.fetched_at),
                Some(0),
            );
            let cached_len = hit.markdown.chars().count() as u64;
            let next_offset = if hit.truncated == Some(true) && cached_len > 0 {
                Some(cached_len)
            } else {
                None
            };
            return Ok(FetchOutcome {
                provider: "cache".into(),
                url: hit.url,
                final_url: hit.final_url,
                title: hit.title,
                markdown: hit.markdown,
                truncated: hit.truncated,
                cached: true,
                // The cache stores content only; links, total_chars and
                // published_at live on the original evidence row.
                links: Vec::new(),
                total_chars: None,
                published_at: None,
                status: None,
                headers: None,
                body: None,
                offset: window.offset,
                max_chars: window.max_chars,
                next_offset,
                hint: truncation_hint(hit.truncated),
                evidence_id,
                fetched_at: hit.fetched_at,
                served_at: now_secs(),
            });
        }
    }
    deps.metrics.record_cache(ROUTE_FETCH, false);

    // max_age_s=0 is a promise of freshness: the provider is told to read
    // the page live (retrieval.max_age_hours=0) instead of serving its
    // indexed copy whatever its age.
    let live = req.max_age_s == Some(0);

    // 2+. One upstream fetch per URL at a time: concurrent identical
    // fetches (even across agents) are coalesced by the singleflight and
    // share the leader's result. The key carries the response-shaping
    // options, so a caller asking for `links: 0` (or a live read) never
    // receives a leader's page built with different options.
    let flight_key = format!(
        "{}|links={}|live={}|raw={}|offset={}|max_chars={}",
        hash,
        links.map(|n| n.to_string()).unwrap_or_else(|| "off".into()),
        u8::from(live),
        u8::from(req.raw),
        window.offset,
        window.max_chars
    );
    let fetch_future = async {
        if req.raw {
            fetch_raw_uncached(deps, parsed, url, window).await
        } else {
            fetch_uncached(deps, parsed, url, hash, links, live, window, use_cache).await
        }
    };
    let result = deps.singleflight.run(&flight_key, fetch_future).await;
    // Every successful fetch (cached or fresh) also saves the evidence
    // in the CALLER's workspace (the flight is shared; the evidence row
    // is per-agent), and the outcome carries the saved evidence id.
    // served_at is stamped here at response time (P1 cache fix).
    let mut result = result;
    if let Ok(outcome) = result.as_mut() {
        outcome.evidence_id = save_fetch_evidence(
            deps,
            &outcome.url,
            outcome.final_url.as_deref(),
            outcome.title.as_deref(),
            evidence_source_from_provider(&outcome.provider),
            outcome.evidence_text(),
            outcome.truncated,
            outcome.published_at.as_deref(),
            None,
            Some(outcome.offset),
        );
        outcome.served_at = now_secs();
    }
    result
}

/// The uncached fetch pipeline: SSRF check, search provider (public, keyed on
/// keyless 429), Firecrawl fallback. Runs at most once per URL at a
/// time — callers arrive through the singleflight in `fetch`.
#[allow(clippy::too_many_arguments)]
async fn fetch_uncached(
    deps: &Deps<'_>,
    parsed: ParsedUrl,
    url: String,
    hash: String,
    links: Option<u32>,
    live: bool,
    window: FetchWindow,
    use_cache: bool,
) -> Result<FetchOutcome, CoreError> {
    // 2. SSRF protection before any upstream call.
    ssrf_check_for_deps(deps, &parsed).await?;

    // 3. Search provider global cap.
    if let Some(retry) = deps.limits.check_search_global(SearchEndpoint::Fetch) {
        return Err(CoreError::rate_limited(
            "search provider global rate limit exceeded, try again shortly",
            Some(retry),
        ));
    }

    let opts = ProviderFetchOptions {
        max_chars: window.capture_chars,
        // max_age_s=0 means "fresh": 0 hours tells the provider to read
        // the page from its source, not to hand back its indexed copy
        // whatever its age.
        max_age_hours: if live { Some(0) } else { None },
        links,
    };

    // 4. Search provider public fetch; keyed retry on 429/error.
    let public = deps
        .search
        .fetch_public(std::slice::from_ref(&url), opts)
        .await;
    record_upstream_failure(deps.metrics, ROUTE_FETCH, &public);
    let (mut page, failure, terminal_target_failure): (Option<Page>, Option<Failure>, bool) =
        match public {
            UpstreamOutcome::Ok(items) => {
                let terminal = terminal_target_failure(&items);
                match provider_page(items, "search-public") {
                    Some(p) => (Some(p), None, false),
                    // 200 with only per-URL error items (e.g. a dead page):
                    // no usable page data. A target-side 4xx is terminal and
                    // must not fall through to slow retry/fallback lanes.
                    None => {
                        let terminal_failure = terminal.is_some();
                        (
                            None,
                            Some(Failure {
                                rate_limited: None,
                                timeout: false,
                                message: terminal.unwrap_or_else(|| {
                                    "search provider fetch returned no usable page".to_string()
                                }),
                            }),
                            terminal_failure,
                        )
                    }
                }
            }
            other => {
                let terminal = terminal_provider_status_failure(&other);
                let mut failure = fetch_failure(other, "fetch");
                let terminal_failure = terminal.is_some();
                if let Some(message) = terminal {
                    failure.message = message;
                }
                (None, Some(failure), terminal_failure)
            }
        };
    if page.is_none() && !terminal_target_failure && deps.search.has_key() {
        if let Some(retry) =
            charge_search_budget_with_short_wait(deps.limits, SearchEndpoint::Fetch, 1).await
        {
            return Err(CoreError::rate_limited(
                "search provider global rate limit exceeded, try again shortly",
                Some(retry),
            ));
        }
        let keyed = deps
            .search
            .fetch_keyed(std::slice::from_ref(&url), opts)
            .await;
        record_upstream_failure(deps.metrics, ROUTE_FETCH, &keyed);
        match keyed {
            UpstreamOutcome::Ok(items) => page = provider_page(items, "search-keyed"),
            // Keep the original public failure for error reporting; the
            // public endpoint is the primary path.
            other => {
                let _ = fetch_failure(other, "keyed fetch");
            }
        }
    }

    // 5. Is the search provider content adequate?
    let adequate = page
        .as_ref()
        .map(|page| page_is_adequate(page, window.capture_chars))
        .unwrap_or(false);

    if adequate {
        let page = page.expect("adequate implies a page");
        let outcome = page_as_outcome(page, url, window, links);
        deps.metrics.record_provider(ROUTE_FETCH, &outcome.provider);
        if use_cache {
            cache_page(deps, &hash, &outcome);
        }
        return Ok(outcome);
    }

    // 6. Inadequate or failed: decide the Firecrawl fallback.
    //    Never fire when the key is absent; never fire for disallowed URLs.
    let fallback_allowed = !terminal_target_failure
        && deps.firecrawl.is_configured()
        && firecrawl_fallback_allowed(&parsed.scheme, &parsed.host, &parsed.path);

    if !fallback_allowed {
        let reason = if deps.firecrawl.is_configured() {
            "disallowed_url"
        } else {
            "unconfigured"
        };
        deps.metrics.record_fallback_skipped(ROUTE_FETCH, reason);
        // Return the search provider result as-is (never error just because
        // Firecrawl is unconfigured; disallowed URLs keep the search
        // provider result too). If the search provider produced nothing at
        // all, surface its
        // failure.
        return match page {
            Some(page) => {
                let outcome = page_as_outcome(page, url, window, links);
                deps.metrics.record_provider(ROUTE_FETCH, &outcome.provider);
                if use_cache {
                    cache_page(deps, &hash, &outcome);
                }
                Ok(outcome)
            }
            None => Err(failure_to_core_error(
                failure.expect("no page implies a failure"),
            )),
        };
    }

    // 7. Record the Firecrawl credit usage — ACCOUNTING ONLY (revised
    //    #2): the 150/agent + 900/cycle caps are never a hard block; the
    //    metrics endpoint reports usage against them.
    let cycle = utc_year_month();
    if let Err(e) = deps.store.record_firecrawl_credit(deps.agent, &cycle) {
        return Err(CoreError::upstream(format!(
            "credit accounting failed: {}",
            e
        )));
    }
    if let Some(retry) = deps.limits.check_firecrawl_min() {
        return Err(CoreError::rate_limited(
            "firecrawl rate limit exceeded, try again shortly",
            Some(retry),
        ));
    }

    // 8. Call Firecrawl (max 2 parallel).
    let _slot = deps.limits.acquire_firecrawl_slot().await;
    // Reason the fallback fired: thin search provider content vs no page at all.
    let fallback_reason = if page.is_some() {
        "search_inadequate"
    } else {
        "search_failed"
    };
    deps.metrics
        .record_fallback_fired(ROUTE_FETCH, fallback_reason);
    match deps.firecrawl.scrape(&url).await {
        UpstreamOutcome::Ok(scraped) => {
            let capture_len = scraped.markdown.chars().count() as u64;
            let capture: String = scraped
                .markdown
                .chars()
                .take(window.capture_chars as usize)
                .collect();
            let capture_cut = capture_len > window.capture_chars as u64;
            let (markdown, window_len, truncated) =
                slice_chars_window(&capture, window.offset, window.max_chars, capture_cut);
            deps.metrics.record_provider(ROUTE_FETCH, "firecrawl");
            if use_cache {
                deps.store.cache_put(
                    &hash,
                    &url,
                    scraped.final_url.as_deref(),
                    scraped.title.as_deref(),
                    &markdown,
                    "firecrawl",
                    truncated,
                );
            }
            Ok(FetchOutcome {
                provider: "firecrawl".into(),
                url,
                final_url: scraped.final_url,
                title: scraped.title,
                markdown,
                truncated: Some(truncated),
                cached: false,
                // Firecrawl's scrape response carries no page links.
                links: Vec::new(),
                total_chars: Some(capture_len),
                published_at: None,
                status: None,
                headers: None,
                body: None,
                offset: window.offset,
                max_chars: window.max_chars,
                next_offset: continuation_offset(window.offset, window_len, truncated),
                hint: truncation_hint(Some(truncated)),
                evidence_id: None, // set by fetch() after the evidence save
                fetched_at: now_secs(),
                served_at: 0, // stamped by fetch() at response time
            })
        }
        UpstreamOutcome::QuotaExhausted => {
            // Every rotating key returned 402 (each key is never retried
            // after its own 402 within the billing cycle).
            deps.metrics.record_upstream_402(ROUTE_FETCH);
            Err(CoreError::rate_limited(
                "firecrawl credit quota exhausted upstream (402, all keys)",
                None,
            ))
        }
        UpstreamOutcome::RateLimited { retry_after_s } => {
            deps.metrics.record_upstream_429(ROUTE_FETCH);
            Err(CoreError::rate_limited(
                "firecrawl rate limited upstream",
                retry_after_s,
            ))
        }
        fc => {
            // Firecrawl failed; degrade gracefully to whatever the search provider
            // produced (as-is, cached), or surface the combined failure.
            match page {
                Some(page) => {
                    let outcome = page_as_outcome(page, url, window, links);
                    deps.metrics.record_provider(ROUTE_FETCH, &outcome.provider);
                    if use_cache {
                        cache_page(deps, &hash, &outcome);
                    }
                    Ok(outcome)
                }
                None => {
                    let timeout = matches!(fc, UpstreamOutcome::Timeout)
                        || failure.as_ref().map(|f| f.timeout).unwrap_or(false);
                    Err(upstream_error(
                        None,
                        timeout,
                        "search provider fetch failed and firecrawl fallback failed".to_string(),
                    ))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence + monitoring (Fable phase 1: Evidence & sitasi)
// ---------------------------------------------------------------------------

/// Default page size for the evidence list / FTS search.
const EVIDENCE_DEFAULT_LIMIT: u32 = 10;
/// Max page size for the evidence list / FTS search.
const EVIDENCE_MAX_LIMIT: u32 = 50;
/// Max length of a monitor ignore pattern (P2 #5). Anything longer is
/// rejected rather than silently truncated — a wrong pattern quietly
/// suppresses real changes.
const MAX_MONITOR_IGNORE_PATTERN_CHARS: usize = 200;
/// Caps on the diff in a monitor check response: at most this many
/// added/removed line entries, and at most this many content characters
/// across them. Anything beyond is cut and flagged diff_truncated.
const MAX_DIFF_LINES: usize = 100;
const MAX_DIFF_CHARS: usize = 4_000;
/// Bound on the LCS matrix of the line diff (cells). Larger middles fall
/// back to a wholesale remove+add of the changed region, keeping the
/// check bounded even on pathological captures.
const MAX_DIFF_LCS_CELLS: usize = 4_000_000;

/// Map an internal provider label (search-public, search-keyed,
/// cache, firecrawl) onto the evidence source vocabulary
/// (search / firecrawl / manual).
fn evidence_source_from_provider(provider: &str) -> &str {
    if provider.starts_with("search") {
        "search"
    } else if provider.starts_with("firecrawl") {
        "firecrawl"
    } else if provider == "manual" {
        "manual"
    } else {
        // "cache" and anything else came through the fetch pipeline.
        "search"
    }
}

/// Save one fetched page as evidence for the fetching agent's workspace.
/// Best-effort: a failure never fails the fetch response (fetch behavior
/// is unchanged; the evidence store is additive). Returns the evidence id
/// (new or the existing row the content deduplicated to), or None when
/// nothing could be saved.
///
/// `origin_fetched_at` (P1 cache fix): None = a REAL upstream fetch —
/// the evidence's fetched_at is stamped now. Some(t) = a cache hit — t
/// is the cached entry's ORIGINAL fetch time; the row keeps its
/// original fetched_at (never advanced by a hit), and served_at records
/// that the response was served now.
// The wide signature is intentional: mirrors the evidence_put column
// list one parameter per field.
/// Per-URL error object for a batch item.
fn batch_error(err: &CoreError) -> BatchFetchError {
    let (code, message) = match err {
        CoreError::BadInput(m) => ("bad_input", m.clone()),
        CoreError::NotFound(m) => ("not_found", m.clone()),
        CoreError::Conflict(m) => ("conflict", m.clone()),
        CoreError::RateLimited { message, .. } => ("rate_limited", message.clone()),
        CoreError::Upstream {
            timeout: true,
            message,
            ..
        } => ("upstream_timeout", message.clone()),
        CoreError::Upstream { message, .. } => ("upstream_error", message.clone()),
    };
    BatchFetchError {
        code: code.to_string(),
        message,
    }
}

/// Batch fetch: one provider call for every URL that missed the cache
/// (up to the provider's own cap), per-URL cache reuse, and a per-URL
/// error object instead of a failed call when one page is dead.
///
/// A batch item that fails never fails the batch: the caller gets the
/// successful pages plus `{url, error:{code,message}}` for the rest.
pub async fn fetch_batch(
    deps: &Deps<'_>,
    req: &BatchFetchRequest,
) -> Result<BatchFetchOutcome, CoreError> {
    let cap = if deps.search.has_key() { 20 } else { 10 };
    if req.urls.is_empty() {
        return Err(CoreError::BadInput(
            "urls must contain at least one URL".into(),
        ));
    }
    if req.urls.len() > cap {
        return Err(CoreError::BadInput(format!(
            "urls accepts at most {cap} URLs per call{}",
            if deps.search.has_key() {
                ""
            } else {
                " without a provider key"
            }
        )));
    }
    if let Some(max_age_s) = req.max_age_s {
        if max_age_s > CACHE_TTL_SECS {
            return Err(CoreError::BadInput(format!(
                "max_age_s must be between 0 and {} seconds",
                CACHE_TTL_SECS
            )));
        }
    }
    let links = match req.links {
        None => Some(crate::upstream::FETCH_LINKS_PER_PAGE),
        Some(0) => None,
        Some(n) if n <= 1_000 => Some(n),
        Some(_) => {
            return Err(CoreError::BadInput(
                "links must be between 0 and 1000".into(),
            ))
        }
    };
    let live = req.max_age_s == Some(0);
    let effective_max_age = req.max_age_s.unwrap_or(CACHE_TTL_SECS);
    let batch_window = validate_window_values(req.offset, req.max_chars)?;
    let use_cache =
        batch_window.offset == 0 && batch_window.max_chars as usize == MAX_MARKDOWN_CHARS;

    // Per URL: parse, cache, SSRF check. Only misses reach the provider.
    // The cache is read before the SSRF check, exactly as the single-URL
    // route does, so a cached page never needs a DNS lookup to be served.
    let mut results: Vec<Option<BatchFetchItem>> = Vec::with_capacity(req.urls.len());
    let mut misses: Vec<(usize, String)> = Vec::new();
    for raw in &req.urls {
        let index = results.len();
        let Some(parsed) = parse_http_url(raw) else {
            results.push(Some(BatchFetchItem {
                url: raw.clone(),
                page: None,
                error: Some(BatchFetchError {
                    code: "bad_input".into(),
                    message: "url must be an absolute http/https URL".into(),
                }),
            }));
            continue;
        };
        if use_cache && effective_max_age > 0 {
            let hash = Store::url_hash(&parsed.url);
            if let Some(hit) = deps.store.cache_get(&hash, effective_max_age) {
                deps.metrics.record_cache(ROUTE_FETCH, true);
                deps.metrics.record_provider(ROUTE_FETCH, "cache");
                let evidence_id = save_fetch_evidence(
                    deps,
                    &hit.url,
                    hit.final_url.as_deref(),
                    hit.title.as_deref(),
                    evidence_source_from_provider(&hit.provider),
                    &hit.markdown,
                    hit.truncated,
                    None,
                    Some(hit.fetched_at),
                    Some(0),
                );
                let cached_len = hit.markdown.chars().count() as u64;
                let next_offset = if hit.truncated == Some(true) && cached_len > 0 {
                    Some(cached_len)
                } else {
                    None
                };
                results.push(Some(BatchFetchItem {
                    url: hit.url.clone(),
                    page: Some(FetchOutcome {
                        provider: "cache".into(),
                        url: hit.url,
                        final_url: hit.final_url,
                        title: hit.title,
                        markdown: hit.markdown,
                        truncated: hit.truncated,
                        cached: true,
                        links: Vec::new(),
                        total_chars: None,
                        published_at: None,
                        status: None,
                        headers: None,
                        body: None,
                        offset: 0,
                        max_chars: MAX_MARKDOWN_CHARS as u32,
                        next_offset,
                        hint: truncation_hint(hit.truncated),
                        evidence_id,
                        fetched_at: hit.fetched_at,
                        served_at: now_secs(),
                    }),
                    error: None,
                }));
                continue;
            }
        }
        if let Err(e) = ssrf_check_for_deps(deps, &parsed).await {
            results.push(Some(BatchFetchItem {
                url: parsed.url,
                page: None,
                error: Some(batch_error(&e)),
            }));
            continue;
        }
        results.push(None);
        misses.push((index, parsed.url));
    }

    // One upstream call for every miss (the provider's multi-URL fetch),
    // keyed retry included. Nothing here fails the whole batch.
    let mut fetched: Vec<crate::upstream::ProviderFetchItem> = Vec::new();
    let mut batch_failure: Option<CoreError> = None;
    let mut provider_label = "search-public";
    if !misses.is_empty() {
        // The single provider request carries every URL, so it is charged
        // once per uncached URL against the hourly page budget (and once
        // against the per-second request budget). A charge that does not fit
        // is refused whole: the batch then skips the provider call and every
        // pending URL is answered with a rate_limited error below.
        let mut call_provider = true;
        if let Some(retry_s) = deps
            .limits
            .charge_search_global(SearchEndpoint::Fetch, misses.len() as u64)
        {
            batch_failure = Some(CoreError::rate_limited(
                "search provider global rate limit exceeded, try again shortly",
                Some(retry_s),
            ));
            call_provider = false;
        }
        if call_provider {
            let urls: Vec<String> = misses.iter().map(|(_, u)| u.clone()).collect();
            let opts = ProviderFetchOptions {
                max_chars: batch_window.capture_chars,
                max_age_hours: if live { Some(0) } else { None },
                links,
            };
            let public = deps.search.fetch_public(&urls, opts).await;
            record_upstream_failure(deps.metrics, ROUTE_FETCH, &public);
            let mut outcome = public;
            let empty_or_error = matches!(&outcome, UpstreamOutcome::Ok(items) if items.is_empty());
            if (!matches!(&outcome, UpstreamOutcome::Ok(_)) || empty_or_error)
                && deps.search.has_key()
            {
                if let Some(retry_s) = charge_search_budget_with_short_wait(
                    deps.limits,
                    SearchEndpoint::Fetch,
                    urls.len() as u64,
                )
                .await
                {
                    batch_failure = Some(CoreError::rate_limited(
                        "search provider global rate limit exceeded, try again shortly",
                        Some(retry_s),
                    ));
                    outcome = UpstreamOutcome::Ok(Vec::new());
                } else {
                    let keyed = deps.search.fetch_keyed(&urls, opts).await;
                    record_upstream_failure(deps.metrics, ROUTE_FETCH, &keyed);
                    outcome = keyed;
                    provider_label = "search-keyed";
                }
            }
            match outcome {
                UpstreamOutcome::Ok(items) => fetched = items,
                other => {
                    batch_failure = Some(failure_to_core_error(fetch_failure(other, "fetch")));
                }
            }
        }
    }

    // Reserve every exact URL match before pairing anything else. Without
    // that reservation a provider that resolves redirects (it echoes the
    // final URL, e.g. /index.html -> /axum/) could hand one URL's page to
    // another's slot. Only when the leftovers are 1:1 is positional pairing
    // safe, and then the order is the provider's request order.
    let mut assigned: Vec<Option<crate::upstream::ProviderFetchItem>> = Vec::new();
    assigned.resize_with(misses.len(), || None);
    for (slot, (_, url)) in misses.iter().enumerate() {
        let exact = fetched
            .iter()
            .position(|it| it.url.as_deref() == Some(url.as_str()));
        if let Some(pos) = exact {
            assigned[slot] = Some(fetched.remove(pos));
        }
    }
    let unmatched: Vec<usize> = assigned
        .iter()
        .enumerate()
        .filter(|(_, slot)| slot.is_none())
        .map(|(i, _)| i)
        .collect();
    if !fetched.is_empty() && fetched.len() == unmatched.len() {
        for (slot, item) in unmatched.into_iter().zip(fetched.drain(..)) {
            assigned[slot] = Some(item);
        }
    }

    for ((index, url), item) in misses.into_iter().zip(assigned) {
        let Some(item) = item else {
            let err = batch_failure
                .as_ref()
                .map(batch_error)
                .unwrap_or_else(|| BatchFetchError {
                    code: "upstream_error".into(),
                    message: "search provider returned no page for this URL".into(),
                });
            results[index] = Some(BatchFetchItem {
                url,
                page: None,
                error: Some(err),
            });
            continue;
        };
        if item.error.is_some() {
            results[index] = Some(BatchFetchItem {
                url,
                page: None,
                error: Some(BatchFetchError {
                    code: "upstream_error".into(),
                    message: "search provider reported an error for this URL".into(),
                }),
            });
            continue;
        }
        let Some(page) = provider_page(vec![item], provider_label) else {
            results[index] = Some(BatchFetchItem {
                url,
                page: None,
                error: Some(BatchFetchError {
                    code: "upstream_error".into(),
                    message: "search provider returned no usable page".into(),
                }),
            });
            continue;
        };
        let hash = Store::url_hash(&url);
        let mut outcome = page_as_outcome(page, url.clone(), batch_window, links);
        deps.metrics.record_provider(ROUTE_FETCH, &outcome.provider);
        if use_cache {
            cache_page(deps, &hash, &outcome);
        }
        outcome.evidence_id = save_fetch_evidence(
            deps,
            &outcome.url,
            outcome.final_url.as_deref(),
            outcome.title.as_deref(),
            evidence_source_from_provider(&outcome.provider),
            &outcome.markdown,
            outcome.truncated,
            outcome.published_at.as_deref(),
            None,
            Some(outcome.offset),
        );
        outcome.served_at = now_secs();
        results[index] = Some(BatchFetchItem {
            url,
            page: Some(outcome),
            error: None,
        });
    }

    Ok(BatchFetchOutcome {
        provider: "search".into(),
        results: results.into_iter().flatten().collect(),
    })
}

#[derive(Debug, Clone, Copy)]
struct BatchDefaults {
    max_age_s: Option<u64>,
    links: Option<u32>,
    raw: bool,
    offset: u64,
    max_chars: Option<u32>,
}

/// Charge provider budget for a fallback leg that is already committed to
/// running (for example after the public endpoint failed). A short
/// per-second wait is worth paying inside the same logical operation;
/// retrying the whole operation would repeat the public call and can
/// starve the keyed fallback forever behind its own retries. Long hourly
/// waits still fail immediately.
async fn charge_search_budget_with_short_wait(
    limits: &UpstreamLimits,
    endpoint: SearchEndpoint,
    pages: u64,
) -> Option<u64> {
    for _ in 0..3 {
        match limits.charge_search_global(endpoint, pages) {
            None => return None,
            Some(retry) if retry <= 2 => {
                tokio::time::sleep(std::time::Duration::from_secs(retry.max(1))).await;
            }
            Some(retry) => return Some(retry),
        }
    }
    limits.charge_search_global(endpoint, pages)
}

/// A mixed batch should not consume the whole per-second provider budget
/// and then fail its own remaining operations. Only the gateway's internal
/// search-provider budget is paced here; upstream 429s and Firecrawl limits
/// still surface to the caller unchanged.
fn batch_provider_budget_retry(err: &CoreError) -> Option<u64> {
    match err {
        CoreError::RateLimited {
            message,
            retry_after_s,
        } if message.starts_with("search provider global rate limit exceeded") => {
            let wait = retry_after_s.unwrap_or(1);
            // Only a per-second window is worth waiting for inside the
            // batch. An hourly exhaustion must fail fast so the item does
            // not occupy a concurrency slot needed by quota-free raw fetches.
            (wait <= 2).then_some(wait.max(1))
        }
        _ => None,
    }
}

async fn run_batch_item(
    deps: &Deps<'_>,
    index: usize,
    item: BatchItemRequest,
    defaults: BatchDefaults,
) -> BatchItemOutcome {
    let has_url = item
        .url
        .as_deref()
        .map(|u| !u.trim().is_empty())
        .unwrap_or(false);
    let has_query = item
        .query
        .as_deref()
        .map(|q| !q.trim().is_empty())
        .unwrap_or(false);
    if has_url == has_query {
        return BatchItemOutcome {
            index,
            kind: "invalid".into(),
            url: item.url,
            query: item.query,
            search: None,
            page: None,
            error: Some(BatchFetchError {
                code: "bad_input".into(),
                message: "each batch item must contain exactly one of url or query".into(),
            }),
        };
    }

    if has_query {
        let query = item.query.clone().unwrap_or_default();
        let req = SearchRequest {
            query: query.clone(),
            limit: item.limit,
            site: item.site,
            published_after: item.published_after,
            published_before: item.published_before,
            indexed_after: item.indexed_after,
            indexed_before: item.indexed_before,
            exclude_domains: item.exclude_domains,
            mode: item.mode,
            snippet_max_length: item.snippet_max_length,
            sort: item.sort,
            offset: item.offset.unwrap_or(0),
        };
        let mut retries = 0u8;
        let result = loop {
            let result = search(deps, &req).await;
            match result {
                Err(err) if retries < 3 && batch_provider_budget_retry(&err).is_some() => {
                    let delay = batch_provider_budget_retry(&err).unwrap_or(1);
                    retries += 1;
                    tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                }
                other => break other,
            }
        };
        return match result {
            Ok(outcome) => BatchItemOutcome {
                index,
                kind: "search".into(),
                url: None,
                query: Some(query),
                search: Some(outcome),
                page: None,
                error: None,
            },
            Err(err) => BatchItemOutcome {
                index,
                kind: "search".into(),
                url: None,
                query: Some(query),
                search: None,
                page: None,
                error: Some(batch_error(&err)),
            },
        };
    }

    let url = item.url.clone().unwrap_or_default();
    let req = FetchRequest {
        url: url.clone(),
        max_age_s: item.max_age_s.or(defaults.max_age_s),
        links: item.links.or(defaults.links),
        raw: item.raw.unwrap_or(defaults.raw),
        offset: item.offset.unwrap_or(defaults.offset),
        max_chars: item.max_chars.or(defaults.max_chars),
    };
    let mut retries = 0u8;
    let result = loop {
        let result = fetch(deps, &req).await;
        match result {
            Err(err) if retries < 3 && batch_provider_budget_retry(&err).is_some() => {
                let delay = batch_provider_budget_retry(&err).unwrap_or(1);
                retries += 1;
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            }
            other => break other,
        }
    };
    match result {
        Ok(outcome) => BatchItemOutcome {
            index,
            kind: "fetch".into(),
            url: Some(url),
            query: None,
            search: None,
            page: Some(outcome),
            error: None,
        },
        Err(err) => BatchItemOutcome {
            index,
            kind: "fetch".into(),
            url: Some(url),
            query: None,
            search: None,
            page: None,
            error: Some(batch_error(&err)),
        },
    }
}

/// Mixed search/fetch batch: up to 20 independent operations in one HTTP
/// call. Operations run concurrently (bounded at five at a time) and one
/// failed item never fails the batch.
pub async fn research_batch(
    deps: &Deps<'_>,
    req: &BatchRequest,
) -> Result<BatchOutcome, CoreError> {
    let defaults = BatchDefaults {
        max_age_s: req.max_age_s,
        links: req.links,
        raw: req.raw,
        offset: req.offset,
        max_chars: req.max_chars,
    };
    let mut operations: Vec<BatchItemRequest> = Vec::new();
    if let Some(items) = &req.items {
        operations.extend(items.iter().cloned());
    }
    if let Some(urls) = &req.urls {
        operations.extend(urls.iter().map(|url| BatchItemRequest {
            url: Some(url.clone()),
            ..Default::default()
        }));
    }
    if let Some(queries) = &req.queries {
        operations.extend(queries.iter().map(|query| BatchItemRequest {
            query: Some(query.clone()),
            ..Default::default()
        }));
    }
    if operations.is_empty() {
        return Err(CoreError::BadInput(
            "batch must contain at least one URL or query".into(),
        ));
    }
    if operations.len() > 20 {
        return Err(CoreError::BadInput(
            "batch accepts at most 20 URLs or queries per call".into(),
        ));
    }

    use futures_util::StreamExt;
    let total = operations.len();
    let mut slots: Vec<Option<BatchItemOutcome>> = Vec::new();
    slots.resize_with(total, || None);
    let mut stream = futures_util::stream::iter(
        operations
            .into_iter()
            .enumerate()
            .map(|(index, item)| async move { run_batch_item(deps, index, item, defaults).await }),
    )
    .buffer_unordered(5);
    while let Some(outcome) = stream.next().await {
        let index = outcome.index;
        if index < slots.len() {
            slots[index] = Some(outcome);
        }
    }

    Ok(BatchOutcome {
        results: slots.into_iter().flatten().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
fn save_fetch_evidence(
    deps: &Deps<'_>,
    url: &str,
    final_url: Option<&str>,
    title: Option<&str>,
    source: &str,
    markdown: &str,
    truncated: Option<bool>,
    published_at: Option<&str>,
    origin_fetched_at: Option<i64>,
    partial_offset: Option<u64>,
) -> Option<String> {
    if markdown.trim().is_empty() {
        return None;
    }
    let partial_offset = partial_offset.filter(|offset| *offset > 0);
    let snippet = partial_offset.map(|offset| {
        format!(
            "Partial capture starting at character offset {} of the source page",
            offset
        )
    });
    // A nonzero-offset suffix is never complete evidence for the page,
    // even when it is the final window of that page.
    let evidence_truncated = if partial_offset.is_some() {
        Some(true)
    } else {
        truncated
    };
    // A partial capture is not interchangeable evidence for identical text
    // found elsewhere or at another window: fold URL and offset into the
    // dedup key while storing only the fetched text itself.
    let partial_hash_input = partial_offset.map(|offset| {
        format!(
            "{}
[partial-offset:{}]
{}",
            url, offset, markdown
        )
    });
    let hashed_content = partial_hash_input.as_deref().unwrap_or(markdown);
    let preserve_snippet = partial_offset.is_some();
    let result = match (origin_fetched_at, preserve_snippet) {
        (None, false) => deps.store.evidence_put(
            deps.agent,
            hashed_content,
            url,
            final_url,
            title,
            snippet.as_deref(),
            published_at,
            source,
            markdown,
            evidence_truncated,
        ),
        (None, true) => deps.store.evidence_put_preserving_snippet(
            deps.agent,
            hashed_content,
            url,
            final_url,
            title,
            snippet.as_deref(),
            published_at,
            source,
            markdown,
            evidence_truncated,
        ),
        (Some(origin), false) => deps.store.evidence_put_preserving_fetch_time(
            deps.agent,
            hashed_content,
            url,
            final_url,
            title,
            snippet.as_deref(),
            published_at,
            source,
            markdown,
            evidence_truncated,
            origin,
        ),
        (Some(origin), true) => deps.store.evidence_put_preserving_fetch_time_and_snippet(
            deps.agent,
            hashed_content,
            url,
            final_url,
            title,
            snippet.as_deref(),
            published_at,
            source,
            markdown,
            evidence_truncated,
            origin,
        ),
    };
    match result {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::warn!(event = "evidence_save_failed", error = %e, "evidence");
            None
        }
    }
}

/// The "content" a light (search-result) evidence row hashes over.
pub(crate) fn light_content_input(url: &str, title: &str, snippet: &str) -> String {
    format!("{}\n{}\n{}", url, title, snippet)
}

/// Save every search result as LIGHT evidence (url, title, snippet,
/// published_at — no full fetch of the page, per the Fable auto-fetch
/// ban). Best-effort: a failure never fails the search response.
fn save_search_evidence(deps: &Deps<'_>, results: &mut [SearchResult]) {
    for r in results {
        let input = light_content_input(&r.url, &r.title, &r.snippet);
        match deps.store.evidence_put(
            deps.agent,
            &input,
            &r.url,
            None,
            Some(&r.title),
            Some(&r.snippet),
            r.published_at.as_deref(),
            "search",
            "",
            None, // light rows carry no capture (nothing was fetched)
        ) {
            Ok(id) => r.evidence_id = Some(id),
            Err(e) => {
                tracing::warn!(event = "evidence_save_failed", error = %e, "evidence");
            }
        }
    }
}

// ---------------------------- request / outcome wire types ---------------

/// POST /v1/research/evidence — manual evidence upload by an agent.
#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceManualRequest {
    pub url: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    #[serde(default)]
    pub markdown: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceSavedOutcome {
    pub id: String,
}

/// POST /v1/research/evidence/search — full-text search over the
/// evidence store (NEVER the upstream search; /v1/research/search is
/// that one).
#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceSearchRequest {
    #[serde(default)]
    pub workspace: Option<String>,
    pub query: String,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceSearchOutcome {
    pub workspace: String,
    pub query: String,
    pub total: usize,
    pub results: Vec<crate::store::EvidenceSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceListOutcome {
    pub workspace: String,
    pub total: usize,
    pub evidence: Vec<crate::store::EvidenceSummary>,
}

/// PATCH /v1/research/evidence/{id} — metadata correction only:
/// title and/or snippet. A field absent from the body (or JSON null)
/// is left unchanged; `Some("")` clears the stored value. The id, url,
/// markdown and content_hash are NEVER modified (the id is derived
/// from the content_hash; changing either would break id stability
/// and dedup).
#[derive(Debug, Clone, Deserialize)]
pub struct EvidencePatchRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    /// Program tag (retention, Tugas 3 P1): link this evidence to a
    /// bug-bounty program's retention policy. "" clears the tag.
    #[serde(default)]
    pub program: Option<String>,
}

/// POST /v1/research/monitor — register a URL for manual monitoring.
#[derive(Debug, Clone, Deserialize)]
pub struct MonitorCreateRequest {
    pub url: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub check_interval_s: Option<i64>,
    /// Optional ignore pattern (P2 #5): a plain substring. Lines that
    /// contain it are excluded from the change hash AND from the check
    /// diff, so noisy parts (timestamps, counters, random UUIDs) do not
    /// trigger false changes. Changing it later means delete + re-create
    /// (there is no monitor PATCH endpoint).
    #[serde(default)]
    pub ignore_pattern: Option<String>,
}

/// One added/removed line of a monitor check diff.
#[derive(Debug, Clone, Serialize)]
pub struct MonitorDiffEntry {
    /// "removed" (present in the previous capture, gone now) or "added".
    pub kind: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MonitorCheckOutcome {
    pub changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_hash: Option<String>,
    pub new_hash: String,
    pub fetched_at: u64,
    /// Evidence id of the PREVIOUS successful check's capture — the old
    /// side of the diff (P2 #5). Absent on the first check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_evidence_id: Option<String>,
    /// Evidence id of THIS check's capture — the new side of the diff.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_evidence_id: Option<String>,
    /// Added/removed lines between the previous capture and this one
    /// (empty when nothing changed). Capped at MAX_DIFF_LINES entries /
    /// MAX_DIFF_CHARS content characters.
    pub diff: Vec<MonitorDiffEntry>,
    /// True when the diff above was cut short by the caps.
    pub diff_truncated: bool,
}

/// The workspace an evidence request operates on: ALWAYS the
/// authenticated agent's own workspace. The legacy `?workspace=`
/// query parameter is accepted for API compatibility but IGNORED
/// (D1, gateway-test 2026-11-30): list endpoints must not let one
/// agent read — or, on GET retention, SWEEP — another workspace's
/// data; the detail endpoints were already strictly agent-scoped.
fn resolve_workspace(deps: &Deps<'_>, _requested: Option<&str>) -> String {
    deps.agent.to_string()
}

fn evidence_limit(limit: Option<u32>) -> Result<u32, CoreError> {
    match limit {
        None => Ok(EVIDENCE_DEFAULT_LIMIT),
        Some(l) if (1..=EVIDENCE_MAX_LIMIT).contains(&l) => Ok(l),
        Some(_) => Err(CoreError::BadInput(format!(
            "limit must be between 1 and {}",
            EVIDENCE_MAX_LIMIT
        ))),
    }
}

fn store_error(message: String) -> CoreError {
    CoreError::upstream(format!("evidence store failure: {}", message))
}

// ---------------------------- evidence operations -----------------------

/// POST /v1/research/evidence — manual evidence. The content hashed for
/// dedup is the markdown when provided, otherwise url+title+snippet
/// (the light form). Markdown is capped at MAX_MARKDOWN_CHARS.
///
/// `visibility`/`entity` are written in the SAME transaction as the row.
/// A save that dedups onto an existing team-shared row therefore never
/// publishes the replacement title or snippet before the row is narrowed
/// to private: readers in another workspace see the old text or the new
/// text under the new share level, never a mix.
pub fn evidence_save_manual_scoped(
    deps: &Deps<'_>,
    req: &EvidenceManualRequest,
    visibility: Option<&str>,
    entity: Option<&str>,
) -> Result<EvidenceSavedOutcome, CoreError> {
    if parse_http_url(&req.url).is_none() {
        return Err(CoreError::BadInput(
            "url must be an absolute http/https URL".into(),
        ));
    }
    let source = match req.source.as_deref().map(str::trim) {
        None | Some("") | Some("manual") => "manual",
        Some("search") => "search",
        Some("firecrawl") => "firecrawl",
        Some(other) => {
            return Err(CoreError::BadInput(format!(
                "source must be search, firecrawl, or manual (got {})",
                other
            )))
        }
    };
    let (markdown, markdown_truncated) = req
        .markdown
        .as_deref()
        .map(truncate_chars)
        .unwrap_or((String::new(), false));
    let hashed_input = if markdown.is_empty() {
        light_content_input(
            &req.url,
            req.title.as_deref().unwrap_or(""),
            req.snippet.as_deref().unwrap_or(""),
        )
    } else {
        markdown.clone()
    };
    let id = deps
        .store
        .evidence_put_with_intel(
            deps.agent,
            &hashed_input,
            &req.url,
            None,
            req.title.as_deref(),
            req.snippet.as_deref(),
            None,
            source,
            &markdown,
            Some(markdown_truncated),
            visibility,
            entity,
        )
        .map_err(store_error)?;
    Ok(EvidenceSavedOutcome { id })
}

/// Convenience wrapper with no intel fields; the endpoint calls
/// `evidence_save_manual_scoped` directly so share/entity land in the same
/// transaction.
#[cfg(test)]
pub fn evidence_save_manual(
    deps: &Deps<'_>,
    req: &EvidenceManualRequest,
) -> Result<EvidenceSavedOutcome, CoreError> {
    evidence_save_manual_scoped(deps, req, None, None)
}

/// GET /v1/research/evidence/{id} — the full evidence record,
/// workspace-scoped: ONLY the caller's own evidence is returned.
/// Unknown id OR another workspace's evidence -> 404 with the same
/// message as PATCH/DELETE (no cross-workspace existence leak).
/// Every successful read is recorded as an "access" audit event
/// (who/what/when only — never any evidence content); an audit
/// failure fails the read, so no full-evidence read ever bypasses
/// the audit log.
pub fn evidence_get(deps: &Deps<'_>, id: &str) -> Result<crate::store::Evidence, CoreError> {
    let evidence = deps
        .store
        .evidence_get_visible(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("evidence {} not found", id)))?;
    deps.store
        .audit_event_put(
            deps.agent,
            id,
            crate::store::AUDIT_ACTION_ACCESS,
            deps.agent,
        )
        .map_err(store_error)?;
    Ok(evidence)
}

/// GET /v1/research/evidence — latest evidence for a workspace.
pub fn evidence_list(
    deps: &Deps<'_>,
    workspace: Option<&str>,
    limit: Option<u32>,
    since: Option<i64>,
) -> Result<EvidenceListOutcome, CoreError> {
    let workspace = resolve_workspace(deps, workspace);
    let limit = evidence_limit(limit)?;
    if let Some(since) = since {
        if since < 0 {
            return Err(CoreError::BadInput(
                "since must be a unix timestamp (seconds)".into(),
            ));
        }
    }
    let (evidence, total) = deps
        .store
        .evidence_list(&workspace, limit, since)
        .map_err(store_error)?;
    Ok(EvidenceListOutcome {
        workspace,
        total,
        evidence,
    })
}

/// POST /v1/research/evidence/search — FTS5 over title+snippet+markdown,
/// ALWAYS scoped to one workspace.
pub fn evidence_search(
    deps: &Deps<'_>,
    req: &EvidenceSearchRequest,
) -> Result<EvidenceSearchOutcome, CoreError> {
    let query = req.query.trim();
    if query.is_empty() {
        return Err(CoreError::BadInput(
            "query is required (non-empty string)".into(),
        ));
    }
    let limit = evidence_limit(req.limit)?;
    let workspace = resolve_workspace(deps, req.workspace.as_deref());
    let (results, total) = deps
        .store
        .evidence_search(&workspace, query, limit)
        .map_err(store_error)?;
    Ok(EvidenceSearchOutcome {
        workspace,
        query: query.to_string(),
        total,
        results,
    })
}

/// PATCH /v1/research/evidence/{id} — title/snippet/program correction
/// for one evidence row in the CALLER's workspace (workspace-scoped,
/// same as GET and DELETE). Body without title, snippet or program
/// -> 400; unknown id OR another workspace's evidence -> 404 with an
/// identical message (no cross-workspace existence leak). program ""
/// clears the tag (untagged -> never purged by retention). Returns
/// the updated record, same shape as GET.
///
/// The endpoint now goes through `intel::patch_with_intel`, which writes
/// metadata, share and entity in one transaction; this metadata-only path
/// stays as the unit-tested baseline for the PATCH semantics.
#[cfg(test)]
pub fn evidence_patch(
    deps: &Deps<'_>,
    id: &str,
    req: &EvidencePatchRequest,
) -> Result<crate::store::Evidence, CoreError> {
    if req.title.is_none() && req.snippet.is_none() && req.program.is_none() {
        return Err(CoreError::BadInput(
            "body must include at least one of title, snippet, or program".into(),
        ));
    }
    let updated = deps
        .store
        .evidence_update_meta(
            deps.agent,
            id,
            req.title.as_deref().map(str::trim),
            req.snippet.as_deref().map(str::trim),
            req.program.as_deref().map(str::trim),
        )
        .map_err(store_error)?;
    if !updated {
        return Err(CoreError::NotFound(format!("evidence {} not found", id)));
    }
    deps.store
        .evidence_get(id)
        .ok_or_else(|| CoreError::NotFound(format!("evidence {} not found", id)))
}

/// DELETE /v1/research/evidence/{id} — remove one evidence row from the
/// CALLER's workspace. Refuses with 409 while any finding in the same
/// workspace still cites it (evidence_ids): the caller must verify or
/// remove the reference first, findings are never silently broken.
/// Unknown id OR another workspace's evidence -> 404. The FTS row is
/// removed by the evidence_ad trigger.
pub fn evidence_delete(deps: &Deps<'_>, id: &str) -> Result<(), CoreError> {
    match deps
        .store
        .evidence_delete(deps.agent, id)
        .map_err(store_error)?
    {
        crate::store::EvidenceDeleteOutcome::Deleted => Ok(()),
        crate::store::EvidenceDeleteOutcome::NotFound => {
            Err(CoreError::NotFound(format!("evidence {} not found", id)))
        }
        crate::store::EvidenceDeleteOutcome::ReferencedByFindings(n) => {
            Err(CoreError::Conflict(format!(
                "evidence {} is still referenced by {} finding(s); \
                 verify or remove the reference(s) first",
                id, n
            )))
        }
    }
}

// ---------------------------- evidence intake review ---------------------

/// POST /v1/research/evidence/intake-review — review a bounty-evidence
/// submission BEFORE it is stored. All redaction happens LOCALLY, in
/// this process: the intake path performs no network I/O of any kind
/// (no upstream fetch, and never an external LLM call — bounty
/// evidence is not forwarded to third parties by default). Only the
/// approved minimum version (the locally redacted text) ever reaches
/// the database, the FTS index or the logs; raw submission content is
/// never stored or logged.
#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceIntakeReviewRequest {
    pub url: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    #[serde(default)]
    pub markdown: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    /// Caller declares the submission is a SYNTHETIC illustration
    /// (mock-up / generated), not real captured evidence. Synthetic
    /// evidence is stored only with a mandatory label so a triager
    /// can never mistake it for the real thing.
    #[serde(default)]
    pub synthetic: Option<bool>,
    /// Caller declares the submission contains private data (e.g.
    /// patient names — OneDoc program rule). Declared or detected,
    /// the submission is never stored as-is: real evidence is held
    /// for a redacted version (409), synthetic evidence is rejected
    /// outright (400).
    #[serde(default)]
    pub contains_private_data: Option<bool>,
}

/// Counts of the local redactions applied before storing. Counts
/// only — never the redacted content itself.
#[derive(Debug, Clone, Serialize)]
pub struct IntakeRedactionCounts {
    pub emails: usize,
    pub phone_numbers: usize,
    pub ip_addresses: usize,
    pub url_parameters: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceIntakeReviewOutcome {
    pub id: String,
    /// Always "stored" on the success path — a hold is a 409
    /// CoreError::Conflict and a rejection a 400 CoreError::BadInput,
    /// so nothing is ever stored silently.
    pub decision: String,
    pub synthetic: bool,
    /// True when the mandatory synthetic label was applied (or was
    /// already present) — synthetic evidence can only be stored
    /// labeled.
    pub synthetic_labeled: bool,
    pub redactions: IntakeRedactionCounts,
    /// Always false on this path: intake review NEVER forwards the
    /// submission to an external LLM (or any external service).
    pub llm_forwarded: bool,
}

/// Lowercase markers that signal private data the gateway must not
/// store unredacted — patient names first (OneDoc bug-bounty rule:
/// an attachment containing patient names is held / rejected), plus
/// the common medical-record labels.
const PRIVATE_DATA_MARKERS: [&str; 7] = [
    "patient:",
    "patient name:",
    "pasien:",
    "nama pasien:",
    "mrn:",
    "medical record:",
    "rekam medis:",
];

/// Label prepended to the title of every stored synthetic evidence
/// row (and used as the title when none was given).
pub(crate) const SYNTHETIC_LABEL: &str = "[SYNTHETIC ILLUSTRATION]";
/// Header prepended to the markdown of every stored synthetic
/// evidence row, so a triager reading the capture cannot mistake
/// it for real evidence.
pub(crate) const SYNTHETIC_MARKDOWN_HEADER: &str =
    "SYNTHETIC ILLUSTRATION — bukan bukti asli (generated for illustration, not real evidence).";

/// True when the text already carries a synthetic label (idempotent:
/// relabeling a labeled submission never duplicates the label).
fn has_synthetic_label(text: &str) -> bool {
    text.to_ascii_lowercase().contains("synthetic")
}

/// True when the text carries a private-data marker — a patient-name
/// label followed by a non-empty value on the same line. This is the
/// OneDoc hold/reject trigger; it is detected locally, character by
/// character, with no regex engine and no external call.
fn contains_private_data_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for marker in PRIVATE_DATA_MARKERS {
        if let Some(pos) = lower.find(marker) {
            // A value on the same line as the marker; an empty line
            // right after the label means no value was given.
            let rest = lower[pos + marker.len()..].trim_start_matches([' ', '\t']);
            if let Some(c) = rest.chars().next() {
                if c != '\n' && c != '\r' {
                    return true;
                }
            }
        }
    }
    false
}

/// Characters allowed in the local part of an email address.
fn is_email_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '%')
}

/// Locally replace every email address with [REDACTED:email].
/// Returns the redacted text plus the number of replacements.
fn redact_emails(text: &str) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut count = 0;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' {
            let local_len = out.iter().rev().take_while(|c| is_email_char(**c)).count();
            let mut j = i + 1;
            let mut dots = 0;
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric() || chars[j] == '.' || chars[j] == '-')
            {
                if chars[j] == '.' {
                    dots += 1;
                }
                j += 1;
            }
            let domain = &chars[i + 1..j];
            let has_alpha = domain.iter().any(|c| c.is_ascii_alphabetic());
            if local_len > 0 && domain.len() >= 3 && dots >= 1 && has_alpha {
                out.truncate(out.len() - local_len);
                out.extend(SYNTHETIC_EMAIL_PLACEHOLDER.chars());
                count += 1;
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    (out.into_iter().collect(), count)
}

const SYNTHETIC_EMAIL_PLACEHOLDER: &str = "[REDACTED:email]";
const SYNTHETIC_PHONE_PLACEHOLDER: &str = "[REDACTED:phone]";
const SYNTHETIC_IP_PLACEHOLDER: &str = "[REDACTED:ip]";

/// True for a candidate run that is actually an IPv4 literal: four
/// 1-3 digit groups, each <= 255, not embedded in a longer digit/dot
/// run (so version strings keep their shape unless they look like an
/// address).
fn redact_ipv4_addresses(text: &str) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut count = 0;
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let prev = out.last().copied().unwrap_or(' ');
            if prev.is_ascii_digit() || prev == '.' {
                out.push(chars[i]);
                i += 1;
                continue;
            }
            // Try to read four dot-separated 1-3 digit groups.
            let mut j = i;
            let mut groups: Vec<u32> = Vec::new();
            let mut ok = true;
            for g in 0..4 {
                let start = j;
                while j < chars.len() && chars[j].is_ascii_digit() && j - start < 3 {
                    j += 1;
                }
                let digits = &chars[start..j];
                if digits.is_empty() {
                    ok = false;
                    break;
                }
                let value: u32 = digits.iter().collect::<String>().parse().unwrap_or(999);
                groups.push(value);
                if g < 3 {
                    if j < chars.len() && chars[j] == '.' {
                        j += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            // The char right after the address must not extend it. A
            // trailing '.' only extends the address when MORE digits
            // follow (a longer dotted run, e.g. a version string
            // "1.2.3.4.5"); a sentence-final '.' does not — the IP is
            // still redacted, and as an IP (C1, gateway-test
            // 2026-11-30: it used to fall through to the phone
            // redactor and be mislabeled [REDACTED:phone]).
            let after_ok = match chars.get(j) {
                None => true,
                Some('.') => !chars
                    .get(j + 1)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false),
                Some(c) => !c.is_ascii_digit(),
            };
            if ok && groups.iter().all(|g| *g <= 255) && after_ok {
                out.extend(SYNTHETIC_IP_PLACEHOLDER.chars());
                count += 1;
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    (out.into_iter().collect(), count)
}

/// True when the candidate run looks like a calendar date (ISO or
/// dd-mm-yyyy) — dates are evidence metadata, not phone numbers, and
/// are kept.
fn looks_like_date(digits: usize, chars: &[char], start: usize, end: usize) -> bool {
    let run: String = chars[start..end].iter().collect();
    let parts: Vec<&str> = run.trim_start_matches('+').split(['-', '/', '.']).collect();
    if digits != 8 || parts.len() != 3 {
        return false;
    }
    let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    // yyyy-mm-dd / yyyy.mm.dd / yyyy/mm/dd
    if lens == [4, 2, 2] {
        return true;
    }
    // dd-mm-yyyy / dd.mm.yyyy (and the 2-digit-year forms)
    lens == [2, 2, 4] || lens == [2, 2, 2]
}

/// True when the candidate run starting at `start` is prefixed by a
/// vulnerability-identifier tag (CVE-, GHSA-, RUSTSEC-, case-
/// insensitive): the digits after the tag are an identifier, not a
/// phone number (B3b, gateway-test 2026-11-30 — "CVE-2020-26235"
/// must survive redaction as a citation).
fn has_advisory_id_prefix(chars: &[char], start: usize) -> bool {
    if start == 0 || chars[start - 1] != '-' {
        return false;
    }
    // Collect the identifier tag letters before the dash.
    let mut k = start - 1;
    while k > 0 && chars[k - 1].is_ascii_alphanumeric() {
        k -= 1;
    }
    let tag: String = chars[k..start - 1]
        .iter()
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(tag.as_str(), "cve" | "ghsa" | "rustsec")
}

/// Locally replace phone numbers with [REDACTED:phone]. A candidate
/// is a run of digits with optional single separators (space, dash,
/// dot, parentheses), optionally led by '+', containing at least 7
/// digits — and only when it carries a '+' or at least one separator
/// (a bare long number is more often an order id; over-redaction is
/// the safe direction but bare runs stay readable). Dates are kept,
/// and so are advisory identifiers (CVE-/GHSA-/RUSTSEC-). B3
/// (gateway-test 2026-11-30): a BARE run of 10-13 digits led by "08"
/// is redacted too — Indonesian mobile numbers are commonly written
/// plain ("0812345678901"). TRADE-OFF: bare runs are kept unless
/// they start with "08" and are 10-13 digits long; order ids,
/// timestamps and other long numeric identifiers rarely start with
/// "08" while an Indonesian mobile number always does, so the false
/// -positive risk is limited to 08-prefixed identifiers of exactly
/// that length. Runs outside that shape (14+ digits, other
/// prefixes) stay readable.
fn redact_phone_numbers(text: &str) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut count = 0;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let is_lead = c == '+' || c.is_ascii_digit();
        if !is_lead {
            out.push(c);
            i += 1;
            continue;
        }
        // Read the candidate run: +, digits and single separators.
        let mut j = i;
        let mut digits = 0;
        let mut separators = 0;
        let mut plus = false;
        while j < chars.len() {
            let c = chars[j];
            if c == '+' && j == i && digits == 0 {
                plus = true;
                j += 1;
                continue;
            }
            if c.is_ascii_digit() {
                digits += 1;
                j += 1;
                continue;
            }
            if matches!(c, ' ' | '-' | '.' | '(' | ')')
                && j + 1 < chars.len()
                && (chars[j + 1].is_ascii_digit() || (plus && chars[j + 1] == '+'))
            {
                separators += 1;
                j += 1;
                continue;
            }
            break;
        }
        let enough = digits >= 7 && (plus || separators >= 1);
        // B3: a bare Indonesian mobile number (see the doc comment).
        let bare_mobile = !plus
            && separators == 0
            && (10..=13).contains(&digits)
            && chars[i] == '0'
            && chars.get(i + 1) == Some(&'8');
        let date = looks_like_date(digits, &chars, i, j);
        let advisory_id = has_advisory_id_prefix(&chars, i);
        if (enough || bare_mobile) && !date && !advisory_id {
            out.extend(SYNTHETIC_PHONE_PLACEHOLDER.chars());
            count += 1;
            i = j;
        } else {
            // Keep the whole rejected run atomically: re-testing it
            // from its second character could redact the tail of a
            // date (e.g. "2024-01-15" leaving "024-01-15" behind).
            out.extend(chars[i..j].iter());
            i = j;
        }
    }
    (out.into_iter().collect(), count)
}

/// Query-parameter keys (substring match, lowercase) whose values
/// are credentials or identifiers: redacted from stored URLs so a
/// signed link never enters the evidence store.
const SENSITIVE_URL_PARAM_SUBSTRINGS: [&str; 11] = [
    "token",
    "key",
    "session",
    "auth",
    "password",
    "passwd",
    "secret",
    "signature",
    "sig",
    "jwt",
    "code",
];

/// Locally redact credential-bearing query parameters from a URL
/// ("?token=abc&foo=1" -> "?token=[REDACTED]&foo=1"). Returns the
/// redacted URL plus the number of values replaced.
fn redact_url_parameters(url: &str) -> (String, usize) {
    let Some(qpos) = url.find('?') else {
        return (url.to_string(), 0);
    };
    let (base, query) = url.split_at(qpos + 1);
    let mut count = 0;
    let mut kept: Vec<String> = Vec::new();
    for pair in query.split('&') {
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key_lower = k.to_ascii_lowercase();
        if SENSITIVE_URL_PARAM_SUBSTRINGS
            .iter()
            .any(|s| key_lower.contains(s))
            && !v.is_empty()
        {
            kept.push(format!("{}=[REDACTED]", k));
            count += 1;
        } else {
            kept.push(pair.to_string());
        }
    }
    (format!("{}{}", base, kept.join("&")), count)
}

/// Locally redact credential-bearing query parameters from EVERY
/// http(s) URL embedded in free text (markdown, snippet, title) —
/// B2, gateway-test 2026-11-30: a signed link pasted into the body
/// of an evidence must not enter the store either. The URL run ends
/// at whitespace or an enclosing delimiter (quotes, brackets,
/// backtick). Returns the text plus the number of parameter values
/// replaced.
fn redact_urls_in_text(text: &str) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut count = 0;
    let mut i = 0;
    while i < chars.len() {
        let head: String = chars[i..].iter().take(8).collect();
        let scheme_len = if head.starts_with("https://") {
            8
        } else if head.starts_with("http://") {
            7
        } else {
            out.push(chars[i]);
            i += 1;
            continue;
        };
        let mut j = i + scheme_len;
        while j < chars.len() {
            let c = chars[j];
            if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '`') {
                break;
            }
            j += 1;
        }
        let url: String = chars[i..j].iter().collect();
        let (redacted, n) = redact_url_parameters(&url);
        count += n;
        out.extend(redacted.chars());
        i = j;
    }
    (out.into_iter().collect(), count)
}

/// POST /v1/research/evidence/intake-review — local pre-storage review
/// of a bounty-evidence submission (T2/P0):
///
/// 1. Private data check (patient names etc., declared OR detected
///    locally): real evidence is HELD — 409, nothing stored, the
///    caller is asked for a redacted version (OneDoc rule: an
///    attachment containing patient names never enters the store);
///    a SYNTHETIC submission carrying private data is REJECTED — 400,
///    nothing stored.
/// 2. Otherwise the text, URL and metadata are redacted LOCALLY
///    (emails, phone numbers, IPv4 addresses, credential-bearing URL
///    parameters) and only the redacted minimum version is stored,
///    indexed and hash-deduplicated.
/// 3. Synthetic illustrations are stored with a mandatory label
///    (title + markdown header), idempotently.
///
/// The path never calls an external service — no LLM, no fetcher.
pub fn evidence_intake_review(
    deps: &Deps<'_>,
    req: &EvidenceIntakeReviewRequest,
) -> Result<EvidenceIntakeReviewOutcome, CoreError> {
    if parse_http_url(&req.url).is_none() {
        return Err(CoreError::BadInput(
            "url must be an absolute http/https URL".into(),
        ));
    }
    let source = match req.source.as_deref().map(str::trim) {
        None | Some("") | Some("manual") => "manual",
        Some("search") => "search",
        Some("firecrawl") => "firecrawl",
        Some(other) => {
            return Err(CoreError::BadInput(format!(
                "source must be search, firecrawl, or manual (got {})",
                other
            )))
        }
    };
    let synthetic = req.synthetic.unwrap_or(false);
    let title_raw = req.title.as_deref().unwrap_or("");
    let snippet_raw = req.snippet.as_deref().unwrap_or("");
    let markdown_raw = req.markdown.as_deref().unwrap_or("");
    // Private-data check runs on the RAW submission (before redaction):
    // a patient name must be caught even when the surrounding text is
    // otherwise clean.
    let private_data = req.contains_private_data.unwrap_or(false)
        || contains_private_data_marker(&req.url)
        || contains_private_data_marker(title_raw)
        || contains_private_data_marker(snippet_raw)
        || contains_private_data_marker(markdown_raw);
    if private_data {
        if synthetic {
            // Counts only in the log — never the submission content.
            tracing::info!(
                event = "evidence_intake_review",
                decision = "rejected",
                synthetic = true,
                "synthetic submission carried private data; nothing stored"
            );
            return Err(CoreError::BadInput(
                "rejected: a synthetic evidence submission cannot contain \
                 private data (e.g. patient names); remove the private data \
                 and resubmit — nothing was stored"
                    .into(),
            ));
        }
        tracing::info!(
            event = "evidence_intake_review",
            decision = "held",
            synthetic = false,
            "submission contains private data; held for a redacted version"
        );
        return Err(CoreError::Conflict(
            "held: the submission contains private data (e.g. patient \
             names); submit a redacted version — nothing was stored"
                .into(),
        ));
    }

    // Local redaction, field by field. The url field gets the SAME
    // redaction as the text fields (B2b, gateway-test 2026-11-30):
    // credential-bearing parameters first, then email/IPv4/phone
    // anywhere else in the URL — a patient's email in a ?email= login
    // link or an internal IP as the host must not enter the store.
    // In the text fields, credential-bearing URL parameters are
    // redacted in every embedded http(s) URL first (B2), then IPv4
    // (a dotted-quad run is also a phone-shaped run; redacting IPs
    // first keeps the counts honest), then emails, then phone
    // numbers.
    let (url, url_params) = redact_url_parameters(&req.url);
    let (url, ips_u) = redact_ipv4_addresses(&url);
    let (url, emails_u) = redact_emails(&url);
    let (url, phones_u) = redact_phone_numbers(&url);
    let (title, params_t) = redact_urls_in_text(title_raw);
    let (title, ips_t) = redact_ipv4_addresses(&title);
    let (title, emails_t) = redact_emails(&title);
    let (title, phones_t) = redact_phone_numbers(&title);
    let (snippet, params_s) = redact_urls_in_text(snippet_raw);
    let (snippet, ips_s) = redact_ipv4_addresses(&snippet);
    let (snippet, emails_s) = redact_emails(&snippet);
    let (snippet, phones_s) = redact_phone_numbers(&snippet);
    let (markdown, params_m) = redact_urls_in_text(markdown_raw);
    let (markdown, ips_m) = redact_ipv4_addresses(&markdown);
    let (markdown, emails_m) = redact_emails(&markdown);
    let (markdown, phones_m) = redact_phone_numbers(&markdown);
    // Redact first, then cap: a partial pattern at the cut edge of a
    // 20k-character capture is still redacted before truncation.
    let (markdown, markdown_truncated) = truncate_chars(&markdown);
    let redactions = IntakeRedactionCounts {
        emails: emails_u + emails_t + emails_s + emails_m,
        phone_numbers: phones_u + phones_t + phones_s + phones_m,
        ip_addresses: ips_u + ips_t + ips_s + ips_m,
        url_parameters: url_params + params_t + params_s + params_m,
    };

    // Mandatory synthetic label (idempotent): title prefix + markdown
    // header, so a triager can never mistake an illustration for
    // real captured evidence.
    let mut synthetic_labeled = false;
    let title = if synthetic {
        synthetic_labeled = true;
        if title.is_empty() {
            Some(SYNTHETIC_LABEL.to_string())
        } else if has_synthetic_label(&title) {
            Some(title)
        } else {
            Some(format!("{} {}", SYNTHETIC_LABEL, title))
        }
    } else if title.is_empty() {
        None
    } else {
        Some(title)
    };
    let markdown = if synthetic && !has_synthetic_label(&markdown) {
        synthetic_labeled = true;
        if markdown.is_empty() {
            SYNTHETIC_MARKDOWN_HEADER.to_string()
        } else {
            format!("{}\n\n{}", SYNTHETIC_MARKDOWN_HEADER, markdown)
        }
    } else {
        markdown
    };

    // Store the redacted minimum version only. The dedup hash is
    // computed over the REDACTED content, so the raw version never
    // reaches the database or the FTS index.
    let hashed_input = if markdown.is_empty() {
        light_content_input(&url, title.as_deref().unwrap_or(""), &snippet)
    } else {
        markdown.clone()
    };
    let id = deps
        .store
        .evidence_put(
            deps.agent,
            &hashed_input,
            &url,
            None,
            title.as_deref(),
            if snippet.is_empty() {
                None
            } else {
                Some(snippet.as_str())
            },
            None,
            source,
            &markdown,
            Some(markdown_truncated),
        )
        .map_err(store_error)?;
    // Counts only in the log — never the submission content.
    tracing::info!(
        event = "evidence_intake_review",
        decision = "stored",
        synthetic = synthetic,
        synthetic_labeled = synthetic_labeled,
        redacted_emails = redactions.emails,
        redacted_phone_numbers = redactions.phone_numbers,
        redacted_ip_addresses = redactions.ip_addresses,
        redacted_url_parameters = redactions.url_parameters,
        "stored the locally redacted evidence"
    );
    Ok(EvidenceIntakeReviewOutcome {
        id,
        decision: "stored".to_string(),
        synthetic,
        synthetic_labeled,
        redactions,
        llm_forwarded: false,
    })
}

// ------------------------- retention + audit (Tugas 3 P1) ---------------

/// Retention bounds: the obligation period per program may be 0
/// (delete on the next sweep after close) up to 10 years.
pub const RETENTION_MIN_DAYS: i64 = 0;
pub const RETENTION_MAX_DAYS: i64 = 3650;
/// Program tag length cap (free text, one line).
pub const RETENTION_MAX_PROGRAM_CHARS: usize = 200;

/// POST /v1/research/evidence/retention — set/update the retention
/// policy of ONE program (retention is per program by design: each
/// bug-bounty program imposes its own storage obligation).
#[derive(Debug, Clone, Deserialize)]
pub struct RetentionPolicyRequest {
    pub program: String,
    pub retention_days: i64,
    #[serde(default)]
    pub backup_days: Option<i64>,
}

/// POST /v1/research/evidence/retention/close — close the case of one
/// program; the retention clock starts now.
#[derive(Debug, Clone, Deserialize)]
pub struct RetentionCloseRequest {
    pub program: String,
}

/// GET /v1/research/evidence/retention — all policies of the workspace
/// plus what this call's sweep purged.
#[derive(Debug, Clone, Serialize)]
pub struct RetentionListOutcome {
    pub workspace: String,
    pub policies: Vec<crate::store::RetentionPolicy>,
    pub purged: Vec<crate::store::RetentionPurge>,
}

/// GET /v1/research/audit-events — the access/export log of a
/// workspace (no evidence content, ever).
#[derive(Debug, Clone, Serialize)]
pub struct AuditEventsOutcome {
    pub workspace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    pub total: usize,
    pub events: Vec<crate::store::AuditEvent>,
}

/// Validate + normalize a program name (trim, non-empty, one line,
/// length-capped).
fn retention_program(raw: &str) -> Result<String, CoreError> {
    let program = raw.trim();
    if program.is_empty() {
        return Err(CoreError::BadInput(
            "program is required (non-empty)".into(),
        ));
    }
    if program.chars().count() > RETENTION_MAX_PROGRAM_CHARS {
        return Err(CoreError::BadInput(format!(
            "program must be at most {} characters",
            RETENTION_MAX_PROGRAM_CHARS
        )));
    }
    Ok(program.to_string())
}

fn retention_days(raw: i64, field: &str) -> Result<i64, CoreError> {
    if (RETENTION_MIN_DAYS..=RETENTION_MAX_DAYS).contains(&raw) {
        Ok(raw)
    } else {
        Err(CoreError::BadInput(format!(
            "{} must be between {} and {} days",
            field, RETENTION_MIN_DAYS, RETENTION_MAX_DAYS
        )))
    }
}

/// POST /v1/research/evidence/retention — create/update the policy of
/// one program. Refused once the case is closed: the stamped dates
/// are the record of the obligation and never move.
pub fn retention_policy_set(
    deps: &Deps<'_>,
    req: &RetentionPolicyRequest,
) -> Result<crate::store::RetentionPolicy, CoreError> {
    let program = retention_program(&req.program)?;
    let days = retention_days(req.retention_days, "retention_days")?;
    let backup_days = match req.backup_days {
        None => crate::store::RETENTION_DEFAULT_BACKUP_DAYS,
        Some(d) => retention_days(d, "backup_days")?,
    };
    if let Some(existing) = deps.store.retention_policy_get(deps.agent, &program) {
        if existing.closed_at.is_some() {
            return Err(CoreError::Conflict(format!(
                "case of program {} is already closed; the policy is final",
                program
            )));
        }
    }
    deps.store
        .retention_policy_put(deps.agent, &program, days, backup_days)
        .map_err(store_error)
}

/// POST /v1/research/evidence/retention/close — close the case: stamp
/// closed_at, expires_at = closed_at + retention_days (the retention
/// period per the program's obligation) and backup_expires_at =
/// expires_at + backup_days (when the backups must be gone).
pub fn retention_case_close(
    deps: &Deps<'_>,
    req: &RetentionCloseRequest,
) -> Result<crate::store::RetentionPolicy, CoreError> {
    let program = retention_program(&req.program)?;
    match deps
        .store
        .retention_close(deps.agent, &program)
        .map_err(store_error)?
    {
        crate::store::RetentionCloseOutcome::Closed(policy) => Ok(policy),
        crate::store::RetentionCloseOutcome::AlreadyClosed => Err(CoreError::Conflict(format!(
            "case of program {} is already closed",
            program
        ))),
        crate::store::RetentionCloseOutcome::NotFound => Err(CoreError::NotFound(format!(
            "no retention policy for program {} — set one first",
            program
        ))),
    }
}

/// GET /v1/research/evidence/retention — sweep expired cases first
/// (manual maintenance, like every other action in this gateway), then
/// list the policies. Evidence cited by findings is kept and counted
/// in `purged[].skipped_referenced`.
pub fn retention_list(
    deps: &Deps<'_>,
    workspace: Option<&str>,
) -> Result<RetentionListOutcome, CoreError> {
    let workspace = resolve_workspace(deps, workspace);
    let purged = deps
        .store
        .retention_sweep(&workspace, deps.agent)
        .map_err(store_error)?;
    let policies = deps
        .store
        .retention_policy_list(&workspace)
        .map_err(store_error)?;
    Ok(RetentionListOutcome {
        workspace,
        policies,
        purged,
    })
}

/// GET /v1/research/audit-events — who accessed or exported which
/// evidence version, when. Workspace-scoped like the evidence list;
/// optional evidence_id filter; newest first.
pub fn audit_events(
    deps: &Deps<'_>,
    workspace: Option<&str>,
    evidence_id: Option<&str>,
    limit: Option<u32>,
    since: Option<i64>,
) -> Result<AuditEventsOutcome, CoreError> {
    let workspace = resolve_workspace(deps, workspace);
    let limit = evidence_limit(limit)?;
    if let Some(since) = since {
        if since < 0 {
            return Err(CoreError::BadInput(
                "since must be a unix timestamp (seconds)".into(),
            ));
        }
    }
    let evidence_id = evidence_id.map(str::trim).filter(|s| !s.is_empty());
    let (events, total) = deps
        .store
        .audit_event_list(&workspace, evidence_id, limit, since)
        .map_err(store_error)?;
    Ok(AuditEventsOutcome {
        workspace,
        evidence_id: evidence_id.map(str::to_string),
        total,
        events,
    })
}

// ---------------------------- monitoring operations ----------------------

/// Whether a monitor's content changed: true on the first check (no
/// previous hash) and whenever the hash differs.
pub fn monitor_diff(last_hash: Option<&str>, new_hash: &str) -> bool {
    Some(new_hash) != last_hash
}

/// POST /v1/research/monitor — register (max 20 per workspace).
pub fn monitor_add(
    deps: &Deps<'_>,
    req: &MonitorCreateRequest,
) -> Result<crate::store::Monitor, CoreError> {
    if parse_http_url(&req.url).is_none() {
        return Err(CoreError::BadInput(
            "url must be an absolute http/https URL".into(),
        ));
    }
    let interval = match req.check_interval_s {
        None | Some(0) => None,
        Some(s) if s >= 60 => Some(s),
        Some(_) => {
            return Err(CoreError::BadInput(
                "check_interval_s must be at least 60 seconds when given".into(),
            ))
        }
    };
    let pattern = req.ignore_pattern.as_deref().map(str::trim);
    let pattern = match pattern {
        None | Some("") => None,
        Some(p) => {
            if p.chars().count() > MAX_MONITOR_IGNORE_PATTERN_CHARS {
                return Err(CoreError::BadInput(format!(
                    "ignore_pattern must be at most {} characters",
                    MAX_MONITOR_IGNORE_PATTERN_CHARS
                )));
            }
            Some(p)
        }
    };
    let monitor = deps
        .store
        .monitor_add(
            deps.agent,
            &req.url,
            req.label.as_deref(),
            interval,
            pattern,
        )
        .map_err(CoreError::Conflict)?;
    Ok(monitor)
}

/// GET /v1/research/monitor — list monitors + last status.
pub fn monitor_list(deps: &Deps<'_>) -> Vec<crate::store::Monitor> {
    deps.store.monitor_list(deps.agent)
}

/// DELETE /v1/research/monitor/{id}.
pub fn monitor_delete(deps: &Deps<'_>, id: &str) -> Result<(), CoreError> {
    if deps.store.monitor_delete(deps.agent, id) {
        Ok(())
    } else {
        Err(CoreError::NotFound(format!("monitor {} not found", id)))
    }
}

/// One line-level change between two captures.
enum DiffOp<'a> {
    Removed(&'a str),
    Added(&'a str),
}

/// The lines of a capture that count for monitoring: all of them, minus
/// the ones matching the monitor's ignore pattern.
fn monitor_effective_lines<'a>(markdown: &'a str, pattern: Option<&str>) -> Vec<&'a str> {
    match pattern {
        None => markdown.lines().collect(),
        Some(p) => markdown.lines().filter(|l| !l.contains(p)).collect(),
    }
}

/// Line diff (added/removed entries) between two captures. Common
/// prefix/suffix are trimmed first; the changed middle is resolved with
/// an LCS when its matrix fits MAX_DIFF_LCS_CELLS, otherwise the whole
/// middle is reported as remove-then-add (bounded, still readable).
fn line_diff<'a>(old: &'a [&'a str], new: &'a [&'a str]) -> Vec<DiffOp<'a>> {
    let mut pre = 0;
    while pre < old.len() && pre < new.len() && old[pre] == new[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < old.len() - pre
        && suf < new.len() - pre
        && old[old.len() - 1 - suf] == new[new.len() - 1 - suf]
    {
        suf += 1;
    }
    let a = &old[pre..old.len() - suf];
    let b = &new[pre..new.len() - suf];
    if a.is_empty() && b.is_empty() {
        return Vec::new();
    }
    if a.is_empty() {
        return b.iter().map(|l| DiffOp::Added(l)).collect();
    }
    if b.is_empty() {
        return a.iter().map(|l| DiffOp::Removed(l)).collect();
    }
    if a.len().saturating_mul(b.len()) > MAX_DIFF_LCS_CELLS {
        let mut ops: Vec<DiffOp<'a>> = a.iter().map(|l| DiffOp::Removed(l)).collect();
        ops.extend(b.iter().map(|l| DiffOp::Added(l)));
        return ops;
    }
    let (n, m) = (a.len(), b.len());
    // LCS length table: lcs[i][j] = LCS of a[..i] and b[..j].
    let mut lcs = vec![0u32; (n + 1) * (m + 1)];
    for i in 1..=n {
        for j in 1..=m {
            lcs[i * (m + 1) + j] = if a[i - 1] == b[j - 1] {
                lcs[(i - 1) * (m + 1) + j - 1] + 1
            } else {
                lcs[(i - 1) * (m + 1) + j].max(lcs[i * (m + 1) + j - 1])
            };
        }
    }
    // Backtrack from the end; ties prefer consuming b (an Added op),
    // so after reversing, removals of a replaced block come first.
    let mut ops = Vec::new();
    let (mut i, mut j) = (n, m);
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && a[i - 1] == b[j - 1] {
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || lcs[i * (m + 1) + j - 1] >= lcs[(i - 1) * (m + 1) + j]) {
            ops.push(DiffOp::Added(b[j - 1]));
            j -= 1;
        } else {
            ops.push(DiffOp::Removed(a[i - 1]));
            i -= 1;
        }
    }
    ops.reverse();
    ops
}

/// Cap the diff for the check response: at most MAX_DIFF_LINES entries
/// and MAX_DIFF_CHARS content characters; anything cut sets truncated.
fn cap_diff(ops: Vec<DiffOp<'_>>) -> (Vec<MonitorDiffEntry>, bool) {
    let mut out = Vec::new();
    let mut chars = 0usize;
    let mut truncated = false;
    for op in ops {
        if out.len() >= MAX_DIFF_LINES {
            truncated = true;
            break;
        }
        let (kind, content) = match op {
            DiffOp::Removed(l) => ("removed", l),
            DiffOp::Added(l) => ("added", l),
        };
        chars += content.chars().count();
        if chars > MAX_DIFF_CHARS {
            truncated = true;
            break;
        }
        out.push(MonitorDiffEntry {
            kind: kind.to_string(),
            content: content.to_string(),
        });
    }
    (out, truncated)
}

/// The post-fetch half of a monitor check: hash (respecting the monitor's
/// ignore pattern), diff against the previous capture, store update.
/// Split from monitor_check so the diff/pattern logic is testable
/// without a live upstream (live verification happens on the deploy).
fn monitor_check_record(
    deps: &Deps<'_>,
    monitor: &crate::store::Monitor,
    outcome: &FetchOutcome,
) -> MonitorCheckOutcome {
    let pattern = monitor
        .ignore_pattern
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    // With no pattern the hash stays EXACTLY sha256(markdown) — the
    // pre-P2 semantics, so existing monitors do not wake up "changed".
    let new_hash = match pattern {
        None => crate::store::Store::sha256_hex(outcome.markdown.as_bytes()),
        Some(p) => {
            let kept = monitor_effective_lines(&outcome.markdown, Some(p));
            crate::store::Store::sha256_hex(kept.join("\n").as_bytes())
        }
    };
    let changed = monitor_diff(monitor.last_hash.as_deref(), &new_hash);
    // Diff only when the content moved and there is a previous capture
    // to compare against (the old capture's markdown, filtered with the
    // same pattern as the new side).
    let diff = if changed {
        monitor
            .last_evidence_id
            .as_deref()
            .and_then(|id| deps.store.evidence_get_scoped(deps.agent, id))
            .map(|old| {
                let old_lines = monitor_effective_lines(&old.markdown, pattern);
                let new_lines = monitor_effective_lines(&outcome.markdown, pattern);
                cap_diff(line_diff(&old_lines, &new_lines))
            })
    } else {
        None
    };
    let (diff, diff_truncated) = diff.unwrap_or_else(|| (Vec::new(), false));
    let fetched_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    deps.store.monitor_record_check(
        &monitor.id,
        &new_hash,
        fetched_at as i64,
        changed,
        outcome.evidence_id.as_deref(),
    );
    MonitorCheckOutcome {
        changed,
        old_hash: monitor.last_hash.clone(),
        new_hash,
        fetched_at,
        old_evidence_id: monitor.last_evidence_id.clone(),
        new_evidence_id: outcome.evidence_id.clone(),
        diff,
        diff_truncated,
    }
}

/// POST /v1/research/monitor/{id}/check — fetch the URL ONCE, right now,
/// through the existing fetch pipeline (singleflight + caps + evidence
/// auto-save), compare hashes, and record the result. The stored
/// last_hash/last_checked_at only move on a SUCCESSFUL fetch. The
/// response also carries the two capture ids (old/new) and a capped
/// line diff between them (P2 #5).
pub async fn monitor_check(deps: &Deps<'_>, id: &str) -> Result<MonitorCheckOutcome, CoreError> {
    let monitor = deps
        .store
        .monitor_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("monitor {} not found", id)))?;
    // Live fetch (max_age_s = 0 skips the cache), single copy via the
    // singleflight, upstream caps enforced inside core::fetch.
    let req = FetchRequest {
        url: monitor.url.clone(),
        max_age_s: Some(0),
        // Monitor checks must see the page as it is now, not the cache.
        links: None,
        raw: false,
        offset: 0,
        max_chars: None,
    };
    let outcome = fetch(deps, &req).await?;
    Ok(monitor_check_record(deps, &monitor, &outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Owns everything Deps borrows: unconfigured providers (empty keys
    /// -> no fallback, no keyed overflow) + a temp DB, so the cache and
    /// validation paths below exercise NO network.
    struct TestHarness {
        search: SearchProviderClient,
        firecrawl: FirecrawlClient,
        direct: DirectFetchClient,
        store: Store,
        limits: UpstreamLimits,
        metrics: Metrics,
        flight: FetchFlight,
    }

    impl TestHarness {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("rgw-core-{}-{}.db", tag, std::process::id()));
            let _ = std::fs::remove_file(&path);
            TestHarness {
                search: SearchProviderClient::new(String::new(), String::new(), String::new()),
                firecrawl: FirecrawlClient::new(Vec::new()),
                direct: DirectFetchClient::new(),
                store: Store::open(path.to_str().unwrap()).unwrap(),
                limits: UpstreamLimits::new(),
                metrics: Metrics::new(),
                flight: FetchFlight::new(),
            }
        }

        fn deps(&self) -> Deps<'_> {
            Deps {
                search: &self.search,
                firecrawl: &self.firecrawl,
                direct: &self.direct,
                store: &self.store,
                limits: &self.limits,
                metrics: &self.metrics,
                singleflight: &self.flight,
                agent: "tester",
                enforce_public_targets: false,
            }
        }
    }

    /// max_age_s above the 24h cache TTL is rejected before anything else.
    #[tokio::test]
    async fn fetch_rejects_oversized_max_age() {
        let h = TestHarness::new("maxage");
        let deps = h.deps();
        let req = FetchRequest {
            url: "https://example.com/x".into(),
            max_age_s: Some(CACHE_TTL_SECS + 1),
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        };
        match fetch(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("max_age_s"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.provider)),
        }
    }

    /// A short page the provider measured as complete is final: a
    /// 14-character answer is an answer, not a reason to scrape again.
    #[test]
    fn short_complete_page_is_adequate() {
        let page = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "26 bounties".into(),
            truncated: false,
            total_chars: Some(11),
            published_at: None,
            links: Vec::new(),
        };
        assert!(page_is_adequate(&page, MAX_MARKDOWN_CHARS as u32));
    }

    #[test]
    fn caller_sized_small_window_is_not_treated_as_thin_content() {
        let page = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "1234567890".into(),
            truncated: true,
            total_chars: Some(10_000),
            published_at: None,
            links: Vec::new(),
        };
        assert!(page_is_adequate(&page, 10));
    }

    /// Without the provider's own length the old floor still applies: a
    /// short page may be a JS shell, so it falls back.
    #[test]
    fn short_page_without_total_chars_is_not_adequate() {
        let page = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "26 bounties".into(),
            truncated: false,
            total_chars: None,
            published_at: None,
            links: Vec::new(),
        };
        assert!(!page_is_adequate(&page, MAX_MARKDOWN_CHARS as u32));
    }

    #[test]
    fn empty_page_is_never_adequate() {
        let page = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "   \n ".into(),
            truncated: false,
            total_chars: Some(0),
            published_at: None,
            links: Vec::new(),
        };
        assert!(!page_is_adequate(&page, MAX_MARKDOWN_CHARS as u32));
    }

    /// A page the provider cut short is incomplete even when its own length
    /// count looks consistent, so it still goes to the Firecrawl fallback.
    #[test]
    fn truncated_page_is_not_adequate() {
        let page = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "26 bounties".into(),
            truncated: true,
            total_chars: Some(11),
            published_at: None,
            links: Vec::new(),
        };
        assert!(!page_is_adequate(&page, MAX_MARKDOWN_CHARS as u32));
    }

    #[test]
    fn published_after_accepts_dates_and_real_timestamps() {
        for ok in [
            "2025-01-01",
            "2025-01-01T10:30",
            "2025-01-01T10:30:45Z",
            "2025-01-01t10:30:45.123+07:00",
            "2025-01-01 10:30:45-0700",
        ] {
            assert!(valid_published_after(ok), "{} should be accepted", ok);
        }
        for bad in [
            "2025-01-01Tgarbage",
            "2025-01-01T25:00",
            "2025-01-01T10:70",
            "2025-01-01T10:30:45.",
            "2025-02-30",
            "2025-13-01",
        ] {
            assert!(!valid_published_after(bad), "{} should be rejected", bad);
        }
    }

    #[test]
    fn site_filter_allows_at_sign_in_the_path_only() {
        assert!(valid_site_or_path("medium.com/@alice"));
        assert!(valid_site_or_path("arxiv.org/list/cs.AI"));
        assert!(!valid_site_or_path("alice@medium.com"));
        assert!(!valid_site_or_path("https://medium.com/@alice"));
    }

    /// The provider labels links sometimes and sends `text: null` for
    /// bare nav links; that must not fail the whole page.
    #[test]
    fn provider_links_with_null_text_still_parse() {
        let item: crate::upstream::ProviderFetchItem = serde_json::from_value(serde_json::json!({
            "url": "https://news.ycombinator.com",
            "content": "x",
            "links": [
                {"url": "https://news.ycombinator.com/", "text": null},
                {"url": "https://example.com/b", "text": "B"}
            ]
        }))
        .expect("a null link text must parse");
        let page = provider_page(vec![item], "search-public").expect("page");
        assert_eq!(page.links.len(), 2);
        assert_eq!(page.links[0].text, "");
        assert_eq!(page.links[1].text, "B");
    }

    /// The batch cap is the provider's own: 10 URLs without a key, 20 with.
    #[tokio::test]
    async fn batch_rejects_more_urls_than_the_public_cap() {
        let h = TestHarness::new("batchcap");
        let deps = h.deps();
        let urls: Vec<String> = (0..11)
            .map(|i| format!("https://example.com/{i}"))
            .collect();
        let req = BatchFetchRequest {
            urls,
            ..Default::default()
        };
        match fetch_batch(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("at most 10"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.provider)),
        }
    }

    #[tokio::test]
    async fn batch_rejects_an_empty_url_list() {
        let h = TestHarness::new("batchempty");
        let deps = h.deps();
        let req = BatchFetchRequest {
            urls: Vec::new(),
            ..Default::default()
        };
        match fetch_batch(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("at least one"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.provider)),
        }
    }

    /// One dead URL never fails the batch, and a cache hit is reused per
    /// URL — no upstream call for the cached one.
    #[tokio::test]
    async fn batch_mixes_cache_hit_and_per_url_error() {
        let h = TestHarness::new("batchmixed");
        let deps = h.deps();
        let cached_url = "https://example.com/batch-cached";
        let hash = Store::url_hash(cached_url);
        h.store.cache_put(
            &hash,
            cached_url,
            None,
            Some("cached title"),
            "cached-batch-md",
            "search-public",
            false,
        );
        let req = BatchFetchRequest {
            urls: vec![cached_url.to_string(), "not-a-url".to_string()],
            ..Default::default()
        };
        let out = fetch_batch(&deps, &req).await.expect("batch responds");
        assert_eq!(out.results.len(), 2, "one item per requested URL");
        let hit = out.results[0]
            .page
            .as_ref()
            .expect("first URL hits the cache");
        assert!(hit.cached);
        assert_eq!(hit.markdown, "cached-batch-md");
        let err = out.results[1].error.as_ref().expect("bad URL is inline");
        assert_eq!(err.code, "bad_input");
    }

    /// limit keeps its 1..=50 contract (was 1..=10).
    #[tokio::test]
    async fn search_rejects_limit_above_fifty() {
        let h = TestHarness::new("limit51");
        let deps = h.deps();
        let req = SearchRequest {
            query: "rust ownership".into(),
            limit: Some(51),
            ..Default::default()
        };
        match search(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("1 and 50"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.provider)),
        }
    }

    /// A path-scoped site filter ("arxiv.org/list/cs.AI") is accepted;
    /// the call then fails upstream (providers unconfigured here), never
    /// on validation.
    #[tokio::test]
    async fn search_accepts_site_with_path() {
        let h = TestHarness::new("sitepath");
        let deps = h.deps();
        let req = SearchRequest {
            query: "agents".into(),
            site: Some("arxiv.org/list/cs.AI".into()),
            ..Default::default()
        };
        if let Err(CoreError::BadInput(m)) = search(&deps, &req).await {
            assert!(!m.contains("site"), "site with a path must validate: {}", m);
        }
    }

    #[test]
    fn fetch_window_defaults_to_fifty_thousand_and_bounds_the_capture() {
        let default = validate_fetch_window(&FetchRequest {
            url: "https://example.com".into(),
            ..Default::default()
        })
        .expect("default window");
        assert_eq!(default.offset, 0);
        assert_eq!(default.max_chars, 50_000);
        assert_eq!(default.capture_chars, 50_000);

        let page = validate_fetch_window(&FetchRequest {
            url: "https://example.com".into(),
            offset: 50_000,
            max_chars: Some(25_000),
            ..Default::default()
        })
        .expect("offset page");
        assert_eq!(page.capture_chars, 75_000);

        for (offset, max_chars) in [(0, Some(0)), (490_000, Some(20_000)), (0, Some(500_001))] {
            let err = validate_fetch_window(&FetchRequest {
                url: "https://example.com".into(),
                offset,
                max_chars,
                ..Default::default()
            })
            .expect_err("window outside the capture bound must be rejected");
            assert!(matches!(err, CoreError::BadInput(_)));
        }
    }

    #[test]
    fn character_window_slices_unicode_without_splitting_characters() {
        let (window, len, more) = slice_chars_window("012é𝄞abcd", 3, 3, false);
        assert_eq!(window, "é𝄞a");
        assert_eq!(len, 3);
        assert!(more, "one character remains inside the capture");
        let (tail, len, more) = slice_chars_window("012é𝄞abcd", 5, 50, false);
        assert_eq!(tail, "abcd");
        assert_eq!(len, 4);
        assert!(!more);
    }

    #[test]
    fn continuation_cursor_never_crosses_the_capture_boundary() {
        assert_eq!(continuation_offset(450_000, 50_000, true), None);
        assert_eq!(continuation_offset(449_999, 50_000, true), Some(499_999));
        assert_eq!(continuation_offset(0, 50_000, false), None);
    }

    #[test]
    fn freshness_sort_orders_newest_first_and_undated_last() {
        let mut results = vec![
            SearchResult {
                url: "https://example.com/old".into(),
                title: "old".into(),
                snippet: String::new(),
                published_at: Some("2025-01-01T00:00:00Z".into()),
                acquired_at: None,
                evidence_id: None,
            },
            SearchResult {
                url: "https://example.com/undated".into(),
                title: "undated".into(),
                snippet: String::new(),
                published_at: None,
                acquired_at: None,
                evidence_id: None,
            },
            SearchResult {
                url: "https://example.com/new".into(),
                title: "new".into(),
                snippet: String::new(),
                published_at: Some("2026-01-01T00:00:00Z".into()),
                acquired_at: None,
                evidence_id: None,
            },
        ];
        sort_results_by_freshness(&mut results);
        let urls: Vec<&str> = results.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://example.com/new",
                "https://example.com/old",
                "https://example.com/undated"
            ]
        );
    }

    #[test]
    fn freshness_sort_compares_instants_across_offset_formats() {
        let mut results = vec![
            SearchResult {
                url: "https://example.com/offset".into(),
                title: "offset".into(),
                snippet: String::new(),
                // 10:00 UTC, although its wall-clock hour is larger.
                published_at: Some("2025-01-01T12:00:00+02:00".into()),
                acquired_at: None,
                evidence_id: None,
            },
            SearchResult {
                url: "https://example.com/malformed".into(),
                title: "malformed".into(),
                snippet: String::new(),
                published_at: Some("not-a-date".into()),
                acquired_at: None,
                evidence_id: None,
            },
            SearchResult {
                url: "https://example.com/utc".into(),
                title: "utc".into(),
                snippet: String::new(),
                published_at: Some("2025-01-01T11:30:00Z".into()),
                acquired_at: None,
                evidence_id: None,
            },
        ];
        sort_results_by_freshness(&mut results);
        let urls: Vec<&str> = results.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://example.com/utc",
                "https://example.com/offset",
                "https://example.com/malformed"
            ]
        );
        assert_eq!(published_unix_seconds("2025-01-01T00:00:00+0é00"), None);
    }

    #[test]
    fn site_matching_keeps_the_path_significant() {
        assert!(result_matches_site(
            "https://arxiv.org/list/cs.AI/recent",
            "arxiv.org/list/cs.AI"
        ));
        assert!(result_matches_site(
            "https://export.arxiv.org/list/cs.AI/recent",
            "arxiv.org/list/cs.AI"
        ));
        assert!(result_matches_site(
            "https://www.example.com/docs/a",
            "example.com/docs"
        ));
        assert!(!result_matches_site(
            "https://arxiv.org/list/cs.LG/recent",
            "arxiv.org/list/cs.AI"
        ));
        assert!(!result_matches_site(
            "https://arxiv.org/list/cs.AI-other",
            "arxiv.org/list/cs.AI"
        ));
        assert!(!result_matches_site(
            "https://evil-example.com/list/cs.AI",
            "arxiv.org/list/cs.AI"
        ));
    }

    fn link(url: &str, text: &str) -> FetchLink {
        FetchLink {
            url: url.to_string(),
            text: text.to_string(),
        }
    }

    fn search_item(url: &str, title: &str) -> crate::upstream::ProviderSearchItem {
        crate::upstream::ProviderSearchItem {
            title: title.to_string(),
            url: url.to_string(),
            snippet: format!("snippet for {title}"),
            published_at: None,
            acquired_at: None,
        }
    }

    /// Spawn a loopback HTTP mock that records each request body and
    /// replies with a fixed response body. Returns (base_url, bodies).
    async fn spawn_http_mock(
        response_body: String,
        content_type: &'static str,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut body_start = None;
                loop {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let start = pos + 4;
                        body_start = Some(start);
                        let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                        let content_length = head.lines().find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        });
                        if let Some(len) = content_length {
                            if buf.len() < start + len {
                                continue;
                            }
                        }
                        break;
                    }
                }
                if let Some(start) = body_start {
                    recorded
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[start..]).to_string());
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (format!("http://{}", addr), requests)
    }

    #[test]
    fn fetch_links_default_is_ten() {
        assert_eq!(crate::upstream::FETCH_LINKS_PER_PAGE, 10);
    }

    #[tokio::test]
    async fn fetch_rejects_links_above_one_thousand() {
        let h = TestHarness::new("linkcap");
        let deps = h.deps();
        let req = FetchRequest {
            url: "https://example.com/x".into(),
            max_age_s: None,
            links: Some(1_001),
            raw: false,
            offset: 0,
            max_chars: None,
        };
        match fetch(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert_eq!(m, "links must be between 0 and 1000"),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.provider)),
        }
    }

    #[test]
    fn shape_fetch_links_filters_assets_badges_and_non_http() {
        let links = vec![
            link("", "empty"),
            link("   ", "blank"),
            link("/relative/path", "relative"),
            link("ftp://example.com/file", "ftp"),
            link("mailto:a@example.com", "mail"),
            link("https://example.com/image.PNG", "upper ext"),
            link("https://example.com/theme/site.CSS", "css"),
            link("https://example.com/logo.svg", "svg"),
            link("https://example.com/app.js", "js"),
            link("https://example.com/font.woff2", "font"),
            link("https://img.shields.io/badge/x", "shields img"),
            link("https://shields.io/badge/x", "shields"),
            link("http://www.shields.io/badge/x", "www shields"),
            link("https://badgen.net/badge/x", "badgen"),
            link("https://badge.fury.io/js/x", "fury"),
            link("https://camo.githubusercontent.com/abc", "camo"),
            link("https://github.githubassets.com/favicons/x.png", "assets"),
            link("https://example.com/page.html", "html kept"),
            link("https://example.com/doc.pdf", "pdf kept"),
            link("https://example.com/file?file=a.png", "query png kept"),
            link("HTTPS://Example.com/upper", "upper scheme"),
        ];
        let shaped = shape_fetch_links(links, Some(100));
        let urls: Vec<&str> = shaped.iter().map(|l| l.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://example.com/page.html",
                "https://example.com/doc.pdf",
                "https://example.com/file?file=a.png",
                "HTTPS://Example.com/upper",
            ]
        );
    }

    #[test]
    fn shape_fetch_links_dedupes_canonically_and_caps() {
        let links = vec![
            link("https://example.com/a/?utm_source=x", "first A"),
            link("http://www.example.com/a", "duplicate A"),
            link("https://example.com/b", "B"),
            link("https://example.com/c", "C"),
        ];
        let shaped = shape_fetch_links(links.clone(), Some(2));
        assert_eq!(shaped.len(), 2);
        assert_eq!(shaped[0].url, "https://example.com/a/?utm_source=x");
        assert_eq!(shaped[0].text, "first A");
        assert_eq!(shaped[1].url, "https://example.com/b");
        assert!(shape_fetch_links(links.clone(), Some(0)).is_empty());
        assert!(shape_fetch_links(links.clone(), None).is_empty());
        assert_eq!(shape_fetch_links(links, Some(10)).len(), 3);
    }

    #[test]
    fn canonical_url_key_collapses_equivalent_urls() {
        let cases = [
            (
                "http://www.Example.com:80/a/?utm_source=x&b=2&a=1#top",
                "example.com/a?a=1&b=2",
            ),
            ("https://example.com/a?a=1&b=2", "example.com/a?a=1&b=2"),
            ("https://example.com/", "example.com/"),
            ("https://example.com", "example.com/"),
            (
                "https://raw.githubusercontent.com/o/r/main/docs/x.md",
                "github.com/o/r/blob/main/docs/x.md",
            ),
            (
                "https://github.com/o/r/blob/main/docs/x.md",
                "github.com/o/r/blob/main/docs/x.md",
            ),
            ("https://example.com/a///", "example.com/a"),
            ("http://example.com:8080/a", "example.com:8080/a"),
            ("https://example.com:443/a", "example.com/a"),
            ("https://user@example.com/a", "example.com/a"),
            ("https://example.com/a#frag", "example.com/a"),
            (
                "https://example.com/a?gclid=1&fbclid=2&msclkid=3&dclid=4&ref=5&ref_src=6&mc_cid=7&mc_eid=8&_hsenc=9&_hsmi=10&igshid=11&utm_medium=x&keep=1",
                "example.com/a?keep=1",
            ),
            ("https://example.com/a?b=2&a=1", "example.com/a?a=1&b=2"),
            (
                "https://example.com/a?sort=price&sort=date",
                "example.com/a?sort=price&sort=date",
            ),
            ("https://example.com/a?flag&a=1", "example.com/a?a=1&flag"),
        ];
        for (raw, expected) in cases {
            assert_eq!(canonical_url_key(raw), expected, "key for {raw}");
        }
    }

    #[test]
    fn canonical_url_key_keeps_distinctions() {
        assert_ne!(
            canonical_url_key("https://example.com/A"),
            canonical_url_key("https://example.com/a")
        );
        assert_ne!(
            canonical_url_key("https://example.com/a?sort=price&sort=date"),
            canonical_url_key("https://example.com/a?sort=date&sort=price")
        );
        assert_ne!(
            canonical_url_key("http://example.com:8080/a"),
            canonical_url_key("http://example.com/a")
        );
        assert_ne!(
            canonical_url_key("https://example.com/a?x=1"),
            canonical_url_key("https://example.com/a?x=2")
        );
        assert_eq!(canonical_url_key("  not a url  "), "not a url");
        assert_eq!(
            canonical_url_key("mailto:a@example.com"),
            "mailto:a@example.com"
        );
        assert_eq!(
            canonical_url_key("https://example.com/a%20b"),
            "example.com/a%20b"
        );
        assert_eq!(
            canonical_url_key("https://raw.githubusercontent.com/o/r/main"),
            "raw.githubusercontent.com/o/r/main"
        );
        assert_eq!(
            canonical_url_key("https://example.com/a//b"),
            "example.com/a//b"
        );
        assert_eq!(canonical_url_key("http://[::1]:8080/a"), "[::1]:8080/a");
    }

    #[test]
    fn search_dedupe_keeps_first_and_backfills_timestamps() {
        let items = vec![
            search_item("https://example.com/a?utm_source=1", "First A"),
            {
                let mut dup = search_item("http://www.example.com/a/", "Duplicate A");
                dup.snippet = "duplicate".into();
                dup.published_at = Some("2026-01-01".into());
                dup.acquired_at = Some("2026-01-02".into());
                dup
            },
            search_item("https://example.com/b", "B"),
            {
                let mut again = search_item("https://example.com/a", "A again");
                again.published_at = Some("2026-02-01".into());
                again.acquired_at = Some("2026-02-02".into());
                again
            },
        ];
        let shaped = shape_search_results(items, None, false);
        assert_eq!(shaped.len(), 2);
        assert_eq!(shaped[0].url, "https://example.com/a?utm_source=1");
        assert_eq!(shaped[0].title, "First A");
        assert_eq!(shaped[0].snippet, "snippet for First A");
        assert_eq!(shaped[0].published_at.as_deref(), Some("2026-01-01"));
        assert_eq!(shaped[0].acquired_at.as_deref(), Some("2026-01-02"));
        assert_eq!(shaped[1].title, "B");
        assert!(shaped.iter().all(|r| r.evidence_id.is_none()));
    }

    #[test]
    fn search_dedupe_does_not_overwrite_kept_timestamps() {
        let mut first = search_item("https://example.com/x", "First");
        first.published_at = Some("2026-01-01".into());
        first.acquired_at = Some("2026-01-02".into());
        let mut dup = search_item("https://example.com/x?utm_source=1", "Duplicate");
        dup.published_at = Some("2027-01-01".into());
        dup.acquired_at = Some("2027-01-02".into());
        let shaped = shape_search_results(vec![first, dup], None, false);
        assert_eq!(shaped.len(), 1);
        assert_eq!(shaped[0].title, "First");
        assert_eq!(shaped[0].published_at.as_deref(), Some("2026-01-01"));
        assert_eq!(shaped[0].acquired_at.as_deref(), Some("2026-01-02"));
    }

    #[test]
    fn search_dedupe_runs_after_freshness_sort_and_keeps_site_filter() {
        let mut old = search_item("http://www.example.com/a", "old duplicate");
        old.published_at = Some("2025-01-01".into());
        let mut newest = search_item("https://example.com/a", "newest");
        newest.published_at = Some("2026-01-01".into());
        let other = search_item("https://docs.example.com/b", "other page");
        let shaped = shape_search_results(vec![old, newest, other], Some("example.com"), true);
        assert_eq!(shaped.len(), 2);
        assert_eq!(shaped[0].title, "newest");
        assert_eq!(shaped[0].url, "https://example.com/a");
        assert_eq!(shaped[1].url, "https://docs.example.com/b");
    }

    #[test]
    fn search_dedupe_before_pagination_never_hides_distinct_results() {
        let items = || {
            vec![
                search_item("https://example.com/a", "A"),
                search_item("http://www.example.com/a/?utm_source=1", "A duplicate"),
                search_item("https://example.com/b", "B"),
                search_item("https://example.com/c", "C"),
            ]
        };
        let req = |offset: u64, limit: u32| SearchRequest {
            query: "q".into(),
            limit: Some(limit),
            offset,
            ..Default::default()
        };
        let (page, next) = shape_search_page_for_request(items(), &req(0, 1), false, 1);
        assert_eq!(
            page.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(),
            vec!["https://example.com/a"]
        );
        assert_eq!(next, Some(1));
        let (page, next) = shape_search_page_for_request(items(), &req(1, 1), false, 1);
        assert_eq!(page[0].url, "https://example.com/b");
        assert_eq!(next, Some(2));
        let (page, next) = shape_search_page_for_request(items(), &req(2, 1), false, 1);
        assert_eq!(page[0].url, "https://example.com/c");
        assert_eq!(next, None);

        let (page, next) = shape_search_page_for_request(items(), &req(0, 2), false, 2);
        assert_eq!(
            page.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(),
            vec!["https://example.com/a", "https://example.com/b"]
        );
        assert_eq!(next, Some(2));
        let (page, next) = shape_search_page_for_request(items(), &req(2, 2), false, 2);
        assert_eq!(page[0].url, "https://example.com/c");
        assert_eq!(next, None);
    }

    #[test]
    fn search_result_evidence_id_is_omitted_when_absent() {
        let result = SearchResult {
            url: "https://example.com/x".into(),
            title: "X".into(),
            snippet: "s".into(),
            published_at: None,
            acquired_at: None,
            evidence_id: None,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(json.get("evidence_id").is_none());
        assert_eq!(json.get("published_at"), Some(&serde_json::Value::Null));
        let result = SearchResult {
            evidence_id: Some("ev_123".into()),
            ..result
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["evidence_id"], "ev_123");
    }

    #[tokio::test]
    async fn search_evidence_save_failure_leaves_evidence_id_none() {
        let h = TestHarness::new("light-fail");
        let path =
            std::env::temp_dir().join(format!("rgw-core-light-fail-{}.db", std::process::id()));
        {
            let other = rusqlite::Connection::open(&path).unwrap();
            other.execute_batch("DROP TABLE evidence").unwrap();
        }
        let mut results = vec![SearchResult {
            url: "https://example.com/fail".into(),
            title: "Fail".into(),
            snippet: "save fails".into(),
            published_at: None,
            acquired_at: None,
            evidence_id: None,
        }];
        let deps = h.deps();
        save_search_evidence(&deps, &mut results);
        assert!(results[0].evidence_id.is_none());
    }

    #[test]
    fn truncation_hint_only_for_truncated() {
        assert_eq!(
            truncation_hint(Some(true)).as_deref(),
            Some(FETCH_TRUNCATED_HINT)
        );
        assert_eq!(truncation_hint(Some(false)), None);
        assert_eq!(truncation_hint(None), None);
    }

    #[test]
    fn page_as_outcome_sets_hint_only_when_truncated_and_serializes() {
        let window = FetchWindow {
            offset: 0,
            max_chars: MAX_MARKDOWN_CHARS as u32,
            capture_chars: MAX_MARKDOWN_CHARS as u32,
        };
        let page = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "x".repeat(10),
            truncated: true,
            total_chars: Some(10),
            published_at: None,
            links: vec![
                link("https://example.com/a", "A"),
                link("https://example.com/a.png", "image"),
            ],
        };
        let outcome = page_as_outcome(page, "https://example.com".into(), window, Some(10));
        assert_eq!(outcome.truncated, Some(true));
        assert_eq!(outcome.hint.as_deref(), Some(FETCH_TRUNCATED_HINT));
        assert_eq!(outcome.links.len(), 1);
        let json = serde_json::to_value(&outcome).unwrap();
        assert_eq!(json["hint"], FETCH_TRUNCATED_HINT);

        let complete = Page {
            provider: "search-public".into(),
            final_url: None,
            title: None,
            content: "x".repeat(10),
            truncated: false,
            total_chars: Some(10),
            published_at: None,
            links: Vec::new(),
        };
        let outcome = page_as_outcome(complete, "https://example.com".into(), window, None);
        assert_eq!(outcome.truncated, Some(false));
        assert!(outcome.hint.is_none());
        let json = serde_json::to_value(&outcome).unwrap();
        assert!(json.get("hint").is_none());
    }

    #[tokio::test]
    async fn fetch_resolves_links_default_filtering_and_zero() {
        let content = "page body long enough to be adequate for the fetch pipeline check without any fallback being needed at all, padded to more than two hundred characters so the provider content is considered adequate and the mock page is returned as-is by the core fetch flow.";
        let total_chars = content.chars().count();
        let response = serde_json::json!({
            "results": [{
                "url": "https://example.com/page",
                "title": "Page",
                "content": content,
                "total_chars": total_chars,
                "links": [
                    {"url": "https://example.com/a?utm_source=x", "text": "A"},
                    {"url": "http://www.example.com/a", "text": "A dup"},
                    {"url": "https://example.com/logo.png", "text": "logo"},
                    {"url": "https://example.com/b", "text": "B"}
                ]
            }]
        })
        .to_string();
        let (base, requests) = spawn_http_mock(response, "application/json").await;
        let h = TestHarness::new("links-fetch");
        let search = SearchProviderClient::new(base, String::new(), String::new());
        let deps = Deps {
            search: &search,
            firecrawl: &h.firecrawl,
            direct: &h.direct,
            store: &h.store,
            limits: &h.limits,
            metrics: &h.metrics,
            singleflight: &h.flight,
            agent: "tester",
            enforce_public_targets: false,
        };
        let req = FetchRequest {
            url: "https://example.com/page".into(),
            max_age_s: Some(0),
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        };
        let outcome = fetch(&deps, &req).await.expect("mock fetch");
        assert_eq!(outcome.links.len(), 2);
        assert_eq!(outcome.links[0].url, "https://example.com/a?utm_source=x");
        assert_eq!(outcome.links[1].url, "https://example.com/b");
        assert!(outcome.hint.is_none());
        let recorded = requests.lock().unwrap().clone();
        let sent: serde_json::Value = serde_json::from_str(&recorded[0]).unwrap();
        assert_eq!(sent["content"]["links"], 10, "default links sent upstream");

        // links: 0 sends no links field to the provider.
        let req0 = FetchRequest {
            links: Some(0),
            ..req
        };
        let outcome = fetch(&deps, &req0).await.expect("mock fetch zero links");
        assert!(outcome.links.is_empty());
        let recorded = requests.lock().unwrap();
        let sent: serde_json::Value = serde_json::from_str(&recorded[1]).unwrap();
        assert!(
            sent["content"].get("links").is_none(),
            "links:0 omits links: {}",
            sent
        );
    }

    #[tokio::test]
    async fn fetch_raw_truncated_carries_hint() {
        let (base, _) = spawn_http_mock("abcdefghij".to_string(), "text/plain").await;
        let h = TestHarness::new("raw-hint");
        let deps = h.deps();
        let req = FetchRequest {
            url: format!("{base}/raw"),
            max_age_s: None,
            links: None,
            raw: true,
            offset: 0,
            max_chars: Some(5),
        };
        let out = fetch(&deps, &req).await.expect("raw fetch");
        assert_eq!(out.truncated, Some(true));
        assert_eq!(out.hint.as_deref(), Some(FETCH_TRUNCATED_HINT));
        assert_eq!(out.body.as_deref(), Some("abcde"));
        assert_eq!(out.next_offset, Some(5));
    }

    #[test]
    fn terminal_target_error_detection_covers_nested_flat_and_status_shapes() {
        for value in [
            serde_json::json!({"error": {"code": "page_not_found", "message": "missing"}}),
            serde_json::json!({"error": "Not found", "code": "page_not_found", "message": "missing"}),
            serde_json::json!({"error": {"code": "target_http_error", "message": "bad", "status": 404}}),
            serde_json::json!({"error": {"code": "target_blocked", "message": "forbidden"}}),
        ] {
            assert!(
                terminal_target_4xx_message(&value).is_some(),
                "{} must be terminal",
                value
            );
        }
        assert!(terminal_target_4xx_message(&serde_json::json!({
            "error": {"code": "target_http_error", "message": "bad", "status": 500}
        }))
        .is_none());
    }

    #[tokio::test]
    async fn mixed_batch_rejects_more_than_twenty_operations_before_network() {
        let h = TestHarness::new("mixedbatchcap");
        let deps = h.deps();
        let req = BatchRequest {
            urls: Some(
                (0..21)
                    .map(|i| format!("https://example.com/{i}"))
                    .collect(),
            ),
            ..Default::default()
        };
        match research_batch(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("at most 20"), "{}", m),
            other => panic!(
                "expected BadInput, got {:?}",
                other.map(|o| o.results.len())
            ),
        }
    }

    /// Default behavior unchanged: a cached entry within the 24h TTL is
    /// served with no upstream call (providers unconfigured here).
    #[tokio::test]
    async fn fetch_serves_cache_within_default_ttl() {
        let h = TestHarness::new("cachehit");
        let deps = h.deps();
        let url = "https://example.com/cached";
        let hash = Store::url_hash(url);
        h.store.cache_put(
            &hash,
            url,
            None,
            Some("title"),
            "cached-md",
            "search-public",
            false,
        );
        let req = FetchRequest {
            url: url.into(),
            max_age_s: None,
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        };
        let out = fetch(&deps, &req).await.expect("cache hit");
        assert!(out.cached);
        assert_eq!(out.provider, "cache");
        assert_eq!(out.markdown, "cached-md");
        assert_eq!(out.title.as_deref(), Some("title"));
    }

    /// max_age_s=0 means LIVE: even a fresh cache entry must be skipped
    /// (proved by the request proceeding to the SSRF check and failing
    /// on a non-resolvable host — no upstream HTTP involved).
    #[tokio::test]
    async fn fetch_max_age_zero_skips_even_fresh_cache() {
        let h = TestHarness::new("livefetch");
        let deps = h.deps();
        let url = "https://no-such-host.invalid/x";
        let hash = Store::url_hash(url);
        h.store.cache_put(
            &hash,
            url,
            None,
            None,
            "stale-anyway",
            "search-public",
            false,
        );
        let req = FetchRequest {
            url: url.into(),
            max_age_s: Some(0),
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        };
        match fetch(&deps, &req).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("resolve"), "{}", m),
            Err(CoreError::Upstream { .. }) => {}
            other => panic!(
                "live fetch should bypass cache, got {:?}",
                other.map(|o| o.provider)
            ),
        }
    }

    /// Fable phase 1: every successful fetch (cache hit here) ALSO saves
    /// evidence in the fetching agent's workspace, deduped by
    /// content_hash — a repeated fetch returns the SAME evidence id.
    #[tokio::test]
    async fn fetch_cache_hit_saves_evidence_with_dedup() {
        let h = TestHarness::new("evidence");
        let url = "https://example.com/evidenced";
        let hash = Store::url_hash(url);
        h.store.cache_put(
            &hash,
            url,
            None,
            Some("title"),
            "evidence-md",
            "search-public",
            false,
        );
        let req = FetchRequest {
            url: url.into(),
            max_age_s: None,
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        };

        let deps = h.deps();
        let out = fetch(&deps, &req).await.expect("cache hit");
        assert!(out.cached);
        assert!(
            out.hint.is_none(),
            "non-truncated cache hit carries no hint"
        );
        let (items, total) = h.store.evidence_list("tester", 10, None).unwrap();
        assert_eq!(total, 1, "fetch saves exactly one evidence");
        // P0 #2 (a): the fetch response itself carries the evidence id.
        assert_eq!(out.evidence_id.as_deref(), Some(items[0].id.as_str()));
        let full = h.store.evidence_get(&items[0].id).unwrap();
        assert_eq!(full.markdown, "evidence-md");
        assert_eq!(full.workspace, "tester");
        assert_eq!(full.source.as_deref(), Some("search"));
        assert_eq!(full.title.as_deref(), Some("title"));
        assert_eq!(full.url, url);

        // Fetch the same URL again: cache hit again, SAME evidence id,
        // still one row (dedup by content_hash).
        let deps = h.deps();
        let out2 = fetch(&deps, &req).await.expect("second cache hit");
        assert_eq!(out2.evidence_id, out.evidence_id, "same id on refetch");
        let (items2, total2) = h.store.evidence_list("tester", 10, None).unwrap();
        assert_eq!(total2, 1);
        assert_eq!(items2[0].id, items[0].id);
    }

    /// P0 #2 (b): a cache hit is HONEST about completeness — the cached
    /// truncation flag and final URL flow into the fetch response AND
    /// into the saved evidence row (provenance travels with the row).
    #[tokio::test]
    async fn fetch_cache_hit_reports_truncated_and_final_url() {
        let h = TestHarness::new("prov");
        let url = "https://example.com/moved";
        let hash = Store::url_hash(url);
        h.store.cache_put(
            &hash,
            url,
            Some("https://final.example.com/moved"),
            Some("title"),
            "long-md",
            "search-public",
            true,
        );
        let deps = h.deps();
        let out = fetch(
            &deps,
            &FetchRequest {
                url: url.into(),
                max_age_s: None,
                links: None,
                raw: false,
                offset: 0,
                max_chars: None,
            },
        )
        .await
        .expect("cache hit");
        assert!(out.cached);
        assert_eq!(out.hint.as_deref(), Some(FETCH_TRUNCATED_HINT));
        assert_eq!(out.truncated, Some(true), "cached truncation flag surfaces");
        assert_eq!(
            out.next_offset,
            Some(7),
            "truncated cache hit exposes its continuation cursor"
        );
        assert_eq!(
            out.final_url.as_deref(),
            Some("https://final.example.com/moved")
        );
        let ev = h
            .store
            .evidence_get(out.evidence_id.as_deref().unwrap())
            .unwrap();
        assert_eq!(ev.truncated, Some(true), "evidence row carries the flag");
        assert_eq!(
            ev.final_url.as_deref(),
            Some("https://final.example.com/moved")
        );
        assert_eq!(ev.source.as_deref(), Some("search"), "provider stored");
        assert!(!ev.content_hash.is_empty(), "content hash stored");
        assert!(ev.fetched_at > 0, "fetch time stored");
    }

    /// P1 cache fetched_at fix: a cache hit reports the ORIGINAL
    /// upstream fetch time — a hit never re-stamps it as "now" —
    /// while served_at moves independently on every response, and
    /// an unknown (legacy NULL) truncated flag is never guessed to
    /// "false" on a hit.
    #[tokio::test]
    async fn fetch_cache_hit_preserves_fetched_at_and_moves_served_at() {
        let h = TestHarness::new("fetched-at");
        let url = "https://example.com/fetched-at";
        // A LEGACY pre-flag cache entry, captured well before "now":
        // old enough that any accidental now-stamping is plainly
        // visible, and truncated NULL = unknown.
        let origin = now_secs() - 5000;
        h.store
            .cache_put_legacy_for_test(url, "fetched-at-md", origin);
        let req = FetchRequest {
            url: url.into(),
            max_age_s: None,
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        };

        let deps = h.deps();
        let out1 = fetch(&deps, &req).await.expect("first cache hit");
        assert!(out1.cached);
        assert_eq!(
            out1.fetched_at, origin,
            "hit reports the ORIGINAL upstream fetch time, never now"
        );
        assert!(
            out1.served_at >= now_secs() - 5,
            "served_at is stamped at response time"
        );
        assert!(
            out1.served_at > origin,
            "served_at moves independently of the original fetch time"
        );
        assert_eq!(
            out1.truncated, None,
            "legacy unknown flag is never guessed to false on a hit"
        );
        assert!(
            out1.hint.is_none(),
            "unknown truncated flag carries no hint"
        );

        // Second hit of the same URL: fetched_at STAYS at the original
        // capture time, served_at is at least as new, truncated is
        // unchanged (not falsified by the hit).
        let deps = h.deps();
        let out2 = fetch(&deps, &req).await.expect("second cache hit");
        assert_eq!(
            out2.fetched_at, out1.fetched_at,
            "a hit never advances fetched_at"
        );
        assert!(
            out2.served_at >= out1.served_at,
            "served_at moves on every response"
        );
        assert_eq!(
            out2.truncated, out1.truncated,
            "truncated is unchanged by a cache hit"
        );

        // The evidence row the hit saved dedups to keeps the same
        // guarantees: original fetch time preserved, serve time now.
        let ev1 = h
            .store
            .evidence_get(out1.evidence_id.as_deref().unwrap())
            .unwrap();
        assert_eq!(
            ev1.fetched_at, origin,
            "evidence keeps the original fetch time"
        );
        assert!(
            ev1.served_at.unwrap_or(0) > origin,
            "evidence served_at is the serve time"
        );
        let ev2 = h
            .store
            .evidence_get(out2.evidence_id.as_deref().unwrap())
            .unwrap();
        assert_eq!(ev2.id, ev1.id, "dedup: same content, same row");
        assert_eq!(
            ev2.fetched_at, origin,
            "the evidence row's fetch time never advances on a hit"
        );
        assert!(ev2.served_at.unwrap_or(0) >= ev1.served_at.unwrap_or(0));
        assert_eq!(ev2.truncated, None, "unknown flag stays unknown in the row");
    }

    /// Fable phase 1: every search result is saved as LIGHT evidence
    /// (url/title/snippet, NO auto-fetch of the page); deduped by the
    /// url+title+snippet hash.
    #[tokio::test]
    async fn search_results_saved_as_light_evidence() {
        let h = TestHarness::new("light");
        let mut results = vec![
            SearchResult {
                url: "https://example.com/1".into(),
                title: "One".into(),
                snippet: "first result".into(),
                published_at: Some("2026-11-29".into()),
                acquired_at: None,
                evidence_id: None,
            },
            SearchResult {
                url: "https://example.com/2".into(),
                title: "Two".into(),
                snippet: "second result".into(),
                published_at: None,
                acquired_at: None,
                evidence_id: None,
            },
        ];
        {
            let deps = h.deps();
            save_search_evidence(&deps, &mut results);
        }
        let first_ids: Vec<Option<String>> =
            results.iter().map(|r| r.evidence_id.clone()).collect();
        assert!(first_ids.iter().all(Option::is_some));
        {
            // Saving the same results again must not duplicate rows and
            // dedupes to the SAME evidence ids.
            let deps = h.deps();
            save_search_evidence(&deps, &mut results);
        }
        let second_ids: Vec<Option<String>> =
            results.iter().map(|r| r.evidence_id.clone()).collect();
        assert_eq!(first_ids, second_ids, "content-hash dedupe keeps ids");
        let (items, total) = h.store.evidence_list("tester", 10, None).unwrap();
        assert_eq!(total, 2);
        // Each saved result carries the id of its stored evidence row.
        for result in &results {
            let id = result.evidence_id.as_deref().expect("evidence id set");
            assert!(items.iter().any(|item| item.id == id), "id {id} stored");
        }
        let first = h.store.evidence_get(&items[0].id).unwrap();
        assert_eq!(first.markdown, "", "light evidence has no markdown");
        assert_eq!(first.source.as_deref(), Some("search"));
        let urls: Vec<&str> = items.iter().map(|i| i.url.as_str()).collect();
        assert!(urls.contains(&"https://example.com/1"));
        assert!(urls.contains(&"https://example.com/2"));
    }

    /// Manual evidence: URL validation, source validation, markdown cap
    /// (20k chars like fetch), and content dedup.
    #[tokio::test]
    async fn manual_evidence_validation_and_dedup() {
        let h = TestHarness::new("manual");

        // Bad URL rejected.
        let deps = h.deps();
        let bad = EvidenceManualRequest {
            url: "not-a-url".into(),
            title: None,
            snippet: None,
            markdown: Some("x".into()),
            source: None,
        };
        match evidence_save_manual(&deps, &bad) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("http/https"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.id)),
        }

        // Bad source rejected.
        let deps = h.deps();
        let bad = EvidenceManualRequest {
            url: "https://example.com/x".into(),
            title: None,
            snippet: None,
            markdown: Some("x".into()),
            source: Some("scraper".into()),
        };
        match evidence_save_manual(&deps, &bad) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("source"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.id)),
        }

        // Good manual save; markdown over the cap is truncated to
        // MAX_MARKDOWN_CHARS (like fetch).
        let deps = h.deps();
        let big = format!("zqxmarker {}", "a".repeat(MAX_MARKDOWN_CHARS + 500));
        let good = EvidenceManualRequest {
            url: "https://example.com/x".into(),
            title: Some("T".into()),
            snippet: Some("S".into()),
            markdown: Some(big.clone()),
            source: Some("manual".into()),
        };
        let out = evidence_save_manual(&deps, &good).unwrap();
        assert!(out.id.starts_with("ev_"));
        let full = h.store.evidence_get(&out.id).unwrap();
        assert_eq!(full.markdown.chars().count(), MAX_MARKDOWN_CHARS);
        assert_eq!(full.source.as_deref(), Some("manual"));

        // Same markdown again (even a different URL): SAME evidence id.
        let deps = h.deps();
        let again = EvidenceManualRequest {
            url: "https://example.com/other".into(),
            title: Some("T".into()),
            snippet: Some("S".into()),
            markdown: Some(big.clone()),
            source: None,
        };
        let out2 = evidence_save_manual(&deps, &again).unwrap();
        assert_eq!(out2.id, out.id);
        assert_eq!(h.store.evidence_list("tester", 10, None).unwrap().1, 1);

        // FTS finds the manual evidence too.
        let deps = h.deps();
        let fts = evidence_search(
            &deps,
            &EvidenceSearchRequest {
                workspace: Some("tester".into()),
                query: "zqxmarker".into(),
                limit: Some(10),
            },
        )
        .unwrap();
        assert_eq!(fts.total, 1, "FTS must find the saved manual markdown");
    }

    /// PATCH updates title/snippet, keeps id/url/markdown/content_hash
    /// stable, and the evidence_au trigger keeps FTS in sync.
    #[test]
    fn evidence_patch_updates_metadata_and_fts() {
        let h = TestHarness::new("evpatch");
        let deps = h.deps();
        let out = evidence_save_manual(
            &deps,
            &EvidenceManualRequest {
                url: "https://example.com/patch".into(),
                title: Some("Zqxold Title".into()),
                snippet: Some("zqxold snippet".into()),
                markdown: Some("zqxpatch body".into()),
                source: None,
            },
        )
        .unwrap();
        let before = h.store.evidence_get(&out.id).unwrap();

        let deps = h.deps();
        let patched = evidence_patch(
            &deps,
            &out.id,
            &EvidencePatchRequest {
                title: Some("Zqxnew Title".into()),
                snippet: Some("zqxnew snippet".into()),
                program: None,
            },
        )
        .unwrap();
        assert_eq!(patched.title.as_deref(), Some("Zqxnew Title"));
        assert_eq!(patched.snippet.as_deref(), Some("zqxnew snippet"));
        assert_eq!(patched.id, before.id, "id must never change");
        assert_eq!(patched.url, before.url, "url must never change");
        assert_eq!(
            patched.markdown, before.markdown,
            "markdown must never change"
        );
        assert_eq!(patched.content_hash, before.content_hash);

        // FTS finds the NEW title/snippet, no longer the old ones.
        let deps = h.deps();
        let fts = evidence_search(
            &deps,
            &EvidenceSearchRequest {
                workspace: Some("tester".into()),
                query: "zqxnew".into(),
                limit: Some(10),
            },
        )
        .unwrap();
        assert_eq!(fts.total, 1, "FTS must find the patched title/snippet");
        assert_eq!(fts.results[0].id, out.id);
        let deps = h.deps();
        let old = evidence_search(
            &deps,
            &EvidenceSearchRequest {
                workspace: Some("tester".into()),
                query: "zqxold".into(),
                limit: Some(10),
            },
        )
        .unwrap();
        assert_eq!(old.total, 0, "FTS must not match the old title/snippet");
    }

    /// PATCH with neither title nor snippet -> 400 BadInput.
    #[test]
    fn evidence_patch_requires_title_or_snippet() {
        let h = TestHarness::new("evpatchempty");
        let deps = h.deps();
        match evidence_patch(
            &deps,
            "ev_x",
            &EvidencePatchRequest {
                title: None,
                snippet: None,
                program: None,
            },
        ) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("title"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other),
        }
    }

    /// PATCH on an unknown id -> 404 NotFound.
    #[test]
    fn evidence_patch_unknown_id_is_not_found() {
        let h = TestHarness::new("evpatch404");
        let deps = h.deps();
        match evidence_patch(
            &deps,
            "ev_nope",
            &EvidencePatchRequest {
                title: Some("T".into()),
                snippet: None,
                program: None,
            },
        ) {
            Err(CoreError::NotFound(m)) => assert!(m.contains("ev_nope"), "{}", m),
            other => panic!("expected NotFound, got {:?}", other),
        }
    }

    /// PATCH is workspace-scoped: another workspace's evidence is an
    /// indistinguishable 404 and is left untouched.
    #[test]
    fn evidence_patch_cross_workspace_is_not_found() {
        let h = TestHarness::new("evpatchws");
        let id = h
            .store
            .evidence_put(
                "other",
                "other-owned content",
                "https://example.com/other",
                None,
                Some("Other Title"),
                Some("other snippet"),
                None,
                "manual",
                "other markdown",
                None, // truncated: not under test here
            )
            .unwrap();
        let deps = h.deps(); // agent "tester", evidence owned by "other"
        match evidence_patch(
            &deps,
            &id,
            &EvidencePatchRequest {
                title: Some("Hijacked".into()),
                snippet: None,
                program: None,
            },
        ) {
            Err(CoreError::NotFound(m)) => assert!(m.contains(&id), "{}", m),
            other => panic!("expected NotFound, got {:?}", other),
        }
        let row = h.store.evidence_get(&id).unwrap();
        assert_eq!(
            row.title.as_deref(),
            Some("Other Title"),
            "must be untouched"
        );
    }

    /// GET by id is workspace-scoped: the caller's own evidence is
    /// returned, another workspace's evidence is an indistinguishable
    /// 404 with the SAME message as PATCH/DELETE (no existence leak).
    #[test]
    fn evidence_get_is_workspace_scoped() {
        let h = TestHarness::new("evgetws");
        let deps = h.deps();
        let own = evidence_save_manual(
            &deps,
            &EvidenceManualRequest {
                url: "https://example.com/own".into(),
                title: Some("Own Title".into()),
                snippet: Some("own snippet".into()),
                markdown: Some("own body".into()),
                source: None,
            },
        )
        .unwrap();
        let other_id = h
            .store
            .evidence_put(
                "other",
                "other-owned content",
                "https://example.com/other",
                None,
                Some("Other Title"),
                Some("other snippet"),
                None,
                "manual",
                "other markdown",
                None, // truncated: not under test here
            )
            .unwrap();

        // Own evidence: full record, 200 path.
        let deps = h.deps(); // agent "tester", evidence owned by "tester"
        let got = evidence_get(&deps, &own.id).unwrap();
        assert_eq!(got.id, own.id);
        assert_eq!(got.workspace, "tester");
        assert_eq!(got.markdown, "own body");

        // Cross-workspace: 404 with the identical message, no leak.
        match evidence_get(&deps, &other_id) {
            Err(CoreError::NotFound(m)) => {
                assert_eq!(m, format!("evidence {} not found", other_id));
            }
            other => panic!("expected NotFound, got {:?}", other.map(|e| e.id)),
        }

        // Unknown id: the SAME message shape as the cross-workspace 404.
        match evidence_get(&deps, "ev_nope") {
            Err(CoreError::NotFound(m)) => {
                assert_eq!(m, "evidence ev_nope not found");
            }
            other => panic!("expected NotFound, got {:?}", other.map(|e| e.id)),
        }
    }

    /// DELETE an unreferenced evidence: row gone, GET now 404, FTS
    /// no longer finds it.
    #[test]
    fn evidence_delete_removes_row_and_fts() {
        let h = TestHarness::new("evdel");
        let deps = h.deps();
        let out = evidence_save_manual(
            &deps,
            &EvidenceManualRequest {
                url: "https://example.com/gone".into(),
                title: Some("Zqxdelgone Title".into()),
                snippet: None,
                markdown: Some("zqxdelgone body".into()),
                source: None,
            },
        )
        .unwrap();
        let deps = h.deps();
        evidence_delete(&deps, &out.id).unwrap();
        assert!(h.store.evidence_get(&out.id).is_none(), "row must be gone");
        match evidence_get(&deps, &out.id) {
            Err(CoreError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {:?}", other.map(|e| e.id)),
        }
        let fts = evidence_search(
            &deps,
            &EvidenceSearchRequest {
                workspace: Some("tester".into()),
                query: "zqxdelgone".into(),
                limit: Some(10),
            },
        )
        .unwrap();
        assert_eq!(fts.total, 0, "FTS must no longer find deleted evidence");
    }

    /// DELETE refuses with 409 Conflict while a finding in the same
    /// workspace cites the evidence, and keeps the evidence.
    #[test]
    fn evidence_delete_refused_while_referenced_by_finding() {
        let h = TestHarness::new("evdelfind");
        let deps = h.deps();
        let out = evidence_save_manual(
            &deps,
            &EvidenceManualRequest {
                url: "https://example.com/cited".into(),
                title: Some("Cited".into()),
                snippet: None,
                markdown: Some("zqxcited body".into()),
                source: None,
            },
        )
        .unwrap();
        let (fid, _) = h
            .store
            .finding_put("tester", "advrow1", "pkg-a", "1.2.3")
            .unwrap();
        h.store
            .finding_verify("tester", &fid, std::slice::from_ref(&out.id))
            .unwrap();

        let deps = h.deps();
        match evidence_delete(&deps, &out.id) {
            Err(CoreError::Conflict(m)) => {
                assert!(m.contains(&out.id), "{}", m);
                assert!(m.contains("1 finding"), "{}", m);
            }
            other => panic!("expected Conflict, got {:?}", other),
        }
        assert!(h.store.evidence_get(&out.id).is_some(), "must survive");
        let finding = h.store.finding_get("tester", &fid).unwrap();
        let ids: Vec<String> =
            serde_json::from_str(finding.evidence_ids.as_deref().unwrap()).unwrap();
        assert_eq!(ids, vec![out.id.clone()], "reference intact");
    }

    /// DELETE on an unknown id -> 404 NotFound.
    #[test]
    fn evidence_delete_unknown_id_is_not_found() {
        let h = TestHarness::new("evdel404");
        let deps = h.deps();
        match evidence_delete(&deps, "ev_nope") {
            Err(CoreError::NotFound(m)) => assert!(m.contains("ev_nope"), "{}", m),
            other => panic!("expected NotFound, got {:?}", other),
        }
    }

    /// DELETE is workspace-scoped: another workspace's evidence is an
    /// indistinguishable 404 and survives.
    #[test]
    fn evidence_delete_cross_workspace_is_not_found() {
        let h = TestHarness::new("evdelws");
        let id = h
            .store
            .evidence_put(
                "other",
                "other-owned content",
                "https://example.com/other",
                None,
                Some("Other Title"),
                Some("other snippet"),
                None,
                "manual",
                "other markdown",
                None, // truncated: not under test here
            )
            .unwrap();
        let deps = h.deps(); // agent "tester"
        match evidence_delete(&deps, &id) {
            Err(CoreError::NotFound(m)) => assert!(m.contains(&id), "{}", m),
            other => panic!("expected NotFound, got {:?}", other),
        }
        assert!(h.store.evidence_get(&id).is_some(), "must survive");
    }

    /// Monitor diff semantics: first check = changed; same hash =
    /// unchanged; different hash = changed.
    #[test]
    fn monitor_diff_changed_and_unchanged() {
        assert!(monitor_diff(None, "h1"), "first check is a change");
        assert!(monitor_diff(Some("old"), "new"));
        assert!(!monitor_diff(Some("same"), "same"));
    }

    /// Monitor registration via core: URL validation, interval
    /// validation, and the 20-per-workspace cap surfacing as Conflict.
    #[tokio::test]
    async fn monitor_add_validates_and_caps_at_twenty() {
        let h = TestHarness::new("moncore");
        let deps = h.deps();
        let bad_url = MonitorCreateRequest {
            url: "ftp://nope".into(),
            label: None,
            check_interval_s: None,
            ignore_pattern: None,
        };
        match monitor_add(&deps, &bad_url) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("http/https"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }
        let bad_interval = MonitorCreateRequest {
            url: "https://example.com/x".into(),
            label: None,
            check_interval_s: Some(10),
            ignore_pattern: None,
        };
        match monitor_add(&deps, &bad_interval) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("60"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }

        for i in 0..crate::store::MONITOR_CAP_PER_WORKSPACE {
            let deps = h.deps();
            let req = MonitorCreateRequest {
                url: format!("https://example.com/m{}", i),
                label: Some(format!("label-{}", i)),
                check_interval_s: None,
                ignore_pattern: None,
            };
            monitor_add(&deps, &req).unwrap();
        }
        let deps = h.deps();
        let over = MonitorCreateRequest {
            url: "https://example.com/over".into(),
            label: None,
            check_interval_s: None,
            ignore_pattern: None,
        };
        match monitor_add(&deps, &over) {
            Err(CoreError::Conflict(m)) => assert!(m.contains("cap"), "{}", m),
            other => panic!("expected Conflict, got {:?}", other.map(|_| ())),
        }
        // List + delete round-trip in the same workspace.
        let listed = monitor_list(&deps);
        assert_eq!(
            listed.len(),
            crate::store::MONITOR_CAP_PER_WORKSPACE as usize
        );
        monitor_delete(&deps, &listed[0].id).unwrap();
        let deps = h.deps();
        match monitor_delete(&deps, &listed[0].id) {
            Err(CoreError::NotFound(_)) => {}
            other => panic!("expected NotFound on second delete, got {:?}", other),
        }
    }

    #[test]
    fn partial_evidence_refresh_preserves_a_corrected_snippet() {
        let h = TestHarness::new("partial-preserve");
        let deps = h.deps();
        let id = save_fetch_evidence(
            &deps,
            "https://example.com/page",
            None,
            None,
            "search",
            "suffix text",
            Some(false),
            None,
            None,
            Some(50_000),
        )
        .expect("partial evidence");
        evidence_patch(
            &deps,
            &id,
            &EvidencePatchRequest {
                title: None,
                snippet: Some(String::new()),
                program: None,
            },
        )
        .expect("patch snippet");
        let same_id = save_fetch_evidence(
            &deps,
            "https://example.com/page",
            None,
            None,
            "search",
            "suffix text",
            Some(false),
            None,
            None,
            Some(50_000),
        )
        .expect("partial evidence refresh");
        assert_eq!(same_id, id);
        let row = h.store.evidence_get(&id).expect("evidence row");
        assert_eq!(
            row.snippet.as_deref(),
            Some(""),
            "an explicit clear must stay clear"
        );
        assert_eq!(row.truncated, Some(true));
    }

    #[test]
    fn partial_evidence_dedup_keeps_url_and_offset_provenance() {
        let h = TestHarness::new("partial-provenance");
        let deps = h.deps();
        let first = save_fetch_evidence(
            &deps,
            "https://a.example.com/page",
            None,
            None,
            "search",
            "same suffix",
            Some(false),
            None,
            None,
            Some(10),
        )
        .expect("first partial evidence");
        let second = save_fetch_evidence(
            &deps,
            "https://b.example.com/page",
            None,
            None,
            "search",
            "same suffix",
            Some(false),
            None,
            None,
            Some(20),
        )
        .expect("second partial evidence");
        assert_ne!(
            first, second,
            "identical text at another URL/window is distinct evidence"
        );
        let first_row = h.store.evidence_get(&first).expect("first row");
        let second_row = h.store.evidence_get(&second).expect("second row");
        assert!(first_row
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("character offset 10"));
        assert!(second_row
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("character offset 20"));
    }

    /// A synthetic fetch result: the markdown is saved as evidence (as
    /// the real pipeline does) so the check outcome carries a real id.
    fn fake_fetch(deps: &Deps<'_>, url: &str, markdown: &str) -> FetchOutcome {
        let evidence_id = save_fetch_evidence(
            deps,
            url,
            None,
            None,
            "manual",
            markdown,
            Some(false),
            None,
            None,
            Some(0),
        );
        FetchOutcome {
            provider: "test".into(),
            url: url.to_string(),
            final_url: None,
            title: None,
            markdown: markdown.to_string(),
            truncated: Some(false),
            cached: false,
            links: Vec::new(),
            total_chars: None,
            published_at: None,
            status: None,
            headers: None,
            body: None,
            offset: 0,
            max_chars: MAX_MARKDOWN_CHARS as u32,
            next_offset: None,
            hint: truncation_hint(Some(false)),
            evidence_id,
            fetched_at: now_secs(),
            served_at: now_secs(),
        }
    }

    fn add_monitor(deps: &Deps<'_>, url: &str, pattern: Option<&str>) -> crate::store::Monitor {
        monitor_add(
            deps,
            &MonitorCreateRequest {
                url: url.into(),
                label: None,
                check_interval_s: None,
                ignore_pattern: pattern.map(|s| s.to_string()),
            },
        )
        .unwrap()
    }

    /// (i) A changed page: the second check reports changed=true, the
    /// old/new capture ids, and a diff with the removed and added lines.
    #[test]
    fn monitor_check_changed_page_yields_diff_and_evidence_ids() {
        let h = TestHarness::new("monchk-changed");
        let deps = h.deps();
        let m = add_monitor(&deps, "https://example.com/watch", None);

        let first =
            monitor_check_record(&deps, &m, &fake_fetch(&deps, &m.url, "alpha\nbeta\ngamma"));
        assert!(first.changed, "first check is always a change");
        let ev1 = first.new_evidence_id.clone().expect("capture saved");
        assert_eq!(first.old_evidence_id, None);
        assert_eq!(first.old_hash, None);
        assert!(first.diff.is_empty(), "nothing to diff against yet");

        let m2 = deps.store.monitor_get(deps.agent, &m.id).unwrap();
        let second = monitor_check_record(
            &deps,
            &m2,
            &fake_fetch(&deps, &m2.url, "alpha\ndelta\ngamma"),
        );
        assert!(second.changed);
        assert_eq!(second.old_hash.as_deref(), Some(first.new_hash.as_str()));
        assert_ne!(second.new_hash, first.new_hash);
        assert_eq!(second.old_evidence_id.as_deref(), Some(ev1.as_str()));
        assert_ne!(second.new_evidence_id.as_deref(), Some(ev1.as_str()));
        assert!(!second.diff_truncated);
        let kinds: Vec<(&str, &str)> = second
            .diff
            .iter()
            .map(|e| (e.kind.as_str(), e.content.as_str()))
            .collect();
        assert_eq!(
            kinds,
            vec![("removed", "beta"), ("added", "delta")],
            "diff shows the removed then the added line"
        );
    }

    /// (ii) An ignore pattern suppresses the noisy line: only the UUID
    /// line moved, so changed=false, the hash does not move, and the
    /// diff is empty.
    #[test]
    fn monitor_check_ignore_pattern_suppresses_noise() {
        let h = TestHarness::new("monchk-ignore");
        let deps = h.deps();
        let m = add_monitor(&deps, "https://httpbin.org/uuid", Some("uuid"));

        let first = monitor_check_record(
            &deps,
            &m,
            &fake_fetch(&deps, &m.url, "page header\nuuid: aaa-111\npage body"),
        );
        assert!(first.changed, "first check is always a change");

        let m2 = deps.store.monitor_get(deps.agent, &m.id).unwrap();
        let second = monitor_check_record(
            &deps,
            &m2,
            &fake_fetch(&deps, &m2.url, "page header\nuuid: bbb-222\npage body"),
        );
        assert!(!second.changed, "only the ignored line moved");
        assert_eq!(
            second.new_hash, first.new_hash,
            "the effective hash must not move"
        );
        assert!(second.diff.is_empty());
        assert!(!second.diff_truncated);
        // The pattern is persisted and round-trips through the store.
        let m3 = deps.store.monitor_get(deps.agent, &m.id).unwrap();
        assert_eq!(m3.ignore_pattern.as_deref(), Some("uuid"));
    }

    /// (iii) An unchanged page: changed=false and the diff is empty.
    #[test]
    fn monitor_check_unchanged_page_empty_diff() {
        let h = TestHarness::new("monchk-same");
        let deps = h.deps();
        let m = add_monitor(&deps, "https://example.com/stable", None);
        let md = "Example Domain\nThis domain is for use in examples.";
        let first = monitor_check_record(&deps, &m, &fake_fetch(&deps, &m.url, md));
        assert!(first.changed);
        let m2 = deps.store.monitor_get(deps.agent, &m.id).unwrap();
        let second = monitor_check_record(&deps, &m2, &fake_fetch(&deps, &m2.url, md));
        assert!(!second.changed);
        assert_eq!(second.new_hash, first.new_hash);
        assert!(second.diff.is_empty());
        assert!(!second.diff_truncated);
        assert_eq!(
            second.old_evidence_id, first.new_evidence_id,
            "old side of the diff is the previous capture"
        );
    }

    /// (iv) First check (no previous hash): changed=true, old_hash and
    /// old_evidence_id absent, diff empty — the pre-P2 behavior.
    #[test]
    fn monitor_check_first_check_behaves_as_before() {
        let h = TestHarness::new("monchk-first");
        let deps = h.deps();
        let m = add_monitor(&deps, "https://example.com/first", None);
        let out = monitor_check_record(&deps, &m, &fake_fetch(&deps, &m.url, "some page"));
        assert!(out.changed);
        assert_eq!(out.old_hash, None);
        assert_eq!(out.old_evidence_id, None);
        assert!(out.diff.is_empty());
        assert!(!out.diff_truncated);
        assert!(out.new_hash.starts_with(|c: char| c.is_ascii_hexdigit()));
    }

    /// The diff caps: a change larger than the caps is cut and flagged.
    #[test]
    fn monitor_check_diff_is_capped_and_flagged() {
        let h = TestHarness::new("monchk-cap");
        let deps = h.deps();
        let m = add_monitor(&deps, "https://example.com/big", None);
        let first = monitor_check_record(&deps, &m, &fake_fetch(&deps, &m.url, "start\nend"));
        assert!(first.changed);
        let big: String = (0..MAX_DIFF_LINES + 50)
            .map(|i| format!("line {}\n", i))
            .collect();
        let m2 = deps.store.monitor_get(deps.agent, &m.id).unwrap();
        let second = monitor_check_record(&deps, &m2, &fake_fetch(&deps, &m2.url, &big));
        assert!(second.changed);
        assert!(second.diff_truncated, "oversized diff must be flagged");
        assert!(
            second.diff.len() <= MAX_DIFF_LINES,
            "diff respects the line cap"
        );
        let chars: usize = second.diff.iter().map(|e| e.content.chars().count()).sum();
        assert!(chars <= MAX_DIFF_CHARS, "diff respects the char cap");
    }

    /// Pattern validation: over-long patterns are rejected, not trimmed.
    #[test]
    fn monitor_add_rejects_oversized_ignore_pattern() {
        let h = TestHarness::new("monchk-pat");
        let deps = h.deps();
        let req = MonitorCreateRequest {
            url: "https://example.com/p".into(),
            label: None,
            check_interval_s: None,
            ignore_pattern: Some("x".repeat(MAX_MONITOR_IGNORE_PATTERN_CHARS + 1)),
        };
        match monitor_add(&deps, &req) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("ignore_pattern"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }
    }

    // ----------------------- evidence intake review (T2/P0) --------------

    /// The local redaction helpers: emails, phone numbers, IPv4
    /// addresses and credential-bearing URL parameters are replaced
    /// with placeholders; dates and version strings are not.
    #[test]
    fn intake_redaction_helpers_redact_local_pii() {
        let (text, n) = redact_emails("contact john.doe@example.com or a@b.co");
        assert_eq!(n, 2);
        assert!(!text.contains("john.doe"), "{}", text);
        assert!(text.contains("[REDACTED:email]"), "{}", text);

        let (text, n) = redact_phone_numbers("call +62 812 3456 7890 or 0812-3456-789");
        assert_eq!(n, 2);
        assert!(text.contains("[REDACTED:phone]"), "{}", text);
        // Dates are metadata, not phone numbers.
        let (text, n) = redact_phone_numbers("captured on 2024-01-15 and 15.01.2024");
        assert_eq!(n, 0, "{}", text);
        assert!(text.contains("2024-01-15"), "{}", text);

        let (text, n) = redact_ipv4_addresses("leaked host 192.168.1.100 and 8.8.8.8");
        assert_eq!(n, 2);
        assert!(text.contains("[REDACTED:ip]"), "{}", text);
        assert!(!text.contains("192.168"), "{}", text);

        let (url, n) = redact_url_parameters(
            "https://example.com/report?token=abc123&sig=deadbeef&page=2&user=vibe",
        );
        assert_eq!(n, 2);
        assert!(!url.contains("abc123"), "{}", url);
        assert!(url.contains("token=[REDACTED]"), "{}", url);
        assert!(url.contains("page=2"), "{}", url);
        assert!(url.contains("user=vibe"), "{}", url);
    }

    /// Patient-name markers are detected locally; a bare word
    /// "patient" in prose is not a marker.
    #[test]
    fn intake_markers_detect_patient_data() {
        assert!(contains_private_data_marker("Patient: Jean Dupont"));
        assert!(contains_private_data_marker("nama pasien: Budi Santoso"));
        assert!(contains_private_data_marker("MRN: 12-34-56"));
        assert!(!contains_private_data_marker(
            "the patient recovered quickly"
        ));
        // Marker with an empty value does not trigger.
        assert!(!contains_private_data_marker("patient:\n(no name)"));
    }

    /// REQUIRED acceptance test (T2/P0): a SYNTHETIC submission that
    /// is marked with private data MUST be rejected BEFORE anything is
    /// stored — neither the evidence table nor the FTS index may hold
    /// any trace of it.
    #[test]
    fn intake_review_rejects_synthetic_private_data_before_storing() {
        let h = TestHarness::new("intake-synth-pii");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/attachment".into(),
            title: Some("Mock screenshot".into()),
            snippet: None,
            markdown: Some("Patient: Jean Dupont — synthetic mock-up".into()),
            source: None,
            synthetic: Some(true),
            contains_private_data: None,
        };
        match evidence_intake_review(&deps, &req) {
            Err(CoreError::BadInput(m)) => {
                assert!(m.contains("rejected"), "{}", m);
                assert!(m.contains("nothing was stored"), "{}", m);
            }
            other => panic!("expected BadInput rejection, got {:?}", other.map(|o| o.id)),
        }
        let (rows, total) = deps.store.evidence_list("tester", 50, None).unwrap();
        assert_eq!(total, 0, "nothing may be stored after a rejection");
        assert!(rows.is_empty());
        let (_, fts_total) = deps.store.evidence_search("tester", "Dupont", 10).unwrap();
        assert_eq!(fts_total, 0, "the FTS index must stay empty too");
    }

    /// Real evidence carrying patient names is HELD (409), not
    /// stored, and the caller is asked for a redacted version — the
    /// OneDoc rule.
    #[test]
    fn intake_review_holds_real_evidence_with_patient_names() {
        let h = TestHarness::new("intake-hold");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://app.onedoc.example/record/1".into(),
            title: Some("OneDoc attachment".into()),
            snippet: Some("nama pasien: Budi Santoso".into()),
            markdown: Some("medical record export".into()),
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        match evidence_intake_review(&deps, &req) {
            Err(CoreError::Conflict(m)) => {
                assert!(m.contains("held"), "{}", m);
                assert!(m.contains("redacted"), "{}", m);
            }
            other => panic!("expected Conflict hold, got {:?}", other.map(|o| o.id)),
        }
        // An explicit self-declaration holds the same way.
        let req = EvidenceIntakeReviewRequest {
            url: "https://app.onedoc.example/record/2".into(),
            title: None,
            snippet: None,
            markdown: Some("clean text, but declared private".into()),
            source: None,
            synthetic: None,
            contains_private_data: Some(true),
        };
        match evidence_intake_review(&deps, &req) {
            Err(CoreError::Conflict(_)) => {}
            other => panic!("expected Conflict hold, got {:?}", other.map(|o| o.id)),
        }
        let (_, total) = deps.store.evidence_list("tester", 50, None).unwrap();
        assert_eq!(total, 0, "a held submission is never stored");
    }

    /// A clean submission is stored, but ONLY the locally redacted
    /// minimum version: the stored markdown/title/snippet and the FTS
    /// index contain placeholders, never the raw PII.
    #[test]
    fn intake_review_stores_only_the_redacted_version() {
        let h = TestHarness::new("intake-redact");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/report?token=abc123&page=1".into(),
            title: Some("Leak report by admin@example.com".into()),
            snippet: Some("server 10.0.0.7 exposed, call +62 812 3456 7890".into()),
            markdown: Some("admin@example.com leaked 10.0.0.7".into()),
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("clean evidence is stored");
        assert_eq!(out.decision, "stored");
        assert!(!out.llm_forwarded, "intake never forwards to an LLM");
        assert_eq!(out.redactions.emails, 2);
        assert_eq!(out.redactions.ip_addresses, 2);
        assert_eq!(out.redactions.phone_numbers, 1);
        assert_eq!(out.redactions.url_parameters, 1);
        let stored = deps.store.evidence_get(&out.id).expect("stored evidence");
        assert!(
            stored.markdown.contains("[REDACTED:email]"),
            "{}",
            stored.markdown
        );
        assert!(
            stored.markdown.contains("[REDACTED:ip]"),
            "{}",
            stored.markdown
        );
        assert!(
            !stored.markdown.contains("example.com"),
            "{}",
            stored.markdown
        );
        assert!(!stored.url.contains("abc123"), "{}", stored.url);
        assert!(stored.url.contains("token=[REDACTED]"), "{}", stored.url);
        let title = stored.title.unwrap_or_default();
        assert!(title.contains("[REDACTED:email]"), "{}", title);
        let snippet = stored.snippet.unwrap_or_default();
        assert!(snippet.contains("[REDACTED:phone]"), "{}", snippet);
        assert!(snippet.contains("[REDACTED:ip]"), "{}", snippet);
        // The raw PII is not in the FTS index either.
        let (_, hits) = deps
            .store
            .evidence_search("tester", "admin@example.com", 10)
            .unwrap();
        assert_eq!(hits, 0, "raw PII must not be indexed");
    }

    /// A synthetic illustration is stored ONLY with the mandatory
    /// label (title + markdown header), idempotently.
    #[test]
    fn intake_review_labels_synthetic_evidence() {
        let h = TestHarness::new("intake-synth");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/mock".into(),
            title: Some("Login page mock".into()),
            snippet: None,
            markdown: Some("# mock login page".into()),
            source: None,
            synthetic: Some(true),
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("synthetic is stored labeled");
        assert!(out.synthetic);
        assert!(out.synthetic_labeled);
        let stored = deps.store.evidence_get(&out.id).expect("stored evidence");
        let title = stored.title.unwrap_or_default();
        assert!(title.starts_with("[SYNTHETIC ILLUSTRATION]"), "{}", title);
        assert!(
            stored.markdown.contains("SYNTHETIC ILLUSTRATION"),
            "{}",
            stored.markdown
        );
        // Idempotent: a submission that already carries the label is
        // not labeled twice.
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/mock2".into(),
            title: Some("[SYNTHETIC ILLUSTRATION] already labeled".into()),
            snippet: None,
            markdown: Some("SYNTHETIC ILLUSTRATION — bukan bukti asli.\n\nbody".into()),
            source: None,
            synthetic: Some(true),
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("labeled synthetic stored");
        assert!(out.synthetic_labeled);
        let stored = deps.store.evidence_get(&out.id).unwrap();
        let title = stored.title.unwrap_or_default();
        assert_eq!(
            title.matches("[SYNTHETIC ILLUSTRATION]").count(),
            1,
            "label applied exactly once: {}",
            title
        );
    }

    /// Validation: a non-URL url is rejected before any scan or store.
    #[test]
    fn intake_review_rejects_invalid_url() {
        let h = TestHarness::new("intake-url");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "not-a-url".into(),
            title: None,
            snippet: None,
            markdown: None,
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        match evidence_intake_review(&deps, &req) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("http/https"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|o| o.id)),
        }
        let (_, total) = deps.store.evidence_list("tester", 50, None).unwrap();
        assert_eq!(total, 0);
    }

    // ------- regression: gateway-test bugs 2026-11-30 (vibe QA) -------

    /// B2b: an email or IPv4 inside the `url` field must be redacted
    /// locally before the row is stored — the url field used to keep
    /// them raw, so PII reached the evidence store through the very
    /// path built to prevent that.
    #[test]
    fn intake_review_redacts_email_and_ipv4_in_url_field() {
        let h = TestHarness::new("intake-url-pii");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://portal.example.com/login?email=patient@example.org&user=9".into(),
            title: Some("QA verify email-in-url".into()),
            snippet: None,
            markdown: None,
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("stored");
        assert!(
            out.redactions.emails >= 1,
            "the email inside the url counts as a redaction"
        );
        let stored = deps.store.evidence_get(&out.id).expect("stored evidence");
        assert!(
            !stored.url.contains("patient@example.org"),
            "raw email must not be stored: {}",
            stored.url
        );
        assert!(
            stored.url.contains("email=[REDACTED:email]"),
            "{}",
            stored.url
        );
        assert!(
            stored.url.contains("user=9"),
            "non-sensitive parameter kept: {}",
            stored.url
        );

        // IPv4 as the host of the submitted url.
        let req = EvidenceIntakeReviewRequest {
            url: "http://203.0.113.99:8443/admin?path=/x".into(),
            title: Some("QA verify ip-in-url".into()),
            snippet: None,
            markdown: None,
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("stored");
        assert!(out.redactions.ip_addresses >= 1);
        let stored = deps.store.evidence_get(&out.id).expect("stored evidence");
        assert!(
            !stored.url.contains("203.0.113.99"),
            "raw IPv4 must not be stored: {}",
            stored.url
        );
        assert!(stored.url.contains("[REDACTED:ip]"), "{}", stored.url);
        assert!(
            stored.url.contains(":8443/admin?path=/x"),
            "the rest of the url survives: {}",
            stored.url
        );
    }

    /// B2: credential-bearing URL parameters inside markdown/snippet/
    /// title must be redacted too — a signed link pasted into the body
    /// used to enter the store and the FTS index raw.
    #[test]
    fn intake_review_redacts_sensitive_url_params_inside_text() {
        let h = TestHarness::new("intake-url-params-text");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/cover".into(),
            title: Some("report link https://files.example.com/dl?token=abc123".into()),
            snippet: Some(
                "signed https://files.example.com/dl?signature=deadbeef&doc=1 end".into(),
            ),
            markdown: Some(
                "Download: https://files.example.com/dl?signature=deadbeef&doc=1\nplain: https://example.com/page?id=7"
                    .into(),
            ),
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("stored");
        assert!(
            out.redactions.url_parameters >= 3,
            "url params inside the text fields count: {:?}",
            out.redactions
        );
        let stored = deps.store.evidence_get(&out.id).expect("stored evidence");
        assert!(!stored.markdown.contains("deadbeef"), "{}", stored.markdown);
        assert!(
            stored.markdown.contains("signature=[REDACTED]"),
            "{}",
            stored.markdown
        );
        assert!(
            stored.markdown.contains("doc=1"),
            "non-sensitive param kept: {}",
            stored.markdown
        );
        assert!(stored.markdown.contains("id=7"), "{}", stored.markdown);
        let title = stored.title.unwrap_or_default();
        assert!(title.contains("token=[REDACTED]"), "{}", title);
        let snippet = stored.snippet.unwrap_or_default();
        assert!(snippet.contains("signature=[REDACTED]"), "{}", snippet);
        let (_, hits) = deps
            .store
            .evidence_search("tester", "deadbeef", 10)
            .unwrap();
        assert_eq!(hits, 0, "raw signed value must not be indexed");
    }

    /// B3b: vulnerability identifiers (CVE-/GHSA-/RUSTSEC-) must survive
    /// phone redaction — "CVE-2020-26235" used to be stored as
    /// "CVE-[REDACTED:phone]", destroying the citation.
    #[test]
    fn intake_redaction_keeps_advisory_ids_intact() {
        let (text, n) = redact_phone_numbers(
            "fixed by CVE-2020-26235, GHSA-8964-2223-aaaa and RUSTSEC-2020-0032",
        );
        assert_eq!(n, 0, "advisory ids are not phone numbers: {}", text);
        assert!(text.contains("CVE-2020-26235"), "{}", text);
        assert!(text.contains("GHSA-8964-2223-aaaa"), "{}", text);
        assert!(text.contains("RUSTSEC-2020-0032"), "{}", text);
        // A real phone number next to them is still redacted.
        let (text, n) = redact_phone_numbers("call +62 812-3456-7890 about CVE-2020-26235");
        assert_eq!(n, 1, "{}", text);
        assert!(text.contains("CVE-2020-26235"), "{}", text);
        assert!(!text.contains("812-3456"), "{}", text);

        // Through the intake path: the citation stays verbatim.
        let h = TestHarness::new("intake-cve");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/advisory".into(),
            title: None,
            snippet: None,
            markdown: Some("time 0.1.43 is affected by CVE-2020-26235 (RUSTSEC-2020-0032)".into()),
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("stored");
        let stored = deps.store.evidence_get(&out.id).expect("stored evidence");
        assert!(
            stored.markdown.contains("CVE-2020-26235"),
            "{}",
            stored.markdown
        );
        assert!(
            stored.markdown.contains("RUSTSEC-2020-0032"),
            "{}",
            stored.markdown
        );
        assert!(
            !stored.markdown.contains("[REDACTED:phone]"),
            "{}",
            stored.markdown
        );
    }

    /// B3: a bare 10-13 digit run led by "08" (an Indonesian mobile
    /// number written without separators) is redacted; other bare runs
    /// stay readable.
    #[test]
    fn intake_redaction_redacts_bare_indonesian_mobile_numbers() {
        let (text, n) = redact_phone_numbers("kontak 0812345678901 sekarang");
        assert_eq!(n, 1, "{}", text);
        assert!(text.contains("[REDACTED:phone]"), "{}", text);
        assert!(!text.contains("0812345678901"), "{}", text);
        // Bare runs outside the 08 / 10-13 digit shape stay readable
        // (order ids, timestamps, longer runs).
        let (text, n) = redact_phone_numbers("order 12345678901 dan 08123456789012");
        assert_eq!(n, 0, "{}", text);
        assert!(text.contains("12345678901"), "{}", text);
        assert!(text.contains("08123456789012"), "{}", text);
        // A short bare run is still kept.
        let (_, n) = redact_phone_numbers("kode 081234567");
        assert_eq!(n, 0);
    }

    /// C1: an IPv4 at the end of a sentence (followed by '.') is
    /// redacted as an IP — it used to fall through to the phone
    /// redactor and be mislabeled [REDACTED:phone].
    #[test]
    fn intake_redaction_labels_sentence_final_ipv4_as_ip() {
        let (text, n) = redact_ipv4_addresses("leak at 203.0.113.99.");
        assert_eq!(n, 1, "{}", text);
        assert!(text.contains("[REDACTED:ip]."), "{}", text);
        assert!(!text.contains("phone"), "{}", text);
        // A longer dotted run (version-like) is still kept.
        let (text, n) = redact_ipv4_addresses("build v1.2.3.4.5 ready");
        assert_eq!(n, 0, "{}", text);
        assert!(text.contains("1.2.3.4.5"), "{}", text);

        // Through the intake pipeline the counts label it as an ip.
        let h = TestHarness::new("intake-ip-dot");
        let deps = h.deps();
        let req = EvidenceIntakeReviewRequest {
            url: "https://example.com/note".into(),
            title: None,
            snippet: Some("admin panel at 203.0.113.99.".into()),
            markdown: None,
            source: None,
            synthetic: None,
            contains_private_data: None,
        };
        let out = evidence_intake_review(&deps, &req).expect("stored");
        assert_eq!(out.redactions.ip_addresses, 1);
        assert_eq!(
            out.redactions.phone_numbers, 0,
            "must not be mislabeled as a phone"
        );
        let stored = deps.store.evidence_get(&out.id).unwrap();
        let snippet = stored.snippet.unwrap_or_default();
        assert!(snippet.contains("[REDACTED:ip]."), "{}", snippet);
    }

    /// D1: the ?workspace= query parameter on list endpoints is IGNORED
    /// — every list is scoped to the calling agent's own workspace.
    #[test]
    fn evidence_list_ignores_foreign_workspace_param() {
        let h = TestHarness::new("ws-param-evidence");
        let deps = h.deps();
        let own = h
            .store
            .evidence_put(
                "tester",
                "own body",
                "https://own.example/a",
                None,
                Some("own"),
                None,
                None,
                "manual",
                "own body",
                Some(false),
            )
            .unwrap();
        h.store
            .evidence_put(
                "other-agent",
                "foreign body",
                "https://other.example/b",
                None,
                Some("foreign"),
                None,
                None,
                "manual",
                "foreign body",
                Some(false),
            )
            .unwrap();
        let out = evidence_list(&deps, Some("other-agent"), None, None).expect("list");
        assert_eq!(
            out.workspace, "tester",
            "the workspace is ALWAYS the caller's"
        );
        assert_eq!(
            out.total, 1,
            "foreign rows must not leak through ?workspace="
        );
        assert_eq!(out.evidence.len(), 1);
        assert_eq!(
            out.evidence[0].id, own,
            "only the caller's own row is listed"
        );
    }

    /// D1: GET retention runs its DESTRUCTIVE sweep on the CALLER's
    /// workspace only — asking for another workspace by name neither
    /// lists nor purges their policies.
    #[test]
    fn retention_sweep_never_runs_on_a_foreign_workspace() {
        let h = TestHarness::new("ws-param-retention");
        let deps = h.deps();
        // A victim workspace with a closed, already-expired case.
        let ev = h
            .store
            .evidence_put(
                "victim",
                "victim body",
                "https://victim.example/x",
                None,
                Some("victim"),
                None,
                None,
                "manual",
                "victim body",
                Some(false),
            )
            .unwrap();
        h.store
            .evidence_update_meta("victim", &ev, None, None, Some("prog-victim"))
            .unwrap();
        h.store
            .retention_policy_put("victim", "prog-victim", 0, 7)
            .unwrap();
        h.store.retention_close("victim", "prog-victim").unwrap();
        // Ask for the victim's workspace by name.
        let out = retention_list(&deps, Some("victim")).expect("list");
        assert_eq!(out.workspace, "tester");
        assert!(
            out.purged.is_empty(),
            "no sweep ran on the victim workspace: {:?}",
            out.purged
        );
        assert!(
            out.policies.is_empty(),
            "victim policies must not be listed"
        );
        assert!(
            h.store.evidence_get_scoped("victim", &ev).is_some(),
            "victim evidence must survive"
        );
        assert!(
            h.store
                .retention_policy_get("victim", "prog-victim")
                .unwrap()
                .purged_at
                .is_none(),
            "the victim policy must not be stamped"
        );
    }
}
