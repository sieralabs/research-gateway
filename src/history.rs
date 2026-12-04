//! Web history and site maps — Item 7 of the coverage/intel lane.
//!
//! Two read-only endpoints:
//!
//! - `POST /v1/research/history` — the Wayback CDX instance for one URL:
//!   FULL snapshots (timestamp, status, digest, mime), deduped by content
//!   digest and capped, plus the nearest snapshot helper. Today the gateway
//!   only ever serves "latest scan"; this answers "what did their pricing
//!   page say on the day we last looked".
//! - `POST /v1/research/map` — Firecrawl's map endpoint with counts: the
//!   URL inventory of a domain/site, grouped by first path segment, and a
//!   sitemap-only variant.
//!
//! Both are cache-free reads (a history list is cheap upstream and stale
//! caching would defeat the point). Neither writes evidence: these are
//! discovery calls whose follow-up is `/v1/research/fetch`, which does
//! save evidence for the pages the agent actually cites.

use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::{CoreError, Deps};
use crate::metrics::{ROUTE_HISTORY, ROUTE_MAP};
use crate::upstream::UpstreamOutcome;

/// Public Internet Archive CDX endpoint (WAYBACK_CDX_URL overrides it).
pub const DEFAULT_WAYBACK_CDX_URL: &str = "https://web.archive.org/cdx/search/cdx";
/// Snapshots per request: default and hard cap.
pub const HISTORY_DEFAULT_LIMIT: u32 = 20;
pub const HISTORY_MAX_LIMIT: u32 = 200;
/// Map links per request: default and hard cap.
pub const MAP_DEFAULT_LIMIT: u32 = 100;
pub const MAP_MAX_LIMIT: u32 = 1_000;

const WAYBACK_TIMEOUT_SECS: u64 = 15;

fn wayback_http() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(WAYBACK_TIMEOUT_SECS))
            .user_agent(concat!("research-gateway/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client")
    })
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HistoryRequest {
    /// Required absolute http(s) URL.
    #[serde(default)]
    pub url: String,
    /// Default 20, max 200.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Optional YYYY-MM-DD (or YYYYMMDD) lower bound.
    #[serde(default)]
    pub from: Option<String>,
    /// Optional YYYY-MM-DD (or YYYYMMDD) upper bound.
    #[serde(default)]
    pub to: Option<String>,
    /// "digest" (default: one snapshot per content version), "urlkey"
    /// (one per URL key) or "none" (every capture).
    #[serde(default)]
    pub collapse: Option<String>,
    /// Optional YYYY-MM-DD / YYYYMMDDHHMMSS target: the outcome names the
    /// snapshot closest to it (`nearest`).
    #[serde(default)]
    pub nearest_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Snapshot {
    /// CDX timestamp, YYYYMMDDHHMMSS (UTC).
    pub timestamp: String,
    /// ISO-8601 rendering of `timestamp` for humans.
    pub iso: String,
    /// The URL as archived (original), not the rewritten wayback URL.
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Playback URL for this exact capture.
    pub wayback_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryOutcome {
    pub url: String,
    pub snapshots: Vec<Snapshot>,
    /// Snapshots returned after dedupe/cap.
    pub total: usize,
    /// True when the cap (or the CDX limit) cut the list short.
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearest: Option<Snapshot>,
    /// How the list was collapsed, as applied upstream.
    pub collapse: &'static str,
    pub source: &'static str,
}

/// Reject anything that is not an absolute http(s) URL with a host. CDX
/// would answer 400 anyway; failing here keeps the error shape local and
/// stops a wildcard/prefix query from being smuggled in by accident.
pub(crate) fn valid_cdx_url(url: &str) -> bool {
    let u = url.trim();
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"));
    let Some(rest) = rest else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && host.contains('.') || host == "localhost"
}

/// Accept YYYY-MM-DD or YYYYMMDD and return YYYYMMDD (CDX `from`/`to`).
/// Separators must be dashes: `2026/05/01` is rejected rather than
/// silently stripped into a different date shape.
pub(crate) fn cdx_day(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) {
        return Some(s.to_string());
    }
    if s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' {
        let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 8 {
            return Some(digits);
        }
    }
    None
}

/// Normalize a target date/time to YYYYMMDDHHMMSS for the nearest helper.
/// A date means 00:00:00 UTC of that day.
pub(crate) fn cdx_full(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() == 14 && s.chars().all(|c| c.is_ascii_digit()) {
        return Some(s.to_string());
    }
    cdx_day(raw).map(|d| format!("{}000000", d))
}

/// CDX status filter: drop client/server errors (4xx/5xx). Redirects and
/// 200s both survive — a 301 snapshot still documents what the URL was.
pub(crate) fn keep_status(code: Option<&str>) -> bool {
    match code {
        None => true,
        Some(c) => !matches!(c.as_bytes().first(), Some(b'4') | Some(b'5')),
    }
}

/// Parse the CDX JSON array-of-arrays body. The first row is the header
/// (fl order) — an instance that answers without a header is handled by
/// detecting a 14-digit first cell. Rows are mapped by header name so a
/// different `fl` order cannot silently swap columns.
pub(crate) fn parse_cdx(body: &str) -> Vec<Snapshot> {
    let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    if rows.is_empty() {
        return Vec::new();
    }
    let header: Vec<String> = rows[0]
        .as_array()
        .map(|h| {
            h.iter()
                .map(|c| c.as_str().unwrap_or_default().to_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let has_header = header.first().map(|h| h == "timestamp").unwrap_or(false);
    let start = usize::from(has_header);
    let col = |name: &str| header.iter().position(|h| h == name);
    let mut out = Vec::new();
    for row in rows.iter().skip(start) {
        let Some(cells) = row.as_array() else {
            continue;
        };
        let cell = |idx: Option<usize>| {
            idx.and_then(|i| cells.get(i))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let ts = if has_header {
            cell(col("timestamp"))
        } else {
            cells.first().and_then(|v| v.as_str()).map(str::to_string)
        };
        let Some(timestamp) = ts.filter(|t| t.len() == 14 && t.chars().all(|c| c.is_ascii_digit()))
        else {
            continue;
        };
        let original = cell(col("original"))
            .or_else(|| cells.get(1).and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default();
        let status = cell(col("statuscode"))
            .or_else(|| cells.get(2).and_then(|v| v.as_str()).map(str::to_string));
        let digest = cell(col("digest"));
        let mime = cell(col("mimetype"));
        if !keep_status(status.as_deref()) {
            continue;
        }
        out.push(Snapshot {
            wayback_url: format!("https://web.archive.org/web/{}/{}", timestamp, original),
            iso: iso_from_cdx(&timestamp),
            timestamp,
            url: original,
            status,
            digest,
            mime,
        });
    }
    out
}

fn iso_from_cdx(ts: &str) -> String {
    if ts.len() != 14 {
        return ts.to_string();
    }
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &ts[0..4],
        &ts[4..6],
        &ts[6..8],
        &ts[8..10],
        &ts[10..12],
        &ts[12..14]
    )
}

/// Dedupe identical captures (same digest keeps the EARLIEST capture of
/// that content version: that is when the change appeared) and cap to
/// `limit`, returning (rows, truncated_before_cap).
pub(crate) fn dedupe_cap(mut rows: Vec<Snapshot>, limit: u32) -> (Vec<Snapshot>, bool) {
    // CDX returns oldest first.
    rows.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    let mut seen = std::collections::HashSet::new();
    let mut kept = Vec::new();
    for row in rows {
        let key = row
            .digest
            .clone()
            .unwrap_or_else(|| format!("{}|{}", row.timestamp, row.url));
        if seen.insert(key) {
            kept.push(row);
        }
    }
    let truncated = kept.len() > limit as usize;
    // Newest first is what a history reader wants; the cap keeps the
    // NEWEST versions, not the oldest.
    let mut kept: Vec<Snapshot> = kept.into_iter().rev().take(limit as usize).collect();
    kept.shrink_to_fit();
    (kept, truncated)
}

/// The snapshot closest to `target` (YYYYMMDDHHMMSS). Ties go to the
/// earlier capture. Returns None for an empty list.
pub(crate) fn nearest(rows: &[Snapshot], target: &str) -> Option<Snapshot> {
    let t: i128 = target.parse().ok()?;
    rows.iter()
        .filter_map(|s| {
            s.timestamp
                .parse::<i128>()
                .ok()
                .map(|v| ((v - t).abs(), s.clone()))
        })
        .min_by_key(|(d, _)| *d)
        .map(|(_, s)| s)
}

/// A validated history request: (limit, collapse, from, to, nearest).
pub(crate) type HistoryQuery = (
    u32,
    &'static str,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Validate + normalize a history request into a `HistoryQuery`.
pub(crate) fn validate_history(req: &HistoryRequest) -> Result<HistoryQuery, CoreError> {
    let url = req.url.trim();
    if url.is_empty() {
        return Err(CoreError::BadInput("url is required".into()));
    }
    if url.len() > 2048 {
        return Err(CoreError::BadInput("url is too long (max 2048)".into()));
    }
    if !valid_cdx_url(url) {
        return Err(CoreError::BadInput(
            "url must be an absolute http(s) URL".into(),
        ));
    }
    let limit = match req.limit {
        None => HISTORY_DEFAULT_LIMIT,
        Some(l) if (1..=HISTORY_MAX_LIMIT).contains(&l) => l,
        Some(_) => {
            return Err(CoreError::BadInput(format!(
                "limit must be between 1 and {}",
                HISTORY_MAX_LIMIT
            )))
        }
    };
    let collapse = match req.collapse.as_deref().map(str::trim) {
        None | Some("") | Some("digest") => "digest",
        Some("urlkey") => "urlkey",
        Some("none") => "none",
        Some(_) => {
            return Err(CoreError::BadInput(
                "collapse must be digest, urlkey or none".into(),
            ))
        }
    };
    let from = match req.from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(v) => Some(
            cdx_day(v)
                .ok_or_else(|| CoreError::BadInput("from must be YYYY-MM-DD or YYYYMMDD".into()))?,
        ),
    };
    let to = match req.to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(v) => Some(
            cdx_day(v)
                .ok_or_else(|| CoreError::BadInput("to must be YYYY-MM-DD or YYYYMMDD".into()))?,
        ),
    };
    if let (Some(f), Some(t)) = (&from, &to) {
        if f > t {
            return Err(CoreError::BadInput("from must not be after to".into()));
        }
    }
    let nearest_to = match req
        .nearest_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(v) => Some(cdx_full(v).ok_or_else(|| {
            CoreError::BadInput("nearest_to must be YYYY-MM-DD or YYYYMMDDHHMMSS".into())
        })?),
    };
    Ok((limit, collapse, from, to, nearest_to))
}

/// POST /v1/research/history.
/// Query parameters for one CDX lookup.
///
/// The limit is NEGATIVE on purpose: CDX reads a positive limit as "the
/// first N captures" (oldest first), so a long-lived URL would answer with
/// its ancient captures. `-N` returns the LAST N — the newest — which is
/// what a history reader wants and what `dedupe_cap` keeps. One extra row
/// is requested so a full window is detectable as truncated.
///
/// `gzip=false` because CDX gzips every answer by default, whatever the
/// request headers say: the client sends no Accept-Encoding and has no
/// decoder, so a gzipped body would parse as "no history" instead of
/// failing loudly.
pub(crate) fn cdx_query(
    url: &str,
    limit: u32,
    collapse: &str,
    from: Option<&str>,
    to: Option<&str>,
) -> Vec<(&'static str, String)> {
    let want = limit.saturating_add(1);
    let mut query: Vec<(&'static str, String)> = vec![
        ("url", url.to_string()),
        ("output", "json".into()),
        ("fl", "timestamp,original,statuscode,digest,mimetype".into()),
        ("limit", format!("-{}", want)),
        ("gzip", "false".into()),
    ];
    if collapse != "none" {
        query.push(("collapse", collapse.to_string()));
    }
    if let Some(f) = from {
        query.push(("from", f.to_string()));
    }
    if let Some(t) = to {
        query.push(("to", t.to_string()));
    }
    query
}

pub async fn history(
    deps: &Deps<'_>,
    req: &HistoryRequest,
    cdx_url: &str,
) -> Result<HistoryOutcome, CoreError> {
    let (limit, collapse, from, to, nearest_to) = validate_history(req)?;
    let url = req.url.trim().to_string();
    let query = cdx_query(&url, limit, collapse, from.as_deref(), to.as_deref());

    let resp = wayback_http()
        .get(cdx_url)
        .query(&query)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                CoreError::timeout("wayback cdx timed out")
            } else {
                CoreError::upstream("wayback cdx is unreachable")
            }
        })?;
    let status = resp.status().as_u16();
    if status == 429 {
        let retry = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        deps.metrics.record_upstream_429(ROUTE_HISTORY);
        return Err(CoreError::rate_limited(
            "wayback cdx rate limit reached, retry shortly",
            retry,
        ));
    }
    if !(200..300).contains(&status) {
        return Err(CoreError::upstream(format!(
            "wayback cdx returned status {}",
            status
        )));
    }
    let body = resp
        .text()
        .await
        .map_err(|_| CoreError::upstream("wayback cdx body could not be read"))?;
    // CDX answers an empty 200 with an empty body when there are no
    // captures; that is a valid "no history", not an error.
    let rows = parse_cdx(body.trim());
    // CDX caps the answer at `want`, so `dedupe_cap`'s own overflow check
    // is what detects a cut window; nothing to compare against the raw
    // length here.
    let (snapshots, truncated) = dedupe_cap(rows, limit);
    deps.metrics.record_provider(ROUTE_HISTORY, "wayback");
    let nearest = nearest_to.as_deref().and_then(|t| nearest(&snapshots, t));
    Ok(HistoryOutcome {
        total: snapshots.len(),
        snapshots,
        truncated,
        nearest,
        collapse,
        source: "wayback-cdx",
        url,
    })
}

// ---------------------------------------------------------------------------
// Map
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MapRequest {
    /// Required absolute http(s) URL (a site root or any page of it).
    #[serde(default)]
    pub url: String,
    /// Default 100, max 1000.
    #[serde(default)]
    pub limit: Option<u32>,
    /// "map" (default: crawl + sitemap) or "sitemap" (sitemap only).
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MapGroup {
    /// First path segment ("" for the root, "/" for one-segment pages
    /// that are not the root).
    pub prefix: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MapOutcome {
    pub url: String,
    pub total: usize,
    pub links: Vec<String>,
    /// URL counts by first path segment, biggest first.
    pub groups: Vec<MapGroup>,
    pub sitemap_only: bool,
    /// True when the upstream list reached the limit we sent.
    pub hit_limit: bool,
    pub source: &'static str,
}

/// First path segment used for grouping: "" for the bare host, the
/// segment otherwise (a trailing-slash page and the bare root group
/// together).
pub(crate) fn path_prefix(url: &str) -> String {
    let after_host = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let path = after_host.split_once('/').map(|(_, p)| p).unwrap_or("");
    let seg = path.split('/').next().unwrap_or("");
    seg.trim().to_string()
}

pub(crate) fn group_links(links: &[String]) -> Vec<MapGroup> {
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for link in links {
        *counts.entry(path_prefix(link)).or_insert(0) += 1;
    }
    let mut groups: Vec<MapGroup> = counts
        .into_iter()
        .map(|(prefix, count)| MapGroup { prefix, count })
        .collect();
    // Biggest first, then alphabetical so the answer is deterministic.
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.prefix.cmp(&b.prefix)));
    groups
}

pub(crate) fn validate_map(req: &MapRequest) -> Result<(u32, bool), CoreError> {
    let url = req.url.trim();
    if url.is_empty() {
        return Err(CoreError::BadInput("url is required".into()));
    }
    if url.len() > 2048 {
        return Err(CoreError::BadInput("url is too long (max 2048)".into()));
    }
    if !valid_cdx_url(url) {
        return Err(CoreError::BadInput(
            "url must be an absolute http(s) URL".into(),
        ));
    }
    let limit = match req.limit {
        None => MAP_DEFAULT_LIMIT,
        Some(l) if (1..=MAP_MAX_LIMIT).contains(&l) => l,
        Some(_) => {
            return Err(CoreError::BadInput(format!(
                "limit must be between 1 and {}",
                MAP_MAX_LIMIT
            )))
        }
    };
    let sitemap_only = match req.mode.as_deref().map(str::trim) {
        None | Some("") | Some("map") => false,
        Some("sitemap") => true,
        Some(_) => return Err(CoreError::BadInput("mode must be map or sitemap".into())),
    };
    Ok((limit, sitemap_only))
}

/// POST /v1/research/map.
pub async fn map(deps: &Deps<'_>, req: &MapRequest) -> Result<MapOutcome, CoreError> {
    let (limit, sitemap_only) = validate_map(req)?;
    let url = req.url.trim().to_string();
    // Same target boundary as the fetch path: a caller-chosen URL is handed
    // to a crawler that runs from the gateway's shared upstream credentials,
    // so private/loopback/link-local targets are refused here too — before
    // the key check, so a private target is refused even when map is
    // unconfigured.
    crate::core::guard_public_target(&url).await?;
    if !deps.firecrawl.is_configured() {
        return Err(CoreError::Upstream {
            timeout: false,
            message: "firecrawl is not configured; /v1/research/map needs FIRECRAWL_API_KEY".into(),
            retry_after_s: None,
        });
    }
    // Same admission controls as the scrape fallback: map is a Firecrawl
    // call, so it spends the shared per-minute budget, takes one of the
    // parallel slots, and is counted in the per-agent credit ledger.
    if let Err(e) = deps
        .store
        .record_firecrawl_credit(deps.agent, &crate::auth::utc_year_month())
    {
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
    let _slot = deps.limits.acquire_firecrawl_slot().await;
    let outcome = deps.firecrawl.map(&url, limit, sitemap_only).await;
    let result = match outcome {
        UpstreamOutcome::Ok(v) => v,
        UpstreamOutcome::RateLimited { retry_after_s } => {
            deps.metrics.record_upstream_429(ROUTE_MAP);
            return Err(CoreError::rate_limited(
                "firecrawl rate limit reached, retry shortly",
                retry_after_s,
            ));
        }
        UpstreamOutcome::QuotaExhausted => {
            deps.metrics.record_upstream_402(ROUTE_MAP);
            return Err(CoreError::upstream(
                "firecrawl credits are exhausted on every configured key",
            ));
        }
        UpstreamOutcome::Timeout => return Err(CoreError::timeout("firecrawl map timed out")),
        UpstreamOutcome::Status { status } => {
            return Err(CoreError::upstream(format!(
                "firecrawl map returned status {}",
                status
            )))
        }
        UpstreamOutcome::Transport(detail) => {
            tracing::warn!(event = "firecrawl_map_transport", detail = %detail, "map");
            return Err(CoreError::upstream("firecrawl map is unreachable"));
        }
    };
    deps.metrics.record_provider(ROUTE_MAP, "firecrawl");
    let groups = group_links(&result.links);
    Ok(MapOutcome {
        url,
        total: result.links.len(),
        links: result.links,
        groups,
        sitemap_only,
        hit_limit: result.hit_limit,
        source: "firecrawl-map",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request must ask for the newest captures and for a plain body.
    #[test]
    fn cdx_query_asks_for_newest_captures_uncompressed() {
        let q = cdx_query("https://acme.example/pricing", 10, "digest", None, None);
        let get = |k: &str| {
            q.iter()
                .find(|(name, _)| *name == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("limit").as_deref(), Some("-11"), "newest window");
        assert_eq!(get("gzip").as_deref(), Some("false"), "plain body");
        assert_eq!(get("collapse").as_deref(), Some("digest"));
        // A full window of 11 rows keeps 10 versions, so the extra row is
        // what makes "there may be older captures" detectable.
        assert_eq!(get("output").as_deref(), Some("json"));
        let none = cdx_query(
            "https://acme.example/pricing",
            3,
            "none",
            Some("20240101"),
            None,
        );
        let names: Vec<&str> = none.iter().map(|(n, _)| *n).collect();
        assert!(!names.contains(&"collapse"), "collapse=none is omitted");
        assert_eq!(
            none.iter()
                .find(|(n, _)| *n == "from")
                .map(|(_, v)| v.as_str()),
            Some("20240101")
        );
    }

    fn snap(ts: &str, digest: &str) -> Snapshot {
        Snapshot {
            timestamp: ts.into(),
            iso: iso_from_cdx(ts),
            url: "https://acme.example/pricing".into(),
            status: Some("200".into()),
            digest: Some(digest.into()),
            mime: Some("text/html".into()),
            wayback_url: format!("https://web.archive.org/web/{}/x", ts),
        }
    }

    #[test]
    fn parses_headers_maps_columns_and_keeps_only_ok_status() {
        let body = r#"[
            ["timestamp","original","statuscode","digest","mimetype"],
            ["20260101000000","https://acme.example/pricing","200","D1","text/html"],
            ["20260201000000","https://acme.example/pricing","404","D2","text/html"],
            ["20260301000000","https://acme.example/pricing","301","D3","text/html"]
        ]"#;
        let rows = parse_cdx(body);
        assert_eq!(rows.len(), 2, "4xx dropped, 3xx kept");
        assert_eq!(rows[0].iso, "2026-01-01T00:00:00Z");
        assert_eq!(
            rows[1].wayback_url,
            "https://web.archive.org/web/20260301000000/https://acme.example/pricing"
        );
    }

    #[test]
    fn dedupes_by_digest_and_keeps_newest_versions() {
        let rows = vec![
            snap("20260101000000", "A"),
            snap("20260102000000", "A"),
            snap("20260201000000", "B"),
            snap("20260301000000", "C"),
        ];
        let (kept, truncated) = dedupe_cap(rows, 2);
        assert_eq!(kept.len(), 2);
        assert!(truncated);
        // Newest first after the cap.
        assert_eq!(kept[0].timestamp, "20260301000000");
        assert_eq!(kept[1].timestamp, "20260201000000");
    }

    #[test]
    fn nearest_picks_closest_capture() {
        let rows = vec![
            snap("20260101000000", "A"),
            snap("20260401120000", "B"),
            snap("20260701000000", "C"),
        ];
        let n = nearest(&rows, "20260401000000").expect("nearest");
        assert_eq!(n.timestamp, "20260401120000");
        assert!(nearest(&rows, "not-a-date").is_none());
    }

    #[test]
    fn validates_urls_dates_and_limits() {
        assert!(valid_cdx_url("https://acme.example/pricing"));
        assert!(!valid_cdx_url("acme.example"));
        assert!(!valid_cdx_url("ftp://acme.example/x"));
        assert!(!valid_cdx_url("https://"));
        assert_eq!(cdx_day("2026-05-01").as_deref(), Some("20260501"));
        assert_eq!(cdx_day("20260501").as_deref(), Some("20260501"));
        assert!(cdx_day("2026/05/01").is_none());
        assert_eq!(cdx_full("2026-05-01").as_deref(), Some("20260501000000"));
        assert_eq!(
            cdx_full("20260501120000").as_deref(),
            Some("20260501120000")
        );
        assert!(matches!(
            validate_history(&HistoryRequest {
                url: "https://acme.example".into(),
                limit: Some(HISTORY_MAX_LIMIT + 1),
                ..Default::default()
            }),
            Err(CoreError::BadInput(_))
        ));
        assert!(matches!(
            validate_history(&HistoryRequest {
                url: "https://acme.example".into(),
                from: Some("2026-05-02".into()),
                to: Some("2026-05-01".into()),
                ..Default::default()
            }),
            Err(CoreError::BadInput(_))
        ));
    }

    #[test]
    fn groups_links_by_first_path_segment() {
        let links = vec![
            "https://acme.example/".to_string(),
            "https://acme.example/pricing".to_string(),
            "https://acme.example/blog/a".to_string(),
            "https://acme.example/blog/b?x=1".to_string(),
            "https://acme.example/blog".to_string(),
        ];
        let groups = group_links(&links);
        assert_eq!(
            groups[0],
            MapGroup {
                prefix: "blog".into(),
                count: 3
            }
        );
        // Ties are broken alphabetically, and the bare root sorts first.
        assert_eq!(
            groups[1],
            MapGroup {
                prefix: String::new(),
                count: 1
            }
        );
        assert_eq!(
            groups[2],
            MapGroup {
                prefix: "pricing".into(),
                count: 1
            }
        );
        assert_eq!(path_prefix("https://acme.example"), String::new());
        assert_eq!(path_prefix("https://acme.example/blog/post"), "blog");
    }

    #[test]
    fn map_validation_modes() {
        let (limit, sitemap) = validate_map(&MapRequest {
            url: "https://acme.example".into(),
            ..Default::default()
        })
        .expect("defaults");
        assert_eq!(limit, MAP_DEFAULT_LIMIT);
        assert!(!sitemap);
        assert!(matches!(
            validate_map(&MapRequest {
                url: "https://acme.example".into(),
                mode: Some("crawl".into()),
                ..Default::default()
            }),
            Err(CoreError::BadInput(_))
        ));
    }
}
