//! X (Twitter) coverage — Item 5 of the coverage/intel lane.
//!
//! `POST /v1/research/social/x` answers "what is being said about X on X":
//! keyword/handle search with the same cited URLs, plus engagement counts
//! that topic search cannot see.
//!
//! Upstream: AIsa's X route (`AISA_X_PATH`, operator set — no default in
//! this repo). The route's response shape is NOT verified in this repo;
//! the parser is deliberately tolerant (results | tweets | posts | data,
//! plus the common engagement aliases) and anything it cannot read is
//! reported as missing rather than invented. Per the brief, anything the
//! AIsa X route does not document is handled here:
//!
//! - ONE call per request (a retry would bill twice), price ceiling on
//!   every call (X-AISA-Max-Price-USD), settled cost from the response
//!   header, and the SAME caps as /v1/research/aisa/search: global
//!   per-minute cap + per-agent daily lookups reserved durably BEFORE the
//!   call and refunded when the call fails.
//! - Every returned post becomes LIGHT evidence (url, text snippet) with
//!   source "x", so the coverage channel is citable by evidence id.
//! - Degradation is explicit: when AISA_X_PATH is unset, or the route
//!   fails, the endpoint answers from the provider search instead and
//!   says so (`degraded: true`, `fallback: "search"`), with engagement
//!   fields null because search snippets do not carry them.
//!
//! Out of scope by design: logged-in X scraping, login-wall/bot-wall
//! bypass, and LinkedIn beyond search snippets.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::aisa::{AisaClient, AisaError};
use crate::core::Deps;
use crate::metrics::ROUTE_SOCIAL_X;

/// Default number of posts per request.
pub const X_DEFAULT_LIMIT: u32 = 10;
/// Hard cap per request (bounds the evidence rows one call can create).
pub const X_MAX_LIMIT: u32 = 25;
/// Excerpt cap per post (same bound as the AIsa search snippets).
pub const X_SNIPPET_MAX_CHARS: usize = 2_000;
/// Evidence source tag for X posts.
pub const X_EVIDENCE_SOURCE: &str = "x";

/// The X route allows a larger limit than provider search; a degraded
/// answer must not turn into a 502 just because the caller asked for more
/// posts than the fallback provider can return in one call.
fn fallback_limit(limit: u32) -> u32 {
    limit.min(crate::core::SEARCH_MAX_LIMIT)
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct XSearchRequest {
    /// Required, non-empty. Keywords, a handle, or a phrase.
    #[serde(default)]
    pub query: String,
    /// Default 10, max 25.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Optional YYYY-MM-DD lower bound (inclusive).
    #[serde(default)]
    pub since: Option<String>,
    /// Optional YYYY-MM-DD upper bound (inclusive).
    #[serde(default)]
    pub until: Option<String>,
    /// Optional ISO language code (2-3 ASCII letters).
    #[serde(default)]
    pub lang: Option<String>,
    /// Optional floor on engagement (likes + reposts + replies) applied
    /// after the upstream call; posts whose counts are unknown are kept.
    #[serde(default)]
    pub min_engagement: Option<u64>,
}

/// One post, with the fields the endpoint promises. Missing means the
/// upstream did not report it — never zero-filled.
#[derive(Debug, Clone, Serialize, Default)]
pub struct XPost {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub likes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reposts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replies: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub views: Option<u64>,
    /// Evidence id of the light row saved for this post.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct XFilters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_engagement: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XSearchOutcome {
    /// "aisa-x" (upstream answered) or "search" (degraded fallback).
    pub provider: &'static str,
    pub query: String,
    pub results: Vec<XPost>,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<&'static str>,
    /// Operator-facing reason for the degradation. Never contains a key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    pub cost_known: bool,
    pub lookups_today: i64,
    pub daily_cap: i64,
    pub filters: XFilters,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// YYYY-MM-DD with a real calendar day (no month/day overflow).
pub(crate) fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (
        s[0..4].parse::<i64>(),
        s[5..7].parse::<i64>(),
        s[8..10].parse::<i64>(),
    ) else {
        return false;
    };
    if !(1900..=9999).contains(&y) || !(1..=12).contains(&m) {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_d).contains(&d)
}

/// Handle chars are [A-Za-z0-9_]; anything else is dropped, which also
/// stops a crafted handle from changing the URL's host or path.
fn clean_handle(raw: &str) -> Option<String> {
    let h: String = raw
        .trim()
        .trim_start_matches('@')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if h.is_empty() {
        None
    } else {
        Some(h)
    }
}

/// Canonical status URL: https://x.com/<handle>/status/<id>. Without a
/// handle the /i/web path is used, which resolves for any status id.
pub(crate) fn status_url(author: Option<&str>, id: &str) -> Option<String> {
    let id: String = id.trim().chars().filter(|c| c.is_ascii_digit()).collect();
    if id.is_empty() {
        return None;
    }
    match author.and_then(clean_handle) {
        Some(h) => Some(format!("https://x.com/{}/status/{}", h, id)),
        None => Some(format!("https://x.com/i/status/{}", id)),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max).collect()
}

// ---------------------------------------------------------------------------
// Tolerant upstream parsing
// ---------------------------------------------------------------------------

fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| {
            v.as_i64()
                .and_then(|n| if n >= 0 { Some(n as u64) } else { None })
        })
        .or_else(|| {
            v.as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f as u64)
        })
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn first_str<'a>(item: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| item.get(*k).and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn engagement(item: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(v) = item.get(*k).and_then(as_u64) {
            return Some(v);
        }
    }
    // Nested public_metrics / metrics objects (X API v2 shape).
    for holder in ["public_metrics", "metrics", "engagement"] {
        if let Some(metrics) = item.get(holder) {
            for k in keys {
                let short = k
                    .trim_end_matches("_count")
                    .trim_end_matches('s')
                    .to_string();
                let alt = format!("{}_count", short);
                for key in [*k, alt.as_str()] {
                    if let Some(v) = metrics.get(key).and_then(as_u64) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Items array inside any documented envelope.
/// Items of a recognised envelope, or `None` when the body does not look like
/// any envelope we know. `None` is a route failure, not "no posts found": the
/// caller must degrade instead of answering with a silent empty success.
pub(crate) fn envelope_items(body: &Value) -> Option<Vec<Value>> {
    for key in ["results", "tweets", "posts", "data", "items"] {
        if let Some(arr) = body.get(key).and_then(|v| v.as_array()) {
            return Some(arr.clone());
        }
    }
    body.as_array().cloned()
}

pub(crate) fn items_of(body: &Value) -> Vec<Value> {
    envelope_items(body).unwrap_or_default()
}

/// Map one upstream item onto XPost. Unknown/malformed items are skipped
/// (None) — a post without an id or URL cannot be cited, and inventing
/// one would poison the evidence store.
pub(crate) fn parse_item(item: &Value) -> Option<XPost> {
    let id = first_str(item, &["id", "tweet_id", "rest_id", "status_id", "id_str"])
        .map(|s| s.to_string());
    let author = first_str(
        item,
        &["author", "username", "handle", "screen_name", "user_handle"],
    )
    .map(|s| s.to_string())
    .or_else(|| {
        item.get("user")
            .and_then(|u| first_str(u, &["screen_name", "username", "handle"]))
            .map(|s| s.to_string())
    });
    let text = first_str(
        item,
        &["text", "full_text", "content", "tweet", "body", "snippet"],
    )?
    .to_string();
    let url = first_str(item, &["url", "tweet_url", "link", "permalink"])
        .map(|s| s.to_string())
        .or_else(|| status_url(author.as_deref(), id.as_deref()?));
    let url = url?;
    Some(XPost {
        url,
        id: id.clone(),
        author,
        text: truncate_chars(&text, X_SNIPPET_MAX_CHARS),
        created_at: first_str(
            item,
            &["created_at", "published_at", "date", "timestamp", "time"],
        )
        .map(|s| s.to_string()),
        likes: engagement(item, &["likes", "like_count", "favorite_count"]),
        reposts: engagement(item, &["reposts", "retweets", "retweet_count"]),
        replies: engagement(item, &["replies", "reply_count"]),
        views: engagement(item, &["views", "view_count", "impression_count"]),
        evidence_id: None,
    })
}

/// Parse the upstream envelope, dropping duplicates by id (or URL when no
/// id was reported) while keeping the first occurrence.
pub(crate) fn parse_posts(body: &Value) -> Vec<XPost> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for item in items_of(body) {
        let Some(post) = parse_item(&item) else {
            continue;
        };
        let key = post.id.clone().unwrap_or_else(|| post.url.to_lowercase());
        if seen.insert(key) {
            out.push(post);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Post-filters
// ---------------------------------------------------------------------------

/// Language filter: applied only when the upstream reported a language;
/// a post with no language is KEPT (dropping it would silently lie about
/// coverage). Returns true when the post passes.
pub(crate) fn passes_lang(post: &XPost, item_lang: Option<&str>, want: Option<&str>) -> bool {
    match (want, item_lang) {
        (None, _) => true,
        (Some(w), Some(have)) => have.eq_ignore_ascii_case(w),
        (Some(_), None) => {
            let _ = post;
            true
        }
    }
}

/// Date bounds compare on the leading YYYY-MM-DD of created_at, which is
/// what both X and the search snippets carry. A post without a date is
/// kept (unknown is not "out of range").
pub(crate) fn passes_dates(
    created_at: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
) -> bool {
    let Some(day) = created_at.map(|s| &s[..s.len().min(10)]) else {
        return true;
    };
    if day.len() != 10 {
        return true;
    }
    if let Some(since) = since {
        if day < since {
            return false;
        }
    }
    if let Some(until) = until {
        if day > until {
            return false;
        }
    }
    true
}

/// Engagement floor on likes + reposts + replies. A post with none of the
/// three reported is kept, and it never satisfies the floor otherwise.
pub(crate) fn passes_engagement(post: &XPost, floor: Option<u64>) -> bool {
    match floor {
        None => true,
        Some(min) => match (post.likes, post.reposts, post.replies) {
            (None, None, None) => true,
            (l, r, p) => l.unwrap_or(0) + r.unwrap_or(0) + p.unwrap_or(0) >= min,
        },
    }
}

// ---------------------------------------------------------------------------
// Flow
// ---------------------------------------------------------------------------

fn bad_input(msg: &str) -> AisaError {
    AisaError::BadInput(msg.to_string())
}

/// Validate the request and return (limit, filters). Split out so the
/// HTTP layer and the tests agree on every rejection message.
pub(crate) fn validate(req: &XSearchRequest) -> Result<(u32, XFilters), AisaError> {
    let query = req.query.trim();
    if query.is_empty() {
        return Err(bad_input("query is required (non-empty string)"));
    }
    if query.chars().count() > 512 {
        return Err(bad_input("query is too long (max 512 chars)"));
    }
    let limit = match req.limit {
        None => X_DEFAULT_LIMIT,
        Some(l) if (1..=X_MAX_LIMIT).contains(&l) => l,
        Some(_) => {
            return Err(bad_input(&format!(
                "limit must be between 1 and {}",
                X_MAX_LIMIT
            )))
        }
    };
    for (field, value) in [("since", &req.since), ("until", &req.until)] {
        if let Some(v) = value {
            if !valid_date(v.trim()) {
                return Err(bad_input(&format!("{} must be YYYY-MM-DD", field)));
            }
        }
    }
    if let (Some(since), Some(until)) = (&req.since, &req.until) {
        if since.trim() > until.trim() {
            return Err(bad_input("since must not be after until"));
        }
    }
    if let Some(lang) = &req.lang {
        let l = lang.trim();
        if l.is_empty() || l.len() > 3 || !l.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(bad_input("lang must be a 2-3 letter ISO code"));
        }
    }
    Ok((
        limit,
        XFilters {
            lang: req.lang.as_ref().map(|l| l.trim().to_lowercase()),
            since: req.since.as_ref().map(|s| s.trim().to_string()),
            until: req.until.as_ref().map(|s| s.trim().to_string()),
            min_engagement: req.min_engagement,
        },
    ))
}

/// Request body for the AIsa X route. The route is operator-documented,
/// not verified here: this is the documented search shape, and unknown
/// fields are omitted rather than sent as null.
pub(crate) fn upstream_body(query: &str, limit: u32, filters: &XFilters) -> Value {
    let mut body = json!({
        "query": query,
        "max_results": limit,
        "search_depth": "basic",
        "include_answer": false,
        "include_raw_content": false,
        "include_images": false,
    });
    let map = body.as_object_mut().expect("json object");
    if let Some(since) = &filters.since {
        map.insert("from_date".into(), json!(since));
    }
    if let Some(until) = &filters.until {
        map.insert("to_date".into(), json!(until));
    }
    if let Some(lang) = &filters.lang {
        map.insert("lang".into(), json!(lang));
    }
    body
}

/// Save one light evidence row per post and stamp its id back onto the
/// post. Best-effort: a store failure leaves evidence_id absent and never
/// fails the request.
fn save_evidence(deps: &Deps<'_>, posts: &mut [XPost]) {
    for post in posts.iter_mut() {
        let input = crate::core::light_content_input(&post.url, "", &post.text);
        match deps.store.evidence_put(
            deps.agent,
            &input,
            &post.url,
            None,
            None,
            Some(&post.text),
            post.created_at.as_deref(),
            X_EVIDENCE_SOURCE,
            "",
            None,
        ) {
            Ok(id) => post.evidence_id = Some(id),
            Err(e) => tracing::warn!(event = "evidence_save_failed", error = %e, "x"),
        }
    }
}

/// Degraded answer: provider search restricted to x.com. Engagement is
/// null throughout because a search snippet carries none.
async fn fallback_search(
    deps: &Deps<'_>,
    query: &str,
    limit: u32,
    filters: &XFilters,
    note: &str,
    lookups_today: i64,
    daily_cap: i64,
) -> Result<XSearchOutcome, AisaError> {
    let req = crate::core::SearchRequest {
        query: query.to_string(),
        limit: Some(fallback_limit(limit)),
        site: Some("x.com".to_string()),
        published_after: filters.since.clone(),
        ..Default::default()
    };
    let outcome = crate::core::search(deps, &req).await.map_err(|e| {
        tracing::warn!(event = "xtwitter_fallback_failed", detail = ?e, "x");
        AisaError::Upstream("x route unavailable and the search fallback failed".into())
    })?;
    deps.metrics.record_provider(ROUTE_SOCIAL_X, "search");
    let mut results: Vec<XPost> = outcome
        .results
        .into_iter()
        .map(|r| XPost {
            url: r.url,
            id: None,
            author: None,
            text: truncate_chars(&r.snippet, X_SNIPPET_MAX_CHARS),
            created_at: r.published_at,
            likes: None,
            reposts: None,
            replies: None,
            views: None,
            evidence_id: None,
        })
        .collect();
    // core::search already saved light evidence for these rows; recover
    // the ids so a degraded answer is citable too.
    for post in results.iter_mut() {
        if let Ok(Some(ev)) = deps.store.evidence_by_url_single(deps.agent, &post.url) {
            post.evidence_id = Some(ev);
        }
    }
    results.retain(|p| {
        passes_dates(
            p.created_at.as_deref(),
            filters.since.as_deref(),
            filters.until.as_deref(),
        )
    });
    Ok(XSearchOutcome {
        provider: "search",
        query: query.to_string(),
        results,
        degraded: true,
        fallback: Some("search"),
        note: Some(note.to_string()),
        cost_usd: None,
        cost_known: false,
        lookups_today,
        daily_cap,
        filters: filters.clone(),
    })
}

/// POST /v1/research/social/x.
pub async fn x_search(
    client: &AisaClient,
    deps: &Deps<'_>,
    req: &XSearchRequest,
) -> Result<XSearchOutcome, AisaError> {
    let (limit, filters) = validate(req)?;
    let query = req.query.trim().to_string();

    // Unconfigured route: no AIsa call, no cap spent — degrade instead.
    if !client.x_configured() {
        return fallback_search(
            deps,
            &query,
            limit,
            &filters,
            "AISA_X_PATH is not configured on this gateway; answered from provider search (no engagement data)",
            0,
            client.daily_cap(),
        )
        .await;
    }

    // Global per-minute cap, then the durable per-agent daily cap — the
    // same two gates (and the same ledger) as /v1/research/aisa/search.
    if let Some(retry) = deps.limits.check_aisa_min() {
        return Err(AisaError::RateLimited {
            message: "aisa global rate limit exceeded, try again shortly".into(),
            retry_after_s: Some(retry),
        });
    }
    let day = crate::auth::utc_today();
    let used_today = match deps
        .store
        .aisa_reserve_lookup(deps.agent, &day, client.daily_cap())
    {
        Ok(Some(used)) => used,
        Ok(None) => {
            deps.metrics.record_agent_429(ROUTE_SOCIAL_X);
            return Err(AisaError::RateLimited {
                message: format!(
                    "per-agent daily AIsa lookup cap reached ({}/day); resets at UTC midnight",
                    client.daily_cap()
                ),
                retry_after_s: Some(crate::auth::secs_until_utc_midnight()),
            });
        }
        Err(e) => {
            tracing::warn!(event = "aisa_usage_reserve_failed", error = %e, "x");
            return Err(AisaError::Store("cannot record AIsa usage".into()));
        }
    };

    let call = client.call_x(&upstream_body(&query, limit, &filters)).await;
    if !(200..300).contains(&call.status) || call.body.is_none() {
        // Failed call: give the reservation back (a failed call must not
        // burn the agent's daily cap), then degrade explicitly.
        if let Err(e) = deps.store.aisa_refund_lookup(deps.agent, &day) {
            tracing::warn!(event = "aisa_usage_refund_failed", error = %e, "x");
        }
        if call.status == 402 {
            deps.metrics.record_upstream_402(ROUTE_SOCIAL_X);
        }
        if call.status == 429 {
            deps.metrics.record_upstream_429(ROUTE_SOCIAL_X);
        }
        if call.timeout {
            deps.metrics.record_upstream_429(ROUTE_SOCIAL_X);
        }
        let note = if call.timeout {
            "x route timed out; answered from provider search".to_string()
        } else if call.status != 0 {
            let retry = call
                .retry_after_s
                .map(|s| format!(" (upstream asked to retry after {}s)", s))
                .unwrap_or_default();
            format!(
                "x route returned status {}{}; answered from provider search",
                call.status, retry
            )
        } else {
            "x route transport error; answered from provider search".to_string()
        };
        if let Some(detail) = &call.error {
            tracing::warn!(event = "x_upstream_transport", detail = %detail, "x");
        }
        return fallback_search(
            deps,
            &query,
            limit,
            &filters,
            &note,
            used_today,
            client.daily_cap(),
        )
        .await;
    }

    let body = call.body.unwrap_or(Value::Null);
    // The call reached the upstream and was billed, so its cost is booked
    // before any branch that answers from the fallback: an unrecognised
    // envelope must not erase real spend from the ledger.
    if let Some(micros) = call.cost_micros {
        if let Err(e) = deps.store.aisa_add_cost(deps.agent, &day, micros as i64) {
            tracing::warn!(event = "aisa_cost_record_failed", error = %e, "x");
        }
    }
    if envelope_items(&body).is_none() {
        // A 200 with an envelope we do not recognise is a route failure;
        // answering "0 posts" would silently claim the topic has no posts.
        tracing::warn!(event = "x_envelope_unrecognised", "x");
        // No usable result came back, so the daily lookup is refunded; the
        // monetary cost above stays because the upstream did the work. The
        // answer quotes the post-refund count, not the pre-refund one.
        let lookups_today = match deps.store.aisa_refund_lookup(deps.agent, &day) {
            Ok(after) => after,
            Err(e) => {
                tracing::warn!(event = "aisa_usage_refund_failed", error = %e, "x");
                used_today
            }
        };
        return fallback_search(
            deps,
            &query,
            limit,
            &filters,
            "x route returned an unrecognised response envelope; answered from provider search",
            lookups_today,
            client.daily_cap(),
        )
        .await;
    }
    deps.metrics.record_provider(ROUTE_SOCIAL_X, "aisa-x");

    let mut posts: Vec<XPost> = parse_posts(&body)
        .into_iter()
        .filter(|p| {
            passes_dates(
                p.created_at.as_deref(),
                filters.since.as_deref(),
                filters.until.as_deref(),
            ) && passes_engagement(p, filters.min_engagement)
                && passes_lang(p, None, filters.lang.as_deref())
        })
        .take(limit as usize)
        .collect();
    save_evidence(deps, &mut posts);

    Ok(XSearchOutcome {
        provider: "aisa-x",
        query,
        results: posts,
        degraded: false,
        fallback: None,
        note: None,
        cost_usd: call.cost_micros.map(|m| (m as f64) / 1_000_000.0),
        cost_known: call.cost_micros.is_some(),
        lookups_today: used_today,
        daily_cap: client.daily_cap(),
        filters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(query: &str) -> XSearchRequest {
        XSearchRequest {
            query: query.into(),
            ..Default::default()
        }
    }

    #[test]
    fn unrecognised_envelope_is_not_an_empty_success() {
        assert!(envelope_items(&json!({ "results": [] })).is_some());
        assert!(envelope_items(&json!([])).is_some());
        assert!(
            envelope_items(&json!({ "err": "nope" })).is_none(),
            "an unknown envelope must degrade instead of answering with 0 posts"
        );
    }

    #[test]
    fn validates_query_limit_and_dates() {
        assert!(matches!(validate(&req("  ")), Err(AisaError::BadInput(_))));
        assert_eq!(
            fallback_limit(crate::core::SEARCH_MAX_LIMIT + 1),
            crate::core::SEARCH_MAX_LIMIT,
            "the degraded search fallback caps the request instead of 502ing"
        );
        assert_eq!(
            fallback_limit(X_MAX_LIMIT),
            X_MAX_LIMIT,
            "the X max passes through under the search cap"
        );
        assert_eq!(fallback_limit(3), 3, "a small limit is passed through");
        assert!(matches!(
            validate(&XSearchRequest {
                query: "acme".into(),
                limit: Some(0),
                ..Default::default()
            }),
            Err(AisaError::BadInput(_))
        ));
        assert!(matches!(
            validate(&XSearchRequest {
                query: "acme".into(),
                limit: Some(X_MAX_LIMIT + 1),
                ..Default::default()
            }),
            Err(AisaError::BadInput(_))
        ));
        assert!(matches!(
            validate(&XSearchRequest {
                query: "acme".into(),
                since: Some("2026-02-30".into()),
                ..Default::default()
            }),
            Err(AisaError::BadInput(_))
        ));
        assert!(matches!(
            validate(&XSearchRequest {
                query: "acme".into(),
                since: Some("2026-05-01".into()),
                until: Some("2026-04-01".into()),
                ..Default::default()
            }),
            Err(AisaError::BadInput(_))
        ));
        let (limit, filters) = validate(&XSearchRequest {
            query: "acme".into(),
            since: Some("2026-04-01".into()),
            until: Some("2026-05-01".into()),
            lang: Some("EN".into()),
            ..Default::default()
        })
        .expect("valid request");
        assert_eq!(limit, X_DEFAULT_LIMIT);
        assert_eq!(filters.lang.as_deref(), Some("en"));
    }

    #[test]
    fn parses_tolerant_envelope_and_engagement() {
        let body = json!({
            "tweets": [
                {
                    "id_str": "1789000000000000001",
                    "username": "@acme_cx",
                    "full_text": "refund still pending after 3 weeks",
                    "created_at": "2026-05-02T10:00:00Z",
                    "public_metrics": {
                        "like_count": 41,
                        "retweet_count": 7,
                        "reply_count": 3
                    }
                },
                {
                    "url": "https://x.com/other/status/2",
                    "text": "same complaint",
                    "favorite_count": "12"
                },
                { "text": "no id, no url -> skipped" }
            ]
        });
        let posts = parse_posts(&body);
        assert_eq!(posts.len(), 2);
        assert_eq!(
            posts[0].url,
            "https://x.com/acme_cx/status/1789000000000000001"
        );
        assert_eq!(posts[0].likes, Some(41));
        assert_eq!(posts[0].reposts, Some(7));
        assert_eq!(posts[0].views, None);
        assert_eq!(posts[1].likes, Some(12));
        assert_eq!(posts[1].author, None);
    }

    #[test]
    fn status_url_rejects_junk_ids_and_host_injection() {
        assert_eq!(
            status_url(Some("@acme"), "123").as_deref(),
            Some("https://x.com/acme/status/123")
        );
        // A handle carrying a slash cannot change the host or path.
        assert_eq!(
            status_url(Some("evil.com/@x"), "9").as_deref(),
            Some("https://x.com/evilcomx/status/9")
        );
        assert_eq!(status_url(Some("acme"), "abc"), None);
        assert_eq!(
            status_url(None, "55").as_deref(),
            Some("https://x.com/i/status/55")
        );
    }

    #[test]
    fn date_and_engagement_filters() {
        assert!(passes_dates(
            Some("2026-05-02T00:00:00Z"),
            Some("2026-05-01"),
            Some("2026-05-31")
        ));
        assert!(!passes_dates(
            Some("2026-04-30T23:59:59Z"),
            Some("2026-05-01"),
            None
        ));
        assert!(!passes_dates(Some("2026-06-01"), None, Some("2026-05-31")));
        // Unknown date is kept: silence is not evidence of being old.
        assert!(passes_dates(None, Some("2026-05-01"), None));

        let post = XPost {
            url: "u".into(),
            text: "t".into(),
            likes: Some(5),
            reposts: Some(2),
            replies: None,
            ..Default::default()
        };
        assert!(passes_engagement(&post, Some(7)));
        assert!(!passes_engagement(&post, Some(8)));
        // Unknown engagement is kept and never claimed as passing a floor.
        let unknown = XPost {
            url: "u".into(),
            text: "t".into(),
            ..Default::default()
        };
        assert!(passes_engagement(&unknown, Some(100)));
    }

    #[test]
    fn lang_filter_keeps_unlabelled_posts() {
        let post = XPost {
            url: "u".into(),
            text: "t".into(),
            ..Default::default()
        };
        assert!(passes_lang(&post, Some("en"), Some("en")));
        assert!(!passes_lang(&post, Some("id"), Some("en")));
        assert!(passes_lang(&post, None, Some("en")));
        assert!(passes_lang(&post, Some("id"), None));
    }

    #[test]
    fn upstream_body_omits_absent_filters() {
        let body = upstream_body(
            "acme refund",
            10,
            &XFilters {
                lang: None,
                since: None,
                until: None,
                min_engagement: None,
            },
        );
        assert_eq!(body["query"], json!("acme refund"));
        assert_eq!(body["max_results"], json!(10));
        assert!(body.get("from_date").is_none());
        assert!(body.get("lang").is_none());

        let body = upstream_body(
            "acme",
            5,
            &XFilters {
                lang: Some("en".into()),
                since: Some("2026-05-01".into()),
                until: None,
                min_engagement: Some(10),
            },
        );
        assert_eq!(body["from_date"], json!("2026-05-01"));
        assert_eq!(body["lang"], json!("en"));
        // min_engagement is applied here, never sent upstream.
        assert!(body.get("min_engagement").is_none());
    }

    #[test]
    fn dedupes_by_id_keeping_first() {
        let body = json!({"results": [
            {"id": "1", "text": "first"},
            {"id": "1", "text": "duplicate"},
            {"url": "https://x.com/a/status/2", "text": "second"}
        ]});
        let posts = parse_posts(&body);
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].text, "first");
    }
}
