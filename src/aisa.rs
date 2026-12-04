//! AIsa search provider — cited web results for review/complaint
//! discovery, powered by AIsa's web search passthrough.
//!
//! VERIFIED upstream facts (AIsa API reference + the working caller in
//! github.com/0xcuy/adexto PR #6, src/lib/diligence-gate.ts):
//!   POST {AISA_BASE_URL}{AISA_SEARCH_PATH}
//!     Authorization: Bearer <AISA_API_KEY>
//!     X-AISA-Max-Price-USD: <per-call spending cap>
//!     JSON {"query" (required), "max_results"?, "search_depth"?,
//!           "topic"?, "include_answer"? ...}
//!     200 {"query", "request_id", "response_time",
//!          "results":[{"title","url","content","score",...}], ...}
//!   Settled cost returns in the response header
//!   X-AISA-Customer-Cost-Micros-USD (integer micro-USD; absent does
//!   NOT mean free). Catalog estimate: ~$0.016 per call.
//!
//! The Adexto Diligence Gate calls DIFFERENT AIsa routes (its token
//! verification GET routes and the extract route) because it verifies
//! tokens; review/complaint search needs ranked open-web results, which
//! is the search route — the same auth, base URL and cost headers, a
//! different path and body.
//!
//! The exact search route path is operator configuration and is NOT
//! hardcoded in this repo: AISA_SEARCH_PATH must be set (there is no
//! default). With an empty path the route answers 503
//! aisa_not_configured.
//!
//! OWNER'S KEY RULE — caps on, lookups only:
//!   - Per-call price ceiling (X-AISA-Max-Price-USD) on every request.
//!   - Per-agent DAILY lookup cap, enforced (429), durable in SQLite
//!     (aisa_usage), refunded when the upstream call fails.
//!   - Global gateway cap: AISA_PER_MIN lookups/minute (auth.rs).
//!   - LOOKUPS ONLY: the request body always asks for the extracted
//!     excerpt (content) and NEVER for raw_content / images / answers —
//!     no bulk extraction.
//!   - The AIsa key lives only in this process; it is never logged,
//!     never returned, and the agent's Bearer token never travels
//!     upstream.

use crate::core::Deps;
use crate::metrics::ROUTE_AISA_SEARCH;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Response header carrying the settled debit (integer micro-USD).
pub const AISA_COST_HEADER: &str = "x-aisa-customer-cost-micros-usd";

/// Default per-call price ceiling (USD) sent as X-AISA-Max-Price-USD.
/// Above the ~$0.016 catalog estimate with headroom; AIsa refuses a
/// call priced above it instead of charging it.
pub const AISA_DEFAULT_MAX_CALL_USD: f64 = 0.05;

/// Default per-agent daily lookup cap (owner's rule: caps on).
pub const AISA_DEFAULT_AGENT_DAILY_CAP: i64 = 50;

/// Snippet cap: the excerpt returned per result is cut here (the
/// upstream `content` field is chunk-level already; this is a bound,
/// not an extraction).
pub const AISA_SNIPPET_MAX_CHARS: usize = 2_000;

/// Local client timeout. Basic search depth is measured at ~6s for 2
/// results; 30s covers slow queries with margin.
const AISA_CLIENT_TIMEOUT_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// POST /v1/research/aisa/search request.
#[derive(Debug, Clone, Deserialize)]
pub struct AisaSearchRequest {
    /// Required, non-empty.
    pub query: String,
    /// Default 5, max 10 (same contract as /v1/research/search).
    #[serde(default)]
    pub limit: Option<u32>,
    /// "general" (default) or "news". News results carry `published_date`.
    #[serde(default)]
    pub topic: Option<String>,
    /// Relative window: "day", "week", "month", "year", or "d..d".
    #[serde(default)]
    pub time_range: Option<String>,
    /// YYYY-MM-DD; takes precedence over a relative time_range upstream.
    #[serde(default)]
    pub start_date: Option<String>,
    /// YYYY-MM-DD.
    #[serde(default)]
    pub end_date: Option<String>,
    /// Only results from these domains.
    #[serde(default)]
    pub include_domains: Option<Vec<String>>,
    /// Never return results from these domains.
    #[serde(default)]
    pub exclude_domains: Option<Vec<String>>,
}

/// One cited result: title + URL + excerpt.
#[derive(Debug, Clone, Serialize)]
pub struct AisaResult {
    pub url: String,
    pub title: String,
    pub snippet: String,
    /// Upstream relevance score (0..1), when the upstream reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Publication date, present on news results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AisaSearchOutcome {
    pub provider: &'static str,
    pub query: String,
    pub results: Vec<AisaResult>,
    /// Settled cost of THIS call in USD, from the AIsa cost header.
    /// null = the header was absent (unknown, NOT free).
    pub cost_usd: Option<f64>,
    /// False when the upstream did not report a settled cost.
    pub cost_known: bool,
    /// Lookups used by this agent today (UTC), including this one.
    pub lookups_today: i64,
    /// Per-agent daily lookup cap in force.
    pub daily_cap: i64,
}

/// Upstream request body. LOOKUPS ONLY: ranked results with the
/// extracted excerpt; every extraction-flavored flag is explicitly
/// false (no raw_content, no images, no LLM answer).
#[derive(Debug, Serialize)]
struct AisaSearchBody {
    query: String,
    max_results: u32,
    search_depth: String,
    topic: String,
    include_answer: bool,
    #[serde(rename = "include_raw_content")]
    include_raw_content: bool,
    include_images: bool,
    include_favicon: bool,
    // Filters. Absent fields are omitted, so an unfiltered call sends
    // exactly what it sent before.
    #[serde(skip_serializing_if = "Option::is_none")]
    time_range: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    include_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exclude_domains: Option<Vec<String>>,
}

impl AisaSearchBody {
    fn from_request(req: &AisaSearchRequest, limit: u32) -> Self {
        Self {
            query: req.query.trim().to_string(),
            max_results: limit,
            search_depth: "basic".to_string(),
            topic: req
                .topic
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or("general")
                .to_string(),
            include_answer: false,
            include_raw_content: false,
            include_images: false,
            include_favicon: false,
            time_range: req.time_range.as_deref().map(|v| v.trim().to_string()),
            start_date: req.start_date.as_deref().map(|v| v.trim().to_string()),
            end_date: req.end_date.as_deref().map(|v| v.trim().to_string()),
            include_domains: req.include_domains.clone(),
            exclude_domains: req.exclude_domains.clone(),
        }
    }

    #[cfg(test)]
    fn new(query: &str, limit: u32) -> Self {
        Self {
            query: query.to_string(),
            max_results: limit,
            search_depth: "basic".to_string(),
            topic: "general".to_string(),
            include_answer: false,
            include_raw_content: false,
            include_images: false,
            include_favicon: false,
            time_range: None,
            start_date: None,
            end_date: None,
            include_domains: None,
            exclude_domains: None,
        }
    }
}

/// Parsed upstream 200 body.
#[derive(Debug, Deserialize)]
struct AisaSearchResponse {
    #[serde(default)]
    results: Vec<AisaItem>,
}

#[derive(Debug, Deserialize)]
struct AisaItem {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    score: Option<f64>,
    /// Present on news results: when the page was published.
    #[serde(default)]
    published_date: Option<String>,
}

/// The result of one AIsa HTTP call, transport reality mapped.
enum AisaCall {
    /// 2xx body + settled cost micros when the header was present.
    Ok(AisaSearchResponse, Option<u64>),
    /// HTTP 429; Retry-After when the upstream sent one.
    RateLimited(Option<u64>),
    /// Any other non-2xx status (402 wallet/credits included).
    Status(u16),
    /// Network / protocol error (never contains a key).
    Transport(String),
    /// The request timed out.
    Timeout,
}

// ---------------------------------------------------------------------------
// Errors (mapped to the shared HTTP envelope in main.rs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum AisaError {
    /// 503 aisa_not_configured (AISA_API_KEY empty).
    NotConfigured,
    /// 400 bad_input.
    BadInput(String),
    /// 429 rate_limited (gateway caps or upstream 429).
    RateLimited {
        message: String,
        retry_after_s: Option<u64>,
    },
    /// 504 upstream_timeout.
    Timeout,
    /// 502 upstream_error (no key, no stack trace in the message).
    Upstream(String),
    /// 500 internal (usage ledger failure; detail goes to the log).
    Store(String),
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub struct AisaClient {
    http: reqwest::Client,
    /// Secret; never logged, never returned, never forwarded.
    api_key: String,
    /// Default https://api.aisa.one (AISA_BASE_URL overrides; tests
    /// point this at a local mock).
    base_url: String,
    /// Search route path (AISA_SEARCH_PATH; operator set, no default in
    /// this repo). Empty = the route answers 503 aisa_not_configured.
    /// Not a secret.
    search_path: String,
    /// Per-call price ceiling sent as X-AISA-Max-Price-USD.
    max_call_usd: f64,
    /// Enforced per-agent daily lookup cap.
    agent_daily_cap: i64,
    /// X (Twitter) search route path (AISA_X_PATH; operator set, no
    /// default in this repo). Empty = /v1/research/social/x degrades to
    /// the provider-search fallback instead of calling AIsa.
    x_path: String,
}

/// One raw call to an AIsa JSON route, transport truth only: callers map
/// it to their own domain errors. The body is kept as `Value` because the
/// X route's shape is operator-documented, not schema-checked here.
#[derive(Debug)]
pub(crate) struct RawCall {
    pub status: u16,
    pub body: Option<serde_json::Value>,
    pub cost_micros: Option<u64>,
    /// Transport/timing failure detail (never contains the key).
    pub error: Option<String>,
    pub timeout: bool,
    pub retry_after_s: Option<u64>,
}

impl AisaClient {
    pub fn new(
        api_key: String,
        base_url: String,
        search_path: String,
        max_call_usd: f64,
        agent_daily_cap: i64,
    ) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(AISA_CLIENT_TIMEOUT_SECS))
                .build()
                .expect("reqwest client"),
            api_key,
            base_url: base_url.trim_end_matches('/').to_string(),
            search_path: {
                let p = search_path.trim().to_string();
                if !p.starts_with('/') {
                    format!("/{}", p)
                } else {
                    p
                }
            },
            max_call_usd: if max_call_usd.is_finite() && max_call_usd > 0.0 {
                max_call_usd
            } else {
                AISA_DEFAULT_MAX_CALL_USD
            },
            agent_daily_cap: if agent_daily_cap > 0 {
                agent_daily_cap
            } else {
                AISA_DEFAULT_AGENT_DAILY_CAP
            },
            x_path: String::new(),
        }
    }

    /// Set the X (Twitter) route path (AISA_X_PATH). Builder form so the
    /// existing five-argument constructor and its tests stay unchanged.
    pub fn with_x_path(mut self, path: &str) -> Self {
        let p = path.trim();
        self.x_path = if p.is_empty() {
            String::new()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{}", p)
        };
        self
    }

    /// True when AISA_API_KEY and AISA_X_PATH are configured: the
    /// endpoint calls AIsa. Otherwise it answers with the degraded
    /// provider-search fallback.
    pub fn x_configured(&self) -> bool {
        !self.api_key.is_empty() && !self.x_path.is_empty()
    }

    /// One POST to the X route, no retries (a retry would bill twice).
    pub(crate) async fn call_x(&self, body: &serde_json::Value) -> RawCall {
        self.post_raw(&self.x_path, body).await
    }

    async fn post_raw(&self, path: &str, body: &serde_json::Value) -> RawCall {
        let url = format!("{}{}", self.base_url, path);
        let resp = match self
            .http
            .post(&url)
            .bearer_auth(&self.api_key)
            .header("x-aisa-max-price-usd", format!("{:.2}", self.max_call_usd))
            .json(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() => {
                return RawCall {
                    status: 0,
                    body: None,
                    cost_micros: None,
                    error: None,
                    timeout: true,
                    retry_after_s: None,
                }
            }
            Err(e) => {
                return RawCall {
                    status: 0,
                    body: None,
                    cost_micros: None,
                    error: Some(e.to_string()),
                    timeout: false,
                    retry_after_s: None,
                }
            }
        };
        let status = resp.status().as_u16();
        let cost_micros = resp
            .headers()
            .get(AISA_COST_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let retry_after_s = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        if !(200..300).contains(&status) {
            return RawCall {
                status,
                body: None,
                cost_micros,
                error: None,
                timeout: false,
                retry_after_s,
            };
        }
        match resp.json::<serde_json::Value>().await {
            Ok(body) => RawCall {
                status,
                body: Some(body),
                cost_micros,
                error: None,
                timeout: false,
                retry_after_s,
            },
            Err(e) if e.is_timeout() => RawCall {
                status: 0,
                body: None,
                cost_micros,
                error: None,
                timeout: true,
                retry_after_s: None,
            },
            Err(e) => RawCall {
                status: 0,
                body: None,
                cost_micros,
                error: Some(format!("invalid upstream body: {}", e)),
                timeout: false,
                retry_after_s: None,
            },
        }
    }

    /// True when AISA_API_KEY and AISA_SEARCH_PATH are configured; the
    /// endpoint answers 503 aisa_not_configured otherwise.
    pub fn is_configured(&self) -> bool {
        !self.api_key.is_empty() && !self.search_path.is_empty()
    }

    /// The enforced per-agent daily lookup cap in force.
    pub fn daily_cap(&self) -> i64 {
        self.agent_daily_cap
    }

    /// One POST to the AIsa search route. Exactly one call per request
    /// (no retries — a retry would bill twice).
    async fn call_search(&self, body: &AisaSearchBody) -> AisaCall {
        let url = format!("{}{}", self.base_url, self.search_path);
        // The key value never appears in a log line; reqwest headers are
        // not logged.
        let resp = match self
            .http
            .post(&url)
            .bearer_auth(&self.api_key)
            .header("x-aisa-max-price-usd", format!("{:.2}", self.max_call_usd))
            .json(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return AisaCall::Timeout,
            // Transport errors carry no key (it is in a header, not the
            // URL), but keep the message short anyway.
            Err(e) => return AisaCall::Transport(e.to_string()),
        };
        let status = resp.status().as_u16();
        // The settled cost rides on a response header — read it before
        // the body is consumed. Absent does NOT mean free.
        let cost_micros = resp
            .headers()
            .get(AISA_COST_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        if status == 429 {
            let retry_after_s = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            return AisaCall::RateLimited(retry_after_s);
        }
        if !(200..300).contains(&status) {
            return AisaCall::Status(status);
        }
        match resp.json::<AisaSearchResponse>().await {
            Ok(parsed) => AisaCall::Ok(parsed, cost_micros),
            Err(e) if e.is_timeout() => AisaCall::Timeout,
            Err(e) => AisaCall::Transport(format!("invalid upstream body: {}", e)),
        }
    }
}

// ---------------------------------------------------------------------------
// Core flow
// ---------------------------------------------------------------------------

/// POST /v1/research/aisa/search:
///   validate -> configured? -> global per-min cap -> per-agent daily
///   cap (durable, reserved before the call, refunded on failure) ->
///   ONE AIsa search call (price ceiling header) -> map cited
///   results -> record settled cost -> save light evidence.
pub async fn search(
    client: &AisaClient,
    deps: &Deps<'_>,
    req: &AisaSearchRequest,
) -> Result<AisaSearchOutcome, AisaError> {
    if !client.is_configured() {
        return Err(AisaError::NotConfigured);
    }
    let query = req.query.trim();
    if query.is_empty() {
        return Err(AisaError::BadInput(
            "query is required (non-empty string)".into(),
        ));
    }
    let limit = match req.limit {
        None => 5,
        Some(l) if (1..=10).contains(&l) => l,
        Some(_) => return Err(AisaError::BadInput("limit must be between 1 and 10".into())),
    };

    // Global gateway cap BEFORE any upstream call (owner's rule).
    if let Some(retry) = deps.limits.check_aisa_min() {
        return Err(AisaError::RateLimited {
            message: "aisa global rate limit exceeded, try again shortly".into(),
            retry_after_s: Some(retry),
        });
    }

    // Per-agent daily cap: reserve one lookup durably BEFORE the call so
    // concurrent requests cannot overrun it; refunded on failure.
    let day = crate::auth::utc_today();
    let used_today = match deps
        .store
        .aisa_reserve_lookup(deps.agent, &day, client.daily_cap())
    {
        Ok(Some(used)) => used,
        Ok(None) => {
            deps.metrics.record_agent_429(ROUTE_AISA_SEARCH);
            return Err(AisaError::RateLimited {
                message: format!(
                    "per-agent daily AIsa lookup cap reached ({}/day); resets at UTC midnight",
                    client.daily_cap()
                ),
                retry_after_s: Some(crate::auth::secs_until_utc_midnight()),
            });
        }
        Err(e) => {
            tracing::warn!(event = "aisa_usage_reserve_failed", error = %e, "aisa");
            return Err(AisaError::Store("cannot record AIsa usage".into()));
        }
    };

    let body = AisaSearchBody::from_request(req, limit);
    match client.call_search(&body).await {
        AisaCall::Ok(parsed, cost_micros) => {
            // Settled cost accounting (best-effort; never fails the call).
            if let Some(micros) = cost_micros {
                if let Err(e) = deps.store.aisa_add_cost(deps.agent, &day, micros as i64) {
                    tracing::warn!(event = "aisa_cost_record_failed", error = %e, "aisa");
                }
            }
            deps.metrics
                .record_provider(ROUTE_AISA_SEARCH, "aisa-search");
            let results: Vec<AisaResult> = parsed
                .results
                .into_iter()
                .map(|i| AisaResult {
                    url: i.url,
                    title: i.title,
                    snippet: truncate_chars(&i.content, AISA_SNIPPET_MAX_CHARS),
                    score: i.score.filter(|s| s.is_finite()),
                    published_at: i.published_date.filter(|d| !d.trim().is_empty()),
                })
                .collect();
            // Light evidence for every result (url, title, snippet — no
            // full fetch), same as the search route.
            save_aisa_evidence(deps, &results);
            let cost_usd = cost_micros.map(|m| (m as f64) / 1_000_000.0);
            Ok(AisaSearchOutcome {
                provider: "aisa-search",
                query: query.to_string(),
                results,
                cost_usd,
                cost_known: cost_micros.is_some(),
                lookups_today: used_today,
                daily_cap: client.daily_cap(),
            })
        }
        failed => {
            // The upstream call failed: give the daily reservation back
            // (a failed call must not burn the agent's cap).
            if let Err(e) = deps.store.aisa_refund_lookup(deps.agent, &day) {
                tracing::warn!(event = "aisa_usage_refund_failed", error = %e, "aisa");
            }
            match failed {
                AisaCall::RateLimited(retry_after_s) => {
                    deps.metrics.record_upstream_429(ROUTE_AISA_SEARCH);
                    Err(AisaError::RateLimited {
                        message: "aisa upstream rate limited".into(),
                        retry_after_s,
                    })
                }
                AisaCall::Timeout => {
                    deps.metrics.record_upstream_429(ROUTE_AISA_SEARCH);
                    Err(AisaError::Timeout)
                }
                AisaCall::Status(status) => {
                    if status == 402 {
                        deps.metrics.record_upstream_402(ROUTE_AISA_SEARCH);
                    }
                    Err(AisaError::Upstream(format!(
                        "aisa search returned status {}",
                        status
                    )))
                }
                AisaCall::Transport(e) => {
                    // Structured log only: the agent sees a generic 502;
                    // the transport detail (no key — it is in a header,
                    // not the URL) goes to the log for the coordinator.
                    tracing::warn!(event = "aisa_upstream_transport", detail = %e, "aisa");
                    Err(AisaError::Upstream("aisa search failed".into()))
                }
                AisaCall::Ok(..) => unreachable!("matched on failure only"),
            }
        }
    }
}

/// Cut a string at most `max` chars (char boundaries).
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max).collect()
}

/// Save every result as LIGHT evidence (url, title, snippet — nothing
/// was fetched). Best-effort: a failure never fails the search.
fn save_aisa_evidence(deps: &Deps<'_>, results: &[AisaResult]) {
    for r in results {
        let input = crate::core::light_content_input(&r.url, &r.title, &r.snippet);
        if let Err(e) = deps.store.evidence_put(
            deps.agent,
            &input,
            &r.url,
            None,
            Some(&r.title),
            Some(&r.snippet),
            None,
            "aisa",
            "",
            None, // light rows carry no capture (nothing was fetched)
        ) {
            tracing::warn!(event = "evidence_save_failed", error = %e, "evidence");
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The upstream body must be lookups-only: ranked results with the
    /// excerpt, and every extraction-flavored flag explicitly false.
    #[test]
    fn aisa_search_body_is_lookups_only() {
        let json = serde_json::to_value(AisaSearchBody::new("acme product complaints", 3))
            .expect("serialize body");
        let obj = json.as_object().expect("body is a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "include_answer",
                "include_favicon",
                "include_images",
                "include_raw_content",
                "max_results",
                "query",
                "search_depth",
                "topic",
            ]
        );
        assert_eq!(json["query"], serde_json::json!("acme product complaints"));
        assert_eq!(json["max_results"], serde_json::json!(3));
        assert_eq!(json["search_depth"], serde_json::json!("basic"));
        assert_eq!(json["topic"], serde_json::json!("general"));
        // No bulk extraction, no LLM answer, no images — owner's rule.
        assert_eq!(json["include_raw_content"], serde_json::json!(false));
        assert_eq!(json["include_answer"], serde_json::json!(false));
        assert_eq!(json["include_images"], serde_json::json!(false));
        assert_eq!(json["include_favicon"], serde_json::json!(false));
    }

    /// An unconfigured client (empty key) reports not configured; the
    /// endpoint must answer 503, never attempt an upstream call.
    #[test]
    fn unconfigured_client_is_not_configured() {
        let c = AisaClient::new(
            String::new(),
            "https://api.aisa.one".into(),
            "/search".into(),
            0.05,
            50,
        );
        assert!(!c.is_configured());
        assert_eq!(c.daily_cap(), 50);
        let c2 = AisaClient::new(
            "k".into(),
            "https://api.aisa.one".into(),
            "/search".into(),
            0.05,
            50,
        );
        assert!(c2.is_configured());
    }

    /// Defaults are sane: invalid cap/price inputs fall back, and the
    /// base URL keeps a single trailing-slash-free form.
    #[test]
    fn client_defaults_are_sane() {
        let c = AisaClient::new(
            "k".into(),
            "https://api.aisa.one/".into(),
            "/search".into(),
            -1.0,
            0,
        );
        assert_eq!(c.daily_cap(), AISA_DEFAULT_AGENT_DAILY_CAP);
        let c2 = AisaClient::new(
            "k".into(),
            "http://127.0.0.1:1/".into(),
            "/search".into(),
            0.05,
            7,
        );
        assert_eq!(c2.daily_cap(), 7);
    }

    /// Snippets are cut at the char boundary, never mid-char.
    #[test]
    fn snippet_truncation_is_char_safe() {
        let s = "ä".repeat(AISA_SNIPPET_MAX_CHARS + 5);
        let cut = truncate_chars(&s, AISA_SNIPPET_MAX_CHARS);
        assert_eq!(cut.chars().count(), AISA_SNIPPET_MAX_CHARS);
        assert!(truncate_chars("short", AISA_SNIPPET_MAX_CHARS) == *"short");
    }
}
