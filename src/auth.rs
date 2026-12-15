//! Agent authentication, request logging, and all in-process rate limiting.
//!
//! - Keys are loaded once at startup from the keys file (default
//!   /root/research-gateway-keys), one line per agent: `name=<64 hex>`.
//!   The key value is only ever used as a lookup; the agent NAME is what
//!   gets logged.
//! - Accepted credentials (canonical first, compatibility second):
//!   Authorization: Bearer <per-agent key>
//!   X-Api-Key: <per-agent key>
//!   Missing or wrong key -> 401 with the error shape. The agent Bearer
//!   token is NEVER forwarded to any upstream.
//! - Per agent per route: 10 requests/minute reference rate (fixed 60s
//!   windows) — METRICS-ONLY (revised #2): requests are always counted
//!   per agent and "over reference rate" is recorded as a metric, but
//!   NOTHING is ever rejected.
//! - Search provider global caps (enforced BEFORE any upstream call):
//!   5 req/sec + 800/hour per endpoint, search and fetch counted
//!   separately. Exceeded -> 429 without calling upstream.
//! - Firecrawl: 5 req/min + max 2 parallel scrapes (semaphore). Credits
//!   (150/agent + 900 total per cycle) are reserved in SQLite (store.rs).
//! - One log line per request: timestamp, agent NAME (never the key
//!   value), method, path, status. Never query content, URLs, bodies, or
//!   any key.

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

/// Per-agent per-route requests per fixed 60s window.
const AGENT_ROUTE_PER_MIN: u32 = 10;
/// Search provider global: requests per second, per endpoint.
const SEARCH_GLOBAL_PER_SEC: u32 = 5;
/// Search provider global: requests per hour, per endpoint.
const SEARCH_GLOBAL_PER_HOUR: u32 = 800;
/// Firecrawl global: scrapes per minute.
const FIRECRAWL_PER_MIN: u32 = 5;
/// Firecrawl global: max parallel scrapes.
const FIRECRAWL_PARALLEL: usize = 2;
/// AIsa global: lookups per minute (owner's key rule: caps on; every
/// call bills the owner's AIsa wallet).
pub const AISA_PER_MIN: u32 = 5;

/// Search provider endpoints tracked separately in the global counters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SearchEndpoint {
    Search,
    Fetch,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Auth state
// ---------------------------------------------------------------------------

pub struct AuthState {
    /// API key -> agent name. Secrets; never log values.
    keys: RwLock<HashMap<String, String>>,
    /// Path to the keys file for SIGHUP hot-reload (`None` for in-memory test instances).
    keys_file: Option<String>,
    /// "agent|route|window_start" -> count in that 60s window.
    per_route_min: Mutex<HashMap<String, u32>>,
    /// Shared in-memory metrics (requests + per-agent 429s are recorded
    /// here in the middleware; core records the rest).
    metrics: Arc<crate::metrics::Metrics>,
}

fn parse_keys_content(
    content: &str,
    keys_file: &str,
    strict: bool,
) -> Result<HashMap<String, String>, String> {
    let mut keys = HashMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, key)) = line.split_once('=') else {
            if strict {
                return Err(format!(
                    "malformed line {} in {}: expected name=key",
                    line_no, keys_file
                ));
            }
            continue;
        };
        let name = name.trim();
        let key = key.trim();
        if name.is_empty() || key.is_empty() {
            if strict {
                return Err(format!(
                    "malformed line {} in {}: empty agent name or key",
                    line_no, keys_file
                ));
            }
            continue;
        }
        keys.insert(key.to_string(), name.to_string());
    }
    if keys.is_empty() {
        return Err(format!("no keys found in {}", keys_file));
    }
    Ok(keys)
}

/// Extract the presented credential from a request:
/// Authorization: Bearer <key> (canonical), X-Api-Key: <key> (compat).
fn presented_key(req: &Request) -> Option<String> {
    if let Some(v) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
    {
        let v = v.trim();
        if let Some(token) = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
        {
            let token = token.trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
        // A malformed Authorization header falls through to X-Api-Key.
    }
    req.headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

impl AuthState {
    pub fn load(
        keys_file: &str,
        metrics: Arc<crate::metrics::Metrics>,
    ) -> Result<AuthState, String> {
        let content = std::fs::read_to_string(keys_file)
            .map_err(|e| format!("cannot read keys file {}: {}", keys_file, e))?;
        let keys = parse_keys_content(&content, keys_file, false)?;
        Ok(AuthState {
            keys: RwLock::new(keys),
            keys_file: Some(keys_file.to_string()),
            per_route_min: Mutex::new(HashMap::new()),
            metrics,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_keys_in_memory(
        keys: HashMap<String, String>,
        metrics: Arc<crate::metrics::Metrics>,
    ) -> Self {
        AuthState {
            keys: RwLock::new(keys),
            keys_file: None,
            per_route_min: Mutex::new(HashMap::new()),
            metrics,
        }
    }

    /// Reload keys from the configured `keys_file`. Uses strict line
    /// validation so any malformed non-comment line rejects the reload and
    /// leaves existing keys and in-memory rate counters untouched.
    pub fn reload(&self) -> Result<usize, String> {
        let Some(keys_file) = self.keys_file.as_deref() else {
            return Err("no keys file configured for reload".to_string());
        };
        let content = std::fs::read_to_string(keys_file)
            .map_err(|e| format!("cannot read keys file {}: {}", keys_file, e))?;
        let parsed = parse_keys_content(&content, keys_file, true)?;
        let len = parsed.len();
        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        *guard = parsed;
        Ok(len)
    }

    /// Return the number of active keys currently loaded.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn key_count(&self) -> usize {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Validate a presented key. Returns the agent name. The key value
    /// itself is never persisted outside the lookup.
    pub fn authenticate(&self, presented: &str) -> Option<String> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(presented)
            .cloned()
    }

    /// Count one request in the per-agent per-route fixed 60s window and
    /// report whether the agent is now OVER the 10/min reference rate.
    /// METRICS-ONLY (revised #2): every request is counted and allowed;
    /// the caller records the over-rate flag as a metric, never rejects.
    pub fn count_route_rate(&self, agent: &str, route: &str) -> bool {
        let now = now_secs();
        let window = now / 60;
        let Ok(mut counters) = self.per_route_min.lock() else {
            return false; // accounting is best-effort
        };
        // Prune entries from previous windows (map stays tiny).
        counters.retain(|k, _| k.ends_with(&format!("|{}", window)));
        let key = format!("{}|{}|{}", agent, route, window);
        let count = counters.entry(key).or_insert(0);
        *count += 1;
        *count > AGENT_ROUTE_PER_MIN
    }
}

// ---------------------------------------------------------------------------
// Upstream limits (search provider global caps, Firecrawl rate + parallelism)
// ---------------------------------------------------------------------------

pub struct UpstreamLimits {
    /// Search provider global counters behind one lock so the sec + hour checks
    /// and increments are atomic together.
    search: Mutex<SearchCounters>,
    /// window = now/60 -> scrapes this minute.
    firecrawl_min: Mutex<HashMap<u64, u32>>,
    /// Max 2 parallel scrapes.
    firecrawl_parallel: Arc<Semaphore>,
    /// window = now/60 -> AIsa lookups this minute.
    aisa_min: Mutex<HashMap<u64, u32>>,
}

#[derive(Default)]
struct SearchCounters {
    /// (window = now/1, endpoint) -> count this second.
    sec: HashMap<(u64, SearchEndpoint), u32>,
    /// (window = now/3600, endpoint) -> count this hour.
    hour: HashMap<(u64, SearchEndpoint), u32>,
}

impl UpstreamLimits {
    pub fn new() -> Self {
        UpstreamLimits {
            search: Mutex::new(SearchCounters::default()),
            firecrawl_min: Mutex::new(HashMap::new()),
            firecrawl_parallel: Arc::new(Semaphore::new(FIRECRAWL_PARALLEL)),
            aisa_min: Mutex::new(HashMap::new()),
        }
    }

    /// Check-and-increment the search provider global caps (5/sec + 800/hour
    /// per endpoint) BEFORE any upstream call. Returns Some(retry_after_s)
    /// when the limit is hit; the caller returns 429 without calling
    /// the search provider.
    pub fn check_search_global(&self, endpoint: SearchEndpoint) -> Option<u64> {
        self.charge_search_global(endpoint, 1)
    }

    /// Same check for a call that carries `n` URLs. A batch fetch is one
    /// provider request but n pages, so it spends one slot of the per-second
    /// request budget and `n` of the hourly page budget; the whole charge is
    /// refused (and nothing is spent) when either window cannot pay for it.
    pub fn charge_search_global(&self, endpoint: SearchEndpoint, n: u64) -> Option<u64> {
        if n == 0 {
            return None;
        }
        let now = now_secs();
        let sec_window = now;
        let hour_window = now / 3600;
        let sec_retry = sec_window + 1 - now;
        let hour_retry = (hour_window + 1) * 3600 - now;

        let Ok(mut c) = self.search.lock() else {
            return Some(sec_retry); // fail closed
        };
        c.sec.retain(|(w, _), _| *w == sec_window);
        c.hour.retain(|(w, _), _| *w == hour_window);
        let sec_count = u64::from(*c.sec.entry((sec_window, endpoint)).or_insert(0));
        if sec_count.saturating_add(1) > u64::from(SEARCH_GLOBAL_PER_SEC) {
            return Some(sec_retry);
        }
        let hour_count = u64::from(*c.hour.entry((hour_window, endpoint)).or_insert(0));
        if hour_count.saturating_add(n) > u64::from(SEARCH_GLOBAL_PER_HOUR) {
            return Some(hour_retry);
        }
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        *c.sec.entry((sec_window, endpoint)).or_insert(0) += 1;
        *c.hour.entry((hour_window, endpoint)).or_insert(0) += n32;
        None
    }

    /// Check-and-increment the Firecrawl 5/min counter. Returns
    /// Some(retry_after_s) when over.
    pub fn check_firecrawl_min(&self) -> Option<u64> {
        let now = now_secs();
        let window = now / 60;
        let window_end = (window + 1) * 60;
        let Ok(mut counters) = self.firecrawl_min.lock() else {
            return Some(window_end - now);
        };
        counters.retain(|w, _| *w == window);
        let count = counters.entry(window).or_insert(0);
        if *count >= FIRECRAWL_PER_MIN {
            return Some(window_end - now);
        }
        *count += 1;
        None
    }

    /// Acquire one of the 2 parallel scrape slots.
    pub async fn acquire_firecrawl_slot(&self) -> tokio::sync::OwnedSemaphorePermit {
        // unwrap_infallible: permit count > 0 and never closed.
        self.firecrawl_parallel
            .clone()
            .acquire_owned()
            .await
            .expect("firecrawl semaphore never closed")
    }

    /// Check-and-increment the AIsa global per-minute counter
    /// (AISA_PER_MIN lookups/min, all agents together — every call
    /// bills the owner's AIsa wallet). Returns Some(retry_after_s)
    /// when over; the caller returns 429 without calling AIsa.
    pub fn check_aisa_min(&self) -> Option<u64> {
        let now = now_secs();
        let window = now / 60;
        let window_end = (window + 1) * 60;
        let Ok(mut counters) = self.aisa_min.lock() else {
            return Some(window_end - now); // fail closed
        };
        counters.retain(|w, _| *w == window);
        let count = counters.entry(window).or_insert(0);
        if *count >= AISA_PER_MIN {
            return Some(window_end - now);
        }
        *count += 1;
        None
    }
}

// ---------------------------------------------------------------------------
// Request context + middleware
// ---------------------------------------------------------------------------

/// Per-request context inserted by the auth middleware: the request id
/// (present in every response, including errors) and the authenticated
/// agent name.
#[derive(Clone)]
pub struct RequestCtx {
    pub request_id: String,
    pub agent: String,
}

/// Public v1 router with auth + per-route rate limiting applied.
/// Routes not registered here (e.g. the removed /v1/search, /v1/fetch,
/// /v1/scrape) fall to the outer 404 fallback. The router's state type is
/// the shared AppState (see main.rs); middleware state is AuthState.
pub fn v1_router(state: Arc<AuthState>) -> Router<Arc<crate::AppState>> {
    Router::new()
        .route(
            "/v1/research/search",
            axum::routing::post(crate::handle_search),
        )
        .route(
            "/v1/research/fetch",
            axum::routing::post(crate::handle_fetch),
        )
        // Multi-URL fetch: one provider call for up to 10 URLs (20 with a
        // provider key), per-URL cache reuse, and a per-URL error object
        // when one page is dead — a single bad URL never fails the batch.
        .route(
            "/v1/research/fetch/batch",
            axum::routing::post(crate::handle_fetch_batch),
        )
        // Mixed batch lane: up to 20 independent fetch/search operations
        // in one authenticated call, with per-item errors.
        .route(
            "/v1/research/batch",
            axum::routing::post(crate::handle_batch),
        )
        // AIsa search provider (review/complaint discovery via AIsa's
        // search passthrough) — same auth middleware + request_id /
        // error shape; per-agent daily cap + global caps enforced in
        // aisa.rs (owner's key rule: caps on, lookups only).
        .route(
            "/v1/research/aisa/search",
            axum::routing::post(crate::handle_aisa_search),
        )
        // Coverage/intel lane (Item 5): X posts with engagement counts,
        // same AIsa caps (global per-minute + per-agent daily) and the
        // same error shape. Degrades to provider search when AISA_X_PATH
        // is unset; the response says so.
        .route(
            "/v1/research/social/x",
            axum::routing::post(crate::handle_social_x),
        )
        // Coverage/intel lane (Item 7): Wayback CDX snapshots + Firecrawl
        // site map with counts. Read-only; no evidence is written.
        .route(
            "/v1/research/history",
            axum::routing::get(crate::handle_history).post(crate::handle_history),
        )
        .route("/v1/research/map", axum::routing::post(crate::handle_map))
        // Coverage/intel lane (Item 6): entity rollup (alias-resolved) and
        // the one-transaction entity merge. Both stay inside the caller's
        // workspace for writes; reads honour the team scope.
        .route(
            "/v1/research/entity/{name}",
            axum::routing::get(crate::handle_entity_get),
        )
        .route(
            "/v1/research/entities/merge",
            axum::routing::post(crate::handle_entity_merge),
        )
        .route(
            "/v1/research/metrics",
            axum::routing::get(crate::handle_metrics),
        )
        // Evidence + monitoring (Fable phase 1) — same auth middleware,
        // same request_id / error shape as the rest of /v1/research/*.
        .route(
            "/v1/research/evidence",
            axum::routing::get(crate::handle_evidence_list).post(crate::handle_evidence_create),
        )
        .route(
            "/v1/research/evidence/search",
            axum::routing::post(crate::handle_evidence_search),
        )
        // T2/P0: pre-storage intake review for bounty evidence — local
        // redaction + private-data hold/reject + synthetic labeling;
        // no LLM / upstream call on this path.
        .route(
            "/v1/research/evidence/intake-review",
            axum::routing::post(crate::handle_evidence_intake_review),
        )
        // Retention per program + audit trail (Tugas 3 P1) — same auth
        // middleware, same request_id / error shape. GET retention
        // sweeps expired cases (manual maintenance, like the monitors).
        .route(
            "/v1/research/evidence/retention",
            axum::routing::get(crate::handle_retention_list)
                .post(crate::handle_retention_policy_set),
        )
        .route(
            "/v1/research/evidence/retention/close",
            axum::routing::post(crate::handle_retention_close),
        )
        .route(
            "/v1/research/audit-events",
            axum::routing::get(crate::handle_audit_events),
        )
        .route(
            "/v1/research/evidence/{id}",
            axum::routing::get(crate::handle_evidence_get)
                .patch(crate::handle_evidence_patch)
                .delete(crate::handle_evidence_delete),
        )
        .route(
            "/v1/research/monitor",
            axum::routing::get(crate::handle_monitor_list).post(crate::handle_monitor_create),
        )
        .route(
            "/v1/research/monitor/{id}",
            axum::routing::delete(crate::handle_monitor_delete),
        )
        .route(
            "/v1/research/monitor/{id}/check",
            axum::routing::post(crate::handle_monitor_check),
        )
        // Compare/track lane (Agent 2): competitor profiles from typed
        // extraction + rival watches on the provider's monitors. Same auth
        // middleware, same request_id / error shape.
        .route(
            "/v1/research/extract",
            axum::routing::post(crate::handle_extract),
        )
        .route(
            "/v1/research/profiles/compare",
            axum::routing::get(crate::handle_profiles_compare),
        )
        .route(
            "/v1/research/watch",
            axum::routing::get(crate::handle_watch_list).post(crate::handle_watch_create),
        )
        .route(
            "/v1/research/watch/{id}",
            axum::routing::delete(crate::handle_watch_delete),
        )
        .route(
            "/v1/research/watch/{id}/changes",
            axum::routing::get(crate::handle_watch_changes),
        )
        // Triase bug bounty (Fable phase 2) — same auth middleware, same
        // request_id / error shape, separate from search/fetch.
        .route(
            "/v1/research/scope",
            axum::routing::get(crate::handle_scope_list).post(crate::handle_scope_create),
        )
        .route(
            "/v1/research/scope/{id}",
            axum::routing::get(crate::handle_scope_get).delete(crate::handle_scope_delete),
        )
        // Policy versions + authorization reviews (P0 policy-versions) —
        // same auth middleware, same request_id / error shape. A
        // truncated / ambiguous / changed rule capture opens a PENDING
        // human review ("perlu baca sumber asli") which blocks the
        // report/draft export until resolved by a human.
        .route(
            "/v1/research/policy-versions",
            axum::routing::get(crate::handle_policy_version_list)
                .post(crate::handle_policy_version_create),
        )
        .route(
            "/v1/research/policy-versions/{id}",
            axum::routing::get(crate::handle_policy_version_get),
        )
        .route(
            "/v1/research/authorization-reviews",
            axum::routing::get(crate::handle_authorization_review_list),
        )
        .route(
            "/v1/research/authorization-reviews/{id}",
            axum::routing::get(crate::handle_authorization_review_get),
        )
        .route(
            "/v1/research/authorization-reviews/{id}/resolve",
            axum::routing::post(crate::handle_authorization_review_resolve),
        )
        .route(
            "/v1/research/advisory/scan",
            axum::routing::post(crate::handle_advisory_scan),
        )
        .route(
            "/v1/research/advisory/verify",
            axum::routing::post(crate::handle_advisory_verify),
        )
        .route(
            "/v1/research/advisory/findings",
            axum::routing::get(crate::handle_findings_list),
        )
        .route(
            "/v1/research/report/draft",
            axum::routing::post(crate::handle_report_draft),
        )
        // Disclosure cases (Tugas 4 / P1) — pelacakan CVD per laporan:
        // sama middleware auth + request_id / bentuk error. Endpoint ini
        // hanya MELACAK; kasus yang ditutup otomatis platform tidak
        // pernah boleh diekspor publik (gerbang ekspor memblokir).
        .route(
            "/v1/research/disclosure-cases",
            axum::routing::get(crate::handle_disclosure_list).post(crate::handle_disclosure_create),
        )
        .route(
            "/v1/research/disclosure-cases/{id}",
            axum::routing::get(crate::handle_disclosure_get).patch(crate::handle_disclosure_patch),
        )
        .route(
            "/v1/research/disclosure-cases/{id}/export",
            axum::routing::post(crate::handle_disclosure_export),
        )
        // LLM Muse Spark Contributor (Fable phase 3) — read-only
        // evidence summarizer; same auth middleware + request_id /
        // error shape, separate from search/fetch (never called from
        // the main path). Citations are validated in code.
        .route(
            "/v1/research/summarize",
            axum::routing::post(crate::handle_summarize),
        )
        .route(
            "/v1/research/triage/draft",
            axum::routing::post(crate::handle_triage_draft),
        )
        .method_not_allowed_fallback(crate::method_not_allowed)
        .route_layer(axum::middleware::from_fn_with_state(state, auth_middleware))
}

async fn auth_middleware(
    State(state): State<Arc<AuthState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let request_id = uuid::Uuid::new_v4().to_string();

    let Some(presented) = presented_key(&req) else {
        tracing::info!(agent = "unknown", method = %method, path = %path, status = 401, "request");
        return error_response(
            &request_id,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid API key",
            None,
        );
    };
    let Some(agent) = state.authenticate(&presented) else {
        tracing::info!(agent = "unknown", method = %method, path = %path, status = 401, "request");
        return error_response(
            &request_id,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid API key",
            None,
        );
    };

    // Metrics: one request per (authenticated) route, and per agent
    // (revised #2: per-agent usage is accounting, not a gate).
    state.metrics.record_request(&path);
    state.metrics.record_agent_request(&agent, &path);
    // Per-agent per-route 10/min reference rate: METRICS-ONLY — record
    // when an agent is over the reference, never reject.
    if state.count_route_rate(&agent, &path) {
        state.metrics.record_agent_over_rate(&agent, &path);
    }

    let mut req = req;
    req.extensions_mut().insert(RequestCtx {
        request_id,
        agent: agent.clone(),
    });
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    tracing::info!(agent = %agent, method = %method, path = %path, status = status, "request");
    resp
}

/// Error response in the shared error shape:
/// {"request_id", "error": {"code", "message", "retry_after_s"?}}.
pub fn error_response(
    request_id: &str,
    status: StatusCode,
    code: &str,
    message: &str,
    retry_after_s: Option<u64>,
) -> Response {
    let mut error = json!({
        "code": code,
        "message": message,
    });
    if let Some(secs) = retry_after_s {
        error["retry_after_s"] = json!(secs);
    }
    (
        status,
        Json(json!({
            "request_id": request_id,
            "error": error,
        })),
    )
        .into_response()
}

/// UTC date as YYYY-MM (the Firecrawl billing cycle), computed from the
/// Unix epoch (no chrono dependency).
pub fn utc_year_month() -> String {
    let secs = now_secs();
    let days = (secs / 86_400) as i64;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}", y, m)
}

/// UTC date as YYYY-MM-DD (the AIsa per-agent daily lookup window),
/// same civil-from-days algorithm as utc_year_month.
pub fn utc_today() -> String {
    let secs = now_secs();
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Seconds until the next UTC midnight (retry hint for the daily AIsa
/// per-agent lookup cap, which resets at UTC midnight).
pub fn secs_until_utc_midnight() -> u64 {
    let secs = now_secs();
    86_400 - (secs % 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Search provider global 5/sec cap: the 6th call within the same second is
    /// rejected with a retry hint, without touching upstream.
    #[test]
    fn search_global_per_second_cap() {
        let limits = UpstreamLimits::new();
        for _ in 0..SEARCH_GLOBAL_PER_SEC {
            assert!(limits.check_search_global(SearchEndpoint::Search).is_none());
        }
        let retry = limits
            .check_search_global(SearchEndpoint::Search)
            .expect("over the per-second cap");
        assert!(retry >= 1);
        // Fetch is counted separately from search.
        assert!(limits.check_search_global(SearchEndpoint::Fetch).is_none());
    }

    /// A batch spends the hourly page budget once per URL (one request in
    /// the per-second window), and a charge that does not fit is refused
    /// without spending any of it.
    #[test]
    fn batch_charge_counts_every_url_against_the_hourly_budget() {
        let limits = UpstreamLimits::new();
        let hourly = u64::from(SEARCH_GLOBAL_PER_HOUR);
        // One call carrying the whole hourly budget is allowed...
        assert!(limits
            .charge_search_global(SearchEndpoint::Fetch, hourly)
            .is_none());
        // ...and leaves nothing for the next call.
        assert!(limits
            .charge_search_global(SearchEndpoint::Fetch, 1)
            .is_some());
        // A refused charge spent nothing, so the same request still fails
        // for the same reason and a zero-URL batch stays free.
        assert!(limits
            .charge_search_global(SearchEndpoint::Fetch, hourly)
            .is_some());
        assert!(limits
            .charge_search_global(SearchEndpoint::Fetch, 0)
            .is_none());
    }

    /// Per-agent per-route 10/min is a METRICS-ONLY reference rate
    /// (revised #2): requests beyond it are still counted and allowed —
    /// count_route_rate reports over-rate, never gates.
    #[test]
    fn per_agent_route_rate_is_metrics_only() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-keys-test-{}.txt", std::process::id()));
        std::fs::write(&path, "tester=0123456789abcdef\n").unwrap();
        let state = AuthState::load(
            path.to_str().unwrap(),
            Arc::new(crate::metrics::Metrics::new()),
        )
        .unwrap();
        let _ = std::fs::remove_file(&path);
        for i in 0..(AGENT_ROUTE_PER_MIN + 5) {
            // The first AGENT_ROUTE_PER_MIN requests are within the
            // reference; every one after reports over-rate — but ALL of
            // them are counted (never rejected).
            let over = state.count_route_rate("tester", "/v1/research/search");
            assert_eq!(over, i >= AGENT_ROUTE_PER_MIN, "call {}", i);
        }
    }

    #[test]
    fn reload_updates_added_and_removed_keys() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "rgw-keys-reload-update-{}-{}.txt",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, "alice=key_alice_1\nbob=key_bob_1\n").unwrap();
        let state = AuthState::load(
            path.to_str().unwrap(),
            Arc::new(crate::metrics::Metrics::new()),
        )
        .unwrap();
        assert_eq!(state.key_count(), 2);
        assert_eq!(state.authenticate("key_alice_1").as_deref(), Some("alice"));
        assert_eq!(state.authenticate("key_bob_1").as_deref(), Some("bob"));

        std::fs::write(
            &path,
            "# rotated keys\nalice = key_alice_2\ncarol=key_carol_1\n",
        )
        .unwrap();
        let count = state.reload().unwrap();
        assert_eq!(count, 2);
        assert_eq!(state.key_count(), 2);
        assert_eq!(state.authenticate("key_alice_1"), None);
        assert_eq!(state.authenticate("key_bob_1"), None);
        assert_eq!(state.authenticate("key_alice_2").as_deref(), Some("alice"));
        assert_eq!(state.authenticate("key_carol_1").as_deref(), Some("carol"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reload_keeps_previous_keys_on_empty_or_missing_file() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "rgw-keys-reload-err-{}-{}.txt",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, "alice=key_alice_1\n").unwrap();
        let state = AuthState::load(
            path.to_str().unwrap(),
            Arc::new(crate::metrics::Metrics::new()),
        )
        .unwrap();

        // Empty / comment-only / malformed file fails reload and preserves existing keys.
        std::fs::write(&path, "# comment only\n\n=missing_name\nmissing_key=\n").unwrap();
        assert!(state.reload().is_err());
        assert_eq!(state.key_count(), 1);
        assert_eq!(state.authenticate("key_alice_1").as_deref(), Some("alice"));

        // Missing file fails reload and preserves existing keys.
        std::fs::remove_file(&path).unwrap();
        assert!(state.reload().is_err());
        assert_eq!(state.key_count(), 1);
        assert_eq!(state.authenticate("key_alice_1").as_deref(), Some("alice"));

        // In-memory instance without keys_file fails reload cleanly.
        let mem = AuthState::from_keys_in_memory(
            HashMap::from([("k1".to_string(), "mem".to_string())]),
            Arc::new(crate::metrics::Metrics::new()),
        );
        assert!(mem.reload().is_err());
        assert_eq!(mem.authenticate("k1").as_deref(), Some("mem"));
    }

    #[test]
    fn reload_preserves_in_memory_rate_counters() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "rgw-keys-reload-rate-{}-{}.txt",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, "alice=key_alice_1\n").unwrap();
        let state = AuthState::load(
            path.to_str().unwrap(),
            Arc::new(crate::metrics::Metrics::new()),
        )
        .unwrap();

        for i in 0..AGENT_ROUTE_PER_MIN {
            assert!(
                !state.count_route_rate("alice", "/v1/research/search"),
                "call {}",
                i
            );
        }

        std::fs::write(&path, "alice=key_alice_2\nbob=key_bob_1\n").unwrap();
        assert_eq!(state.reload().unwrap(), 2);
        assert_eq!(state.authenticate("key_alice_1"), None);
        assert_eq!(state.authenticate("key_alice_2").as_deref(), Some("alice"));

        // The next request for alice in the same 60s window must trip the over-rate flag.
        assert!(state.count_route_rate("alice", "/v1/research/search"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reload_rejects_partial_file_with_malformed_line_and_keeps_all_previous_keys() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "rgw-keys-reload-strict-{}-{}.txt",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, "alice=key_alice_1\nbob=key_bob_1\n").unwrap();
        let state = AuthState::load(
            path.to_str().unwrap(),
            Arc::new(crate::metrics::Metrics::new()),
        )
        .unwrap();

        // Reload is strict (unlike startup load compatibility): a partial file
        // with one valid key and one empty-key line must fail and keep both
        // original keys intact.
        std::fs::write(&path, "alice=key_alice_2\nbob=\n").unwrap();
        let err = state.reload().unwrap_err();
        assert!(err.contains("line 2"), "unexpected error: {}", err);
        assert_eq!(state.key_count(), 2);
        assert_eq!(state.authenticate("key_alice_1").as_deref(), Some("alice"));
        assert_eq!(state.authenticate("key_bob_1").as_deref(), Some("bob"));
        assert_eq!(state.authenticate("key_alice_2"), None);

        // Missing '=' on line 2 must also reject the reload and keep previous keys.
        std::fs::write(&path, "alice=key_alice_2\nbadline\n").unwrap();
        let err = state.reload().unwrap_err();
        assert!(err.contains("line 2"), "unexpected error: {}", err);
        assert_eq!(state.key_count(), 2);
        assert_eq!(state.authenticate("key_alice_1").as_deref(), Some("alice"));
        assert_eq!(state.authenticate("key_bob_1").as_deref(), Some("bob"));
        assert_eq!(state.authenticate("key_alice_2"), None);

        // Empty agent name must fail without leaking the key value in the error.
        std::fs::write(&path, "alice=key_alice_2\n=secret_value_do_not_log\n").unwrap();
        let err = state.reload().unwrap_err();
        assert!(err.contains("line 2"), "unexpected error: {}", err);
        assert!(!err.contains("secret_value_do_not_log"));
        assert_eq!(state.authenticate("key_alice_1").as_deref(), Some("alice"));
        assert_eq!(state.authenticate("key_bob_1").as_deref(), Some("bob"));

        let _ = std::fs::remove_file(&path);
    }
}
