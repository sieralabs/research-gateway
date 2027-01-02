//! Research gateway — HTTP layer only (axum routes, middleware wiring).
//!
//! All business logic lives in the transport-agnostic core (src/core.rs).
//! Upstream clients (search provider, Firecrawl) live in src/upstream.rs.
//! Auth (Bearer + X-Api-Key), rate limiting and request logging live in
//! src/auth.rs. SQLite (cache + credits) lives in src/store.rs.
//! Configuration lives in src/config.rs.
//!
//! Routes: GET /healthz (no auth), POST /v1/research/search,
//! POST /v1/research/fetch, GET /v1/research/metrics (agent-key auth;
//! in-memory metrics + remaining Firecrawl credits). The scaffold's
//! /v1/search, /v1/fetch, /v1/scrape routes are DELETED: they fall to
//! the 404 fallback.
//!
//! Every response (including errors) carries a request_id (UUID v4).
//! All errors use {"request_id", "error": {"code", "message",
//! "retry_after_s"?}}.

// The OpenAPI spec (src/docs.rs) builds deeply nested json! values; the
// default macro recursion limit (128) is too low for its schema tree.
#![recursion_limit = "512"]

mod aisa;
mod auth;
mod compare;
mod config;
mod core;
mod docs;
mod history;
mod intel;
mod llm;
mod mcp;
mod metrics;
mod singleflight;
mod social;
mod store;
mod triage;
mod upstream;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::json;
use std::sync::Arc;

/// Shared application state handed to the handlers.
pub(crate) struct AppState {
    limits: Arc<auth::UpstreamLimits>,
    store: Arc<store::Store>,
    search: Arc<upstream::SearchProviderClient>,
    firecrawl: Arc<upstream::FirecrawlClient>,
    direct: Arc<upstream::DirectFetchClient>,
    metrics: Arc<metrics::Metrics>,
    /// Coalesces identical concurrent fetches (one upstream fetch per
    /// URL at a time; result shared across waiting agents).
    singleflight: Arc<core::FetchFlight>,
    /// OSV public advisory API (read-only, no key) — Fable phase 2.
    osv: Arc<triage::OsvClient>,
    /// CISA KEV feed client (cached in SQLite, max 1 refresh/hour).
    kev: Arc<triage::KevClient>,
    /// LLM Muse Spark Contributor client (Fable phase 3). Read-only
    /// summarizer; when META_API_KEY is empty the LLM endpoints answer
    /// 503 llm_not_configured. The key never leaves this client.
    llm: Arc<llm::MetaMuseClient>,
    /// AIsa search client (search passthrough). Read-only lookups with
    /// a per-call price ceiling; when AISA_API_KEY is empty the AIsa
    /// endpoint answers 503 aisa_not_configured. The key never leaves
    /// this client.
    aisa: Arc<aisa::AisaClient>,
    /// Wayback CDX endpoint for /v1/research/history (WAYBACK_CDX_URL).
    /// A public read-only archive endpoint: no key, nothing to leak.
    wayback_cdx_url: String,
    /// Production handlers enforce the public-target boundary; tests that
    /// use RFC-2606 placeholder hosts disable only that DNS-dependent guard.
    enforce_public_targets: bool,
}

fn build_app(auth_state: Arc<auth::AuthState>, app_state: Arc<AppState>) -> Router {
    // Documentation routes (P1 #4) are served WITHOUT auth on purpose: a
    // new agent must be able to read the quickstart (and this spec)
    // BEFORE it has a key. 405 on these routes keeps the JSON envelope.
    let docs_router: Router<Arc<AppState>> = Router::new()
        .route("/", get(root_redirect))
        .route("/docs", get(docs_page))
        .route("/openapi.json", get(openapi_spec))
        .route("/v1/research/guide", get(research_guide))
        .method_not_allowed_fallback(method_not_allowed);
    // Internal sub-router for in-process Streamable HTTP MCP dispatch: never
    // mounts /mcp so there is zero possibility of recursion or SSRF. The
    // guide route is mounted here too so the `research_guide` MCP tool can
    // reach it via `oneshot` without auth.
    let internal_router: Router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/research/guide", get(research_guide))
        .merge(auth::v1_router(auth_state.clone()))
        .fallback(not_found)
        .with_state(app_state.clone());
    let mcp_state = Arc::new(mcp::http::McpHttpState::new(internal_router));
    let mcp_router: Router<Arc<AppState>> = Router::new()
        .route("/mcp", axum::routing::post(mcp::http::handle_mcp))
        .layer(axum::Extension(mcp_state))
        .method_not_allowed_fallback(method_not_allowed);
    let app: Router<Arc<AppState>> = Router::new()
        .route("/healthz", get(healthz))
        .merge(docs_router)
        .merge(mcp_router)
        .merge(auth::v1_router(auth_state))
        .fallback(not_found);
    app.with_state(app_state)
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Serve,
    RunMcp,
    PrintVersion,
    PrintHelp,
    UsageError(String),
}

fn parse_cli_action(args: &[String]) -> CliAction {
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    match strs.as_slice() {
        [] => CliAction::Serve,
        ["--version" | "-V" | "version"] => CliAction::PrintVersion,
        ["--help" | "-h" | "help"] => CliAction::PrintHelp,
        ["--version" | "-V" | "version", extra, ..] | ["--help" | "-h" | "help", extra, ..] => {
            CliAction::UsageError(format!("unexpected argument: {}", extra))
        }
        ["mcp"] => CliAction::RunMcp,
        ["mcp", rest @ ..] => {
            if let Some(bad) = rest
                .iter()
                .find(|a| !matches!(**a, "--help" | "-h" | "help" | "--version" | "-V"))
            {
                return CliAction::UsageError(format!("unexpected argument for mcp: {}", bad));
            }
            if rest.iter().any(|a| matches!(*a, "--help" | "-h" | "help")) {
                CliAction::PrintHelp
            } else {
                CliAction::PrintVersion
            }
        }
        [first, ..] => CliAction::UsageError(format!("unexpected argument: {}", first)),
    }
}

fn format_version() -> String {
    format!("research-gateway {}", env!("CARGO_PKG_VERSION"))
}

fn format_help() -> String {
    format!(
        "research-gateway {ver}\n\
         \n\
         USAGE:\n\
         \x20 research-gateway             Start the HTTP gateway server (configured via env)\n\
         \x20 research-gateway mcp         Run the stdio MCP server\n\
         \x20 research-gateway --version   Print version and exit\n\
         \x20 research-gateway --help      Print this help message and exit\n\
         \n\
         SIGNALS (Unix):\n\
         \x20 SIGHUP                       Hot-reload agent keys from GATEWAY_KEYS_FILE\n",
        ver = env!("CARGO_PKG_VERSION")
    )
}

#[tokio::main]
async fn main() {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_action(&cli_args) {
        CliAction::RunMcp => {
            if let Err(e) = mcp::run_mcp_stdio().await {
                eprintln!("research-gateway mcp: {}", e);
                std::process::exit(1);
            }
            return;
        }
        CliAction::PrintVersion => {
            println!("{}", format_version());
            return;
        }
        CliAction::PrintHelp => {
            print!("{}", format_help());
            return;
        }
        CliAction::UsageError(msg) => {
            eprintln!("{}\n\n{}", msg, format_help());
            std::process::exit(2);
        }
        CliAction::Serve => {}
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = config::Config::load();

    // Shared in-memory metrics (wired into auth + handlers).
    let metrics = Arc::new(metrics::Metrics::new());
    let auth_state = match auth::AuthState::load(&cfg.keys_file, metrics.clone()) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("auth init failed: {}", e);
            std::process::exit(1);
        }
    };
    let store = match store::Store::open(&cfg.db_path) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("store init failed: {}", e);
            std::process::exit(1);
        }
    };

    // Provider keys are held ONLY by the gateway process, inside these
    // clients. Never log them; never forward the agent Bearer token
    // upstream. Search keys rotate (SEARCH_API_KEY, then the
    // SEARCH_API_KEY_2_FILE / SEARCH_API_KEY_3_FILE fallbacks) and
    // Firecrawl keys rotate (FIRECRAWL_API_KEY then
    // FIRECRAWL_API_KEY_2), both on 402/429; when none are configured
    // the fallback never fires.
    let app_state = Arc::new(AppState {
        limits: Arc::new(auth::UpstreamLimits::new()),
        store,
        search: Arc::new(upstream::SearchProviderClient::new_with_keys(
            cfg.search_api_base_url.clone(),
            cfg.search_api_title_header.clone(),
            cfg.search_api_keys.clone(),
        )),
        firecrawl: Arc::new(upstream::FirecrawlClient::new(
            cfg.firecrawl_api_keys.clone(),
        )),
        direct: Arc::new(upstream::DirectFetchClient::new()),
        metrics: metrics.clone(),
        singleflight: Arc::new(core::FetchFlight::new()),
        osv: Arc::new(triage::OsvClient::new()),
        kev: Arc::new(triage::KevClient::new()),
        llm: Arc::new(llm::MetaMuseClient::new(cfg.meta_api_key.clone())),
        aisa: Arc::new(
            aisa::AisaClient::new(
                cfg.aisa_api_key.clone(),
                cfg.aisa_base_url.clone(),
                cfg.aisa_search_path.clone(),
                cfg.aisa_max_call_usd,
                cfg.aisa_agent_daily_cap,
            )
            .with_x_path(&cfg.aisa_x_path),
        ),
        wayback_cdx_url: cfg.wayback_cdx_url.clone(),
        enforce_public_targets: true,
    });

    let maintenance_state = app_state.clone();
    tokio::spawn(async move {
        loop {
            compare::sweep_legacy_watch_pauses(
                maintenance_state.search.as_ref(),
                maintenance_state.store.as_ref(),
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });

    let reload_state = auth_state.clone();
    let app = build_app(auth_state, app_state);

    // Register SIGHUP before binding the listening socket so an early SIGHUP
    // during startup never terminates the process with the default signal action.
    #[cfg(unix)]
    let sighup_rx = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to register SIGHUP handler for key hot-reload"
            );
            None
        }
    };

    let listener = match tokio::net::TcpListener::bind(&cfg.bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {}: {}", cfg.bind, e);
            std::process::exit(1);
        }
    };
    tracing::info!("research-gateway listening on {}", cfg.bind);

    #[cfg(unix)]
    if let Some(mut sighup) = sighup_rx {
        tokio::spawn(async move {
            while sighup.recv().await.is_some() {
                match reload_state.reload() {
                    Ok(count) => {
                        tracing::info!(keys = count, "reloaded agent keys on SIGHUP");
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            "failed to reload agent keys on SIGHUP; keeping previous keys"
                        );
                    }
                }
            }
        });
    }

    axum::serve(listener, app).await.expect("server error");
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

/// The agent usage guide (`docs/agent-guide.md`), embedded at compile time.
const AGENT_GUIDE_MD: &str = include_str!("../docs/agent-guide.md");

/// GET /v1/research/guide — static agent guide (no auth, no request_id).
async fn research_guide() -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "version": 1,
            "title": "research-gateway agent guide",
            "markdown": AGENT_GUIDE_MD,
        })),
    )
        .into_response()
}

/// GET / — redirect browsers/humans cleanly to the quickstart docs page
/// instead of returning a bare 404.
async fn root_redirect() -> Response {
    (StatusCode::FOUND, [(axum::http::header::LOCATION, "/docs")]).into_response()
}

/// GET /docs — the static quickstart page (no auth; see build_app).
async fn docs_page() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        docs::DOCS_HTML,
    )
        .into_response()
}

/// GET /openapi.json — the machine-readable spec (no auth).
async fn openapi_spec() -> Response {
    Json(docs::openapi_json()).into_response()
}

/// 404 for anything unmatched (includes the deleted scaffold routes
/// /v1/search, /v1/fetch, /v1/scrape).
async fn not_found(req: Request) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let request_id = uuid::Uuid::new_v4().to_string();
    tracing::info!(agent = "unknown", method = %method, path = %path, status = 404, "request");
    auth::error_response(
        &request_id,
        StatusCode::NOT_FOUND,
        "not_found",
        "no such route",
        None,
    )
}

pub(crate) async fn method_not_allowed() -> Response {
    let request_id = uuid::Uuid::new_v4().to_string();
    auth::error_response(
        &request_id,
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "method not allowed for this route",
        None,
    )
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Read and parse a JSON request body into T. Any parse failure is a 400
/// with the error shape. Default max body: 64 KiB.
async fn parse_json_body<T: serde::de::DeserializeOwned>(
    request_id: &str,
    req: Request,
) -> Result<T, Response> {
    parse_json_body_sized::<T>(request_id, req, 64 * 1024).await
}

/// parse_json_body with a custom size bound (the advisory scan accepts
/// full Cargo.lock / SBOM files, so it uses a 2 MiB limit).
async fn parse_json_body_sized<T: serde::de::DeserializeOwned>(
    request_id: &str,
    req: Request,
    max_body: usize,
) -> Result<T, Response> {
    let bytes = match axum::body::to_bytes(req.into_body(), max_body).await {
        Ok(b) => b,
        Err(_) => {
            return Err(auth::error_response(
                request_id,
                StatusCode::BAD_REQUEST,
                "bad_input",
                &format!(
                    "request body too large or unreadable (max {} bytes)",
                    max_body
                ),
                None,
            ))
        }
    };
    match serde_json::from_slice::<T>(&bytes) {
        Ok(v) => Ok(v),
        Err(e) => Err(auth::error_response(
            request_id,
            StatusCode::BAD_REQUEST,
            "bad_input",
            &format!("invalid JSON body: {}", e),
            None,
        )),
    }
}

/// Map a CoreError to the shared error shape.
fn core_error_response(request_id: &str, err: core::CoreError) -> Response {
    match err {
        core::CoreError::BadInput(message) => auth::error_response(
            request_id,
            StatusCode::BAD_REQUEST,
            "bad_input",
            &message,
            None,
        ),
        core::CoreError::NotFound(message) => auth::error_response(
            request_id,
            StatusCode::NOT_FOUND,
            "not_found",
            &message,
            None,
        ),
        core::CoreError::Conflict(message) => {
            auth::error_response(request_id, StatusCode::CONFLICT, "conflict", &message, None)
        }
        core::CoreError::RateLimited {
            message,
            retry_after_s,
        } => auth::error_response(
            request_id,
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            &message,
            retry_after_s,
        ),
        core::CoreError::Upstream {
            timeout,
            message,
            retry_after_s,
        } => {
            let (status, code) = if timeout {
                (StatusCode::GATEWAY_TIMEOUT, "upstream_timeout")
            } else {
                (StatusCode::BAD_GATEWAY, "upstream_error")
            };
            auth::error_response(request_id, status, code, &message, retry_after_s)
        }
    }
}

fn missing_ctx_response() -> Response {
    // Unreachable in practice: the middleware always inserts the context.
    let request_id = uuid::Uuid::new_v4().to_string();
    auth::error_response(
        &request_id,
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "request context missing",
        None,
    )
}

pub(crate) async fn handle_search(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let origin = request_origin(&req);
    let wire = match parse_json_body::<core::SearchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = core::search(&deps, &wire).await;
    state
        .metrics
        .record_latency(metrics::ROUTE_SEARCH, started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => {
            let links = outcome
                .next_offset
                .map(|next| {
                    search_pagination_link(
                        "/v1/research/search",
                        None,
                        next,
                        outcome.limit,
                        origin.as_deref(),
                    )
                })
                .into_iter()
                .collect();
            ok_with_pagination_links(&ctx.request_id, &outcome, links)
        }
        Err(e) => {
            if matches!(e, core::CoreError::RateLimited { .. }) {
                state.metrics.record_agent_429(metrics::ROUTE_SEARCH);
            }
            core_error_response(&ctx.request_id, e)
        }
    }
}

pub(crate) async fn handle_fetch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let origin = request_origin(&req);
    let wire = match parse_json_body::<core::FetchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = core::fetch(&deps, &wire).await;
    state
        .metrics
        .record_latency(metrics::ROUTE_FETCH, started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => {
            let links = outcome
                .next_offset
                .map(|next| {
                    fetch_pagination_link(
                        "/v1/research/fetch",
                        None,
                        next,
                        outcome.max_chars,
                        origin.as_deref(),
                    )
                })
                .into_iter()
                .collect();
            ok_with_pagination_links(&ctx.request_id, &outcome, links)
        }
        Err(e) => {
            if matches!(e, core::CoreError::RateLimited { .. }) {
                state.metrics.record_agent_429(metrics::ROUTE_FETCH);
            }
            core_error_response(&ctx.request_id, e)
        }
    }
}

/// POST /v1/research/fetch/batch — up to 10 URLs per call (20 with a
/// provider key). Cache hits are served per URL, the misses go upstream
/// in one call, and a page that fails comes back as `{url, error}` while
/// the rest of the batch succeeds.
pub(crate) async fn handle_fetch_batch(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let origin = request_origin(&req);
    let wire = match parse_json_body::<core::BatchFetchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = core::fetch_batch(&deps, &wire).await;
    state
        .metrics
        .record_latency(metrics::ROUTE_FETCH, started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => {
            let links = outcome
                .results
                .iter()
                .enumerate()
                .filter_map(|(index, item)| {
                    let page = item.page.as_ref()?;
                    page.next_offset.map(|next| {
                        fetch_pagination_link(
                            "/v1/research/fetch/batch",
                            Some(index),
                            next,
                            page.max_chars,
                            origin.as_deref(),
                        )
                    })
                })
                .collect();
            ok_with_pagination_links(&ctx.request_id, &outcome, links)
        }
        Err(e) => {
            if matches!(e, core::CoreError::RateLimited { .. }) {
                state.metrics.record_agent_429(metrics::ROUTE_FETCH);
            }
            core_error_response(&ctx.request_id, e)
        }
    }
}

/// POST /v1/research/batch — up to 20 independent URL fetches or search
/// queries in one call. Every item returns its own result or error; one
/// bad item never fails the batch.
pub(crate) async fn handle_batch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let origin = request_origin(&req);
    let wire = match parse_json_body::<core::BatchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = core::research_batch(&deps, &wire).await;
    state
        .metrics
        .record_latency(metrics::ROUTE_FETCH, started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => {
            let mut links = Vec::new();
            for item in &outcome.results {
                if let Some(page) = &item.page {
                    if let Some(next) = page.next_offset {
                        links.push(fetch_pagination_link(
                            "/v1/research/batch",
                            Some(item.index),
                            next,
                            page.max_chars,
                            origin.as_deref(),
                        ));
                    }
                }
                if let Some(search) = &item.search {
                    if let Some(next) = search.next_offset {
                        links.push(search_pagination_link(
                            "/v1/research/batch",
                            Some(item.index),
                            next,
                            search.limit,
                            origin.as_deref(),
                        ));
                    }
                }
            }
            ok_with_pagination_links(&ctx.request_id, &outcome, links)
        }
        Err(e) => {
            if matches!(e, core::CoreError::RateLimited { .. }) {
                state.metrics.record_agent_429(metrics::ROUTE_FETCH);
            }
            core_error_response(&ctx.request_id, e)
        }
    }
}

/// Map an AisaError to the shared error shape. 503 aisa_not_configured
/// when AISA_API_KEY is empty; 429 rate_limited for the enforced caps
/// (per-agent daily lookups, global per-minute, upstream 429) with a
/// retry hint; 502/504 for upstream failures. No key value and no
/// upstream body ever reach the message.
fn aisa_error_response(request_id: &str, err: aisa::AisaError) -> Response {
    match err {
        aisa::AisaError::NotConfigured => auth::error_response(
            request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "aisa_not_configured",
            "AIsa search is not configured (AISA_API_KEY empty)",
            None,
        ),
        aisa::AisaError::BadInput(message) => auth::error_response(
            request_id,
            StatusCode::BAD_REQUEST,
            "bad_input",
            &message,
            None,
        ),
        aisa::AisaError::RateLimited {
            message,
            retry_after_s,
        } => auth::error_response(
            request_id,
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            &message,
            retry_after_s,
        ),
        aisa::AisaError::Timeout => auth::error_response(
            request_id,
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
            "aisa search timed out",
            None,
        ),
        aisa::AisaError::Upstream(message) => auth::error_response(
            request_id,
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            &message,
            None,
        ),
        aisa::AisaError::Store(e) => {
            // The DB detail goes to the log; the agent sees a generic
            // 500 with no internals.
            tracing::error!(event = "aisa_usage_store_error", detail = %e, "aisa");
            auth::error_response(
                request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error recording AIsa usage",
                None,
            )
        }
    }
}

/// POST /v1/research/aisa/search — cited web results (title, URL,
/// snippet) for review/complaint discovery via AIsa's search
/// passthrough. Read-only lookups; per-call price ceiling + per-agent
/// daily cap + global per-minute cap enforced (owner's AIsa key rule).
pub(crate) async fn handle_aisa_search(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<aisa::AisaSearchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = aisa::search(&state.aisa, &deps, &wire).await;
    state.metrics.record_latency(
        metrics::ROUTE_AISA_SEARCH,
        started.elapsed().as_micros() as u64,
    );
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => {
            if matches!(e, aisa::AisaError::RateLimited { .. }) {
                state.metrics.record_agent_429(metrics::ROUTE_AISA_SEARCH);
            }
            aisa_error_response(&ctx.request_id, e)
        }
    }
}

/// POST /v1/research/social/x — X coverage (Item 5): posts for a query
/// with engagement counts, one AIsa call (caps + price ceiling), light
/// evidence per post, and an explicit degraded answer when the X route
/// is unset or fails.
pub(crate) async fn handle_social_x(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<social::XSearchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = social::x_search(&state.aisa, &deps, &wire).await;
    state.metrics.record_latency(
        metrics::ROUTE_SOCIAL_X,
        started.elapsed().as_micros() as u64,
    );
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => aisa_error_response(&ctx.request_id, e),
    }
}

/// GET or POST /v1/research/history — Wayback CDX snapshots (Item 7).
/// GET reads the same fields from the query string; POST from a JSON
/// body. Both answer the same shape.
pub(crate) async fn handle_history(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let is_get = req.method().as_str() == "GET";
    let uri = req.uri().clone();
    let wire = if is_get {
        let parse_limit = |raw: Option<String>| -> Result<Option<u32>, Response> {
            match raw {
                None => Ok(None),
                Some(v) => v
                    .parse::<u32>()
                    .map(Some)
                    .map_err(|_| bad_query(&ctx.request_id, "limit must be a positive integer")),
            }
        };
        let limit = match parse_limit(query_param_decoded(&uri, "limit")) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        history::HistoryRequest {
            url: query_param_decoded(&uri, "url").unwrap_or_default(),
            limit,
            from: query_param_decoded(&uri, "from"),
            to: query_param_decoded(&uri, "to"),
            collapse: query_param_decoded(&uri, "collapse"),
            nearest_to: query_param_decoded(&uri, "nearest_to"),
        }
    } else {
        match parse_json_body::<history::HistoryRequest>(&ctx.request_id, req).await {
            Ok(w) => w,
            Err(resp) => return resp,
        }
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = history::history(&deps, &wire, &state.wayback_cdx_url).await;
    state
        .metrics
        .record_latency(metrics::ROUTE_HISTORY, started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/map — Firecrawl site map with counts (Item 7).
pub(crate) async fn handle_map(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<history::MapRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = history::map(&deps, &wire).await;
    state
        .metrics
        .record_latency(metrics::ROUTE_MAP, started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/entity/{name}?limit=&scope= — alias-resolved entity
/// rollup (Item 6): evidence tagged with the entity under the read scope,
/// plus the caller's own monitor/finding counts.
pub(crate) async fn handle_entity_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let limit = match query_param(req.uri(), "limit") {
        None => None,
        Some(v) => match v.parse::<u32>() {
            Ok(n) => Some(n),
            Err(_) => return bad_query(&ctx.request_id, "limit must be a positive integer"),
        },
    };
    let scope = query_param_decoded(req.uri(), "scope");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match intel::entity_rollup(&deps, &name, limit, scope.as_deref()) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/entities/merge — fold one entity into another in one
/// transaction and record the alias (Item 6).
pub(crate) async fn handle_entity_merge(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<intel::EntityMergeRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match intel::entity_merge(&deps, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/metrics (any valid agent key): in-memory per-route
/// metrics (last 7 UTC days) + remaining Firecrawl credits for the
/// current billing cycle. Read-only; counts toward the per-agent route
/// quota like any other route. In-memory only: restart resets it.
pub(crate) async fn handle_metrics(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let cycle = auth::utc_year_month();
    let usage = state.store.firecrawl_credit_usage(&cycle);
    let total_used: i64 = usage.iter().map(|(_, used)| *used).sum();
    let per_agent: serde_json::Map<String, serde_json::Value> = usage
        .iter()
        .map(|(agent, used)| {
            (
                agent.clone(),
                json!({
                    "used": used,
                    "remaining_vs_cap": (store::FIRECRAWL_AGENT_CAP - used).max(0),
                    "cap_reference": store::FIRECRAWL_AGENT_CAP,
                }),
            )
        })
        .collect();
    // Firecrawl key ROTATION status (labels only; never key values).
    let (active, exhausted) = state.firecrawl.key_status();
    let keys: Vec<serde_json::Value> = exhausted
        .iter()
        .enumerate()
        .map(|(i, ex)| {
            json!({
                "label": format!("firecrawl-{}", i + 1),
                "active": active == Some(i),
                "exhausted_402": ex,
            })
        })
        .collect();
    // AIsa per-agent usage for the current UTC day (durable ledger; the
    // daily lookup cap is ENFORCED — the owner's AIsa key rule).
    let aisa_day = auth::utc_today();
    let aisa_agents: serde_json::Map<String, serde_json::Value> = state
        .store
        .aisa_usage(&aisa_day)
        .into_iter()
        .map(|(agent, lookups, cost_micros)| {
            (
                agent,
                json!({
                    "lookups": lookups,
                    "cost_usd": (cost_micros as f64) / 1_000_000.0,
                    "remaining_vs_cap": (state.aisa.daily_cap() - lookups).max(0),
                }),
            )
        })
        .collect();
    let body = json!({
        "metrics": state.metrics.snapshot(7),
        "firecrawl_keys": {
            "count": exhausted.len(),
            "active": active.map(|i| format!("firecrawl-{}", i + 1)),
            "keys": keys,
        },
        "firecrawl_credits": {
            "cycle": cycle,
            "cap_reference": {
                "per_agent": store::FIRECRAWL_AGENT_CAP,
                "total": store::FIRECRAWL_TOTAL_CAP,
            },
            "note": "caps are accounting references only (revised #2: never a hard block)",
            "total_used": total_used,
            "per_agent": per_agent,
        },
        "aisa": {
            "configured": state.aisa.is_configured(),
            "day": aisa_day,
            "cap_enforced": {
                "per_agent_per_day": state.aisa.daily_cap(),
                "global_per_min": auth::AISA_PER_MIN,
            },
            "per_agent": aisa_agents,
        },
    });
    ok_with_request_id(&ctx.request_id, &body)
}

// ---------------------------------------------------------------------------
// Handlers — evidence + monitoring (Fable phase 1)
// ---------------------------------------------------------------------------

/// One query-string parameter from the request URI (raw, not
/// percent-decoded — workspace names and integers need no decoding).
fn query_param(uri: &axum::http::Uri, name: &str) -> Option<String> {
    let query = uri.query()?;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == name && !v.is_empty() {
            Some(v.to_string())
        } else {
            None
        }
    })
}

/// A query parameter with form/percent decoding ("+" -> " ", "%XX" ->
/// byte) — used by the findings filter, whose status values contain
/// spaces ("temuan terverifikasi"). A malformed % sequence or invalid
/// UTF-8 yields None (the caller treats it as a bad filter).
fn query_param_decoded(uri: &axum::http::Uri, name: &str) -> Option<String> {
    let raw = query_param(uri, name)?;
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                match bytes.get(i + 1..i + 3).and_then(|hex| {
                    let hi = (hex[0] as char).to_digit(16)?;
                    let lo = (hex[1] as char).to_digit(16)?;
                    Some((hi * 16 + lo) as u8)
                }) {
                    Some(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    None => {
                        // Malformed escape: keep it literal (the value will
                        // simply not match a valid status -> 400).
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn bad_query(request_id: &str, what: &str) -> Response {
    auth::error_response(request_id, StatusCode::BAD_REQUEST, "bad_input", what, None)
}

/// GET /v1/research/evidence?workspace=&limit=&since= — latest evidence
/// for a workspace (fetched_at DESC), with fetched_at + published_at so
/// deadlines never get met from stale versions.
pub(crate) async fn handle_evidence_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let limit = match query_param(req.uri(), "limit") {
        None => None,
        Some(v) => match v.parse::<u32>() {
            Ok(n) => Some(n),
            Err(_) => return bad_query(&ctx.request_id, "limit must be a positive integer"),
        },
    };
    let since = match query_param(req.uri(), "since") {
        None => None,
        Some(v) => match v.parse::<i64>() {
            Ok(n) => Some(n),
            Err(_) => {
                return bad_query(&ctx.request_id, "since must be a unix timestamp (seconds)")
            }
        },
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    // Shared intel (Item 6): q/host/url/entity/source/scope switch this
    // endpoint to the ranked search / version-lookup / scoped list. With
    // none of them the old response shape is returned untouched, so
    // existing callers see no change.
    let q = query_param_decoded(req.uri(), "q");
    let url_q = query_param_decoded(req.uri(), "url");
    let host = query_param_decoded(req.uri(), "host");
    let entity = query_param_decoded(req.uri(), "entity");
    let source = query_param_decoded(req.uri(), "source");
    let scope = query_param_decoded(req.uri(), "scope");
    let url_contains = query_param_decoded(req.uri(), "url_contains");
    if q.is_some()
        || url_q.is_some()
        || host.is_some()
        || entity.is_some()
        || source.is_some()
        || scope.is_some()
        || url_contains.is_some()
    {
        let params = intel::IntelParams {
            limit,
            since,
            scope,
            entity,
            source,
            host,
            url_filter: url_contains,
            q,
            url: url_q,
        };
        return match intel::intel_read(&deps, &params) {
            Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
            Err(e) => core_error_response(&ctx.request_id, e),
        };
    }
    match core::evidence_list(&deps, workspace.as_deref(), limit, since) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/evidence — manual evidence upload; returns the id.
pub(crate) async fn handle_evidence_create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<intel::EvidenceCreateExt>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    // Share and entity are validated and resolved before anything is
    // stored: a typo must never half-save a row, and both land in the same
    // transaction as the row (a dedup refresh onto a team-shared row is
    // narrowed to private together with the replacement text).
    let share = match intel::parse_share(wire.share.as_deref()) {
        Ok(s) => s,
        Err(e) => return core_error_response(&ctx.request_id, e),
    };
    let entity = intel::resolve_entity(&deps, wire.entity.as_deref());
    match core::evidence_save_manual_scoped(
        &deps,
        &wire.base,
        share.as_deref(),
        entity.as_ref().and_then(|e| e.as_deref()),
    ) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/evidence/intake-review — local pre-storage review
/// of a bounty-evidence submission (T2/P0): private data holds/
/// rejects before anything is stored, local redaction of the minimum
/// version that IS stored, mandatory synthetic labeling. No LLM /
/// upstream call happens on this path.
pub(crate) async fn handle_evidence_intake_review(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire =
        match parse_json_body::<core::EvidenceIntakeReviewRequest>(&ctx.request_id, req).await {
            Ok(w) => w,
            Err(resp) => return resp,
        };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::evidence_intake_review(&deps, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/evidence/{id} — the full evidence record (markdown,
/// content_hash, fetched_at included).
pub(crate) async fn handle_evidence_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::evidence_get(&deps, &id) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// PATCH /v1/research/evidence/{id} — title/snippet correction
/// (metadata only: id, url, markdown and content_hash are never
/// touched). Returns the updated evidence, same shape as GET.
pub(crate) async fn handle_evidence_patch(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<intel::EvidencePatchExt>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match intel::patch_with_intel(&deps, &id, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// DELETE /v1/research/evidence/{id} — refuses with 409 while a
/// finding still cites the evidence; otherwise {deleted: id}.
pub(crate) async fn handle_evidence_delete(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::evidence_delete(&deps, &id) {
        Ok(()) => ok_with_request_id(&ctx.request_id, &json!({ "deleted": id })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/evidence/search — FTS5 over the evidence store
/// (this is NOT the upstream search; that stays at /v1/research/search).
pub(crate) async fn handle_evidence_search(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<core::EvidenceSearchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::evidence_search(&deps, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/evidence/retention?workspace= — retention policies
/// per program of the workspace; the call first sweeps closed+expired
/// cases (deleting the program-tagged evidence and its index/cache
/// derivatives, skipping evidence still cited by findings).
pub(crate) async fn handle_retention_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::retention_list(&deps, workspace.as_deref()) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/evidence/retention — set/update the retention
/// policy of ONE program (retention_days; backup_days optional,
/// default 30). Refused once the case is closed.
pub(crate) async fn handle_retention_policy_set(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<core::RetentionPolicyRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::retention_policy_set(&deps, &wire) {
        Ok(policy) => ok_with_request_id(&ctx.request_id, &json!({ "policy": policy })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/evidence/retention/close — close the case of one
/// program: closed_at + expires_at (retention period) + backup_expires_at
/// (when the backups must be gone) are stamped once and never move.
pub(crate) async fn handle_retention_close(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<core::RetentionCloseRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::retention_case_close(&deps, &wire) {
        Ok(policy) => ok_with_request_id(&ctx.request_id, &json!({ "policy": policy })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/audit-events?workspace=&evidence_id=&limit=&since=
/// — who accessed or exported which evidence version, when (metadata
/// only: the audit log never stores evidence content).
pub(crate) async fn handle_audit_events(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let evidence_id = query_param(req.uri(), "evidence_id");
    let limit = match query_param(req.uri(), "limit") {
        None => None,
        Some(v) => match v.parse::<u32>() {
            Ok(n) => Some(n),
            Err(_) => return bad_query(&ctx.request_id, "limit must be a positive integer"),
        },
    };
    let since = match query_param(req.uri(), "since") {
        None => None,
        Some(v) => match v.parse::<i64>() {
            Ok(n) => Some(n),
            Err(_) => {
                return bad_query(&ctx.request_id, "since must be a unix timestamp (seconds)")
            }
        },
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::audit_events(
        &deps,
        workspace.as_deref(),
        evidence_id.as_deref(),
        limit,
        since,
    ) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/monitor — register a URL for manual monitoring
/// (max 20 per workspace).
pub(crate) async fn handle_monitor_create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<core::MonitorCreateRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::monitor_add(&deps, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/monitor — monitors + last status for the workspace.
pub(crate) async fn handle_monitor_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let monitors = core::monitor_list(&deps);
    ok_with_request_id(&ctx.request_id, &json!({ "monitors": monitors }))
}

/// DELETE /v1/research/monitor/{id}.
pub(crate) async fn handle_monitor_delete(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match core::monitor_delete(&deps, &id) {
        Ok(()) => ok_with_request_id(&ctx.request_id, &json!({ "deleted": id })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/monitor/{id}/check — fetch the URL once NOW through
/// the existing fetch pipeline (singleflight + caps), diff the hash.
pub(crate) async fn handle_monitor_check(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = core::monitor_check(&deps, &id).await;
    state
        .metrics
        .record_latency("/v1/research/monitor", started.elapsed().as_micros() as u64);
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// 200 response: the outcome struct serialized, plus request_id. Serializing
/// the struct (not building json! by hand) keeps #[serde(skip_serializing_if)]
/// on optional fields (e.g. fetch title) effective.
fn ok_with_request_id<T: serde::Serialize>(request_id: &str, outcome: &T) -> Response {
    let mut body = match serde_json::to_value(outcome) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("cannot serialize outcome: {}", e);
            return auth::error_response(
                request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "response serialization failed",
                None,
            );
        }
    };
    if let serde_json::Value::Object(map) = &mut body {
        map.insert("request_id".into(), json!(request_id));
    }
    (StatusCode::OK, Json(body)).into_response()
}

/// 200 response plus one HTTP Link header containing pagination
/// continuations. The comma-joined form is the standard representation of
/// multiple link-values in one header field.
fn ok_with_pagination_links<T: serde::Serialize>(
    request_id: &str,
    outcome: &T,
    links: Vec<String>,
) -> Response {
    let mut resp = ok_with_request_id(request_id, outcome);
    if !links.is_empty() {
        if let Ok(value) = axum::http::HeaderValue::from_str(&links.join(", ")) {
            resp.headers_mut().insert(axum::http::header::LINK, value);
        }
    }
    resp
}

/// Request origin (`scheme://host`) for absolute pagination `Link` headers.
/// `PUBLIC_BASE_URL` wins when it holds a valid origin; otherwise the origin
/// is derived from `X-Forwarded-Proto` (or the URI scheme, or `http`) and the
/// `Host` header (or URI authority). `None` keeps links relative.
fn request_origin(req: &Request) -> Option<String> {
    let public_base_url = std::env::var("PUBLIC_BASE_URL").ok();
    request_origin_with(req, public_base_url.as_deref())
}

/// Pure inner form so tests do not have to mutate the process environment.
fn request_origin_with(req: &Request, public_base_url: Option<&str>) -> Option<String> {
    if let Some(origin) = public_base_url.and_then(parse_public_base_url) {
        return Some(origin);
    }
    let scheme = request_scheme(req);
    let host = request_host(req)?;
    Some(format!("{}://{}", scheme, host))
}

/// Validate a `PUBLIC_BASE_URL` value: an origin of the form
/// `http://host[:port]` or `https://host[:port]` with an optional single
/// trailing `/`.
fn parse_public_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        _ => return None,
    };
    let host = rest.strip_suffix('/').unwrap_or(rest);
    let host = validate_origin_host(host)?;
    Some(format!("{}://{}", scheme, host))
}

/// Scheme for the request origin: first token of `X-Forwarded-Proto` when it
/// is `http` or `https`, else the URI scheme when it is http(s), else `http`.
fn request_scheme(req: &Request) -> &'static str {
    let forwarded = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(|token| token.trim().to_ascii_lowercase());
    if let Some(proto) = forwarded {
        if proto == "https" {
            return "https";
        }
        if proto == "http" {
            return "http";
        }
    }
    match req.uri().scheme_str() {
        Some(scheme) if scheme.eq_ignore_ascii_case("https") => "https",
        _ => "http",
    }
}

/// Host for the request origin: first token of `Host`, else the URI
/// authority, validated and lowercased. Invalid or missing host -> `None`.
fn request_host(req: &Request) -> Option<String> {
    let header_host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|raw| raw.split(',').next().unwrap_or("").trim())
        .filter(|host| !host.is_empty())
        .map(ToString::to_string);
    let raw = match header_host {
        Some(host) => host,
        None => req.uri().authority()?.to_string(),
    };
    validate_origin_host(&raw)
}

/// A host is valid when it is non-empty, contains at least one ASCII
/// alphanumeric, and only uses `[A-Za-z0-9.\-:\[\]]` (IPv6 brackets and port
/// allowed). Returns the lowercased host.
fn validate_origin_host(raw: &str) -> Option<String> {
    let host = raw.to_ascii_lowercase();
    if host.is_empty() || !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let valid = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    valid.then_some(host)
}

/// Pagination link targets are continuation descriptors for this POST API,
/// not independently dereferenceable GET URLs: repeat the original JSON POST
/// body with the encoded pagination fields changed. Batch descriptors carry
/// the zero-based item index so one batch response can expose several next
/// pages without ambiguity.
fn fetch_pagination_link(
    path: &str,
    item: Option<usize>,
    next_offset: u64,
    max_chars: u32,
    origin: Option<&str>,
) -> String {
    let item = item
        .map(|index| format!("item={}&", index))
        .unwrap_or_default();
    let capacity = (crate::upstream::MAX_FETCH_CHARS as u64).saturating_sub(next_offset);
    let max_chars = (max_chars as u64).min(capacity);
    format!(
        "<{}{}?{}offset={}&max_chars={}>; rel=\"next\"",
        origin.unwrap_or(""),
        path,
        item,
        next_offset,
        max_chars
    )
}

fn search_pagination_link(
    path: &str,
    item: Option<usize>,
    next_offset: u64,
    limit: u32,
    origin: Option<&str>,
) -> String {
    let item = item
        .map(|index| format!("item={}&", index))
        .unwrap_or_default();
    format!(
        "<{}{}?{}offset={}&limit={}>; rel=\"next\"",
        origin.unwrap_or(""),
        path,
        item,
        next_offset,
        limit
    )
}

/// Same shape as `ok_with_request_id`, but marked not cacheable: these
/// responses are scoped to the caller's workspace and must never be
/// stored by a shared cache or a browser.
fn ok_uncached_with_request_id<T: serde::Serialize>(request_id: &str, outcome: &T) -> Response {
    let mut resp = ok_with_request_id(request_id, outcome);
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

// ---------------------------------------------------------------------------
// Handlers — triase bug bounty (Fable phase 2)
//
// Separate endpoints; never called from search/fetch, so the main path
// cannot slow down because of them.
// ---------------------------------------------------------------------------

/// POST /v1/research/scope — fetch a bug bounty program page through
/// the existing fetch pipeline and store a scope snapshot.
pub(crate) async fn handle_scope_create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<triage::ScopeCreateRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::scope_snapshot(&deps, &wire).await {
        Ok(scope) => ok_with_request_id(&ctx.request_id, &scope),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/scope?workspace= — scope snapshots per workspace.
pub(crate) async fn handle_scope_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::scope_list(&deps, workspace.as_deref()) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/scope/{id} — one scope snapshot (workspace-scoped).
pub(crate) async fn handle_scope_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::scope_get(&deps, &id) {
        Ok(scope) => ok_with_request_id(&ctx.request_id, &scope),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// DELETE /v1/research/scope/{id}.
pub(crate) async fn handle_scope_delete(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::scope_delete(&deps, &id) {
        Ok(()) => ok_with_request_id(&ctx.request_id, &json!({ "deleted": id })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Handlers — policy versions + authorization reviews (P0
// policy-versions). Same auth middleware, request_id / error shape; a
// pending review blocks the report/draft export until a human resolves
// it.
// ---------------------------------------------------------------------------

/// POST /v1/research/policy-versions — capture the latest version of a
/// program's rules from its official source (fetch pipeline + evidence
/// auto-save); a truncated / ambiguous / changed capture opens a human
/// review.
pub(crate) async fn handle_policy_version_create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire =
        match parse_json_body::<triage::PolicyVersionCreateRequest>(&ctx.request_id, req).await {
            Ok(w) => w,
            Err(resp) => return resp,
        };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::policy_version_capture(&deps, &wire).await {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/policy-versions?workspace= — latest rule version
/// per program + the workspace's pending review count.
pub(crate) async fn handle_policy_version_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::policy_version_list(&deps, workspace.as_deref()) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/policy-versions/{id} — one rule version
/// (workspace-scoped).
pub(crate) async fn handle_policy_version_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::policy_version_get(&deps, &id) {
        Ok(v) => ok_with_request_id(&ctx.request_id, &v),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/authorization-reviews?workspace=&status= — human
/// reviews, newest first; each says "perlu baca sumber asli".
pub(crate) async fn handle_authorization_review_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let status = query_param(req.uri(), "status");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::authorization_review_list(&deps, workspace.as_deref(), status.as_deref()) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/authorization-reviews/{id} — one review
/// (workspace-scoped).
pub(crate) async fn handle_authorization_review_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::authorization_review_get(&deps, &id) {
        Ok(r) => ok_with_request_id(&ctx.request_id, &r),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/authorization-reviews/{id}/resolve — a human marks
/// the review resolved (they read the original source); this re-enables
/// the export for the workspace.
pub(crate) async fn handle_authorization_review_resolve(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire =
        match parse_json_body::<triage::AuthorizationReviewResolveRequest>(&ctx.request_id, req)
            .await
        {
            Ok(w) => w,
            Err(resp) => return resp,
        };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::authorization_review_resolve(&deps, &id, &wire) {
        Ok(r) => ok_with_request_id(&ctx.request_id, &r),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/advisory/scan — OSV + KEV lookup over an uploaded
/// Cargo.lock / SBOM (read-only; max 100 packages; 2 MiB body).
pub(crate) async fn handle_advisory_scan(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body_sized::<triage::AdvisoryScanRequest>(
        &ctx.request_id,
        req,
        triage::SCAN_MAX_BODY,
    )
    .await
    {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = triage::advisory_scan(&deps, &state.osv, &state.kev, &wire).await;
    state.metrics.record_latency(
        "/v1/research/advisory/scan",
        started.elapsed().as_micros() as u64,
    );
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/advisory/verify — flip a finding to "temuan
/// terverifikasi" with evidence that must exist (unknown id -> 400).
pub(crate) async fn handle_advisory_verify(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<triage::VerifyRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::advisory_verify(&deps, &wire) {
        Ok(view) => ok_with_request_id(&ctx.request_id, &view),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/advisory/findings?workspace=&status= — findings
/// with their advisory info (status filter optional).
pub(crate) async fn handle_findings_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param_decoded(req.uri(), "workspace");
    let status = query_param_decoded(req.uri(), "status");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::findings_list(&deps, workspace.as_deref(), status.as_deref()) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/report/draft — markdown draft from findings +
/// linked evidence (read-only; never sent anywhere).
pub(crate) async fn handle_report_draft(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<triage::ReportDraftRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::report_draft(&deps, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Handlers — LLM Muse Spark Contributor (Fable phase 3)
//
// Separate endpoints; never called from search/fetch. The LLM is a
// read-only summarizer over stored evidence: no tools, no function
// calling, no network access for the model. Citations are validated in
// code (llm.rs); a reply that is not JSON is never passed through.
// ---------------------------------------------------------------------------

/// Map an LlmError to the shared error shape. 503 llm_not_configured
/// when META_API_KEY is empty; 502 llm_bad_output for unparseable LLM
/// replies (never the raw text). EVERY variant goes through
/// auth::error_response, so every LLM endpoint error is an application/
/// json envelope with a request_id — never bare text/plain (Fable P0
/// #1 regression guard; asserted by the tests below).
fn llm_error_response(request_id: &str, err: llm::LlmError) -> Response {
    match err {
        llm::LlmError::NotConfigured => auth::error_response(
            request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "llm_not_configured",
            "LLM summarization is not configured (META_API_KEY empty)",
            None,
        ),
        llm::LlmError::BadInput(message) => auth::error_response(
            request_id,
            StatusCode::BAD_REQUEST,
            "bad_input",
            &message,
            None,
        ),
        llm::LlmError::NotFound(message) => auth::error_response(
            request_id,
            StatusCode::NOT_FOUND,
            "not_found",
            &message,
            None,
        ),
        llm::LlmError::BadOutput => auth::error_response(
            request_id,
            StatusCode::BAD_GATEWAY,
            "llm_bad_output",
            "LLM reply was not valid JSON and was discarded",
            None,
        ),
        llm::LlmError::RateLimited { retry_after_s } => auth::error_response(
            request_id,
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "LLM upstream is rate limiting",
            retry_after_s,
        ),
        llm::LlmError::Timeout => auth::error_response(
            request_id,
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
            "LLM upstream timed out",
            None,
        ),
        llm::LlmError::Upstream(message) => auth::error_response(
            request_id,
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            &message,
            None,
        ),
    }
}

/// POST /v1/research/summarize {evidence_ids[], task?} — summarize /
/// group / draft from stored evidence via the LLM (read-only, max 10
/// evidence per call, citations validated to the input list).
pub(crate) async fn handle_summarize(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<llm::SummarizeRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = llm::summarize(&state.llm, &deps, &wire).await;
    state.metrics.record_latency(
        "/v1/research/summarize",
        started.elapsed().as_micros() as u64,
    );
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => llm_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/triage/draft {finding_ids[]} — draft a triage
/// section from phase 2 findings + their linked evidence via the LLM
/// (task "draf_triase"). Unknown finding -> 404; unvalidated citations
/// are discarded in code.
pub(crate) async fn handle_triage_draft(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<llm::TriageDraftRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    let started = std::time::Instant::now();
    let result = llm::triage_draft(&state.llm, &deps, &wire).await;
    state.metrics.record_latency(
        "/v1/research/summarize", // triage draft is the same LLM call
        started.elapsed().as_micros() as u64,
    );
    match result {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => llm_error_response(&ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Handlers — disclosure cases (Tugas 4 / P1: pelacakan CVD per laporan).
//
// Endpoint ini MELACAK status pengungkapan; tidak pernah mengirim atau
// mempublikasikan apa pun. Keputusan pengiriman privat / publikasi tetap
// milik manusia. Aturan keras: kasus yang ditutup otomatis oleh platform
// tidak pernah boleh diekspor publik (gerbang ekspor memblokir + transisi
// status "boleh dipublikasikan" ditolak 409).
// ---------------------------------------------------------------------------

/// POST /v1/research/disclosure-cases — buka kasus pelacakan (status
/// awal "draf siap").
pub(crate) async fn handle_disclosure_create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<triage::DisclosureCreateRequest>(&ctx.request_id, req).await
    {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::disclosure_case_create(&deps, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/disclosure-cases — daftar kasus workspace (filter
/// status / channel opsional, nilai tidak dikenal -> 400).
pub(crate) async fn handle_disclosure_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let workspace = query_param(req.uri(), "workspace");
    let status = query_param_decoded(req.uri(), "status");
    let channel = query_param(req.uri(), "channel");
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::disclosure_case_list(
        &deps,
        workspace.as_deref(),
        status.as_deref(),
        channel.as_deref(),
    ) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/disclosure-cases/{id} — satu kasus + gerbang ekspor.
pub(crate) async fn handle_disclosure_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::disclosure_case_get(&deps, &id) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// PATCH /v1/research/disclosure-cases/{id} — perbarui pelacukan
/// (transisi status tervalidasi; "boleh dipublikasikan" butuh ID
/// laporan + persetujuan versi yang tepat, dan ditolak keras untuk
/// kasus yang ditutup otomatis).
pub(crate) async fn handle_disclosure_patch(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<triage::DisclosurePatchRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::disclosure_case_patch(&deps, &id, &wire) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/disclosure-cases/{id}/export — gerbang ekspor
/// publik: 200 bila tidak ada blocker, 409 + daftar blocker bila ada.
/// Tidak pernah mempublikasikan apa pun.
pub(crate) async fn handle_disclosure_export(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent: &ctx.agent,
        enforce_public_targets: state.enforce_public_targets,
    };
    match triage::disclosure_case_export(&deps, &id) {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Compare/track lane (Agent 2): competitor profiles + rival watches
// ---------------------------------------------------------------------------

fn request_deps<'a>(state: &'a AppState, agent: &'a str) -> core::Deps<'a> {
    core::Deps {
        search: &state.search,
        firecrawl: &state.firecrawl,
        direct: &state.direct,
        store: &state.store,
        limits: &state.limits,
        metrics: &state.metrics,
        singleflight: &state.singleflight,
        agent,
        enforce_public_targets: state.enforce_public_targets,
    }
}

/// POST /v1/research/extract — typed competitor-profile extraction for
/// up to 10 URLs. One failed URL never fails the call: it comes back as
/// a row with every field empty and an error code.
pub(crate) async fn handle_extract(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<compare::ExtractRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = request_deps(&state, &ctx.agent);
    match compare::extract(&deps, &wire).await {
        Ok(outcome) => ok_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/profiles/compare?ids=prof_a,prof_b — one row per
/// field, one cell per profile, every cell carrying its evidence id.
pub(crate) async fn handle_profiles_compare(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let raw = match query_param_decoded(req.uri(), "ids") {
        Some(v) => v,
        None => return bad_query(&ctx.request_id, "ids must list two or more profile ids"),
    };
    let ids: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let deps = request_deps(&state, &ctx.agent);
    match compare::compare(&deps, &compare::CompareRequest { ids }) {
        Ok(outcome) => ok_uncached_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// POST /v1/research/watch — create a page or topic watch.
pub(crate) async fn handle_watch_create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let wire = match parse_json_body::<compare::WatchCreateRequest>(&ctx.request_id, req).await {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let deps = request_deps(&state, &ctx.agent);
    match compare::watch_create(&deps, &wire).await {
        Ok(view) => ok_with_request_id(&ctx.request_id, &json!({ "watch": view })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/watch — the caller's own watches only.
pub(crate) async fn handle_watch_list(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = request_deps(&state, &ctx.agent);
    let outcome = compare::watch_list(&deps);
    ok_uncached_with_request_id(&ctx.request_id, &outcome)
}

/// DELETE /v1/research/watch/{id} — removes the provider monitor too.
pub(crate) async fn handle_watch_delete(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let deps = request_deps(&state, &ctx.agent);
    match compare::watch_delete(&deps, &id).await {
        Ok(()) => ok_with_request_id(&ctx.request_id, &json!({ "watch_id": id, "deleted": true })),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

/// GET /v1/research/watch/{id}/changes — page versions or new topic
/// results, each saved as evidence once.
pub(crate) async fn handle_watch_changes(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let ctx = match req.extensions().get::<auth::RequestCtx>() {
        Some(c) => c.clone(),
        None => return missing_ctx_response(),
    };
    let limit = match query_param_decoded(req.uri(), "limit") {
        None => compare::DEFAULT_CHANGES_LIMIT,
        Some(v) => match v.parse::<u32>() {
            Ok(n) => n,
            Err(_) => return bad_query(&ctx.request_id, "limit must be a positive integer"),
        },
    };
    let cursor = query_param_decoded(req.uri(), "cursor");
    let deps = request_deps(&state, &ctx.agent);
    match compare::watch_changes(&deps, &id, limit, cursor.as_deref()).await {
        Ok(outcome) => ok_uncached_with_request_id(&ctx.request_id, &outcome),
        Err(e) => core_error_response(&ctx.request_id, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri_with_query(q: &str) -> axum::http::Uri {
        format!("/x?{}", q).parse().unwrap()
    }

    #[test]
    fn query_param_decoded_handles_plus_and_percent() {
        let uri = uri_with_query("workspace=vibe&status=temuan+terverifikasi");
        assert_eq!(
            query_param_decoded(&uri, "workspace").as_deref(),
            Some("vibe")
        );
        assert_eq!(
            query_param_decoded(&uri, "status").as_deref(),
            Some("temuan terverifikasi")
        );
        let uri = uri_with_query("status=temuan%20terverifikasi");
        assert_eq!(
            query_param_decoded(&uri, "status").as_deref(),
            Some("temuan terverifikasi")
        );
        let uri = uri_with_query("status=abc%zz");
        assert_eq!(
            query_param_decoded(&uri, "status").as_deref(),
            Some("abc%zz")
        );
        assert_eq!(query_param_decoded(&uri, "missing"), None);
    }

    fn test_app() -> (Router, Arc<AppState>, String) {
        // Unconfigured AIsa client (empty key) — matches the default
        // AppState shape; the AIsa tests inject a configured one.
        test_app_inner(Arc::new(aisa::AisaClient::new(
            String::new(),
            "https://api.aisa.one".to_string(),
            "/search".to_string(),
            aisa::AISA_DEFAULT_MAX_CALL_USD,
            aisa::AISA_DEFAULT_AGENT_DAILY_CAP,
        )))
    }

    fn test_app_inner(aisa: Arc<aisa::AisaClient>) -> (Router, Arc<AppState>, String) {
        test_app_with_search(
            aisa,
            Arc::new(upstream::SearchProviderClient::new(
                String::new(),
                String::new(),
                String::new(),
            )),
        )
    }

    /// Same app, with an injected search-provider client (mock base URL
    /// and/or API key), for the compare/track lane.
    fn test_app_with_search(
        aisa: Arc<aisa::AisaClient>,
        search: Arc<upstream::SearchProviderClient>,
    ) -> (Router, Arc<AppState>, String) {
        test_app_with_search_enforcement(aisa, search, false)
    }

    fn test_app_with_search_enforcement(
        aisa: Arc<aisa::AisaClient>,
        search: Arc<upstream::SearchProviderClient>,
        enforce_public_targets: bool,
    ) -> (Router, Arc<AppState>, String) {
        let unique = uuid::Uuid::new_v4();
        let metrics = Arc::new(metrics::Metrics::new());
        let keys_path = std::env::temp_dir().join(format!(
            "rgw-main-keys-{}-{}.txt",
            std::process::id(),
            unique
        ));
        let key = "0123456789abcdef".to_string();
        std::fs::write(&keys_path, format!("tester={}\n", key)).unwrap();
        let auth_state =
            Arc::new(auth::AuthState::load(keys_path.to_str().unwrap(), metrics.clone()).unwrap());
        let _ = std::fs::remove_file(&keys_path);

        let db_path =
            std::env::temp_dir().join(format!("rgw-main-{}-{}.db", std::process::id(), unique));
        let _ = std::fs::remove_file(&db_path);
        let app_state = Arc::new(AppState {
            limits: Arc::new(auth::UpstreamLimits::new()),
            store: Arc::new(store::Store::open(db_path.to_str().unwrap()).unwrap()),
            search,
            firecrawl: Arc::new(upstream::FirecrawlClient::new(Vec::new())),
            direct: Arc::new(upstream::DirectFetchClient::new()),
            metrics,
            singleflight: Arc::new(core::FetchFlight::new()),
            osv: Arc::new(triage::OsvClient::new()),
            kev: Arc::new(triage::KevClient::new()),
            llm: Arc::new(llm::MetaMuseClient::new(String::new())),
            aisa,
            wayback_cdx_url: "https://web.archive.org/cdx/search/cdx".to_string(),
            enforce_public_targets,
        });
        (build_app(auth_state, app_state.clone()), app_state, key)
    }

    async fn spawn_test_app() -> (String, String) {
        let (base, key, _state) = spawn_test_app_with_state().await;
        (base, key)
    }

    /// Like spawn_test_app, but hands back the AppState so a test can
    /// seed the store directly (e.g. legacy rows that no HTTP route
    /// can produce).
    async fn spawn_test_app_with_state() -> (String, String, Arc<AppState>) {
        let (app, state, key) = test_app();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{}", addr), key, state)
    }

    /// P0 policy-versions over HTTP: a TRUNCATED rule capture opens a
    /// pending human review ("perlu baca sumber asli"), the report/draft
    /// export is refused (409) while the review is pending, and a human
    /// resolve lifts the gate.
    #[tokio::test]
    async fn policy_version_truncated_review_and_export_gate_over_http() {
        let (base, key, state) = spawn_test_app_with_state().await;
        let url = "https://yeswehack.com/programs/doctolib-public-bug-bounty-program";
        // The copy as the gateway captured it: cut at the capture cap.
        state.store.cache_put(
            &store::Store::url_hash(url),
            url,
            None,
            Some("Doctolib Public Bug Bounty"),
            "# Doctolib policy\n\n## Rules\n- ...",
            "search-public",
            true,
        );
        let client = reqwest::Client::new();

        // 1. Capture: truncated -> review opened.
        let resp = client
            .post(format!("{}/v1/research/policy-versions", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "program_name": "doctolib",
                "source_url": url
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            body["policy_version"]["status"],
            serde_json::json!("truncated")
        );
        assert_eq!(body["policy_version"]["complete"], serde_json::json!(false));
        assert_eq!(body["review_required"], serde_json::json!(true));
        assert!(
            body["review"]["required_action"]
                .as_str()
                .unwrap_or("")
                .contains("perlu baca sumber asli"),
            "review must tell the human to read the original source"
        );
        let review_id = body["review"]["id"].as_str().unwrap().to_string();

        // 2. The review is listed as pending.
        let resp = client
            .get(format!("{}/v1/research/authorization-reviews", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["pending"], serde_json::json!(1));
        assert_eq!(body["reviews"][0]["id"], serde_json::json!(review_id));

        // 3. The export is refused while the review is pending (409).
        let resp = client
            .post(format!("{}/v1/research/report/draft", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "finding_ids": ["f_x"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("conflict"));

        // 4. A human resolves the review -> the gate lifts.
        let resp = client
            .post(format!(
                "{}/v1/research/authorization-reviews/{}/resolve",
                base, review_id
            ))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "note": "sumber asli dibaca" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], serde_json::json!("resolved"));

        // 5. The export now passes the gate (the unknown finding id
        // 404s normally instead of the review conflict).
        let resp = client
            .post(format!("{}/v1/research/report/draft", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "finding_ids": ["f_x"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

        // 6. The policy-versions list shows the version, zero pending.
        let resp = client
            .get(format!("{}/v1/research/policy-versions", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["total"], serde_json::json!(1));
        assert_eq!(body["pending_reviews"], serde_json::json!(0));
        assert_eq!(
            body["policy_versions"][0]["status"],
            serde_json::json!("truncated")
        );
    }

    /// Fable P0 #1 regression: EVERY LlmError variant maps to an
    /// application/json envelope carrying a request_id — the gateway
    /// never answers a summarize/draft failure with bare text/plain.
    /// (A 502 seen as text/plain by a client therefore did not come
    /// from these paths; with the retry + re-ask added, the transient
    /// upstream failures that produced the 502s are also absorbed.)
    #[tokio::test]
    async fn llm_error_response_always_is_a_json_envelope_with_request_id() {
        let cases = vec![
            (llm::LlmError::NotConfigured, 503, "llm_not_configured"),
            (
                llm::LlmError::BadInput("task tidak dikenal".into()),
                400,
                "bad_input",
            ),
            (
                llm::LlmError::NotFound("finding x not found".into()),
                404,
                "not_found",
            ),
            (llm::LlmError::BadOutput, 502, "llm_bad_output"),
            (
                llm::LlmError::RateLimited {
                    retry_after_s: Some(30),
                },
                429,
                "rate_limited",
            ),
            (llm::LlmError::Timeout, 504, "upstream_timeout"),
            (
                llm::LlmError::Upstream("muse upstream status 502".into()),
                502,
                "upstream_error",
            ),
        ];
        for (err, status, code) in cases {
            let request_id = uuid::Uuid::new_v4().to_string();
            let resp = llm_error_response(&request_id, err);
            assert_eq!(resp.status().as_u16(), status);
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                content_type.starts_with("application/json"),
                "{} content-type: {}",
                code,
                content_type
            );
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body["request_id"],
                serde_json::json!(request_id),
                "{}",
                code
            );
            assert_eq!(body["error"]["code"], serde_json::json!(code));
        }
    }

    /// Over HTTP: an unconfigured LLM answers 503 llm_not_configured as
    /// the same JSON envelope with a fresh request_id (a resolvable
    /// evidence id is needed first — unknown ids are 400 before the
    /// backend is ever consulted).
    #[tokio::test]
    async fn summarize_unconfigured_answers_503_envelope_over_http() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        // Manual evidence upload (no upstream involved) -> an id that
        // resolves in the tester's workspace.
        let resp = client
            .post(format!("{}/v1/research/evidence", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://example.com/doc",
                "title": "Dokumen uji",
                "markdown": "isi dokumen uji"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let saved: serde_json::Value = resp.json().await.unwrap();
        let ev_id = saved["id"]
            .as_str()
            .expect("manual upload returns id")
            .to_string();

        let resp = client
            .post(format!("{}/v1/research/summarize", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"evidence_ids": [ev_id]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("application/json"));
        let body: serde_json::Value = resp.json().await.unwrap();
        let request_id = body["request_id"].as_str().expect("request_id").to_string();
        assert!(uuid::Uuid::parse_str(&request_id).is_ok());
        assert_eq!(
            body["error"]["code"],
            serde_json::json!("llm_not_configured")
        );
    }

    #[tokio::test]
    async fn method_not_allowed_uses_error_envelope() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();
        let cases = [
            ("/v1/research/evidence/search", "POST"),
            ("/v1/research/monitor/mon_test", "DELETE"),
        ];
        let mut request_ids = Vec::new();

        for (path, expected_allow) in cases {
            let resp = client
                .get(format!("{}{}", base, path))
                .bearer_auth(&key)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::METHOD_NOT_ALLOWED,
                "{}",
                path
            );
            assert_eq!(
                resp.headers().get("allow").and_then(|v| v.to_str().ok()),
                Some(expected_allow),
                "{}",
                path
            );
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            assert!(
                content_type.starts_with("application/json"),
                "{} content-type: {}",
                path,
                content_type
            );
            let body: serde_json::Value = resp.json().await.unwrap();
            let request_id = body["request_id"]
                .as_str()
                .expect("request_id must be a string")
                .to_string();
            assert!(uuid::Uuid::parse_str(&request_id).is_ok());
            assert_eq!(
                body["error"]["code"],
                serde_json::json!("method_not_allowed")
            );
            assert_eq!(
                body["error"]["message"],
                serde_json::json!("method not allowed for this route")
            );
            assert!(body["error"].get("retry_after_s").is_none());
            request_ids.push(request_id);
        }
        assert_ne!(request_ids[0], request_ids[1]);

        let resp = client
            .get(format!("{}{}", base, "/v1/research/evidence/search"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("unauthorized"));
    }

    /// P1 #4: GET /docs is served WITHOUT auth (a new agent must be able
    /// to read the quickstart before it has a key) and contains the
    /// essentials: both auth headers, the exact limits, freshness,
    /// envelope + status codes, the endpoint list, and the full
    /// end-to-end example flow.
    #[tokio::test]
    async fn docs_served_without_auth_and_contains_quickstart_essentials() {
        let (base, _key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client.get(format!("{}/docs", base)).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .starts_with("text/html"),
            "docs must be HTML"
        );
        let body = resp.text().await.unwrap();
        for keyword in [
            "Authorization: Bearer",
            "X-Api-Key",
            "request_id",
            "retry_after_s",
            "max_age_s",
            // exact limits, straight from the code
            "65,536",
            "20,000",
            "2,000",
            "2 MiB",
            "100",
            "50",
            "20",
            "10",
            "5 req/sec",
            "800",
            "86,400",
            // endpoint list + example flow
            "/v1/research/search",
            "/v1/research/aisa/search",
            "/v1/research/fetch",
            "/v1/research/evidence",
            "/v1/research/monitor",
            "/v1/research/scope",
            "/v1/research/policy-versions",
            "/v1/research/authorization-reviews",
            "/v1/research/advisory/scan",
            "/v1/research/advisory/verify",
            "/v1/research/advisory/findings",
            "/v1/research/report/draft",
            "/v1/research/summarize",
            "/v1/research/triage/draft",
            "evidence_id",
            "finding_id",
            "temuan terverifikasi",
            "End-to-end example flow",
        ] {
            assert!(body.contains(keyword), "docs must mention {:?}", keyword);
        }
    }

    /// P2 DM 159: every documented operation's 200 response now carries
    /// an application/json schema $ref (the three public routes carry the
    /// right content type instead), every $ref in the spec resolves, and
    /// every 200 response schema documents request_id.
    #[tokio::test]
    async fn openapi_response_schemas_complete_and_refs_resolve() {
        let (base, _key) = spawn_test_app().await;
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/openapi.json", base))
            .send()
            .await
            .unwrap();
        let spec: serde_json::Value = resp.json().await.unwrap();

        // Every $ref pointer in the whole spec must resolve.
        fn collect_refs(v: &serde_json::Value, out: &mut Vec<String>) {
            match v {
                serde_json::Value::Object(map) => {
                    if let Some(r) = map.get("$ref") {
                        if let Some(s) = r.as_str() {
                            out.push(s.to_string());
                        }
                    }
                    for child in map.values() {
                        collect_refs(child, out);
                    }
                }
                serde_json::Value::Array(items) => {
                    for child in items {
                        collect_refs(child, out);
                    }
                }
                _ => {}
            }
        }
        fn resolve<'a>(
            spec: &'a serde_json::Value,
            pointer: &str,
        ) -> Option<&'a serde_json::Value> {
            let mut cur = spec;
            for token in pointer.trim_start_matches("#/").split('/') {
                cur = cur.get(token)?;
            }
            Some(cur)
        }
        let mut refs = Vec::new();
        collect_refs(&spec, &mut refs);
        assert!(!refs.is_empty(), "spec must contain $refs");
        for r in &refs {
            assert!(
                resolve(&spec, r).is_some(),
                "unresolved $ref {:?} in spec",
                r
            );
        }

        // The public routes document the right content type, not schemas.
        assert!(
            spec["paths"]["/healthz"]["get"]["responses"]["200"]["content"]["application/json"]
                .is_object(),
            "/healthz 200 must be application/json"
        );
        assert!(
            spec["paths"]["/docs"]["get"]["responses"]["200"]["content"]["text/html"].is_object(),
            "/docs 200 must be text/html"
        );
        assert!(
            spec["paths"]["/openapi.json"]["get"]["responses"]["200"]["content"]
                ["application/json"]
                .is_object(),
            "/openapi.json 200 must be application/json"
        );
        assert_eq!(
            spec["paths"]["/mcp"]["post"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["$ref"],
            serde_json::json!("#/components/schemas/McpJsonRpcResponse"),
            "/mcp 200 must reference McpJsonRpcResponse"
        );

        // Every documented operation 200 under /v1/ references a
        // response schema that exists and requires request_id.
        for (path, item) in spec["paths"].as_object().unwrap() {
            if matches!(
                path.as_str(),
                "/healthz" | "/docs" | "/openapi.json" | "/mcp" | "/v1/research/guide"
            ) {
                continue;
            }
            for (method, op) in item.as_object().unwrap() {
                if !matches!(method.as_str(), "get" | "post" | "patch" | "delete") {
                    continue;
                }
                let resp200 = &op["responses"]["200"];
                let schema = &resp200["content"]["application/json"]["schema"];
                let ref_name = schema["$ref"].as_str().unwrap_or_else(|| {
                    panic!("{} {} 200 must reference a response schema", method, path)
                });
                let target = resolve(&spec, ref_name).unwrap_or_else(|| {
                    panic!("unresolved ref {} for {} {}", ref_name, method, path)
                });
                fn mentions_request_id(v: &serde_json::Value) -> bool {
                    v.get("request_id").is_some()
                        || v.as_object()
                            .map(|m| {
                                m.values().any(mentions_request_id)
                                    || m.get("allOf")
                                        .and_then(|a| a.as_array())
                                        .map(|arr| arr.iter().any(mentions_request_id))
                                        .unwrap_or(false)
                            })
                            .unwrap_or(false)
                }
                assert!(
                    mentions_request_id(target),
                    "{} {} response schema {} must document request_id",
                    method,
                    path,
                    ref_name
                );
            }
        }
    }

    /// P1 #4: GET /openapi.json without auth is valid JSON with the
    /// main paths, both security schemes, and limits consistent with
    /// /docs.
    #[tokio::test]
    async fn openapi_json_is_valid_and_lists_main_paths() {
        let (base, _key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/openapi.json", base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("application/json"));
        let spec: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(spec["openapi"], serde_json::json!("3.0.3"));
        assert!(
            spec["components"]["securitySchemes"]["bearerAuth"].is_object(),
            "bearerAuth security scheme"
        );
        assert!(
            spec["components"]["securitySchemes"]["apiKeyHeader"]["name"]
                == serde_json::json!("X-Api-Key"),
            "X-Api-Key security scheme"
        );
        for path in [
            "/healthz",
            "/docs",
            "/openapi.json",
            "/mcp",
            "/v1/research/guide",
            "/v1/research/search",
            "/v1/research/aisa/search",
            "/v1/research/fetch",
            "/v1/research/metrics",
            "/v1/research/evidence",
            "/v1/research/evidence/search",
            "/v1/research/evidence/intake-review",
            "/v1/research/evidence/{id}",
            "/v1/research/monitor",
            "/v1/research/monitor/{id}",
            "/v1/research/monitor/{id}/check",
            "/v1/research/scope",
            "/v1/research/scope/{id}",
            "/v1/research/advisory/scan",
            "/v1/research/advisory/verify",
            "/v1/research/advisory/findings",
            "/v1/research/report/draft",
            "/v1/research/summarize",
            "/v1/research/triage/draft",
            "/v1/research/disclosure-cases",
            "/v1/research/disclosure-cases/{id}",
            "/v1/research/disclosure-cases/{id}/export",
            "/v1/research/social/x",
            "/v1/research/history",
            "/v1/research/map",
            "/v1/research/entity/{name}",
            "/v1/research/entities/merge",
        ] {
            assert!(
                spec["paths"][path].is_object(),
                "openapi must list path {:?}",
                path
            );
        }
        assert_eq!(
            spec["paths"].as_object().map(|m| m.len()),
            Some(47),
            "openapi must list all 47 routes (3 public + 1 mcp + 43 v1)"
        );
        assert!(
            spec["paths"]["/v1/research/guide"]["get"]["security"] == serde_json::json!([]),
            "guide route must be marked unauthenticated"
        );
        // Limits consistent with the code and /docs.
        assert_eq!(
            spec["components"]["schemas"]["FetchRequest"]["properties"]["max_age_s"]["maximum"],
            serde_json::json!(86400)
        );
        assert_eq!(
            spec["components"]["schemas"]["SummarizeRequest"]["properties"]["evidence_ids"]
                ["maxItems"],
            serde_json::json!(10)
        );
        // The docs routes are the only ones with security: [] (no auth).
        assert!(
            spec["paths"]["/docs"]["get"]["security"] == serde_json::json!([]),
            "docs route must be marked unauthenticated"
        );
    }

    #[tokio::test]
    async fn root_redirects_to_docs_without_auth() {
        let (base, _key) = spawn_test_app().await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        let resp = client.get(format!("{}/", base)).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            resp.headers().get("location").and_then(|v| v.to_str().ok()),
            Some("/docs")
        );

        let post_resp = client.post(format!("{}/", base)).send().await.unwrap();
        assert_eq!(post_resp.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
    }

    /// Minimal JSON Schema checker for the constructs the spec uses
    /// ($ref, allOf, type, nullable, required, properties, items).
    /// `format` is ignored. Used by the contract test below to prove
    /// the live responses validate against the published schemas.
    fn schema_validate(
        spec: &serde_json::Value,
        schema: &serde_json::Value,
        value: &serde_json::Value,
        path: &str,
        errors: &mut Vec<String>,
    ) {
        if let Some(reference) = schema.get("$ref").and_then(|v| v.as_str()) {
            let mut cur = spec;
            for token in reference.trim_start_matches("#/").split('/') {
                cur = &cur[token];
            }
            schema_validate(spec, cur, value, path, errors);
            return;
        }
        if let Some(subs) = schema.get("allOf").and_then(|v| v.as_array()) {
            for sub in subs {
                schema_validate(spec, sub, value, path, errors);
            }
        }
        if let Some(expected) = schema.get("type").and_then(|v| v.as_str()) {
            let type_ok = match expected {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "integer" => value.is_i64() || value.is_u64(),
                "number" => value.is_number(),
                "boolean" => value.is_boolean(),
                other => panic!("unsupported type {} in test validator", other),
            };
            // OpenAPI 3.0 nullability: null passes only with nullable.
            let nullable = schema
                .get("nullable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !(type_ok || value.is_null() && nullable) {
                errors.push(format!(
                    "{}: expected type {}, got {}",
                    path, expected, value
                ));
            }
        }
        if let Some(required) = schema.get("required").and_then(|v| v.as_array()) {
            for name in required.iter().filter_map(|v| v.as_str()) {
                let present = value
                    .as_object()
                    .map(|m| m.contains_key(name))
                    .unwrap_or(false);
                if !present {
                    errors.push(format!("{}: missing required property {:?}", path, name));
                }
            }
        }
        if let (Some(props), Some(obj)) = (
            schema.get("properties").and_then(|v| v.as_object()),
            value.as_object(),
        ) {
            for (name, sub) in props {
                if let Some(v) = obj.get(name) {
                    schema_validate(spec, sub, v, &format!("{}.{}", path, name), errors);
                }
            }
        }
        if let (Some(items), Some(arr)) = (schema.get("items"), value.as_array()) {
            for (i, v) in arr.iter().enumerate() {
                schema_validate(spec, items, v, &format!("{}[{}]", path, i), errors);
            }
        }
    }

    /// P2 DM 163: when a capture's completeness is unknown (legacy rows
    /// stored before the truncated flag existed) the API answers
    /// `truncated: null` — never false. The OpenAPI schemas must accept
    /// that: nullable: true on FetchResponse.truncated, Evidence.truncated
    /// and Citation.truncated. This contract test seeds a legacy row,
    /// exercises the live report/draft and evidence GET responses, and
    /// validates them against the schemas served by /openapi.json. On
    /// the old schemas (plain type: boolean) the null truncated values
    /// fail validation, proving the fix.
    #[tokio::test]
    async fn openapi_nullable_truncated_matches_live_null_responses() {
        // Legacy evidence row (truncated = None) seeded directly in the
        // store — the only way this state arises; no HTTP route
        // produces it anymore.
        let (base, key, state) = spawn_test_app_with_state().await;
        let adv_id = state
            .store
            .advisory_put(
                "tester",
                "GHSA-null",
                Some("CVE-2026-4444"),
                Some("crates.io"),
                "tokio",
                None,
                Some("HIGH"),
                None,
                Some("nullable truncated finding"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid, _) = state
            .store
            .finding_put("tester", &adv_id, "tokio", "1.0.0")
            .unwrap();
        let ev_id = state
            .store
            .evidence_put(
                "tester",
                "poc body",
                "https://target.example/legacy",
                None,
                Some("PoC"),
                None,
                None,
                "manual",
                "poc body",
                None, // legacy row: completeness unknown — truncated stays null
            )
            .unwrap();
        state
            .store
            .finding_verify("tester", &fid, std::slice::from_ref(&ev_id))
            .unwrap();

        let client = reqwest::Client::new();
        let spec: serde_json::Value = client
            .get(format!("{}/openapi.json", base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // The three truncated fields must be nullable booleans.
        for schema_name in ["FetchResponse", "Evidence", "Citation"] {
            let truncated = &spec["components"]["schemas"][schema_name]["properties"]["truncated"];
            assert_eq!(
                truncated["type"],
                serde_json::json!("boolean"),
                "{}.truncated must stay type boolean",
                schema_name
            );
            assert_eq!(
                truncated["nullable"],
                serde_json::json!(true),
                "{}.truncated must accept null (API returns null when unknown)",
                schema_name
            );
        }

        // Live POST /v1/research/report/draft: citations[0].truncated is
        // null (NOT false) and the whole response validates against
        // ReportDraftResponse.
        let draft: serde_json::Value = client
            .post(format!("{}/v1/research/report/draft", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "finding_ids": [fid] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(draft["draft_markdown"].as_str().is_some());
        assert!(
            draft["citations"][0]["truncated"].is_null(),
            "unknown truncated must be returned as null, never coerced to false"
        );

        // Live GET /v1/research/evidence/{id}: truncated is null (NOT
        // false) and the response validates against EvidenceResponse.
        let evidence: serde_json::Value = client
            .get(format!("{}/v1/research/evidence/{}", base, ev_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(evidence["id"].as_str(), Some(ev_id.as_str()));
        assert!(
            evidence["truncated"].is_null(),
            "unknown truncated must be returned as null, never coerced to false"
        );

        // FetchResponse cannot produce a null truncated over HTTP
        // anymore (every fetch knows its outcome), but the same legacy
        // unknown state is contractual: validate a truncated:null
        // fixture against the published schema.
        let fetch_fixture = serde_json::json!({
            "provider": "search",
            "url": "https://target.example/legacy",
            "markdown": "poc body",
            "truncated": null,
            "cached": false,
            "offset": 0,
            "max_chars": 50000,
            "request_id": "00000000-0000-0000-0000-000000000000"
        });

        // Validate all three live/fixture payloads against the schemas
        // actually served by /openapi.json.
        let mut errors = Vec::new();
        schema_validate(
            &spec,
            &spec["components"]["schemas"]["ReportDraftResponse"],
            &draft,
            "draft",
            &mut errors,
        );
        schema_validate(
            &spec,
            &spec["components"]["schemas"]["EvidenceResponse"],
            &evidence,
            "evidence",
            &mut errors,
        );
        schema_validate(
            &spec,
            &spec["components"]["schemas"]["FetchResponse"],
            &fetch_fixture,
            "fetch",
            &mut errors,
        );
        assert!(
            errors.is_empty(),
            "live responses with truncated:null must validate against the OpenAPI schemas: {:?}",
            errors
        );
    }

    /// P1 #4: the documentation routes do not disturb the existing
    /// routes: /healthz still answers, /v1/* still requires auth, an
    /// unknown path still gets the JSON 404 envelope, and a wrong
    /// method on a docs route gets the JSON 405 envelope (never bare
    /// text).
    #[tokio::test]
    async fn docs_routes_do_not_disturb_existing_routes() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/healthz", base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp.json::<serde_json::Value>().await.unwrap()["status"],
            serde_json::json!("ok")
        );

        // /v1/* still requires auth.
        let resp = client
            .post(format!("{}/v1/research/search", base))
            .json(&serde_json::json!({"query": "x"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Unknown path -> JSON 404 envelope with request_id.
        let resp = client
            .get(format!("{}/v1/unknown", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(uuid::Uuid::parse_str(body["request_id"].as_str().unwrap()).is_ok());
        assert_eq!(body["error"]["code"], serde_json::json!("not_found"));

        // Wrong method on a docs route -> JSON 405 envelope.
        let resp = client.post(format!("{}/docs", base)).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(uuid::Uuid::parse_str(body["request_id"].as_str().unwrap()).is_ok());
        assert_eq!(
            body["error"]["code"],
            serde_json::json!("method_not_allowed")
        );
    }

    /// Spawn a local-only mock provider so every `(path, method)` parity check
    /// runs offline against `127.0.0.1` without touching external networks.
    async fn spawn_offline_mock_provider() -> String {
        let app = axum::Router::new()
            .route(
                "/v1/fetch",
                axum::routing::post(
                    |axum::Json(body): axum::Json<serde_json::Value>| async move {
                        let urls = body["urls"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect::<Vec<_>>();
                        let results = urls
                            .into_iter()
                            .map(|u| {
                                json!({
                                    "url": u,
                                    "title": "mock page",
                                    "content": "mock markdown body",
                                    "truncated": false,
                                })
                            })
                            .collect::<Vec<_>>();
                        axum::Json(json!({ "results": results }))
                    },
                ),
            )
            .fallback(|| async { axum::Json(json!({ "data": [] })) });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{}", addr)
    }

    /// Every `(path, method)` declared in `docs::openapi_json()` must route
    /// cleanly on a live `build_app(...)` server and return a non-404 and
    /// non-405 HTTP status (zero external network calls).
    #[tokio::test]
    async fn openapi_every_declared_route_and_method_routes_without_404_or_405() {
        let mock_base = spawn_offline_mock_provider().await;
        let (base, key, state) = spawn_test_app_with_provider(mock_base.clone()).await;

        let ev_id = state
            .store
            .evidence_put(
                "tester",
                "mock markdown",
                "http://127.0.0.1/ev",
                None,
                Some("mock"),
                None,
                None,
                "manual",
                "mock markdown",
                Some(false),
            )
            .unwrap();
        let mon = state
            .store
            .monitor_add(
                "tester",
                &format!("{}/page", mock_base),
                Some("mock"),
                None,
                None,
            )
            .unwrap();
        let watch = state
            .store
            .watch_put(
                "tester",
                "page",
                &format!("{}/watch", mock_base),
                "parity-watch-key",
                None,
                None,
                Some("meaningful"),
                "6h",
                3,
                "mon_mock_parity",
                "active",
            )
            .unwrap();
        let scope = state
            .store
            .scope_put(
                "tester",
                Some("prog"),
                "https://example.org/scope",
                None,
                None,
                None,
                "raw scope",
                "hash-scope",
                "in-scope",
            )
            .unwrap();
        let polv = state
            .store
            .policy_version_put(
                "tester",
                "prog",
                "https://example.org/policy",
                1_700_000_000,
                "v1",
                "hash-policy",
                Some(true),
                "current",
                "rules",
                None,
            )
            .unwrap();
        let rev = state
            .store
            .authorization_review_put(
                "tester",
                "prog",
                &polv.id,
                "changed",
                "https://example.org/policy",
            )
            .unwrap();
        let dsc = state
            .store
            .disclosure_case_add(
                "tester",
                "github",
                Some("prog"),
                Some("title"),
                Some("ref1"),
                None,
                "1.0",
            )
            .unwrap();

        let client = reqwest::Client::new();
        let spec: serde_json::Value = client
            .get(format!("{}/openapi.json", base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let mut ops: Vec<(String, String)> = Vec::new();
        for (path, item) in spec["paths"].as_object().unwrap() {
            for method in item.as_object().unwrap().keys() {
                if matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    ops.push((path.clone(), method.clone()));
                }
            }
        }
        // Run DELETE operations after GET/PATCH/POST on the same `{id}` resource.
        ops.sort_by_key(|(p, m)| (m == "delete", p.clone(), m.clone()));
        assert!(
            ops.len() >= 56,
            "expected >= 56 operations, got {}",
            ops.len()
        );

        for (raw_path, method) in &ops {
            let id_value = if raw_path.starts_with("/v1/research/evidence/") {
                ev_id.as_str()
            } else if raw_path.starts_with("/v1/research/monitor/") {
                mon.id.as_str()
            } else if raw_path.starts_with("/v1/research/watch/") {
                watch.id.as_str()
            } else if raw_path.starts_with("/v1/research/scope/") {
                scope.id.as_str()
            } else if raw_path.starts_with("/v1/research/policy-versions/") {
                polv.id.as_str()
            } else if raw_path.starts_with("/v1/research/authorization-reviews/") {
                rev.id.as_str()
            } else if raw_path.starts_with("/v1/research/disclosure-cases/") {
                dsc.id.as_str()
            } else {
                "test-id"
            };
            let concrete_path = raw_path
                .replace("{id}", id_value)
                .replace("{name}", "test-entity");
            let url = format!("{}{}", base, concrete_path);

            let req_method = match method.as_str() {
                "get" => reqwest::Method::GET,
                "post" => reqwest::Method::POST,
                "put" => reqwest::Method::PUT,
                "patch" => reqwest::Method::PATCH,
                "delete" => reqwest::Method::DELETE,
                other => panic!("unexpected method {}", other),
            };
            let mut req = client.request(req_method, &url);
            if raw_path.starts_with("/v1/") {
                req = req.bearer_auth(&key);
            }
            if matches!(method.as_str(), "post" | "put" | "patch") {
                req = req.json(&json!({}));
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            assert!(
                status != reqwest::StatusCode::NOT_FOUND
                    && status != reqwest::StatusCode::METHOD_NOT_ALLOWED,
                "{} {} returned {} (must not be 404 or 405)",
                method.to_uppercase(),
                raw_path,
                status
            );
        }
    }

    /// Extract `.route("<path>", <methods>)` declarations from a router
    /// builder snippet without brittle line-number assumptions.
    fn extract_router_routes(
        snippet: &str,
    ) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
        let mut out: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        let bytes = snippet.as_bytes();
        let mut idx = 0usize;
        while let Some(rel) = snippet[idx..].find(".route(") {
            let call_start = idx + rel + ".route(".len();
            let mut depth = 1usize;
            let mut in_str = false;
            let mut escape = false;
            let mut pos = call_start;
            while pos < bytes.len() && depth > 0 {
                let b = bytes[pos];
                if in_str {
                    if escape {
                        escape = false;
                    } else if b == b'\\' {
                        escape = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                }
                pos += 1;
            }
            let inner = &snippet[call_start..pos.saturating_sub(1)];
            let q1 = inner.find('"').expect(".route path must open quote");
            let q2 = q1
                + 1
                + inner[q1 + 1..]
                    .find('"')
                    .expect(".route path must close quote");
            let path = inner[q1 + 1..q2].to_string();
            let handler_expr = &inner[q2 + 1..];

            let mut methods = std::collections::BTreeSet::new();
            for m in ["get", "post", "put", "patch", "delete"] {
                if handler_expr.contains(&format!("{} (", m))
                    || handler_expr.contains(&format!("{}(", m))
                    || handler_expr.contains(&format!("::{}(", m))
                    || handler_expr.contains(&format!(".{}(", m))
                {
                    methods.insert(m.to_string());
                }
            }
            assert!(
                !methods.is_empty(),
                "could not determine HTTP methods for route {:?} ({})",
                path,
                handler_expr
            );
            out.entry(path).or_default().extend(methods);
            idx = pos;
        }
        out
    }

    /// Strict bidirectional parity between `auth::v1_router` + `docs_router`
    /// + `/healthz` and `docs::openapi_json()`.
    #[test]
    fn router_and_openapi_routes_are_in_strict_parity() {
        let auth_src = include_str!("auth.rs");
        let v1_start = auth_src
            .find("pub fn v1_router(")
            .expect("auth.rs must define v1_router");
        let v1_end = v1_start
            + auth_src[v1_start..]
                .find(".method_not_allowed_fallback(")
                .expect("v1_router must set method_not_allowed_fallback");
        let mut router_routes = extract_router_routes(&auth_src[v1_start..v1_end]);

        let main_src = include_str!("main.rs");
        let app_start = main_src
            .find("fn build_app(")
            .expect("main.rs must define build_app");
        let app_end = app_start
            + main_src[app_start..]
                .find("app.with_state(")
                .expect("build_app must call with_state");
        for (path, methods) in extract_router_routes(&main_src[app_start..app_end]) {
            router_routes.entry(path).or_default().extend(methods);
        }

        // `/` is the browser redirect to `/docs` (verified by root_redirects_to_docs_without_auth),
        // intentionally omitted from the 47-path OpenAPI document.
        let root_methods = router_routes
            .remove("/")
            .expect("docs_router must register GET / redirect");
        assert_eq!(
            root_methods,
            std::collections::BTreeSet::from(["get".to_string()])
        );

        let spec = docs::openapi_json();
        let mut spec_routes: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<String>,
        > = std::collections::BTreeMap::new();
        for (path, item) in spec["paths"].as_object().unwrap() {
            let mut methods = std::collections::BTreeSet::new();
            for m in item.as_object().unwrap().keys() {
                if matches!(m.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    methods.insert(m.clone());
                }
            }
            spec_routes.insert(path.clone(), methods);
        }

        assert_eq!(
            router_routes, spec_routes,
            "router routes (v1_router + docs_router + /healthz) and OpenAPI paths/methods must match"
        );
    }

    // -------------------------------------------------------------------
    // AIsa search provider (/v1/research/aisa/search)
    // -------------------------------------------------------------------

    /// Spawn the app with a CONFIGURED AIsa client (the same shape the
    /// aisa tests need: real-looking key, mock base URL).
    async fn spawn_test_app_with_aisa(client: Arc<aisa::AisaClient>) -> (String, String) {
        let (app, _state, key) = test_app_inner(client);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{}", addr), key)
    }

    /// A local mock of the AIsa upstream (POST the configured search route).
    /// Records every Authorization / X-AISA-Max-Price-USD header pair and
    /// request body it saw; answers with `status`, the given response
    /// headers and the given JSON body.
    async fn spawn_mock_aisa(
        status: u16,
        response_headers: Vec<(String, String)>,
        body: serde_json::Value,
    ) -> (String, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        use axum::response::IntoResponse;
        let seen: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_req = seen.clone();
        let app = axum::Router::new().route(
            "/search",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, req: axum::Json<serde_json::Value>| {
                    let seen_req = seen_req.clone();
                    async move {
                        seen_req.lock().unwrap().push(json!({
                            "authorization": headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok()),
                            "x_aisa_max_price_usd": headers
                                .get("x-aisa-max-price-usd")
                                .and_then(|v| v.to_str().ok()),
                            "body": req.0,
                        }));
                        let mut resp = (
                            axum::http::StatusCode::from_u16(status).unwrap(),
                            axum::Json(body),
                        )
                            .into_response();
                        for (k, v) in response_headers {
                            resp.headers_mut().insert(
                                k.parse::<axum::http::HeaderName>().unwrap(),
                                v.parse::<axum::http::HeaderValue>().unwrap(),
                            );
                        }
                        resp
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{}", addr), seen)
    }

    /// A canned successful AIsa answer (search response shape).
    fn aisa_ok_body() -> serde_json::Value {
        json!({
            "query": "acme smartwatch complaints",
            "request_id": "aisa-req-1",
            "response_time": 1234,
            "results": [
                {
                    "title": "Acme watch stopped after a week - Reddit",
                    "url": "https://www.reddit.com/r/smartwatch/comments/1/acme_stopped",
                    "content": "My Acme watch died after 7 days. Support ignored me for weeks.",
                    "score": 0.97
                },
                {
                    "title": "Acme Smartwatch review - Trustpilot",
                    "url": "https://www.trustpilot.com/review/acme.example",
                    "content": "Complaints about battery life and the refund process.",
                    "score": 0.88
                }
            ]
        })
    }

    /// Unconfigured (AISA_API_KEY empty) -> 503 aisa_not_configured in
    /// the shared JSON envelope — and NO upstream call is attempted.
    #[tokio::test]
    async fn aisa_search_unconfigured_answers_503_envelope() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "acme complaints"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("application/json"));
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(uuid::Uuid::parse_str(body["request_id"].as_str().unwrap()).is_ok());
        assert_eq!(
            body["error"]["code"],
            serde_json::json!("aisa_not_configured")
        );
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("AISA_API_KEY"));
    }

    /// The route requires auth like every /v1/* route (401 without a
    /// key, before any AIsa logic runs).
    #[tokio::test]
    async fn aisa_search_requires_auth() {
        let (base, _key) = spawn_test_app().await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .json(&json!({"query": "x"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("unauthorized"));
    }

    /// Input validation: empty query and out-of-range limit are 400
    /// bad_input — and never reach the upstream.
    #[tokio::test]
    async fn aisa_search_validates_query_and_limit() {
        let (mock_base, seen) = spawn_mock_aisa(200, vec![], aisa_ok_body()).await;
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            "aisa-test-key".into(),
            mock_base,
            "/search".into(),
            0.05,
            50,
        )))
        .await;
        let client = reqwest::Client::new();
        for bad in [
            json!({"query": "   "}),
            json!({"limit": 5}),
            json!({"query": "x", "limit": 0}),
            json!({"query": "x", "limit": 11}),
        ] {
            let resp = client
                .post(format!("{}/v1/research/aisa/search", base))
                .bearer_auth(&key)
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST, "{:?}", bad);
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["error"]["code"], serde_json::json!("bad_input"));
        }
        // Nothing was sent upstream (no reservation burned either).
        assert!(seen.lock().unwrap().is_empty());
    }

    /// Happy path against a mock upstream: 200 with cited results
    /// (title, url, snippet, score), the settled cost from the AIsa
    /// cost header, per-agent daily usage — and the upstream saw the
    /// Bearer key, the per-call price ceiling and the lookups-only body
    /// (max_results = limit, no raw content). Results are also saved
    /// as light evidence, and the metrics endpoint reports usage.
    #[tokio::test]
    async fn aisa_search_mock_success_maps_results_and_cost() {
        let (mock_base, seen) = spawn_mock_aisa(
            200,
            vec![(
                "x-aisa-customer-cost-micros-usd".to_string(),
                "16000".to_string(),
            )],
            aisa_ok_body(),
        )
        .await;
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            "aisa-test-key".into(),
            mock_base,
            "/search".into(),
            0.05,
            50,
        )))
        .await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "acme smartwatch complaints", "limit": 2}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(uuid::Uuid::parse_str(body["request_id"].as_str().unwrap()).is_ok());
        assert_eq!(body["provider"], serde_json::json!("aisa-search"));
        assert_eq!(
            body["query"],
            serde_json::json!("acme smartwatch complaints")
        );
        assert_eq!(body["results"].as_array().unwrap().len(), 2);
        let first = &body["results"][0];
        assert_eq!(
            first["url"],
            serde_json::json!("https://www.reddit.com/r/smartwatch/comments/1/acme_stopped")
        );
        assert!(first["title"].as_str().unwrap().contains("Acme"));
        assert!(first["snippet"]
            .as_str()
            .unwrap()
            .contains("died after 7 days"));
        assert_eq!(first["score"], serde_json::json!(0.97));
        // Settled cost from the header: 16000 micro-USD = $0.016.
        assert_eq!(body["cost_usd"], serde_json::json!(0.016));
        assert_eq!(body["cost_known"], serde_json::json!(true));
        assert_eq!(body["lookups_today"], serde_json::json!(1));
        assert_eq!(body["daily_cap"], serde_json::json!(50));

        // What the upstream actually received.
        {
            let calls = seen.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(
                calls[0]["authorization"],
                serde_json::json!("Bearer aisa-test-key")
            );
            assert_eq!(calls[0]["x_aisa_max_price_usd"], serde_json::json!("0.05"));
            assert_eq!(calls[0]["body"]["max_results"], serde_json::json!(2));
            assert_eq!(
                calls[0]["body"]["query"],
                serde_json::json!("acme smartwatch complaints")
            );
            assert_eq!(
                calls[0]["body"]["include_raw_content"],
                serde_json::json!(false)
            );
        }

        // The results were saved as light evidence in the agent's
        // workspace (citable later).
        let evidence: serde_json::Value = client
            .get(format!("{}/v1/research/evidence?limit=10", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let serialized = evidence.to_string();
        assert!(
            serialized.contains("acme_stopped"),
            "evidence must keep the URL"
        );

        // The metrics endpoint reports AIsa usage (lookups + cost) and
        // the enforced caps.
        let metrics: serde_json::Value = client
            .get(format!("{}/v1/research/metrics", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(metrics["aisa"]["configured"], serde_json::json!(true));
        assert_eq!(
            metrics["aisa"]["per_agent"]["tester"]["lookups"],
            serde_json::json!(1)
        );
        assert_eq!(
            metrics["aisa"]["per_agent"]["tester"]["cost_usd"],
            serde_json::json!(0.016)
        );
        assert_eq!(
            metrics["aisa"]["cap_enforced"]["per_agent_per_day"],
            serde_json::json!(50)
        );
        assert_eq!(
            metrics["aisa"]["cap_enforced"]["global_per_min"],
            serde_json::json!(5)
        );
    }

    /// A missing cost header means UNKNOWN, never free: cost_usd is
    /// null and cost_known false.
    #[tokio::test]
    async fn aisa_search_missing_cost_header_means_unknown() {
        let (mock_base, _seen) = spawn_mock_aisa(200, vec![], aisa_ok_body()).await;
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            "aisa-test-key".into(),
            mock_base,
            "/search".into(),
            0.05,
            50,
        )))
        .await;
        let client = reqwest::Client::new();
        let body: serde_json::Value = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "acme complaints"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(body["cost_usd"].is_null());
        assert_eq!(body["cost_known"], serde_json::json!(false));
    }

    /// Upstream failure (500) -> 502 upstream_error in the shared
    /// envelope: no stack trace, no upstream body, and NO key value in
    /// the response. The failed call also never burns the daily cap
    /// (the reservation is refunded).
    #[tokio::test]
    async fn aisa_search_upstream_500_maps_to_clean_502_and_refunds_cap() {
        let (mock_base, _seen) = spawn_mock_aisa(
            500,
            vec![],
            json!({"error": {"message": "internal upstream failure"}}),
        )
        .await;
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            "aisa-test-key".into(),
            mock_base,
            "/search".into(),
            0.05,
            1, // cap 1: the refunded reservation must allow a retry
        )))
        .await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "acme complaints"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);
        let text = resp.text().await.unwrap();
        assert!(text.contains("\"upstream_error\""));
        assert!(text.contains("status 500"));
        // No key leak, no upstream body echoed.
        assert!(!text.contains("aisa-test-key"));
        assert!(!text.contains("internal upstream failure"));
        assert!(!text.contains("Bearer"));

        // The refund means the agent still has their full daily cap.
        // (Point the same app at a healthy mock: swap is not possible,
        // so just verify the ledger — the failed call recorded 0.)
        let metrics: serde_json::Value = client
            .get(format!("{}/v1/research/metrics", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let lookups = &metrics["aisa"]["per_agent"]["tester"]["lookups"];
        assert!(
            lookups.is_null() || lookups == &serde_json::json!(0),
            "failed call must not burn the daily cap (got {})",
            lookups
        );
    }

    /// Upstream 429 -> 429 rate_limited with the upstream Retry-After
    /// honored; the failed call is refunded.
    #[tokio::test]
    async fn aisa_search_upstream_429_maps_to_429_with_retry_after() {
        let (mock_base, _seen) = spawn_mock_aisa(
            429,
            vec![("retry-after".to_string(), "7".to_string())],
            json!({"error": {"message": "slow down"}}),
        )
        .await;
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            "aisa-test-key".into(),
            mock_base,
            "/search".into(),
            0.05,
            50,
        )))
        .await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "acme complaints"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("rate_limited"));
        assert_eq!(body["error"]["retry_after_s"], serde_json::json!(7));
    }

    /// The enforced per-agent DAILY cap (owner's key rule): with cap 2,
    /// the third lookup of the day is 429 rate_limited with a retry
    /// hint until UTC midnight — and the upstream is not called.
    #[tokio::test]
    async fn aisa_search_per_agent_daily_cap_is_enforced() {
        let (mock_base, seen) = spawn_mock_aisa(200, vec![], aisa_ok_body()).await;
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            "aisa-test-key".into(),
            mock_base,
            "/search".into(),
            0.05,
            2, // daily cap 2
        )))
        .await;
        let client = reqwest::Client::new();
        for expected_lookups in [1, 2] {
            let body: serde_json::Value = client
                .post(format!("{}/v1/research/aisa/search", base))
                .bearer_auth(&key)
                .json(&json!({"query": "acme complaints"}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(body["lookups_today"], serde_json::json!(expected_lookups));
        }
        // Third call: cap reached -> 429 with a retry hint, no upstream
        // call (the mock saw exactly 2 requests).
        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "acme complaints"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("rate_limited"));
        let retry = body["error"]["retry_after_s"].as_u64().unwrap();
        assert!((1..=86_400).contains(&retry));
        assert!(body["error"]["message"].as_str().unwrap().contains("daily"));
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    // ----------------------- evidence intake review (T2/P0) --------------

    /// REQUIRED acceptance test (T2/P0), over HTTP: a SYNTHETIC
    /// attachment marked with private data (a patient name) MUST be
    /// rejected BEFORE anything is stored — the evidence list and the
    /// FTS index stay empty afterwards.
    #[tokio::test]
    async fn intake_review_rejects_synthetic_private_data_over_http() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/evidence/intake-review", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://example.com/attachment",
                "title": "Mock screenshot",
                "markdown": "Patient: Jean Dupont — synthetic mock-up",
                "synthetic": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("bad_input"));
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("nothing was stored"),
            "{}",
            body
        );
        assert!(body["request_id"].as_str().is_some());

        // Nothing was stored: the evidence list is empty.
        let resp = client
            .get(format!("{}/v1/research/evidence", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let list: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(list["total"], serde_json::json!(0), "{}", list);

        // And the FTS index never saw the patient name either.
        let resp = client
            .post(format!("{}/v1/research/evidence/search", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"query": "Dupont"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let search: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(search["total"], serde_json::json!(0), "{}", search);
    }

    /// Over HTTP: real evidence carrying a patient name is HELD with
    /// 409 + a request for the redacted version, and nothing is
    /// stored (OneDoc rule). A clean resubmission is then stored.
    #[tokio::test]
    async fn intake_review_holds_patient_evidence_over_http() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/evidence/intake-review", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://app.onedoc.example/record/1",
                "title": "OneDoc attachment",
                "markdown": "nama pasien: Budi Santoso\nrekam medis lengkap"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("conflict"));
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("redacted"),
            "{}",
            body
        );

        // Nothing stored; the redacted resubmission passes and IS
        // stored (with local redaction applied).
        let resp = client
            .get(format!("{}/v1/research/evidence", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let list: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(list["total"], serde_json::json!(0), "{}", list);

        let resp = client
            .post(format!("{}/v1/research/evidence/intake-review", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://app.onedoc.example/record/1",
                "title": "OneDoc attachment (redacted)",
                "markdown": "the patient record export, redacted by the uploader"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let saved: serde_json::Value = resp.json().await.unwrap();
        let ev_id = saved["id"]
            .as_str()
            .expect("stored intake evidence id")
            .to_string();
        assert_eq!(saved["decision"], serde_json::json!("stored"));
        assert_eq!(saved["llm_forwarded"], serde_json::json!(false));

        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let stored: serde_json::Value = resp.json().await.unwrap();
        assert!(
            stored["markdown"]
                .as_str()
                .unwrap()
                .contains("redacted by the uploader"),
            "{}",
            stored
        );
    }

    /// Over HTTP: a synthetic illustration is stored with the
    /// mandatory label, and a clean submission is stored with local
    /// redaction applied (email/IP/URL param placeholders).
    #[tokio::test]
    async fn intake_review_labels_synthetic_and_redacts_over_http() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        // Synthetic -> labeled.
        let resp = client
            .post(format!("{}/v1/research/evidence/intake-review", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://example.com/mock",
                "title": "Login page mock",
                "markdown": "# mock login page",
                "synthetic": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let saved: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(saved["synthetic"], serde_json::json!(true));
        assert_eq!(saved["synthetic_labeled"], serde_json::json!(true));
        let ev_id = saved["id"].as_str().unwrap().to_string();
        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let stored: serde_json::Value = resp.json().await.unwrap();
        assert!(
            stored["title"]
                .as_str()
                .unwrap()
                .starts_with("[SYNTHETIC ILLUSTRATION]"),
            "{}",
            stored
        );

        // Clean real evidence -> stored as the locally redacted
        // minimum version.
        let resp = client
            .post(format!("{}/v1/research/evidence/intake-review", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://example.com/report?token=abc123&page=1",
                "title": "Report from admin@example.com",
                "markdown": "host 10.0.0.7 leaked data"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let saved: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(saved["redactions"]["emails"], serde_json::json!(1));
        assert_eq!(saved["redactions"]["ip_addresses"], serde_json::json!(1));
        assert_eq!(saved["redactions"]["url_parameters"], serde_json::json!(1));
        let ev_id = saved["id"].as_str().unwrap().to_string();
        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let stored: serde_json::Value = resp.json().await.unwrap();
        let md = stored["markdown"].as_str().unwrap();
        assert!(md.contains("[REDACTED:ip]"), "{}", md);
        assert!(!md.contains("10.0.0.7"), "{}", md);
        let url = stored["url"].as_str().unwrap();
        assert!(url.contains("token=[REDACTED]"), "{}", url);
        assert!(!url.contains("abc123"), "{}", url);
    }

    /// LIVE wiring test against the REAL AIsa API (aisa.one). Ignored
    /// by default because every run bills the owner's AIsa wallet;
    /// run explicitly:
    ///   cargo test --release aisa_live -- --ignored --nocapture
    /// Uses one cheap query (limit 2, basic depth) and prints the
    /// settled cost from the response so it can be reported.
    #[tokio::test]
    #[ignore = "bills the real AIsa wallet; run explicitly with --ignored"]
    async fn aisa_live_search_wiring_against_real_api() {
        let cfg = config::Config::load();
        if cfg.aisa_api_key.is_empty() {
            eprintln!("SKIP: AISA_API_KEY not configured");
            return;
        }
        let (base, key) = spawn_test_app_with_aisa(Arc::new(aisa::AisaClient::new(
            cfg.aisa_api_key.clone(),
            cfg.aisa_base_url.clone(),
            cfg.aisa_search_path.clone(),
            cfg.aisa_max_call_usd,
            cfg.aisa_agent_daily_cap,
        )))
        .await;
        let client = reqwest::Client::new();
        let started = std::time::Instant::now();
        let resp = client
            .post(format!("{}/v1/research/aisa/search", base))
            .bearer_auth(&key)
            .json(&json!({"query": "rust programming language", "limit": 2}))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap();
        println!(
            "aisa_live_search: status {} in {} ms, cost_usd {:?} (known: {}), results {}",
            status,
            started.elapsed().as_millis(),
            body["cost_usd"],
            body["cost_known"],
            body["results"].as_array().map(|r| r.len()).unwrap_or(0)
        );
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(body["provider"], serde_json::json!("aisa-search"));
        assert!(
            !body["results"].as_array().unwrap().is_empty(),
            "live query must return results"
        );
        for r in body["results"].as_array().unwrap() {
            assert!(r["url"].as_str().is_some_and(|u| u.starts_with("http")));
            assert!(r["title"].as_str().is_some_and(|t| !t.is_empty()));
        }
    }

    // ---------------------- retention + audit (Tugas 3 P1) --------------

    /// Helper: seed one evidence row tagged with a program and (option)
    /// a fetch_cache derivative for the same URL.
    async fn seed_tagged_evidence(
        state: &Arc<AppState>,
        body: &str,
        url: &str,
        program: &str,
        with_cache: bool,
    ) -> String {
        let id = state
            .store
            .evidence_put(
                "tester",
                body,
                url,
                None,
                Some(&format!("title {}", body)),
                None,
                None,
                "manual",
                body,
                Some(false),
            )
            .unwrap();
        assert!(state
            .store
            .evidence_update_meta("tester", &id, None, None, Some(program))
            .unwrap());
        if with_cache {
            state.store.cache_put(
                &store::Store::url_hash(url),
                url,
                None,
                None,
                body,
                "search-public",
                false,
            );
        }
        id
    }

    /// Retention is PER PROGRAM: closing program A (retention 0 days =
    /// immediate) purges only A's evidence + derivatives, while program
    /// B (30 days) keeps everything. The purge removes the evidence, its
    /// FTS row and the fetch_cache derivative, stamps purged_at, and
    /// leaves an audit trail.
    #[tokio::test]
    async fn retention_per_program_purges_expired_case_and_derivatives() {
        let (base, key, state) = spawn_test_app_with_state().await;
        let ev_a = seed_tagged_evidence(
            &state,
            "retention poc alpha",
            "https://target.example/alpha",
            "program-alpha",
            true,
        )
        .await;
        let ev_b = seed_tagged_evidence(
            &state,
            "retention poc beta",
            "https://target.example/beta",
            "program-beta",
            false,
        )
        .await;
        let client = reqwest::Client::new();

        // Set the two per-program policies.
        let pol: serde_json::Value = client
            .post(format!("{}/v1/research/evidence/retention", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "program-alpha", "retention_days": 0, "backup_days": 7 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            pol["policy"]["retention_days"],
            serde_json::json!(0),
            "policy is per program — alpha gets its own number"
        );
        let pol_b: serde_json::Value = client
            .post(format!("{}/v1/research/evidence/retention", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "program-beta", "retention_days": 30 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            pol_b["policy"]["backup_days"],
            serde_json::json!(30),
            "default backup_days"
        );

        // Close case alpha: the retention clock starts now.
        let closed: serde_json::Value = client
            .post(format!("{}/v1/research/evidence/retention/close", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "program-alpha" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let closed_at = closed["policy"]["closed_at"].as_i64().unwrap();
        let expires_at = closed["policy"]["expires_at"].as_i64().unwrap();
        let backup_expires_at = closed["policy"]["backup_expires_at"].as_i64().unwrap();
        assert_eq!(expires_at, closed_at, "retention 0 days: expires at close");
        assert_eq!(
            backup_expires_at,
            expires_at + 7 * 86_400,
            "backup expiry recorded"
        );
        assert!(closed["policy"]["purged_at"].is_null());

        // GET retention sweeps the expired case first.
        let listed: serde_json::Value = client
            .get(format!("{}/v1/research/evidence/retention", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["policies"].as_array().unwrap().len(), 2);
        let purged = listed["purged"].as_array().unwrap();
        assert_eq!(purged.len(), 1, "only the expired case is swept");
        assert_eq!(purged[0]["program"], serde_json::json!("program-alpha"));
        assert_eq!(purged[0]["purged_evidence"], serde_json::json!(1));
        assert_eq!(purged[0]["cache_deleted"], serde_json::json!(1));
        assert_eq!(purged[0]["skipped_referenced"], serde_json::json!(0));
        assert!(purged[0]["purged_at"].as_i64().is_some());

        // Evidence alpha is gone (row + FTS + cache derivative);
        // evidence beta is untouched.
        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev_a))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "purged evidence 404"
        );
        assert!(
            state
                .store
                .cache_get(
                    &store::Store::url_hash("https://target.example/alpha"),
                    86_400
                )
                .is_none(),
            "fetch_cache derivative of the purged URL is gone"
        );
        let fts: serde_json::Value = client
            .post(format!("{}/v1/research/evidence/search", base))
            .bearer_auth(&key)
            .json(&json!({ "query": "retention" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            fts["total"],
            serde_json::json!(1),
            "FTS holds only beta now"
        );
        assert_eq!(fts["results"][0]["id"].as_str(), Some(ev_b.as_str()));
        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev_b))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "other program's evidence kept"
        );

        // The purge is in the audit log; a second sweep is a no-op.
        let audit: serde_json::Value = client
            .get(format!(
                "{}/v1/research/audit-events?evidence_id={}",
                base, ev_a
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(audit["total"], serde_json::json!(1));
        assert_eq!(
            audit["events"][0]["action"],
            serde_json::json!("retention_purge")
        );
        let listed2: serde_json::Value = client
            .get(format!("{}/v1/research/evidence/retention", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            listed2["purged"].as_array().unwrap().len(),
            0,
            "idempotent sweep"
        );
        // program-beta never closed: no dates stamped.
        let beta_policy = listed2["policies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["program"] == serde_json::json!("program-beta"))
            .cloned()
            .unwrap();
        assert!(beta_policy["closed_at"].is_null());
    }

    /// Validation + close semantics: bad days -> 400, unknown program
    /// close -> 404, double close -> 409, policy edit after close -> 409
    /// (the stamped dates are the record of the obligation).
    #[tokio::test]
    async fn retention_validation_and_close_state_rules() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();
        let set = |body: serde_json::Value| {
            let client = reqwest::Client::new();
            let base = base.clone();
            let key = key.clone();
            async move {
                client
                    .post(format!("{}/v1/research/evidence/retention", base))
                    .bearer_auth(&key)
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
            }
        };
        for bad in [
            json!({ "program": "", "retention_days": 10 }),
            json!({ "program": "  ", "retention_days": 10 }),
            json!({ "program": "p", "retention_days": -1 }),
            json!({ "program": "p", "retention_days": 3651 }),
            json!({ "program": "p", "retention_days": 10, "backup_days": -1 }),
        ] {
            let resp = set(bad).await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "bad input rejected"
            );
        }
        // Close without a policy -> 404.
        let resp = client
            .post(format!("{}/v1/research/evidence/retention/close", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "nope" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
        // Set + close once -> OK; close again -> 409; edit policy after
        // close -> 409.
        assert_eq!(
            set(json!({ "program": "p", "retention_days": 5 }))
                .await
                .status(),
            reqwest::StatusCode::OK
        );
        let resp = client
            .post(format!("{}/v1/research/evidence/retention/close", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "p" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let resp = client
            .post(format!("{}/v1/research/evidence/retention/close", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "p" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT, "double close");
        assert_eq!(
            set(json!({ "program": "p", "retention_days": 99 }))
                .await
                .status(),
            reqwest::StatusCode::CONFLICT,
            "policy is final after close"
        );
        // Without auth -> 401 like every /v1 route.
        let resp = client
            .get(format!("{}/v1/research/audit-events", base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    /// The sweep holds back evidence still cited by a finding (same
    /// rule as manual DELETE — findings are never silently broken) and
    /// reports it in skipped_referenced.
    #[tokio::test]
    async fn retention_sweep_keeps_evidence_cited_by_findings() {
        let (base, key, state) = spawn_test_app_with_state().await;
        let ev = seed_tagged_evidence(
            &state,
            "cited poc gamma",
            "https://target.example/gamma",
            "program-gamma",
            false,
        )
        .await;
        let adv_id = state
            .store
            .advisory_put(
                "tester",
                "GHSA-gamma",
                Some("CVE-2026-7777"),
                Some("crates.io"),
                "gamma",
                None,
                Some("HIGH"),
                None,
                Some("cited by finding"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid, _) = state
            .store
            .finding_put("tester", &adv_id, "gamma", "1.0.0")
            .unwrap();
        state
            .store
            .finding_verify("tester", &fid, std::slice::from_ref(&ev))
            .unwrap();
        let client = reqwest::Client::new();
        assert_eq!(
            client
                .post(format!("{}/v1/research/evidence/retention", base))
                .bearer_auth(&key)
                .json(&json!({ "program": "program-gamma", "retention_days": 0 }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{}/v1/research/evidence/retention/close", base))
                .bearer_auth(&key)
                .json(&json!({ "program": "program-gamma" }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let listed: serde_json::Value = client
            .get(format!("{}/v1/research/evidence/retention", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let purged = listed["purged"].as_array().unwrap();
        assert_eq!(purged.len(), 1);
        assert_eq!(purged[0]["purged_evidence"], serde_json::json!(0));
        assert_eq!(purged[0]["skipped_referenced"], serde_json::json!(1));
        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "cited evidence kept"
        );
    }

    /// The audit log records WHO accessed/exported WHICH evidence
    /// version WHEN — and never any evidence content. A full-record GET
    /// is "access"; a report draft is "export"; a 404 read is NOT
    /// logged (nothing was served).
    #[tokio::test]
    async fn audit_events_record_access_and_export_without_content() {
        let (base, key, state) = spawn_test_app_with_state().await;
        let ev = seed_tagged_evidence(
            &state,
            "audit poc delta",
            "https://target.example/delta",
            "program-delta",
            false,
        )
        .await;
        let adv_id = state
            .store
            .advisory_put(
                "tester",
                "GHSA-delta",
                Some("CVE-2026-8888"),
                Some("crates.io"),
                "delta",
                None,
                Some("LOW"),
                None,
                Some("audit export finding"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid, _) = state
            .store
            .finding_put("tester", &adv_id, "delta", "1.0.0")
            .unwrap();
        state
            .store
            .finding_verify("tester", &fid, std::slice::from_ref(&ev))
            .unwrap();
        let client = reqwest::Client::new();

        // A failed read logs nothing.
        let resp = client
            .get(format!("{}/v1/research/evidence/ev_missing000000", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

        // Full-record GET -> one "access" event.
        assert_eq!(
            client
                .get(format!("{}/v1/research/evidence/{}", base, ev))
                .bearer_auth(&key)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let audit: serde_json::Value = client
            .get(format!("{}/v1/research/audit-events", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(audit["workspace"], serde_json::json!("tester"));
        assert_eq!(audit["total"], serde_json::json!(1), "404 read not logged");
        let event = &audit["events"][0];
        assert_eq!(event["action"], serde_json::json!("access"));
        assert_eq!(event["evidence_id"].as_str(), Some(ev.as_str()));
        assert_eq!(event["agent"], serde_json::json!("tester"));
        assert_eq!(event["workspace"], serde_json::json!("tester"));
        assert!(event["at"].as_i64().is_some());
        // No evidence content ever enters the log: the event object
        // carries exactly the six metadata keys.
        let keys: std::collections::BTreeSet<String> =
            event.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            ["at", "action", "agent", "evidence_id", "id", "workspace"]
                .iter()
                .map(|s| s.to_string())
                .collect::<std::collections::BTreeSet<_>>(),
            "audit events are metadata only"
        );

        // Report draft exports the evidence content into an artifact ->
        // one "export" event.
        assert_eq!(
            client
                .post(format!("{}/v1/research/report/draft", base))
                .bearer_auth(&key)
                .json(&json!({ "finding_ids": [fid] }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let audit: serde_json::Value = client
            .get(format!(
                "{}/v1/research/audit-events?evidence_id={}",
                base, ev
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(audit["total"], serde_json::json!(2));
        assert_eq!(
            audit["evidence_id"].as_str(),
            Some(ev.as_str()),
            "filter echoed"
        );
        let actions: Vec<&str> = audit["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["action"].as_str().unwrap())
            .collect();
        assert!(actions.contains(&"access") && actions.contains(&"export"));
    }

    /// PATCH with only `program` tags evidence (previously title/snippet
    /// only) and `program: ""` clears the tag — an untagged row is never
    /// purged by retention.
    #[tokio::test]
    async fn evidence_patch_program_tag_set_and_clear() {
        let (base, key, state) = spawn_test_app_with_state().await;
        let ev = seed_tagged_evidence(
            &state,
            "tag poc epsilon",
            "https://target.example/epsilon",
            "program-epsilon",
            false,
        )
        .await;
        let client = reqwest::Client::new();
        // Body with none of the three fields stays a 400.
        let resp = client
            .patch(format!("{}/v1/research/evidence/{}", base, ev))
            .bearer_auth(&key)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        // Program-only PATCH retags the row.
        let patched: serde_json::Value = client
            .patch(format!("{}/v1/research/evidence/{}", base, ev))
            .bearer_auth(&key)
            .json(&json!({ "program": "program-zeta" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(patched["program"], serde_json::json!("program-zeta"));
        // Clearing the tag unlinks the row from any retention sweep.
        let patched: serde_json::Value = client
            .patch(format!("{}/v1/research/evidence/{}", base, ev))
            .bearer_auth(&key)
            .json(&json!({ "program": "" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(patched["program"].is_null(), "empty string clears the tag");
        // Close + sweep program-zeta: the untagged row survives.
        assert_eq!(
            client
                .post(format!("{}/v1/research/evidence/retention", base))
                .bearer_auth(&key)
                .json(&json!({ "program": "program-zeta", "retention_days": 0 }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        client
            .post(format!("{}/v1/research/evidence/retention/close", base))
            .bearer_auth(&key)
            .json(&json!({ "program": "program-zeta" }))
            .send()
            .await
            .unwrap();
        let listed: serde_json::Value = client
            .get(format!("{}/v1/research/evidence/retention", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["purged"][0]["purged_evidence"], serde_json::json!(0));
        let resp = client
            .get(format!("{}/v1/research/evidence/{}", base, ev))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "untagged evidence survives"
        );
    }

    // ------------------------------------------------------------------
    // Disclosure cases (Tugas 4 / P1) — over HTTP, same JSON envelope.
    // ------------------------------------------------------------------

    /// Helper: jalankan satu langkah PATCH disclosure + assert status.
    async fn dc_patch_ok(base: &str, key: &str, id: &str, body: serde_json::Value) {
        let client = reqwest::Client::new();
        let resp = client
            .patch(format!("{}/v1/research/disclosure-cases/{}", base, id))
            .bearer_auth(key)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "patch {:?}", body);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body["request_id"].as_str().is_some(), "envelope request_id");
    }

    #[tokio::test]
    async fn disclosure_cases_crud_and_acceptance_over_http() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        // Tanpa auth -> 401 (middleware sama seperti rute lain).
        let resp = client
            .get(format!("{}/v1/research/disclosure-cases", base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Buat kasus (kanal tidak dikenal -> 400; github -> 200).
        let resp = client
            .post(format!("{}/v1/research/disclosure-cases", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "channel": "hackerone",
                "version": "v1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

        let resp = client
            .post(format!("{}/v1/research/disclosure-cases", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "channel": "github",
                "program": "GitHub Security Bug Bounty (HackerOne)",
                "title": "XSS di halaman tagihan",
                "report_ref": "rpt_demo",
                "version": "v1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let case: serde_json::Value = resp.json().await.unwrap();
        let id = case["id"].as_str().unwrap().to_string();
        assert_eq!(case["status"], serde_json::json!("draf siap"));
        assert_eq!(case["export"]["exportable"], serde_json::json!(false));

        // Kirim privat (butuh report_id) -> ditanggapi -> persetujuan
        // versi + kebijakan program -> boleh dipublikasikan.
        let resp = client
            .patch(format!("{}/v1/research/disclosure-cases/{}", base, id))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "status": "dikirim privat" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "butuh report_id"
        );

        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({
                "report_id": "H1-987654",
                "status": "dikirim privat"
            }),
        )
        .await;
        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({ "status": "ditanggapi" }),
        )
        .await;

        // Lompatan status mundur -> 400 (transisi hanya maju satu langkah).
        let resp = client
            .patch(format!("{}/v1/research/disclosure-cases/{}", base, id))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "status": "draf siap" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({
                "consent": { "by": "Sekar", "version": "v1" },
                "policy": { "permits": true, "note": "program policy permits" },
                "status": "boleh dipublikasikan"
            }),
        )
        .await;

        // Gerbang ekspor terbuka untuk kasus github yang lengkap.
        let resp = client
            .post(format!(
                "{}/v1/research/disclosure-cases/{}/export",
                base, id
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let exported: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(exported["export"]["exportable"], serde_json::json!(true));

        // Ganti versi -> persetujuan lama tidak cocok -> ekspor 409.
        dc_patch_ok(&base, &key, &id, serde_json::json!({ "version": "v2" })).await;
        let resp = client
            .post(format!(
                "{}/v1/research/disclosure-cases/{}/export",
                base, id
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);

        // OneDoc: program melarang publikasi — ekspor selalu 409,
        // status tetap bisa dilacak.
        let resp = client
            .post(format!("{}/v1/research/disclosure-cases", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "channel": "onedoc", "version": "v1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let onedoc: serde_json::Value = resp.json().await.unwrap();
        let onedoc_id = onedoc["id"].as_str().unwrap().to_string();
        let resp = client
            .post(format!(
                "{}/v1/research/disclosure-cases/{}/export",
                base, onedoc_id
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let blocked: serde_json::Value = resp.json().await.unwrap();
        assert!(blocked["error"]["message"]
            .as_str()
            .unwrap()
            .contains("dilarang oleh aturan program"));

        // List: filter status (nilai+urlencode) + workspace default agen.
        let resp = client
            .get(format!(
                "{}/v1/research/disclosure-cases?status=draf%20siap",
                base
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(listed["total"], serde_json::json!(1));
        assert_eq!(listed["cases"][0]["channel"], serde_json::json!("onedoc"));

        // GET satu kasus; 404 untuk id tak dikenal.
        let resp = client
            .get(format!("{}/v1/research/disclosure-cases/{}", base, id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let got: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(got["id"], serde_json::json!(id));
        let resp = client
            .get(format!("{}/v1/research/disclosure-cases/dsc_nope", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    }

    /// TES PENERIMAAN WAJIB (HTTP): laporan privat yang ditutup
    /// otomatis TIDAK BOLEH berubah jadi publik — PATCH ke
    /// "boleh dipublikasikan" ditolak 409 dan gerbang ekspor memblokir.
    #[tokio::test]
    async fn disclosure_http_auto_closed_private_case_stays_private() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/disclosure-cases", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "channel": "github",
                "version": "v1",
                "report_ref": "rpt_privat"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let case: serde_json::Value = resp.json().await.unwrap();
        let id = case["id"].as_str().unwrap().to_string();

        // Laporan dikirim privat dan ditanggapi, semua syarat publikasi
        // disiapkan (persetujuan versi + kebijakan program).
        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({
                "report_id": "H1-123456",
                "status": "dikirim privat"
            }),
        )
        .await;
        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({ "status": "ditanggapi" }),
        )
        .await;
        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({
                "consent": { "by": "Sekar", "version": "v1" },
                "policy": { "permits": true }
            }),
        )
        .await;

        // Platform menutup kasus secara otomatis.
        dc_patch_ok(
            &base,
            &key,
            &id,
            serde_json::json!({ "closed_automatically": true }),
        )
        .await;

        // Percobaan menjadikan publik DITOLAK 409 — bahkan dengan semua
        // syarat lain lengkap.
        let resp = client
            .patch(format!("{}/v1/research/disclosure-cases/{}", base, id))
            .bearer_auth(&key)
            .json(&serde_json::json!({ "status": "boleh dipublikasikan" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ditutup otomatis"));

        // Gerbang ekspor memblokir (409), dan status tersimpan tetap
        // privat — tidak pernah berubah jadi publik.
        let resp = client
            .post(format!(
                "{}/v1/research/disclosure-cases/{}/export",
                base, id
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);

        let resp = client
            .get(format!("{}/v1/research/disclosure-cases/{}", base, id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let got: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(got["status"], serde_json::json!("ditanggapi"));
        assert_eq!(got["closed_automatically"], serde_json::json!(true));
        assert_eq!(got["export"]["exportable"], serde_json::json!(false));
        assert!(got["export"]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b.as_str().unwrap().contains("ditutup otomatis")));
    }

    // -----------------------------------------------------------------
    // Compare/track lane: mock provider + end-to-end handler tests
    // -----------------------------------------------------------------

    /// Mock search provider for the compare/track lane: typed extraction
    /// (/v1/fetch), monitor create/delete, versions and results.
    async fn spawn_mock_compare_provider() -> String {
        spawn_mock_compare_provider_counting_deletes().await.0
    }

    /// The mock plus its captured `/v1/monitors` create bodies.
    async fn spawn_mock_compare_provider_capturing_creates(
    ) -> (String, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        let (base, _, creates, _) = spawn_mock_compare_provider_counting_deletes().await;
        (base, creates)
    }

    /// The same mock, plus a counter of `DELETE /v1/monitors/{id}` calls so a
    /// test can prove an orphaned monitor is cleaned up.
    async fn spawn_mock_compare_provider_counting_deletes() -> (
        String,
        Arc<std::sync::atomic::AtomicU64>,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        Arc<std::sync::atomic::AtomicU64>,
    ) {
        use std::sync::atomic::{AtomicU64, Ordering};
        let counter = Arc::new(AtomicU64::new(0));
        let deletes = Arc::new(AtomicU64::new(0));
        let delete_counter = deletes.clone();
        let pauses = Arc::new(AtomicU64::new(0));
        let pause_counter = pauses.clone();
        // Create bodies, so a test can prove the domain filter really was
        // serialized rather than dropped on the way to the provider.
        let creates: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let create_bodies = creates.clone();
        let monitors: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let monitor_rows = monitors.clone();
        let monitor_rows_for_patch = monitors.clone();
        let monitor_rows_for_delete = monitors.clone();
        let idempotent_ids: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>> =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let create_keys = idempotent_ids.clone();

        async fn mock_fetch(
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
            let urls = body["urls"].as_array().cloned().unwrap_or_default();
            if urls.len() == 1
                && urls[0]
                    .as_str()
                    .unwrap_or_default()
                    .contains("blocked.example")
            {
                return (
                    axum::http::StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "error": "Forbidden",
                        "code": "target_blocked",
                        "message": "The site refused Keenable's fetcher.",
                        "type": "target_error",
                        "retryable": false
                    })),
                );
            }
            if urls.len() > 1 {
                if let Some((index, _)) = urls.iter().enumerate().find(|(_, url)| {
                    url.as_str()
                        .unwrap_or_default()
                        .contains("private-index.example")
                }) {
                    return (
                        axum::http::StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "error": {
                                "code": "private_url_not_allowed",
                                "message": "URL resolves to a private address",
                                "param": format!("urls[{}]", index)
                            }
                        })),
                    );
                }
            }
            let mut results = Vec::new();
            for entry in urls {
                let url = entry.as_str().unwrap_or("").to_string();
                if url.contains("dead.example") {
                    results.push(serde_json::json!({
                        "url": url,
                        "error": "Not found",
                        "code": "page_not_found",
                        "message": "The page no longer exists at this URL"
                    }));
                } else if url.contains("redir-single.example") {
                    static REDIRECT_CALLS: AtomicU64 = AtomicU64::new(0);
                    let n = REDIRECT_CALLS.fetch_add(1, Ordering::SeqCst);
                    let final_url = if n.is_multiple_of(2) {
                        "https://cdn.example/alpha"
                    } else {
                        "https://cdn.example/beta"
                    };
                    results.push(serde_json::json!({
                        "url": final_url,
                        "title": "Redirected",
                        "content": "# Same markdown\n\nBoth redirect destinations serve these words.",
                        "structured": {"name": "Redirected"}
                    }));
                } else if url.contains("redir-a.example") || url.contains("redir-b.example") {
                    let final_url = if url.contains("redir-a.example") {
                        "https://cdn.example/alpha"
                    } else {
                        "https://cdn.example/beta"
                    };
                    results.push(serde_json::json!({
                        "url": final_url,
                        "title": "Redirected",
                        "content": "# Same markdown

Both redirect destinations serve these words.",
                        "structured": {"name": "Redirected"}
                    }));
                } else if url.contains("alt.example") {
                    results.push(serde_json::json!({
                        "url": "https://alt.example/",
                        "title": "Alt",
                        "content": "# Alt\n\nAlt sells LLM eval tooling from Berlin.",
                        "structured": {
                            "name": "Alt", "website": "https://alt.example",
                            "industry": "Eval tooling", "headquarters": "Berlin, Germany",
                            "founded": "2020", "employee_count": "120",
                            "funding_total": "$40M", "description": "LLM eval tooling",
                            "price": "$499"
                        }
                    }));
                } else {
                    results.push(serde_json::json!({
                        "url": url,
                        "title": "Rival pricing",
                        "content": "# Rival pricing\n\nEnterprise: $999 per month.",
                        "structured": {
                            "name": "Rival", "website": "https://rival.example",
                            "industry": "AI agent platform", "headquarters": null,
                            "founded": "2023", "employee_count": "40",
                            "funding_total": "$12M",
                            "description": "Agent platform for research teams",
                            "price": "$999"
                        }
                    }));
                }
            }
            (
                axum::http::StatusCode::OK,
                axum::Json(serde_json::json!({"results": results})),
            )
        }

        let create_counter = counter.clone();
        async fn mock_versions() -> axum::Json<serde_json::Value> {
            axum::Json(serde_json::json!({
                "data": [
                    {
                        "id": "ver_2", "version": 2,
                        "fetched_at": "2026-12-04T03:00:00Z",
                        "title": "Rival pricing",
                        "summary": "Enterprise price raised to $999",
                        "items": ["Enterprise: $999 per month"],
                        "diff": {"changed": ["Enterprise: $799 -> $999"]},
                        "notified": true
                    },
                    {
                        "id": "ver_1", "version": 1,
                        "fetched_at": "2026-12-03T03:00:00Z",
                        "title": "Rival pricing",
                        "summary": "Initial capture",
                        "items": [],
                        "notified": false
                    }
                ],
                "has_more": false
            }))
        }

        async fn mock_results(
            axum::extract::Query(params): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >,
        ) -> axum::Json<serde_json::Value> {
            let floor = params
                .get("min_importance")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(1);
            let rows = [
                serde_json::json!({
                    "url": "https://rival.example/blog/agents",
                    "title": "Rival ships multi-agent research",
                    "summary": "Rival launched a multi-agent research mode.",
                    "importance": 5,
                    "id": "res_null_timestamp",
                    "matched_at": null
                }),
                serde_json::json!({
                    "url": "https://rival.example/changelog",
                    "title": "Changelog: button colour",
                    "summary": "Cosmetic change.",
                    "importance": 2,
                    "id": "res_timestamped",
                    "matched_at": "2026-12-04T01:00:00Z"
                }),
            ]
            .into_iter()
            .filter(|r| r["importance"].as_i64().unwrap_or(0) >= floor)
            .collect::<Vec<_>>();
            axum::Json(serde_json::json!({"data": rows, "has_more": false}))
        }

        let app = axum::Router::new()
            .route("/v1/fetch", axum::routing::post(mock_fetch))
            .route("/v1/fetch/public", axum::routing::post(mock_fetch))
            .route(
                "/v1/monitors",
                axum::routing::post(
                    move |headers: axum::http::HeaderMap,
                          axum::Json(body): axum::Json<serde_json::Value>| {
                        let idem_key = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let mut captured = body.clone();
                        captured["_received_idempotency_key"] =
                            serde_json::json!(idem_key.clone());
                        create_bodies
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(captured);
                        let monitors = monitor_rows.clone();
                        let create_keys = create_keys.clone();
                        let create_counter = create_counter.clone();
                        async move {
                            // Enforce the contract the live provider enforces
                            // (probed 2026-12-04): the schedule is `{type,
                            // value}` and the domain filter is
                            // `search.include_domains`.
                            let mut unsupported: Vec<&str> = Vec::new();
                            if body["schedule"]["type"] != serde_json::json!("interval") {
                                unsupported.push("schedule.type");
                            }
                            if body["schedule"]["value"].is_null() {
                                unsupported.push("schedule.value");
                            }
                            if body["schedule"].get("interval").is_some() {
                                unsupported.push("schedule.interval");
                            }
                            if body["search"].get("domains").is_some() {
                                unsupported.push("search.domains");
                            }
                            if let Some(list) = body["search"].get("include_domains") {
                                if !list.is_array() {
                                    unsupported.push("search.include_domains");
                                }
                            }
                            // A domain-filtered watch goes out as a search
                            // monitor and cannot work without the domain filter
                            // the live provider requires, so the mock refuses it.
                            if body["type"] == serde_json::json!("search")
                                && !body["search"]["include_domains"].is_array()
                            {
                                unsupported.push("search.include_domains (required for topic watches)");
                            }
                            if idem_key.is_empty()
                                || body["metadata"]["research_gateway_create"]
                                    != serde_json::json!(idem_key)
                            {
                                unsupported.push("Idempotency-Key + metadata.research_gateway_create");
                            }
                            if !unsupported.is_empty() {
                                return (
                                    axum::http::StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "message": format!(
                                            "monitor_option_not_supported: {} not a supported field",
                                            unsupported.join("; ")
                                        )
                                    })),
                                );
                            }

                            if let Some(existing_id) = create_keys
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&idem_key)
                                .cloned()
                            {
                                let existing = monitors
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .iter()
                                    .find(|m| m["id"] == serde_json::json!(existing_id))
                                    .cloned()
                                    .unwrap_or_else(|| {
                                        serde_json::json!({
                                            "id": existing_id,
                                            "type": body["type"],
                                            "status": "active",
                                            "metadata": body["metadata"],
                                        })
                                    });
                                return (
                                    axum::http::StatusCode::OK,
                                    axum::Json(existing),
                                );
                            }

                            let n = create_counter.fetch_add(1, Ordering::SeqCst) + 1;
                            let monitor = serde_json::json!({
                                "id": format!("mon_mock_{}", n),
                                "name": body["name"],
                                "type": body["type"],
                                "status": "active",
                                "metadata": body["metadata"],
                            });
                            let monitor_id = monitor["id"].as_str().unwrap().to_string();
                            monitors
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(monitor.clone());
                            create_keys
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(idem_key, monitor_id);
                            (axum::http::StatusCode::CREATED, axum::Json(monitor))
                        }
                    },
                )
                .get(
                    move |axum::extract::Query(params): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| {
                        let monitors = monitors.clone();
                        async move {
                            let wanted = params.get("metadata[research_gateway_create]");
                            let data = monitors
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .iter()
                                .filter(|m| {
                                    wanted.is_none_or(|key| {
                                        m["metadata"]["research_gateway_create"]
                                            == serde_json::json!(key)
                                    })
                                })
                                .cloned()
                                .collect::<Vec<_>>();
                            axum::Json(serde_json::json!({"data": data, "has_more": false}))
                        }
                    },
                ),
            )
            .route(
                "/v1/monitors/{id}",
                axum::routing::delete(move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let deletes = delete_counter.clone();
                    let monitors = monitor_rows_for_delete.clone();
                    async move {
                        let mut rows = monitors.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(position) = rows
                            .iter()
                            .position(|m| m["id"] == serde_json::json!(id))
                        else {
                            return axum::http::StatusCode::NOT_FOUND;
                        };
                        deletes.fetch_add(1, Ordering::SeqCst);
                        let name = rows[position]["name"].as_str().unwrap_or_default();
                        if name.contains("delete-error") {
                            return axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        if name.contains("delete-rate") {
                            return axum::http::StatusCode::TOO_MANY_REQUESTS;
                        }
                        rows.remove(position);
                        axum::http::StatusCode::NO_CONTENT
                    }
                })
                .patch(
                    move |axum::extract::Path(id): axum::extract::Path<String>,
                          axum::Json(body): axum::Json<serde_json::Value>| {
                        let pauses = pause_counter.clone();
                        let monitors = monitor_rows_for_patch.clone();
                        async move {
                            if body["status"] != serde_json::json!("paused") {
                                return (
                                    axum::http::StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({"message":"unsupported status"})),
                                );
                            }
                            pauses.fetch_add(1, Ordering::SeqCst);
                            let mut rows = monitors.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(row) = rows.iter_mut().find(|m| m["id"] == serde_json::json!(id)) {
                                row["status"] = serde_json::json!("paused");
                                return (axum::http::StatusCode::OK, axum::Json(row.clone()));
                            }
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({"id": id, "status": "paused"})),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v1/monitors/{id}/versions",
                axum::routing::get(mock_versions),
            )
            .route(
                "/v1/monitors/{id}/results",
                axum::routing::get(mock_results),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{}", addr), deletes, creates, pauses)
    }

    async fn spawn_test_app_with_provider(
        provider_base: String,
    ) -> (String, String, Arc<AppState>) {
        spawn_test_app_with_provider_enforcement(provider_base, false).await
    }

    async fn spawn_test_app_with_provider_enforcement(
        provider_base: String,
        enforce_public_targets: bool,
    ) -> (String, String, Arc<AppState>) {
        let (app, state, key) = test_app_with_search_enforcement(
            Arc::new(aisa::AisaClient::new(
                String::new(),
                "https://api.aisa.one".to_string(),
                "/search".to_string(),
                aisa::AISA_DEFAULT_MAX_CALL_USD,
                aisa::AISA_DEFAULT_AGENT_DAILY_CAP,
            )),
            Arc::new(upstream::SearchProviderClient::new(
                provider_base,
                String::new(),
                "test-provider-key".to_string(),
            )),
            enforce_public_targets,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{}", addr), key, state)
    }

    // -----------------------------------------------------------------
    // Fetch/search contract tests: pagination, raw bodies, mixed batches
    // -----------------------------------------------------------------

    #[derive(Clone)]
    struct FeatureProviderState {
        fetch_bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        search_bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        keyed_fetch_calls: Arc<std::sync::atomic::AtomicU64>,
    }

    struct FeatureProvider {
        base: String,
        fetch_bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        search_bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        keyed_fetch_calls: Arc<std::sync::atomic::AtomicU64>,
    }

    async fn spawn_feature_provider() -> FeatureProvider {
        use std::sync::atomic::Ordering;

        let state = FeatureProviderState {
            fetch_bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
            search_bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
            keyed_fetch_calls: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };

        async fn public_fetch(
            axum::extract::State(state): axum::extract::State<FeatureProviderState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
            state
                .fetch_bodies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(body.clone());
            if body["urls"].as_array().is_some_and(|urls| {
                urls.iter().any(|url| {
                    url.as_str()
                        .unwrap_or_default()
                        .contains("whole-404.example")
                })
            }) {
                return (
                    axum::http::StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({
                        "error": "Page not found",
                        "message": "The page no longer exists at this URL"
                    })),
                );
            }
            let cap = body["content"]["max_chars"].as_u64().unwrap_or(50_000) as usize;
            let results = body["urls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|entry| {
                    let url = entry.as_str().unwrap_or("").to_string();
                    if url.contains("dead.example") {
                        serde_json::json!({
                            "url": url,
                            "error": "Not found",
                            "code": "page_not_found",
                            "message": "The page no longer exists at this URL"
                        })
                    } else {
                        let source = if url.contains("huge.example") {
                            "0123456789abcdef".repeat(4_000)
                        } else {
                            "0123456789abcdef".repeat(80)
                        };
                        let source_len = source.chars().count() as u64;
                        let content: String = source.chars().take(cap).collect();
                        serde_json::json!({
                            "url": url,
                            "title": "Long page",
                            "content": content,
                            "total_chars": source_len,
                            "truncated": source_len > cap as u64,
                            "links": []
                        })
                    }
                })
                .collect::<Vec<_>>();
            (
                axum::http::StatusCode::OK,
                axum::Json(serde_json::json!({"results": results})),
            )
        }

        async fn keyed_fetch(
            axum::extract::State(state): axum::extract::State<FeatureProviderState>,
            body: axum::Json<serde_json::Value>,
        ) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
            state.keyed_fetch_calls.fetch_add(1, Ordering::SeqCst);
            public_fetch(axum::extract::State(state), body).await
        }

        async fn public_search(
            axum::extract::State(state): axum::extract::State<FeatureProviderState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> axum::Json<serde_json::Value> {
            let max_results = body["max_results"].as_u64().unwrap_or(10) as usize;
            state
                .search_bodies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(body);
            let results = serde_json::json!([
                {
                    "title": "new matching",
                    "url": "https://example.com/list/cs.AI/new",
                    "snippet": "new matching result",
                    "published_date": "2026-01-03T00:00:00Z",
                    "acquired_at": "2026-01-03T01:00:00Z"
                },
                {
                    "title": "newer wrong path",
                    "url": "https://example.com/other/newer",
                    "snippet": "wrong path",
                    "published_at": "2026-01-04T00:00:00Z",
                    "acquired_at": "2026-01-04T01:00:00Z"
                },
                {
                    "title": "older matching subdomain",
                    "url": "https://docs.example.com/list/cs.AI/older",
                    "snippet": "older matching result",
                    "published_at": "2026-01-02T00:00:00Z",
                    "acquired_at": "2026-01-02T01:00:00Z"
                },
                {
                    "title": "undated matching",
                    "url": "https://example.com/list/cs.AI/undated",
                    "snippet": "undated matching result",
                    "published_at": null,
                    "acquired_at": "2026-01-05T01:00:00Z"
                }
            ]);
            let results = results
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .take(max_results)
                .collect::<Vec<_>>();
            axum::Json(serde_json::json!({ "results": results }))
        }

        let app = axum::Router::new()
            .route("/v1/fetch/public", axum::routing::post(public_fetch))
            .route("/v1/fetch", axum::routing::post(keyed_fetch))
            .route("/v1/search/public", axum::routing::post(public_search))
            .route("/v1/search", axum::routing::post(public_search))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        FeatureProvider {
            base: format!("http://{}", addr),
            fetch_bodies: state.fetch_bodies,
            search_bodies: state.search_bodies,
            keyed_fetch_calls: state.keyed_fetch_calls,
        }
    }

    async fn spawn_raw_target() -> String {
        async fn json() -> impl axum::response::IntoResponse {
            (
                [
                    (axum::http::header::CONTENT_TYPE, "application/json"),
                    (
                        axum::http::header::LINK,
                        "<https://api.example.test/items?page=2>; rel=\"next\"",
                    ),
                ],
                "{\"ok\":true,\"items\":[1,2,3]}",
            )
        }
        async fn missing() -> impl axum::response::IntoResponse {
            (
                axum::http::StatusCode::NOT_FOUND,
                [
                    (axum::http::header::CONTENT_TYPE, "application/json"),
                    (
                        axum::http::header::LINK,
                        "<https://api.example.test/items?page=2>; rel=\"next\"",
                    ),
                ],
                "{\"error\":\"missing\"}",
            )
        }
        async fn large() -> &'static str {
            "0123456789abcdefghijklmnopqrstuvwxyz"
        }
        let app = axum::Router::new()
            .route("/json", axum::routing::get(json))
            .route("/missing", axum::routing::get(missing))
            .route("/large", axum::routing::get(large));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn raw_fetch_returns_untouched_body_status_headers_and_pages_content() {
        let target = spawn_raw_target().await;
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/fetch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"url": format!("{}/json", target), "raw": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["provider"], serde_json::json!("direct"));
        assert_eq!(body["status"], serde_json::json!(200));
        assert_eq!(
            body["body"],
            serde_json::json!("{\"ok\":true,\"items\":[1,2,3]}")
        );
        assert!(
            body.get("markdown").is_none(),
            "raw mode must not wrap or rewrite the body as markdown"
        );
        assert!(body["headers"]["content-type"][0]
            .as_str()
            .unwrap_or("")
            .starts_with("application/json"));
        assert!(body["headers"]["link"][0]
            .as_str()
            .unwrap_or("")
            .contains("rel=\"next\""));

        let resp = client
            .post(format!("{}/v1/research/fetch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": format!("{}/large", target),
                "raw": true,
                "offset": 10,
                "max_chars": 10
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let page: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(page["body"], serde_json::json!("abcdefghij"));
        assert_eq!(page["offset"], serde_json::json!(10));
        assert_eq!(page["max_chars"], serde_json::json!(10));
        assert_eq!(page["next_offset"], serde_json::json!(20));
        assert_eq!(page["truncated"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn raw_fetch_surfaces_a_404_body_quickly_with_headers() {
        let target = spawn_raw_target().await;
        let (base, key) = spawn_test_app().await;
        let started = std::time::Instant::now();
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/fetch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"url": format!("{}/missing", target), "raw": true}))
            .send()
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], serde_json::json!(404));
        assert_eq!(body["body"], serde_json::json!("{\"error\":\"missing\"}"));
        assert!(body["headers"]["link"].is_array());
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "raw 404 took {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn markdown_fetch_requests_offset_plus_max_chars_and_slices_locally() {
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/fetch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "url": "https://example.com/long",
                "offset": 10,
                "max_chars": 25
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let expected_link =
            format!("<{base}/v1/research/fetch?offset=35&max_chars=25>; rel=\"next\"");
        assert_eq!(
            resp.headers()
                .get(axum::http::header::LINK)
                .and_then(|v| v.to_str().ok()),
            Some(expected_link.as_str())
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        let markdown = body["markdown"].as_str().unwrap_or("");
        assert_eq!(markdown.chars().count(), 25);
        assert_eq!(markdown, "abcdef0123456789abcdef012");
        assert_eq!(body["offset"], serde_json::json!(10));
        assert_eq!(body["max_chars"], serde_json::json!(25));
        assert_eq!(body["next_offset"], serde_json::json!(35));
        let captured = provider.fetch_bodies.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0]["content"]["max_chars"], serde_json::json!(35));
    }

    #[tokio::test]
    async fn fetch_batch_exposes_per_item_pagination_links() {
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/fetch/batch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"urls": ["https://huge.example/page"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let expected_link = format!(
            "<{base}/v1/research/fetch/batch?item=0&offset=50000&max_chars=50000>; rel=\"next\""
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::LINK)
                .and_then(|v| v.to_str().ok()),
            Some(expected_link.as_str())
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            body["results"][0]["page"]["next_offset"],
            serde_json::json!(50_000)
        );
    }

    #[test]
    fn fetch_pagination_link_clamps_the_final_window_to_the_capture_cap() {
        assert_eq!(
            fetch_pagination_link("/v1/research/fetch", None, 300_000, 300_000, None),
            "</v1/research/fetch?offset=300000&max_chars=200000>; rel=\"next\""
        );
        assert_eq!(
            fetch_pagination_link("/v1/research/fetch", None, 50_000, 50_000, None),
            "</v1/research/fetch?offset=50000&max_chars=50000>; rel=\"next\""
        );
        assert_eq!(
            fetch_pagination_link(
                "/v1/research/fetch",
                None,
                50_000,
                50_000,
                Some("https://tool.example.com")
            ),
            "<https://tool.example.com/v1/research/fetch?offset=50000&max_chars=50000>; rel=\"next\""
        );
        assert_eq!(
            search_pagination_link(
                "/v1/research/search",
                None,
                10,
                5,
                Some("https://tool.example.com")
            ),
            "<https://tool.example.com/v1/research/search?offset=10&limit=5>; rel=\"next\""
        );
    }

    #[test]
    fn request_origin_resolution_follows_forwarded_headers_and_public_base_url() {
        fn req_with(headers: &[(&str, &str)], uri: &str) -> Request {
            let mut builder = Request::builder().uri(uri);
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            builder.body(axum::body::Body::empty()).unwrap()
        }

        let forwarded = req_with(
            &[
                ("host", "tool.sieralabs.com"),
                ("x-forwarded-proto", "https, http"),
            ],
            "/v1/research/fetch",
        );
        assert_eq!(
            request_origin_with(&forwarded, None),
            Some("https://tool.sieralabs.com".to_string())
        );
        // PUBLIC_BASE_URL wins over forwarded headers (trimmed, trailing slash removed).
        assert_eq!(
            request_origin_with(&forwarded, Some("  https://Public.Example.com/ ")),
            Some("https://public.example.com".to_string())
        );
        // Invalid PUBLIC_BASE_URL values fall through to the headers.
        for invalid in [
            "",
            "tool.example.com",
            "ftp://tool.example.com",
            "https://tool.example.com/path",
            "https://tool.example.com?q=1",
            "https://user@tool.example.com",
            "https://tool.example.com//",
            "https://tool example.com",
            "https:///",
        ] {
            assert_eq!(
                request_origin_with(&forwarded, Some(invalid)),
                Some("https://tool.sieralabs.com".to_string()),
                "invalid PUBLIC_BASE_URL {:?} must fall through",
                invalid
            );
        }

        // Host only -> http scheme fallback.
        let host_only = req_with(&[("host", "tool.sieralabs.com")], "/v1/research/fetch");
        assert_eq!(
            request_origin_with(&host_only, None),
            Some("http://tool.sieralabs.com".to_string())
        );
        // Invalid X-Forwarded-Proto token falls back to http.
        let bad_proto = req_with(
            &[
                ("host", "tool.sieralabs.com"),
                ("x-forwarded-proto", "gopher, https"),
            ],
            "/v1/research/fetch",
        );
        assert_eq!(
            request_origin_with(&bad_proto, None),
            Some("http://tool.sieralabs.com".to_string())
        );
        // Missing proto falls back to the URI scheme.
        let uri_scheme = req_with(
            &[("host", "tool.sieralabs.com")],
            "https://ignored.example/x",
        );
        assert_eq!(
            request_origin_with(&uri_scheme, None),
            Some("https://tool.sieralabs.com".to_string())
        );
        // URI authority fallback when no Host header is present.
        let authority = req_with(&[], "https://uri.example:8443/x");
        assert_eq!(
            request_origin_with(&authority, None),
            Some("https://uri.example:8443".to_string())
        );
        // IPv6 host (brackets and colons) is accepted.
        let ipv6 = req_with(&[("host", "[2001:db8::1]:8080")], "/x");
        assert_eq!(
            request_origin_with(&ipv6, None),
            Some("http://[2001:db8::1]:8080".to_string())
        );
        // Missing Host and authority -> None (relative links kept).
        let no_host = req_with(&[], "/v1/research/fetch");
        assert_eq!(request_origin_with(&no_host, None), None);
        // Invalid host characters -> None.
        for bad_host in ["bad_host", "bad host", "tool/example.com", "tool?x", "!!!"] {
            let bad = req_with(&[("host", bad_host)], "/x");
            assert_eq!(
                request_origin_with(&bad, None),
                None,
                "host {:?} must be rejected",
                bad_host
            );
        }
    }

    #[tokio::test]
    async fn pagination_links_use_forwarded_proto_and_host_origin() {
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let client = reqwest::Client::new();
        let absolute = "https://tool.sieralabs.com";

        let resp = client
            .post(format!("{base}/v1/research/fetch"))
            .bearer_auth(&key)
            .header("host", "tool.sieralabs.com")
            .header("x-forwarded-proto", "https")
            .json(&serde_json::json!({
                "url": "https://example.com/long",
                "offset": 10,
                "max_chars": 25
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let expected =
            format!("<{absolute}/v1/research/fetch?offset=35&max_chars=25>; rel=\"next\"");
        assert_eq!(
            resp.headers()
                .get(axum::http::header::LINK)
                .and_then(|v| v.to_str().ok()),
            Some(expected.as_str())
        );

        let resp = client
            .post(format!("{base}/v1/research/fetch/batch"))
            .bearer_auth(&key)
            .header("host", "tool.sieralabs.com")
            .header("x-forwarded-proto", "https")
            .json(&serde_json::json!({"urls": ["https://huge.example/page"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let expected = format!(
            "<{absolute}/v1/research/fetch/batch?item=0&offset=50000&max_chars=50000>; rel=\"next\""
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::LINK)
                .and_then(|v| v.to_str().ok()),
            Some(expected.as_str())
        );

        let resp = client
            .post(format!("{base}/v1/research/search"))
            .bearer_auth(&key)
            .header("host", "tool.sieralabs.com")
            .header("x-forwarded-proto", "https")
            .json(&serde_json::json!({"query": "machine learning", "limit": 2}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let expected = format!("<{absolute}/v1/research/search?offset=2&limit=2>; rel=\"next\"");
        assert_eq!(
            resp.headers()
                .get(axum::http::header::LINK)
                .and_then(|v| v.to_str().ok()),
            Some(expected.as_str())
        );

        let resp = client
            .post(format!("{base}/v1/research/batch"))
            .bearer_auth(&key)
            .header("host", "tool.sieralabs.com")
            .header("x-forwarded-proto", "https")
            .json(&serde_json::json!({
                "items": [{"query": "machine learning", "limit": 2}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let link = resp
            .headers()
            .get(axum::http::header::LINK)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            link.contains(&format!(
                "<{absolute}/v1/research/batch?item=0&offset=2&limit=2>; rel=\"next\""
            )),
            "Link: {}",
            link
        );
    }

    #[tokio::test]
    async fn research_guide_route_serves_embedded_markdown_without_auth() {
        let (base, _key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{base}/v1/research/guide"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("application/json"));
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body.as_object().unwrap().len(), 3);
        assert_eq!(body["version"], serde_json::json!(1));
        assert_eq!(
            body["title"],
            serde_json::json!("research-gateway agent guide")
        );
        let markdown = body["markdown"].as_str().unwrap();
        assert!(!markdown.is_empty());
        assert!(markdown.contains("# research-gateway agent guide"));
        assert!(body.get("request_id").is_none());

        let post = client
            .post(format!("{base}/v1/research/guide"))
            .send()
            .await
            .unwrap();
        assert_eq!(post.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
        let err: serde_json::Value = post.json().await.unwrap();
        assert_eq!(
            err["error"]["code"],
            serde_json::json!("method_not_allowed")
        );
    }

    #[tokio::test]
    async fn mcp_research_guide_tool_serves_guide_without_auth() {
        let (base, _key) = spawn_test_app().await;
        let resp = reqwest::Client::new()
            .post(format!("{base}/mcp"))
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "research_guide", "arguments": {}}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let rpc: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(rpc["result"]["isError"], serde_json::json!(false));
        let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
        let guide: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(guide["version"], serde_json::json!(1));
        assert_eq!(
            guide["title"],
            serde_json::json!("research-gateway agent guide")
        );
        assert!(guide["markdown"]
            .as_str()
            .unwrap()
            .contains("# research-gateway agent guide"));
    }

    #[tokio::test]
    async fn search_exposes_published_at_sorts_freshness_and_enforces_site_path() {
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/search", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "query": "machine learning",
                "site": "example.com/list/cs.AI",
                "sort": "freshness"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        let urls = body["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["url"].as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            urls,
            [
                "https://example.com/list/cs.AI/new",
                "https://docs.example.com/list/cs.AI/older",
                "https://example.com/list/cs.AI/undated"
            ]
        );
        assert_eq!(
            body["results"][0]["published_at"],
            serde_json::json!("2026-01-03T00:00:00Z")
        );
        let captured = provider.search_bodies.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0]["site"],
            serde_json::json!("example.com/list/cs.AI")
        );
    }

    #[tokio::test]
    async fn search_pages_results_and_exposes_link_only_when_next_exists() {
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/search", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"query": "machine learning", "limit": 2}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let expected_link = format!("<{base}/v1/research/search?offset=2&limit=2>; rel=\"next\"");
        assert_eq!(
            resp.headers()
                .get(axum::http::header::LINK)
                .and_then(|v| v.to_str().ok()),
            Some(expected_link.as_str())
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["results"].as_array().unwrap().len(), 2);
        assert_eq!(body["offset"], serde_json::json!(0));
        assert_eq!(body["next_offset"], serde_json::json!(2));

        let resp = client
            .post(format!("{}/v1/research/search", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"query": "machine learning", "limit": 2, "offset": 2}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(resp.headers().get(axum::http::header::LINK).is_none());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["results"].as_array().unwrap().len(), 2);
        assert_eq!(body["offset"], serde_json::json!(2));
        assert!(body.get("next_offset").is_none());

        // A continuation near the end of the provider window is valid even
        // when fewer than `limit` slots remain; it simply returns a short or
        // empty final page.
        let resp = client
            .post(format!("{}/v1/research/search", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"query": "machine learning", "limit": 10, "offset": 45}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["offset"], serde_json::json!(45));

        let captured = provider.search_bodies.lock().unwrap().clone();
        assert_eq!(captured[0]["max_results"], serde_json::json!(50));
        assert_eq!(captured[1]["max_results"], serde_json::json!(50));
    }

    #[tokio::test]
    async fn terminal_target_404_is_fast_and_does_not_use_the_keyed_retry() {
        use std::sync::atomic::Ordering;
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let started = std::time::Instant::now();
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/fetch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"url": "https://dead.example/missing"}))
            .send()
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("upstream_error"));
        assert!(body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("final HTTP client error"));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "terminal 404 took {:?}",
            elapsed
        );
        assert_eq!(provider.keyed_fetch_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn whole_call_provider_404_is_fast_and_does_not_use_the_keyed_retry() {
        use std::sync::atomic::Ordering;
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let started = std::time::Instant::now();
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/fetch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({"url": "https://whole-404.example/missing"}))
            .send()
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("terminal HTTP 404"));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "whole-call 404 took {:?}",
            elapsed
        );
        assert_eq!(provider.keyed_fetch_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn mixed_batch_runs_search_and_fetch_with_per_item_errors() {
        let provider = spawn_feature_provider().await;
        let target = spawn_raw_target().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/batch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "items": [
                    {"query": "machine learning", "site": "example.com/list/cs.AI", "sort": "freshness"},
                    {"url": format!("{}/large", target), "raw": true, "offset": 10, "max_chars": 10},
                    {"url": "not-a-url"}
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let link = resp
            .headers()
            .get(axum::http::header::LINK)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            link.contains(&format!(
                "{base}/v1/research/batch?item=1&offset=20&max_chars=10>; rel=\"next\""
            )),
            "Link: {}",
            link
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["results"].as_array().unwrap().len(), 3);
        assert_eq!(body["results"][0]["kind"], serde_json::json!("search"));
        assert!(body["results"][0]["search"]["results"].is_array());
        assert_eq!(body["results"][1]["kind"], serde_json::json!("fetch"));
        assert_eq!(
            body["results"][1]["page"]["body"],
            serde_json::json!("abcdefghij")
        );
        assert_eq!(
            body["results"][2]["error"]["code"],
            serde_json::json!("bad_input")
        );
    }

    #[tokio::test]
    async fn mixed_batch_paces_its_own_provider_budget_for_more_than_five_searches() {
        let provider = spawn_feature_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let started = std::time::Instant::now();
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/batch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "queries": ["q1", "q2", "q3", "q4", "q5", "q6"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["results"].as_array().unwrap().len(), 6);
        assert!(
            body["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["error"].is_null() && item["search"].is_object()),
            "batch results: {}",
            body
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(4),
            "paced batch took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn mixed_batch_accepts_url_and_query_shorthand_up_to_twenty() {
        let provider = spawn_feature_provider().await;
        let target = spawn_raw_target().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.base).await;
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/research/batch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "urls": [format!("{}/json", target)],
                "queries": ["machine learning"],
                "raw": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["results"].as_array().unwrap().len(), 2);
        assert_eq!(body["results"][0]["page"]["status"], serde_json::json!(200));
        assert!(body["results"][1]["search"]["results"].is_array());
    }

    #[tokio::test]
    async fn extract_company_preset_fills_fields_with_evidence_and_marks_a_failed_url() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "profile": "company",
                "urls": ["https://rival.example/pricing", "https://dead.example/x"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(uuid::Uuid::parse_str(body["request_id"].as_str().unwrap()).is_ok());
        assert_eq!(body["profile"], serde_json::json!("company"));
        assert_eq!(body["ok"], serde_json::json!(1));
        assert_eq!(body["failed"], serde_json::json!(1));
        assert_eq!(body["profiles"].as_array().unwrap().len(), 2);

        let good = &body["profiles"][0];
        // One preset field (headquarters) is unanswered, so the row is
        // partial: "ok" means every field was answered.
        assert_eq!(good["status"], serde_json::json!("partial"));
        let evidence_id = good["evidence_id"].as_str().unwrap();
        assert!(evidence_id.starts_with("ev_"));
        let fields = good["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 8);
        for field in fields {
            assert_eq!(
                field["evidence_id"], good["evidence_id"],
                "every field cites its capture"
            );
        }
        let name = fields
            .iter()
            .find(|f| f["name"] == serde_json::json!("name"))
            .unwrap();
        assert_eq!(name["value"], serde_json::json!("Rival"));
        assert_eq!(name["empty"], serde_json::json!(false));
        let hq = fields
            .iter()
            .find(|f| f["name"] == serde_json::json!("headquarters"))
            .unwrap();
        assert_eq!(hq["empty"], serde_json::json!(true));
        assert!(hq["value"].is_null());

        let bad = &body["profiles"][1];
        assert_eq!(bad["status"], serde_json::json!("failed"));
        assert_eq!(bad["error"]["code"], serde_json::json!("page_not_found"));
        assert!(bad["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no longer exists"));
        assert!(bad["evidence_id"].is_null());
        let good_names: std::collections::BTreeSet<_> = good["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        let bad_fields = bad["fields"].as_array().unwrap();
        let bad_names: std::collections::BTreeSet<_> = bad_fields
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert_eq!(bad_names, good_names);
        assert!(bad_fields
            .iter()
            .all(|f| f["empty"] == serde_json::json!(true) && f["value"].is_null()));

        // The capture is readable evidence, scoped to the caller.
        assert!(state
            .store
            .evidence_get_scoped("tester", evidence_id)
            .is_some());
        let stored = state
            .store
            .profile_get("tester", good["profile_id"].as_str().unwrap())
            .expect("profile stored");
        assert_eq!(stored.url, "https://rival.example/pricing");
        assert_eq!(stored.profile_kind, "company");
    }

    /// An indexed provider rejection preserves the bad URL's row even when
    /// the shared limiter refuses the retry: remaining URLs become explicit
    /// rate-limited rows instead of disappearing into a batch-wide 429.
    #[tokio::test]
    async fn extract_retry_limit_returns_per_url_failures() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, state) = spawn_test_app_with_provider(provider).await;
        for _ in 0..4 {
            assert!(state
                .limits
                .check_search_global(auth::SearchEndpoint::Fetch)
                .is_none());
        }
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "profile": "company",
                "urls": ["https://private-index.example/", "https://alt.example/"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        let rows = body["profiles"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["status"], serde_json::json!("failed"));
        assert_eq!(
            rows[0]["error"]["code"],
            serde_json::json!("private_url_not_allowed")
        );
        assert_eq!(rows[1]["status"], serde_json::json!("failed"));
        assert_eq!(rows[1]["error"]["code"], serde_json::json!("rate_limited"));
    }

    #[tokio::test]
    async fn extract_custom_schema_returns_only_the_requested_field() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "urls": ["https://alt.example/"],
                "schema": {
                    "type": "object",
                    "properties": {"price": {"type": ["string", "null"], "description": "monthly price"}}
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["profile"], serde_json::json!("custom"));
        let fields = body["profiles"][0]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0]["name"], serde_json::json!("price"));
        assert_eq!(fields[0]["value"], serde_json::json!("$499"));

        // A preset plus a schema is ambiguous and refused before any call.
        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "profile": "company",
                "urls": ["https://alt.example/"],
                "schema": {"type": "object", "properties": {"a": {"type": "string"}}}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("bad_input"));
    }

    #[tokio::test]
    async fn profiles_compare_lines_two_profiles_with_per_cell_evidence() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "profile": "company",
                "urls": ["https://rival.example/pricing", "https://alt.example/"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let extracted: serde_json::Value = resp.json().await.unwrap();
        let a = extracted["profiles"][0]["profile_id"].as_str().unwrap();
        let b = extracted["profiles"][1]["profile_id"].as_str().unwrap();

        let resp = client
            .get(format!(
                "{}/v1/research/profiles/compare?ids={},{}",
                base, a, b
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let matrix: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(matrix["profiles"].as_array().unwrap().len(), 2);
        assert_eq!(matrix["rows"].as_array().unwrap().len(), 8);
        let hq = matrix["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["field"] == serde_json::json!("headquarters"))
            .unwrap();
        assert_eq!(hq["cells"][0]["empty"], serde_json::json!(true));
        assert_eq!(
            hq["cells"][1]["value"],
            serde_json::json!("Berlin, Germany")
        );
        for (idx, cell) in hq["cells"].as_array().unwrap().iter().enumerate() {
            assert_eq!(
                cell["evidence_id"].as_str().unwrap(),
                extracted["profiles"][idx]["evidence_id"].as_str().unwrap()
            );
        }
        let name_row = matrix["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["field"] == serde_json::json!("name"))
            .unwrap();
        for (idx, cell) in name_row["cells"].as_array().unwrap().iter().enumerate() {
            assert_eq!(
                cell["evidence_id"].as_str().unwrap(),
                extracted["profiles"][idx]["evidence_id"].as_str().unwrap(),
                "each populated name cell must cite its own URL capture"
            );
        }
        assert!(matrix["empty_cells"].as_u64().unwrap() >= 1);

        // One id is not a comparison.
        let resp = client
            .get(format!("{}/v1/research/profiles/compare?ids={}", base, a))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // An unknown id is a 404, not a silent empty column.
        let resp = client
            .get(format!(
                "{}/v1/research/profiles/compare?ids={},prof_missing",
                base, a
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    }

    /// Inconclusive DNS during pending-watch recovery is not a confirmed
    /// target-policy violation: it must neither delete provider history nor
    /// block unrelated watch creates. The pending operation stays recoverable.
    #[tokio::test]
    async fn unresolvable_pending_watch_stays_recoverable_without_blocking_creates() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, state) = spawn_test_app_with_provider_enforcement(provider, true).await;
        let pending_key = "rgw-test-unresolvable-pending";
        let target = "https://definitely-unresolvable.invalid/";
        let pending_body = serde_json::json!({
            "type": "page",
            "name": "unresolvable page",
            "page": {
                "url": target,
                "watch_for": "text",
                "sensitivity": "meaningful"
            },
            "schedule": {"type": "interval", "value": "6h"},
            "metadata": {"research_gateway_create": pending_key}
        });
        let pending_spec = serde_json::json!({
            "kind": "page",
            "target": target,
            "interval": "6h",
            "name": "unresolvable page",
            "watch_for": "text",
            "sensitivity": "meaningful",
            "min_importance": 3
        });
        state
            .store
            .watch_pending_get_or_put(
                "tester",
                "logical-unresolvable-pending",
                pending_key,
                &pending_body.to_string(),
                &pending_spec.to_string(),
            )
            .expect("pending create row");

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://93.184.216.34/"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(state
            .store
            .watch_pending_list("tester")
            .iter()
            .any(|p| p.idempotency_key == pending_key));
        assert!(state.store.watch_orphan_list("tester").is_empty());
    }

    /// A 5xx delete response is not proof that the provider refused the
    /// delete: the local row must stay `deleting` so a retry can confirm 404.
    #[tokio::test]
    async fn ambiguous_provider_delete_error_keeps_watch_deleting() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://delete-error.example/pricing",
                "name": "delete-error watch"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let created: serde_json::Value = resp.json().await.unwrap();
        let id = created["watch"]["watch_id"].as_str().unwrap();

        let resp = client
            .delete(format!("{}/v1/research/watch/{}", base, id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);

        let resp = client
            .get(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            listed["watches"][0]["status"],
            serde_json::json!("deleting")
        );
    }

    /// A provider 429 refuses the DELETE without accepting it: the local
    /// watch returns to its prior active state instead of sticking deleting.
    #[tokio::test]
    async fn rate_limited_provider_delete_restores_active_watch() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://delete-rate.example/pricing",
                "name": "delete-rate watch"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let created: serde_json::Value = resp.json().await.unwrap();
        let id = created["watch"]["watch_id"].as_str().unwrap();

        let resp = client
            .delete(format!("{}/v1/research/watch/{}", base, id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        let resp = client
            .get(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(listed["watches"][0]["status"], serde_json::json!("active"));
    }

    /// A pending create whose target snapshot is corrupt must not be
    /// replayed: without the snapshot the gateway cannot validate the target.
    #[tokio::test]
    async fn corrupt_pending_snapshot_is_not_replayed() {
        let (provider, creates) = spawn_mock_compare_provider_capturing_creates().await;
        let (base, key, state) = spawn_test_app_with_provider(provider).await;
        let pending_key = "rgw-test-corrupt-spec";
        let pending_body = serde_json::json!({
            "type": "page",
            "name": "corrupt pending",
            "page": {"url": "https://corrupt.example/", "sensitivity": "meaningful"},
            "schedule": {"type": "interval", "value": "6h"},
            "metadata": {"research_gateway_create": pending_key}
        });
        state
            .store
            .watch_pending_get_or_put(
                "tester",
                "logical-corrupt-spec",
                pending_key,
                &pending_body.to_string(),
                "not-json",
            )
            .expect("pending create row");

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://unrelated.example/pricing"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            creates.lock().unwrap_or_else(|e| e.into_inner()).len(),
            1,
            "only the unrelated create may reach the provider"
        );
        assert!(state.store.watch_pending_list("tester").is_empty());
    }

    /// Regression for the original lost-response case: the provider already
    /// has a monitor tagged with the pending operation key. Recovery must
    /// adopt that monitor rather than creating a duplicate.
    #[tokio::test]
    async fn pending_recovery_adopts_the_monitor_created_before_the_lost_response() {
        let (provider, creates) = spawn_mock_compare_provider_capturing_creates().await;
        let pending_key = "rgw-test-lost-create-response";
        let pending_body = serde_json::json!({
            "type": "page",
            "name": "lost response watch",
            "page": {"url": "https://lost.example/pricing", "sensitivity": "meaningful"},
            "schedule": {"type": "interval", "value": "6h"},
            "metadata": {"research_gateway_create": pending_key}
        });
        reqwest::Client::new()
            .post(format!("{}/v1/monitors", provider))
            .header("Idempotency-Key", pending_key)
            .json(&pending_body)
            .send()
            .await
            .unwrap();

        let (base, key, state) = spawn_test_app_with_provider(provider.clone()).await;
        let pending_spec = serde_json::json!({
            "kind": "page",
            "target": "https://lost.example/pricing",
            "interval": "6h",
            "name": "lost response watch",
            "watch_for": null,
            "sensitivity": "meaningful",
            "min_importance": 3
        });
        state
            .store
            .watch_pending_get_or_put(
                "tester",
                "logical-lost-response",
                pending_key,
                &pending_body.to_string(),
                &pending_spec.to_string(),
            )
            .expect("pending create row");

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://unrelated.example/pricing"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let resp = client
            .get(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(listed["count"], serde_json::json!(2));
        let monitors: serde_json::Value = client
            .get(format!("{}/v1/monitors", provider))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rows = monitors["data"].as_array().unwrap();
        assert_eq!(
            rows.len(),
            2,
            "recovery must not duplicate the lost monitor"
        );
        assert_eq!(
            rows.iter()
                .filter(
                    |m| m["metadata"]["research_gateway_create"] == serde_json::json!(pending_key)
                )
                .count(),
            1
        );
        assert!(state.store.watch_pending_list("tester").is_empty());
        assert_eq!(
            creates.lock().unwrap_or_else(|e| e.into_inner()).len(),
            2,
            "only the original provider create and the unrelated create may be sent"
        );
    }

    /// A negative metadata lookup does not prove that an earlier create will
    /// never finish. Recovery must retain the operation key so the late monitor
    /// can still be found and cleaned when its target violates target policy.
    #[tokio::test]
    async fn late_policy_violating_monitor_is_cleaned_after_negative_recovery_lookup() {
        let (provider, _creates) = spawn_mock_compare_provider_capturing_creates().await;
        let (base, key, state) =
            spawn_test_app_with_provider_enforcement(provider.clone(), true).await;
        let pending_key = "rgw-test-late-policy-monitor";
        let target = "https://127.0.0.1/";
        let pending_body = serde_json::json!({
            "type": "page",
            "name": "late policy monitor",
            "page": {"url": target, "sensitivity": "meaningful"},
            "schedule": {"type": "interval", "value": "6h"},
            "metadata": {"research_gateway_create": pending_key}
        });
        let pending_spec = serde_json::json!({
            "kind": "page",
            "target": target,
            "interval": "6h",
            "name": "late policy monitor",
            "watch_for": null,
            "sensitivity": "meaningful",
            "min_importance": 3
        });
        state
            .store
            .watch_pending_get_or_put(
                "tester",
                "logical-late-policy-monitor",
                pending_key,
                &pending_body.to_string(),
                &pending_spec.to_string(),
            )
            .expect("pending create row");

        let client = reqwest::Client::new();
        for path in ["/first", "/second"] {
            let resp = client
                .post(format!("{}/v1/research/watch", base))
                .bearer_auth(&key)
                .json(&serde_json::json!({
                    "kind": "page",
                    "url": format!("https://93.184.216.34{}", path)
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            if path == "/first" {
                assert!(state
                    .store
                    .watch_pending_list("tester")
                    .iter()
                    .any(|p| p.idempotency_key == pending_key));

                // The original provider POST completes only after the first
                // recovery pass already saw an empty metadata lookup.
                let resp = reqwest::Client::new()
                    .post(format!("{}/v1/monitors", provider))
                    .header("Idempotency-Key", pending_key)
                    .json(&pending_body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
            }
        }

        assert!(state.store.watch_pending_list("tester").is_empty());
        let monitors: serde_json::Value = client
            .get(format!("{}/v1/monitors", provider))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!monitors["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["metadata"]["research_gateway_create"] == serde_json::json!(pending_key)));
    }

    /// A watch the local store refuses (cap reached) must not leave the
    /// upstream monitor behind: the create call deletes it before returning.
    /// The provider can reject the whole fetch call with a target error
    /// instead of returning a per-URL row. That target refusal belongs on the
    /// affected profile, not as a gateway-wide upstream failure.
    #[tokio::test]
    async fn extract_turns_a_whole_call_target_rejection_into_a_failed_profile() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "profile": "company",
                "urls": ["https://blocked.example/pricing"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            body["profiles"][0]["error"]["code"],
            serde_json::json!("target_blocked")
        );
        assert_eq!(body["profiles"][0]["status"], serde_json::json!("failed"));
    }

    /// Target enforcement rejects only the unsafe URL. The approved URL in
    /// the same batch still reaches the provider and becomes a profile.
    #[tokio::test]
    async fn extract_enforces_targets_per_url_without_blocking_the_batch() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, state) = spawn_test_app_with_provider_enforcement(provider, true).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/extract", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "profile": "company",
                "urls": ["https://8.8.8.8/", "http://127.0.0.1:9/"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(1));
        assert_eq!(body["failed"], serde_json::json!(1));
        assert_eq!(body["profiles"][0]["status"], serde_json::json!("partial"));
        assert_eq!(
            body["profiles"][1]["error"]["code"],
            serde_json::json!("target_not_public")
        );
        let failed_id = body["profiles"][1]["profile_id"].as_str().unwrap();
        assert!(state.store.profile_get("tester", failed_id).is_some());
    }

    /// Re-fetching the same requested URL can redirect somewhere new. The
    /// evidence key must separate those captures even when the markdown is
    /// byte-identical; otherwise the first profile starts citing the second
    /// destination after dedup refresh.
    #[tokio::test]
    async fn evidence_identity_includes_the_final_url_after_redirects() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();
        let mut evidence_ids = Vec::new();
        for _ in 0..2 {
            let resp = client
                .post(format!("{}/v1/research/extract", base))
                .bearer_auth(&key)
                .json(&serde_json::json!({
                    "profile": "company",
                    "urls": ["https://redir-single.example/"]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let extracted: serde_json::Value = resp.json().await.unwrap();
            evidence_ids.push(
                extracted["profiles"][0]["evidence_id"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
        assert_ne!(evidence_ids[0], evidence_ids[1]);
        let first = state.store.evidence_get(&evidence_ids[0]).unwrap();
        let second = state.store.evidence_get(&evidence_ids[1]).unwrap();
        assert_eq!(
            first.final_url.as_deref(),
            Some("https://cdn.example/alpha")
        );
        assert_eq!(
            second.final_url.as_deref(),
            Some("https://cdn.example/beta")
        );
    }

    /// A pending create row is how the gateway recovers when the original
    /// provider create outcome was uncertain. A later watch request sweeps it:
    /// the pending request is fulfilled and its pending marker is removed.
    #[tokio::test]
    async fn a_later_watch_create_resolves_an_uncertain_pending_create() {
        let (provider, creates) = spawn_mock_compare_provider_capturing_creates().await;
        let (base, key, state) = spawn_test_app_with_provider(provider).await;
        let pending_key = "rgw-test-pending-create";
        let pending_body = serde_json::json!({
            "type": "page",
            "name": "old.example pricing",
            "page": {
                "url": "https://old.example/pricing",
                "watch_for": "text",
                "sensitivity": "meaningful"
            },
            "schedule": {"type": "interval", "value": "6h"},
            "metadata": {"research_gateway_create": pending_key}
        });
        let pending_spec = serde_json::json!({
            "kind": "page",
            "target": "https://old.example/pricing",
            "interval": "6h",
            "name": "old.example pricing",
            "watch_for": "text",
            "sensitivity": "meaningful",
            "min_importance": 3
        });
        state
            .store
            .watch_pending_get_or_put(
                "tester",
                "logical-old-pending",
                pending_key,
                &pending_body.to_string(),
                &pending_spec.to_string(),
            )
            .expect("pending create row");

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://new.example/pricing"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let resp = client
            .get(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            listed["count"],
            serde_json::json!(2),
            "the recovered pending watch and the new watch must both be stored"
        );
        assert_eq!(
            creates.lock().unwrap_or_else(|e| e.into_inner()).len(),
            2,
            "one create belongs to the recovered pending watch and one to the new watch"
        );
        assert!(
            state.store.watch_pending_list("tester").is_empty(),
            "successfully recovered creates must drop their pending markers"
        );
    }

    #[tokio::test]
    async fn watch_create_cleans_up_the_monitor_when_the_store_refuses() {
        let (provider, deletes, _creates, _pauses) =
            spawn_mock_compare_provider_counting_deletes().await;
        let (base, key, state) = spawn_test_app_with_provider(provider.clone()).await;
        for i in 0..store::WATCH_CAP_PER_WORKSPACE {
            state
                .store
                .watch_put(
                    "tester",
                    "page",
                    &format!("https://fill{}.example/pricing", i),
                    &format!("logical-fill-{}", i),
                    None,
                    None,
                    None,
                    "6h",
                    3,
                    &format!("mon_fill_{}", i),
                    "active",
                )
                .expect("fill watch");
        }
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://rival.example/pricing"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], serde_json::json!("conflict"));
        assert_eq!(
            deletes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the orphaned upstream monitor must be deleted"
        );
        let monitors: serde_json::Value = client
            .get(format!("{}/v1/monitors", provider))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !monitors["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == serde_json::json!("mon_mock_1")),
            "cleanup must remove the monitor created by the refused watch"
        );
    }

    #[tokio::test]
    async fn watch_page_round_trip_lists_changes_once_and_deletes() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider.clone()).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "page",
                "url": "https://rival.example/pricing",
                "interval": "1h",
                "sensitivity": "any"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        let watch = &body["watch"];
        let watch_id = watch["watch_id"].as_str().unwrap();
        assert!(watch_id.starts_with("watch_"));
        assert_eq!(watch["kind"], serde_json::json!("page"));
        assert_eq!(watch["interval"], serde_json::json!("1h"));
        assert_eq!(watch["sensitivity"], serde_json::json!("any"));
        assert_eq!(watch["status"], serde_json::json!("active"));
        let monitor_id = watch["monitor_id"].as_str().unwrap().to_string();
        assert!(monitor_id.starts_with("mon_"));

        let resp = client
            .get(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(listed["count"], serde_json::json!(1));
        assert_eq!(
            listed["watches"][0]["watch_id"],
            serde_json::json!(watch_id)
        );

        let resp = client
            .get(format!(
                "{}/v1/research/watch/{}/changes?limit=2",
                base, watch_id
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let first: serde_json::Value = resp.json().await.unwrap();
        let changes = first["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["version"], serde_json::json!(2));
        let first_evidence = changes[0]["evidence_id"].as_str().unwrap().to_string();
        assert!(first_evidence.starts_with("ev_"));
        assert!(changes[0]["diff"].is_object());

        // A second call re-serves the same evidence ids (no duplicates).
        let resp = client
            .get(format!(
                "{}/v1/research/watch/{}/changes?limit=2",
                base, watch_id
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let second: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            second["changes"][0]["evidence_id"].as_str().unwrap(),
            first_evidence
        );

        let resp = client
            .delete(format!("{}/v1/research/watch/{}", base, watch_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["deleted"], serde_json::json!(true));

        let resp = client
            .get(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let listed: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(listed["count"], serde_json::json!(0));
        let monitors: serde_json::Value = client
            .get(format!("{}/v1/monitors", provider))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !monitors["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == serde_json::json!(monitor_id)),
            "the created provider monitor must be deleted"
        );

        // Deleting twice is a 404.
        let resp = client
            .delete(format!("{}/v1/research/watch/{}", base, watch_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn watch_topic_honours_the_importance_floor() {
        let (provider, creates) = spawn_mock_compare_provider_capturing_creates().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "topic",
                "query": "ai agent platform",
                "domains": ["rival.example"],
                "min_importance": 4
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        let watch_id = body["watch"]["watch_id"].as_str().unwrap();
        assert_eq!(body["watch"]["min_importance"], serde_json::json!(4));
        assert_eq!(body["watch"]["interval"], serde_json::json!("12h"));

        // The domain filter has to reach the provider: the mock only
        // rejects the wrong field name, so assert the value itself.
        let sent = creates.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(sent.len(), 1, "one monitor was created");
        assert_eq!(
            sent[0]["search"]["include_domains"],
            serde_json::json!(["rival.example"]),
            "the topic domain filter must be serialized as search.include_domains"
        );
        assert_eq!(
            sent[0]["_received_idempotency_key"], sent[0]["metadata"]["research_gateway_create"],
            "the provider idempotency key must also be discoverable in monitor metadata"
        );

        // Repeating the exact same create returns the existing watch without
        // spending another upstream monitor-create call.
        let resp = client
            .post(format!("{}/v1/research/watch", base))
            .bearer_auth(&key)
            .json(&serde_json::json!({
                "kind": "topic",
                "query": "ai agent platform",
                "domains": ["rival.example"],
                "min_importance": 4
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let repeat: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(repeat["watch"]["watch_id"], serde_json::json!(watch_id));
        assert_eq!(
            creates.lock().unwrap_or_else(|e| e.into_inner()).len(),
            1,
            "an identical watch create must be idempotent"
        );

        let resp = client
            .get(format!("{}/v1/research/watch/{}/changes", base, watch_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let changes: serde_json::Value = resp.json().await.unwrap();
        let rows = changes["changes"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "importance floor 4 keeps only the launch");
        assert_eq!(
            rows[0]["url"],
            serde_json::json!("https://rival.example/blog/agents")
        );
        assert_eq!(rows[0]["importance"], serde_json::json!(5));
        assert!(rows[0]["evidence_id"].as_str().unwrap().starts_with("ev_"));
    }

    /// Logical watch identity includes the provider-visible domain filter
    /// and the local importance floor. A fresh create after deletion gets a
    /// fresh provider idempotency key, so the provider cannot replay the
    /// deleted monitor's original create response.
    #[tokio::test]
    async fn watch_identity_tracks_filters_and_recreation_gets_a_fresh_key() {
        let (provider, creates) = spawn_mock_compare_provider_capturing_creates().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();
        let original = serde_json::json!({
            "kind": "topic",
            "query": "agent platform",
            "domains": ["alpha.example"],
            "min_importance": 3
        });
        let create = |payload: serde_json::Value| {
            let client = client.clone();
            let base = base.clone();
            let key = key.clone();
            async move {
                client
                    .post(format!("{}/v1/research/watch", base))
                    .bearer_auth(key)
                    .json(&payload)
                    .send()
                    .await
                    .unwrap()
            }
        };

        let first_resp = create(original.clone()).await;
        assert_eq!(first_resp.status(), reqwest::StatusCode::OK);
        let first: serde_json::Value = first_resp.json().await.unwrap();
        let first_id = first["watch"]["watch_id"].as_str().unwrap().to_string();
        let first_key = creates.lock().unwrap_or_else(|e| e.into_inner())[0]
            ["_received_idempotency_key"]
            .as_str()
            .unwrap()
            .to_string();

        let repeat = create(original.clone()).await;
        let repeat: serde_json::Value = repeat.json().await.unwrap();
        assert_eq!(repeat["watch"]["watch_id"], serde_json::json!(first_id));
        assert_eq!(creates.lock().unwrap_or_else(|e| e.into_inner()).len(), 1);

        let mut floor = original.clone();
        floor["min_importance"] = serde_json::json!(4);
        let floor_resp = create(floor).await;
        assert_eq!(floor_resp.status(), reqwest::StatusCode::OK);
        let floor_body: serde_json::Value = floor_resp.json().await.unwrap();
        let floor_id = floor_body["watch"]["watch_id"].as_str().unwrap();
        assert_ne!(floor_id, first_id);
        assert_eq!(creates.lock().unwrap_or_else(|e| e.into_inner()).len(), 2);

        let mut domains = original.clone();
        domains["domains"] = serde_json::json!(["beta.example"]);
        let domain_resp = create(domains).await;
        assert_eq!(domain_resp.status(), reqwest::StatusCode::OK);
        let domain_body: serde_json::Value = domain_resp.json().await.unwrap();
        let domain_id = domain_body["watch"]["watch_id"].as_str().unwrap();
        assert_ne!(domain_id, first_id);
        assert_eq!(creates.lock().unwrap_or_else(|e| e.into_inner()).len(), 3);

        let resp = client
            .delete(format!("{}/v1/research/watch/{}", base, first_id))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let recreated_resp = create(original).await;
        assert_eq!(recreated_resp.status(), reqwest::StatusCode::OK);
        let recreated: serde_json::Value = recreated_resp.json().await.unwrap();
        assert_ne!(recreated["watch"]["watch_id"], serde_json::json!(first_id));
        let sent = creates.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(sent.len(), 4);
        let recreated_key = sent[3]["_received_idempotency_key"].as_str().unwrap();
        assert_ne!(recreated_key, first_key);
    }

    /// Migration-paused legacy monitors are paused upstream, not deleted:
    /// their provider-side history remains available while duplicate polling stops.
    #[tokio::test]
    async fn legacy_pause_sweeper_pauses_without_deleting() {
        let (provider, deletes, _creates, pauses) =
            spawn_mock_compare_provider_counting_deletes().await;
        let store = store::Store::open(":memory:").unwrap();
        let row = store
            .watch_put(
                "tester",
                "page",
                "https://rival.example/pricing",
                "dup-key-legacy-watch-dup",
                None,
                None,
                None,
                "6h",
                3,
                "mon_legacy",
                "active",
            )
            .unwrap();
        store
            .watch_pause_pending_put("tester", &row.id, "mon_legacy")
            .unwrap();
        let client = upstream::SearchProviderClient::new(
            provider,
            String::new(),
            "test-provider-key".to_string(),
        );
        compare::sweep_legacy_watch_pauses(&client, &store).await;
        assert_eq!(pauses.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(deletes.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(store.watch_pause_pending_list().is_empty());
        assert_eq!(store.watch_get("tester", &row.id).unwrap().status, "paused");
    }

    #[tokio::test]
    async fn watch_rejects_short_intervals_and_unknown_kinds() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        for payload in [
            serde_json::json!({"kind": "page", "url": "https://rival.example", "interval": "5m"}),
            serde_json::json!({"kind": "repo", "url": "https://rival.example"}),
            serde_json::json!({"kind": "page"}),
            serde_json::json!({"kind": "topic", "query": ""}),
        ] {
            let resp = client
                .post(format!("{}/v1/research/watch", base))
                .bearer_auth(&key)
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "payload {} must be refused",
                payload
            );
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["error"]["code"], serde_json::json!("bad_input"));
        }
    }

    #[tokio::test]
    async fn extract_needs_a_profile_and_rejects_unknown_presets() {
        let provider = spawn_mock_compare_provider().await;
        let (base, key, _state) = spawn_test_app_with_provider(provider).await;
        let client = reqwest::Client::new();

        for payload in [
            serde_json::json!({"urls": ["https://rival.example"]}),
            serde_json::json!({"profile": "startup", "urls": ["https://rival.example"]}),
            serde_json::json!({"profile": "custom", "urls": ["https://rival.example"]}),
            serde_json::json!({"profile": "company", "urls": []}),
        ] {
            let resp = client
                .post(format!("{}/v1/research/extract", base))
                .bearer_auth(&key)
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "payload {} must be refused",
                payload
            );
        }
    }

    #[tokio::test]
    async fn evidence_list_url_contains_filters_via_intel_read() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();

        for (url, title) in [
            ("https://example.com/docs/alpha-guide", "Alpha Guide"),
            ("https://example.com/blog/beta-release", "Beta Release"),
        ] {
            let resp = client
                .post(format!("{}/v1/research/evidence", base))
                .bearer_auth(&key)
                .json(&serde_json::json!({
                    "url": url,
                    "title": title,
                    "markdown": format!("content for {}", title),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
        }

        let resp = client
            .get(format!(
                "{}/v1/research/evidence?url_contains=alpha-guide",
                base
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["total"], serde_json::json!(1));
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0]["url"],
            serde_json::json!("https://example.com/docs/alpha-guide")
        );
    }

    #[test]
    fn cli_version_and_help_formatting_and_dispatch() {
        let args =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };

        assert_eq!(parse_cli_action(&args(&[])), CliAction::Serve);
        assert_eq!(parse_cli_action(&args(&["mcp"])), CliAction::RunMcp);
        assert_eq!(
            parse_cli_action(&args(&["--version"])),
            CliAction::PrintVersion
        );
        assert_eq!(parse_cli_action(&args(&["-V"])), CliAction::PrintVersion);
        assert_eq!(
            parse_cli_action(&args(&["version"])),
            CliAction::PrintVersion
        );
        assert_eq!(parse_cli_action(&args(&["--help"])), CliAction::PrintHelp);
        assert_eq!(parse_cli_action(&args(&["-h"])), CliAction::PrintHelp);
        assert_eq!(parse_cli_action(&args(&["help"])), CliAction::PrintHelp);
        assert_eq!(
            parse_cli_action(&args(&["mcp", "--help"])),
            CliAction::PrintHelp
        );
        assert_eq!(
            parse_cli_action(&args(&["mcp", "-h"])),
            CliAction::PrintHelp
        );
        assert_eq!(
            parse_cli_action(&args(&["mcp", "help"])),
            CliAction::PrintHelp
        );
        assert_eq!(
            parse_cli_action(&args(&["mcp", "--version"])),
            CliAction::PrintVersion
        );
        assert_eq!(
            parse_cli_action(&args(&["mcp", "-V"])),
            CliAction::PrintVersion
        );
        assert!(matches!(
            parse_cli_action(&args(&["mcp", "--unknown"])),
            CliAction::UsageError(_)
        ));
        assert!(matches!(
            parse_cli_action(&args(&["mcp", "extra"])),
            CliAction::UsageError(_)
        ));
        assert!(matches!(
            parse_cli_action(&args(&["mcp", "--help", "--unknown"])),
            CliAction::UsageError(_)
        ));
        assert!(matches!(
            parse_cli_action(&args(&["--unknown"])),
            CliAction::UsageError(_)
        ));
        assert!(matches!(
            parse_cli_action(&args(&["serve", "extra"])),
            CliAction::UsageError(_)
        ));
        assert!(matches!(
            parse_cli_action(&args(&["--version", "extra"])),
            CliAction::UsageError(_)
        ));
        assert!(matches!(
            parse_cli_action(&args(&["--help", "extra"])),
            CliAction::UsageError(_)
        ));

        let version = format_version();
        assert_eq!(
            version,
            format!("research-gateway {}", env!("CARGO_PKG_VERSION"))
        );

        let help = format_help();
        assert!(help.contains("research-gateway"));
        assert!(help.contains("mcp"));
        assert!(help.contains("SIGHUP"));
        assert!(help.contains("--version"));
        assert!(help.contains("--help"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sighup_signal_registration_succeeds_before_serve() {
        let sig = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup());
        assert!(sig.is_ok(), "SIGHUP handler registration must succeed");
    }

    #[tokio::test]
    async fn streamable_http_mcp_protocol_auth_metrics_and_errors() {
        let (base, key) = spawn_test_app().await;
        let client = reqwest::Client::new();
        let mcp_url = format!("{}/mcp", base);

        // 1. initialize without auth -> 200 OK, Content-Type: application/json, MCP-Protocol-Version: 2025-03-26
        let init_resp = client
            .post(&mcp_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
        assert!(init_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("application/json"));
        assert_eq!(
            init_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-03-26")
        );
        let init_json: serde_json::Value = init_resp.json().await.unwrap();
        assert_eq!(init_json["id"], json!(1));
        assert_eq!(init_json["result"]["protocolVersion"], json!("2025-03-26"));
        assert_eq!(
            init_json["result"]["serverInfo"]["name"],
            json!("siera-research-gateway")
        );

        // 1b. initialize negotiates 2025-06-18 and falls back on unsupported versions
        let init_2025_06 = client
            .post(&mcp_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_2025_06.status(), reqwest::StatusCode::OK);
        assert_eq!(
            init_2025_06
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-06-18")
        );
        let init_2025_06_json: serde_json::Value = init_2025_06.json().await.unwrap();
        assert_eq!(
            init_2025_06_json["result"]["protocolVersion"],
            json!("2025-06-18")
        );

        let init_fallback = client
            .post(&mcp_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "initialize",
                "params": { "protocolVersion": "1999-01-01" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_fallback.status(), reqwest::StatusCode::OK);
        assert_eq!(
            init_fallback
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-03-26")
        );
        let init_fallback_json: serde_json::Value = init_fallback.json().await.unwrap();
        assert_eq!(
            init_fallback_json["result"]["protocolVersion"],
            json!("2025-03-26")
        );

        // 2. ping without auth (with valid MCP-Protocol-Version header) -> 200 OK, {}
        let ping_resp = client
            .post(&mcp_url)
            .header("MCP-Protocol-Version", "2024-11-05")
            .json(&json!({ "jsonrpc": "2.0", "id": "p1", "method": "ping" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ping_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            ping_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2024-11-05")
        );
        let ping_json: serde_json::Value = ping_resp.json().await.unwrap();
        assert_eq!(ping_json["id"], json!("p1"));
        assert_eq!(ping_json["result"], json!({}));

        // 2b. follow-up with unsupported MCP-Protocol-Version header -> 400 Bad Request (-32600)
        let bad_ver_resp = client
            .post(&mcp_url)
            .header("MCP-Protocol-Version", "2024-01-01")
            .json(&json!({ "jsonrpc": "2.0", "id": "p2", "method": "ping" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ver_resp.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_ver_json: serde_json::Value = bad_ver_resp.json().await.unwrap();
        assert_eq!(bad_ver_json["id"], json!("p2"));
        assert_eq!(bad_ver_json["error"]["code"], json!(-32600));

        // 3. tools/list without auth -> 200 OK, all 56 tools
        let list_resp = client
            .post(&mcp_url)
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
        let list_json: serde_json::Value = list_resp.json().await.unwrap();
        let tools = list_json["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 56);

        // 4. notifications/initialized -> 202 Accepted, empty body
        let notif_resp = client
            .post(&mcp_url)
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .send()
            .await
            .unwrap();
        assert_eq!(notif_resp.status(), reqwest::StatusCode::ACCEPTED);
        assert_eq!(
            notif_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-03-26")
        );
        assert!(notif_resp.bytes().await.unwrap().is_empty());

        // 5. unauthenticated tools/call research_health -> 200, isError: false, {"status":"ok"}
        let health_resp = client
            .post(&mcp_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "research_health", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
        let health_json: serde_json::Value = health_resp.json().await.unwrap();
        assert_eq!(health_json["result"]["isError"], json!(false));
        let health_text = health_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let health_body: serde_json::Value = serde_json::from_str(health_text).unwrap();
        assert_eq!(health_body, json!({ "status": "ok" }));

        // 6. unauthenticated tools/call research_metrics -> 200, isError: true, mentions 401
        let unauth_metrics = client
            .post(&mcp_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "research_metrics", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_metrics.status(), reqwest::StatusCode::OK);
        let unauth_json: serde_json::Value = unauth_metrics.json().await.unwrap();
        assert_eq!(unauth_json["result"]["isError"], json!(true));
        let unauth_text = unauth_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(unauth_text.contains("401"), "got: {}", unauth_text);
        assert!(unauth_text.contains("unauthorized"));

        // 7. authenticated tools/call research_metrics -> 200, isError: false, increments metrics
        let auth_metrics = client
            .post(&mcp_url)
            .bearer_auth(&key)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "research_metrics", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(auth_metrics.status(), reqwest::StatusCode::OK);
        let auth_json: serde_json::Value = auth_metrics.json().await.unwrap();
        assert_eq!(auth_json["result"]["isError"], json!(false));
        let auth_text = auth_json["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!auth_text.contains(&key));
        let metrics_body: serde_json::Value = serde_json::from_str(auth_text).unwrap();
        assert_eq!(
            metrics_body["metrics"]["days"][0]["routes"]["/v1/research/metrics"]["requests"],
            json!(1)
        );
        assert_eq!(
            metrics_body["metrics"]["days"][0]["agents"]["tester"]["requests"],
            json!(1)
        );

        let auth_metrics_2 = client
            .post(&mcp_url)
            .bearer_auth(&key)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": { "name": "research_metrics", "arguments": {} }
            }))
            .send()
            .await
            .unwrap();
        let auth_json_2: serde_json::Value = auth_metrics_2.json().await.unwrap();
        let metrics_body_2: serde_json::Value = serde_json::from_str(
            auth_json_2["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            metrics_body_2["metrics"]["days"][0]["routes"]["/v1/research/metrics"]["requests"],
            json!(2)
        );

        // 8. authenticated via X-Api-Key tools/call research_evidence_create + research_evidence_list
        let ev_create = client
            .post(&mcp_url)
            .header("X-Api-Key", &key)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "research_evidence_create",
                    "arguments": {
                        "url": "https://example.org/mcp-test",
                        "title": "MCP Test Evidence",
                        "markdown": "Stored via Streamable HTTP MCP"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ev_create.status(), reqwest::StatusCode::OK);
        let ev_create_json: serde_json::Value = ev_create.json().await.unwrap();
        assert_eq!(ev_create_json["result"]["isError"], json!(false));
        assert!(!ev_create_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&key));

        // 9. invalid JSON -> -32700 Parse error
        let bad_json_resp = client
            .post(&mcp_url)
            .header("Content-Type", "application/json")
            .body("{not valid json")
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_json_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-03-26")
        );
        let bad_json: serde_json::Value = bad_json_resp.json().await.unwrap();
        assert_eq!(bad_json["id"], serde_json::Value::Null);
        assert_eq!(bad_json["error"]["code"], json!(-32700));

        // 10. GET /mcp -> 405 Method Not Allowed with Allow: POST and gateway error envelope
        let get_resp = client.get(&mcp_url).send().await.unwrap();
        assert_eq!(get_resp.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            get_resp
                .headers()
                .get("allow")
                .and_then(|v| v.to_str().ok()),
            Some("POST")
        );
        let get_body: serde_json::Value = get_resp.json().await.unwrap();
        assert_eq!(get_body["error"]["code"], json!("method_not_allowed"));
    }
}
