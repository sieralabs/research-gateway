//! Stateless Streamable HTTP MCP endpoint (`POST /mcp`).
//!
//! Dispatches MCP JSON-RPC 2.0 protocol messages (`initialize`, `ping`,
//! `tools/list`, `notifications/*`, and `tools/call`) directly inside the
//! gateway process by invoking an internal Axum sub-router via `tower::ServiceExt::oneshot`.
//! The internal sub-router never mounts `/mcp`, eliminating any possibility of
//! recursion, loopback TCP hops, or SSRF.

use super::{
    format_gateway_json_value, format_gateway_response, initialize_result_for, jsonrpc_error,
    jsonrpc_ok_resp, prepare_tool_call, redact_json_value, redact_secrets, tool_definitions_for,
    tool_error_result, validate_envelope, EnvelopeOutcome, HttpMethod, Toolset,
    JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
};
use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json, Router,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

/// Supported MCP protocol revisions for Streamable HTTP (`POST /mcp`).
pub const SUPPORTED_HTTP_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// Default MCP protocol revision for Streamable HTTP (`POST /mcp`).
pub const DEFAULT_HTTP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum incoming JSON-RPC request body size accepted on `POST /mcp` (2 MiB).
pub const MAX_MCP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum internal sub-router response size buffered before budget compaction (64 MiB).
const MAX_INTERNAL_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Default serialized JSON byte budget for MCP tool responses (16 MiB).
pub const DEFAULT_MCP_RESPONSE_BUDGET_BYTES: usize = 16 * 1024 * 1024;

static MCP_PROTOCOL_VERSION_HEADER: HeaderName = HeaderName::from_static("mcp-protocol-version");

/// Shared state for the stateless Streamable HTTP MCP handler.
#[derive(Clone)]
pub struct McpHttpState {
    internal_router: Router,
}

impl McpHttpState {
    /// Wrap the internal gateway router (which must NOT mount `/mcp`).
    pub fn new(internal_router: Router) -> Self {
        Self { internal_router }
    }
}

struct ForwardedAuth {
    authorization: Option<HeaderValue>,
    x_api_key: Option<HeaderValue>,
    secrets: Vec<String>,
}

fn resolve_supported_protocol_version(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    SUPPORTED_HTTP_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|v| *v == trimmed)
}

fn extract_header_protocol_version(headers: &HeaderMap) -> Result<Option<&'static str>, ()> {
    let Some(raw) = headers.get(&MCP_PROTOCOL_VERSION_HEADER) else {
        return Ok(None);
    };
    let s = raw.to_str().map_err(|_| ())?;
    resolve_supported_protocol_version(s).map(Some).ok_or(())
}

/// Parse `toolset=core|full` from the request query string. Unknown values or a
/// missing parameter return `None` so the caller can fall back to the env default.
fn toolset_from_query(query: Option<&str>) -> Option<Toolset> {
    let query = query?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "toolset" {
            return Toolset::parse(value);
        }
    }
    None
}

fn extract_forwarded_auth(headers: &HeaderMap) -> ForwardedAuth {
    let mut secrets = Vec::new();

    let authorization = headers.get(header::AUTHORIZATION).cloned();
    if let Some(auth_str) = authorization.as_ref().and_then(|v| v.to_str().ok()) {
        let trimmed = auth_str.trim();
        if let Some(token) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let token = token.trim();
            if !token.is_empty() {
                secrets.push(token.to_string());
            }
        } else if !trimmed.is_empty() {
            secrets.push(trimmed.to_string());
        }
    }

    let x_api_key = headers.get("x-api-key").cloned();
    if let Some(key_str) = x_api_key.as_ref().and_then(|v| v.to_str().ok()) {
        let trimmed = key_str.trim();
        if !trimmed.is_empty() {
            secrets.push(trimmed.to_string());
        }
    }

    ForwardedAuth {
        authorization,
        x_api_key,
        secrets,
    }
}

fn jsonrpc_http_response(
    status: StatusCode,
    protocol_version: &'static str,
    payload: Value,
) -> Response {
    (
        status,
        [(
            MCP_PROTOCOL_VERSION_HEADER.clone(),
            HeaderValue::from_static(protocol_version),
        )],
        Json(payload),
    )
        .into_response()
}

/// Axum handler for `POST /mcp` implementing stateless Streamable HTTP MCP.
pub async fn handle_mcp(Extension(state): Extension<Arc<McpHttpState>>, req: Request) -> Response {
    let query_toolset = toolset_from_query(req.uri().query());
    let header_version = extract_header_protocol_version(req.headers());
    let fallback_version = header_version
        .as_ref()
        .ok()
        .copied()
        .flatten()
        .unwrap_or(DEFAULT_HTTP_PROTOCOL_VERSION);

    let auth = extract_forwarded_auth(req.headers());
    let secret_refs: Vec<&str> = auth.secrets.iter().map(String::as_str).collect();

    let bytes = match axum::body::to_bytes(req.into_body(), MAX_MCP_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return jsonrpc_http_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                fallback_version,
                jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Payload too large: request body exceeds 2 MiB limit",
                ),
            );
        }
    };

    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(err) => {
            let safe_err = redact_secrets(&format!("Parse error: {}", err), &secret_refs);
            return jsonrpc_http_response(
                StatusCode::BAD_REQUEST,
                fallback_version,
                jsonrpc_error(Value::Null, JSONRPC_PARSE_ERROR, safe_err),
            );
        }
    };

    match validate_envelope(value) {
        Err(err_resp) => jsonrpc_http_response(StatusCode::BAD_REQUEST, fallback_version, err_resp),
        Ok(EnvelopeOutcome::Notification { method, .. }) => {
            let Ok(opt_ver) = header_version else {
                return jsonrpc_http_response(
                    StatusCode::BAD_REQUEST,
                    DEFAULT_HTTP_PROTOCOL_VERSION,
                    jsonrpc_error(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        "Invalid Request: unsupported MCP-Protocol-Version header",
                    ),
                );
            };
            let resp_ver = opt_ver.unwrap_or(DEFAULT_HTTP_PROTOCOL_VERSION);
            tracing::debug!(method = %method, protocol = %resp_ver, "streamable http mcp notification handled");
            (
                StatusCode::ACCEPTED,
                [(
                    MCP_PROTOCOL_VERSION_HEADER.clone(),
                    HeaderValue::from_static(resp_ver),
                )],
            )
                .into_response()
        }
        Ok(EnvelopeOutcome::Request { id, method, params }) => {
            if method == "initialize" {
                let negotiated = params
                    .as_ref()
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .and_then(resolve_supported_protocol_version)
                    .unwrap_or(DEFAULT_HTTP_PROTOCOL_VERSION);
                let resp = jsonrpc_ok_resp(id, initialize_result_for(negotiated));
                return jsonrpc_http_response(StatusCode::OK, negotiated, resp);
            }

            let Ok(opt_ver) = header_version else {
                return jsonrpc_http_response(
                    StatusCode::BAD_REQUEST,
                    DEFAULT_HTTP_PROTOCOL_VERSION,
                    jsonrpc_error(
                        id,
                        JSONRPC_INVALID_REQUEST,
                        "Invalid Request: unsupported MCP-Protocol-Version header",
                    ),
                );
            };
            let resp_ver = opt_ver.unwrap_or(DEFAULT_HTTP_PROTOCOL_VERSION);
            let toolset = query_toolset.unwrap_or_else(Toolset::from_env);
            let resp =
                dispatch_http_request(&state, &auth, toolset, id, &method, params.as_ref()).await;
            jsonrpc_http_response(StatusCode::OK, resp_ver, resp)
        }
    }
}

async fn dispatch_http_request(
    state: &McpHttpState,
    auth: &ForwardedAuth,
    toolset: Toolset,
    req_id: Value,
    method: &str,
    params: Option<&Value>,
) -> Value {
    match method {
        "ping" => jsonrpc_ok_resp(req_id, json!({})),
        "tools/list" => jsonrpc_ok_resp(
            req_id,
            json!({
                "tools": tool_definitions_for(toolset)
            }),
        ),
        "tools/call" => {
            let dispatch = match prepare_tool_call(params) {
                Ok(req) => req,
                Err((code, msg)) => return jsonrpc_error(req_id, code, msg),
            };
            let result = execute_internal_request(state, auth, dispatch).await;
            jsonrpc_ok_resp(req_id, result)
        }
        other => jsonrpc_error(
            req_id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {}", other),
        ),
    }
}

fn compact_batch_item(item: &mut Value) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };

    for huge_key in ["raw_html", "text", "markdown", "body", "content"] {
        obj.remove(huge_key);
    }

    if let Some(Value::Object(page)) = obj.get_mut("page") {
        for huge_key in [
            "markdown", "body", "raw_html", "text", "content", "headers", "links",
        ] {
            page.remove(huge_key);
        }
        page.insert("truncated".to_string(), Value::Bool(true));
    }

    if let Some(Value::Object(search)) = obj.get_mut("search") {
        if let Some(results) = search.get_mut("results") {
            *results = Value::Array(Vec::new());
        }
        search.insert("truncated".to_string(), Value::Bool(true));
    }

    obj.insert("truncated".to_string(), Value::Bool(true));
    let needs_error = obj.get("error").is_none_or(Value::is_null);
    if needs_error {
        obj.insert(
            "error".to_string(),
            json!({
                "code": "response_budget_exceeded",
                "message": "item payload omitted because MCP response exceeded byte budget; use evidence_id or pagination offset/max_chars"
            }),
        );
    }
}

fn serialized_len(value: &Value) -> usize {
    serde_json::to_vec(value).map(|b| b.len()).unwrap_or(0)
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

/// Enforce `budget_bytes` on a parsed gateway JSON response without dropping
/// earlier batch results or losing identifying/continuation pointers.
///
/// For `/v1/research/batch` and `/v1/research/fetch/batch` payloads (objects
/// carrying a `"results"` array), items that fit within the running byte budget
/// are preserved intact; overflowing items are compacted in place by stripping
/// bulky body/HTML/text fields while retaining `index`, `url`, `evidence_id`,
/// `offset`, `max_chars`, and `next_offset`, and marking `truncated: true` plus
/// `error.code = "response_budget_exceeded"`.
pub fn apply_mcp_response_budget(mut value: Value, budget_bytes: usize) -> Value {
    if serialized_len(&value) <= budget_bytes {
        return value;
    }

    let Some(root) = value.as_object_mut() else {
        return value;
    };

    if root.get("results").is_some_and(Value::is_array) {
        let mut results = match root.remove("results") {
            Some(Value::Array(arr)) => arr,
            _ => unreachable!(),
        };

        // Measure the wrapper overhead with an empty results array and the
        // budget marker already accounted for.
        root.insert("results".to_string(), Value::Array(Vec::new()));
        root.insert("response_budget_truncated".to_string(), Value::Bool(true));
        let mut used_bytes = serialized_len(&Value::Object(root.clone()));

        let mut any_compacted = false;
        for (idx, item) in results.iter_mut().enumerate() {
            let sep = usize::from(idx > 0);
            let item_bytes = serialized_len(item);
            if used_bytes.saturating_add(sep).saturating_add(item_bytes) <= budget_bytes {
                used_bytes = used_bytes.saturating_add(sep).saturating_add(item_bytes);
            } else {
                compact_batch_item(item);
                any_compacted = true;
                let compacted_bytes = serialized_len(item);
                used_bytes = used_bytes
                    .saturating_add(sep)
                    .saturating_add(compacted_bytes);
            }
        }

        if !any_compacted {
            root.remove("response_budget_truncated");
        }
        root.insert("results".to_string(), Value::Array(results));
        return value;
    }

    // Fallback for non-batch JSON payloads exceeding budget: trim oversized
    // text fields on UTF-8 boundaries while keeping identifying metadata.
    let mut trimmed_any = false;
    for key in ["raw_html", "body", "markdown", "text", "content"] {
        if serialized_len(&Value::Object(root.clone())) <= budget_bytes {
            break;
        }
        if let Some(Value::String(s)) = root.get_mut(key) {
            let cap = budget_bytes / 4;
            if s.len() > cap {
                *s = truncate_utf8_prefix(s, cap).to_string();
                trimmed_any = true;
            }
        }
    }
    if trimmed_any {
        root.insert("truncated".to_string(), Value::Bool(true));
        root.insert("response_budget_truncated".to_string(), Value::Bool(true));
    }
    value
}

async fn execute_internal_request(
    state: &McpHttpState,
    auth: &ForwardedAuth,
    dispatch: super::GatewayRequest,
) -> Value {
    let secret_refs: Vec<&str> = auth.secrets.iter().map(String::as_str).collect();

    let method = match dispatch.method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
    };

    let mut builder = Request::builder()
        .method(method)
        .uri(&dispatch.path_and_query);

    if dispatch.requires_auth {
        if let Some(auth_val) = &auth.authorization {
            builder = builder.header(header::AUTHORIZATION, auth_val.clone());
        }
        if let Some(key_val) = &auth.x_api_key {
            builder = builder.header("x-api-key", key_val.clone());
        }
    }

    let body = match dispatch.json_body {
        Some(json_val) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            match serde_json::to_vec(&json_val) {
                Ok(bytes) => Body::from(bytes),
                Err(err) => {
                    let msg = redact_secrets(
                        &format!("Failed to serialize tool payload: {}", err),
                        &secret_refs,
                    );
                    return tool_error_result(&msg);
                }
            }
        }
        None => Body::empty(),
    };

    let internal_req = match builder.body(body) {
        Ok(r) => r,
        Err(err) => {
            let msg = redact_secrets(
                &format!("Failed to construct internal gateway request: {}", err),
                &secret_refs,
            );
            return tool_error_result(&msg);
        }
    };

    let resp = match state.internal_router.clone().oneshot(internal_req).await {
        Ok(r) => r,
        Err(err) => {
            let msg = redact_secrets(
                &format!("Internal gateway dispatch failed: {}", err),
                &secret_refs,
            );
            return tool_error_result(&msg);
        }
    };

    let status = resp.status();
    let link_header = resp
        .headers()
        .get(header::LINK)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let body_bytes = match axum::body::to_bytes(resp.into_body(), MAX_INTERNAL_RESPONSE_BYTES).await
    {
        Ok(b) => b,
        Err(err) => {
            let msg = redact_secrets(
                &format!(
                    "Failed to read internal gateway response (HTTP {}): {}",
                    status.as_u16(),
                    err
                ),
                &secret_refs,
            );
            return tool_error_result(&msg);
        }
    };

    if let Ok(mut parsed) = serde_json::from_slice::<Value>(&body_bytes) {
        for &secret_str in &secret_refs {
            redact_json_value(&mut parsed, secret_str);
        }
        let budgeted = apply_mcp_response_budget(parsed, DEFAULT_MCP_RESPONSE_BUDGET_BYTES);
        return format_gateway_json_value(
            status.as_u16(),
            status.is_success(),
            link_header.as_deref(),
            budgeted,
            &secret_refs,
        );
    }

    let raw_body = String::from_utf8_lossy(&body_bytes);
    format_gateway_response(
        status.as_u16(),
        status.is_success(),
        link_header.as_deref(),
        &raw_body,
        &secret_refs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        routing::{get, post},
        Router,
    };

    #[tokio::test]
    async fn http_mcp_redacts_echoed_secrets_isolates_headers_preserves_link_and_caps_body() {
        let internal = Router::new()
            .route(
                "/healthz",
                get(|| async { Json(json!({ "status": "ok" })) }),
            )
            .route(
                "/v1/research/search",
                post(|req: Request| async move {
                    let auth = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let x_api = req
                        .headers()
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let cookie_seen = req.headers().contains_key(header::COOKIE);
                    let host_seen = req.headers().contains_key(header::HOST);
                    let forwarded_seen = req.headers().contains_key("x-forwarded-for");

                    let mut obj = serde_json::Map::new();
                    obj.insert(
                        format!("key_{}", x_api),
                        Value::String(format!("echo_auth={} echo_x={}", auth, x_api)),
                    );
                    obj.insert("cookie_seen".to_string(), Value::Bool(cookie_seen));
                    obj.insert("host_seen".to_string(), Value::Bool(host_seen));
                    obj.insert("forwarded_seen".to_string(), Value::Bool(forwarded_seen));

                    (
                        StatusCode::OK,
                        [(
                            header::LINK,
                            format!(
                                "</v1/research/search?offset=10&token={}>; rel=\"next\"",
                                x_api
                            ),
                        )],
                        Json(Value::Object(obj)),
                    )
                }),
            );

        let app = Router::new()
            .route("/mcp", post(handle_mcp))
            .layer(Extension(Arc::new(McpHttpState::new(internal))));

        let bearer_secret = "super-secret-bearer-token-123";
        let x_api_secret = "super-secret-x-api-key-456";
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "research_search",
                "arguments": { "query": "test redaction" }
            }
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", bearer_secret))
            .header("x-api-key", x_api_secret)
            .header(header::COOKIE, "session=should-not-forward")
            .header(header::HOST, "evil.example")
            .header("x-forwarded-for", "10.0.0.1")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some(DEFAULT_HTTP_PROTOCOL_VERSION)
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_str = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!body_str.contains(bearer_secret));
        assert!(!body_str.contains(x_api_secret));

        let rpc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rpc["result"]["isError"], false);
        let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
        let inner: Value = serde_json::from_str(text).unwrap();
        assert_eq!(inner["cookie_seen"], false);
        assert_eq!(inner["host_seen"], false);
        assert_eq!(inner["forwarded_seen"], false);
        assert!(inner["link_header"]
            .as_str()
            .unwrap()
            .contains("token=[REDACTED]"));
        assert!(inner.get("key_[REDACTED]").is_some());

        // Oversized body (> 2 MiB) returns 413 Payload Too Large.
        let oversized = vec![b' '; MAX_MCP_BODY_BYTES + 1];
        let big_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(oversized))
            .unwrap();
        let big_resp = app.oneshot(big_req).await.unwrap();
        assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let big_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(big_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(big_json["error"]["code"], JSONRPC_INVALID_REQUEST);
    }

    #[tokio::test]
    async fn http_mcp_protocol_version_negotiation_and_header_validation() {
        let internal = Router::new().route(
            "/healthz",
            get(|| async { Json(json!({ "status": "ok" })) }),
        );
        let app = Router::new()
            .route("/mcp", post(handle_mcp))
            .layer(Extension(Arc::new(McpHttpState::new(internal))));

        // Negotiate each supported revision on initialize.
        for ver in SUPPORTED_HTTP_PROTOCOL_VERSIONS {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": { "protocolVersion": ver }
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get("mcp-protocol-version")
                    .and_then(|v| v.to_str().ok()),
                Some(*ver)
            );
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(body["result"]["protocolVersion"], json!(*ver));
        }

        // Unsupported protocolVersion on initialize falls back to 2025-03-26.
        let fallback_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "initialize",
                    "params": { "protocolVersion": "1999-01-01" }
                }))
                .unwrap(),
            ))
            .unwrap();
        let fallback_resp = app.clone().oneshot(fallback_req).await.unwrap();
        assert_eq!(fallback_resp.status(), StatusCode::OK);
        assert_eq!(
            fallback_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-03-26")
        );
        let fallback_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(fallback_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            fallback_body["result"]["protocolVersion"],
            json!("2025-03-26")
        );

        // Follow-up request with valid MCP-Protocol-Version echoes it cleanly.
        let valid_followup = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header("mcp-protocol-version", "2025-06-18")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "ping"
                }))
                .unwrap(),
            ))
            .unwrap();
        let valid_resp = app.clone().oneshot(valid_followup).await.unwrap();
        assert_eq!(valid_resp.status(), StatusCode::OK);
        assert_eq!(
            valid_resp
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("2025-06-18")
        );

        // Follow-up request with invalid MCP-Protocol-Version -> 400 Bad Request (-32600).
        let invalid_followup = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header("mcp-protocol-version", "2024-01-01")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "ping"
                }))
                .unwrap(),
            ))
            .unwrap();
        let invalid_resp = app.clone().oneshot(invalid_followup).await.unwrap();
        assert_eq!(invalid_resp.status(), StatusCode::BAD_REQUEST);
        let invalid_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(invalid_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(invalid_body["id"], json!(4));
        assert_eq!(
            invalid_body["error"]["code"],
            json!(JSONRPC_INVALID_REQUEST)
        );

        // Follow-up notification with invalid MCP-Protocol-Version -> 400 Bad Request (-32600).
        let invalid_notif = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header("mcp-protocol-version", "invalid")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                }))
                .unwrap(),
            ))
            .unwrap();
        let invalid_notif_resp = app.oneshot(invalid_notif).await.unwrap();
        assert_eq!(invalid_notif_resp.status(), StatusCode::BAD_REQUEST);
        let invalid_notif_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(invalid_notif_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(invalid_notif_body["id"], Value::Null);
        assert_eq!(
            invalid_notif_body["error"]["code"],
            json!(JSONRPC_INVALID_REQUEST)
        );
    }

    #[test]
    fn apply_mcp_response_budget_preserves_earlier_items_and_compacts_multibyte_overflow() {
        // Multibyte UTF-8 text (~3 bytes per char in UTF-8)
        let small_text = "αβγ".repeat(20);
        let huge_text = "中".repeat(4_000); // 12,000 UTF-8 bytes

        let batch = json!({
            "results": [
                {
                    "index": 0,
                    "kind": "fetch",
                    "url": "https://example.org/item0",
                    "page": {
                        "provider": "direct",
                        "url": "https://example.org/item0",
                        "markdown": small_text,
                        "truncated": false,
                        "cached": false,
                        "offset": 0,
                        "max_chars": 50000,
                        "evidence_id": "ev_000000000000",
                        "fetched_at": 1700000000,
                        "served_at": 1700000000
                    }
                },
                {
                    "index": 1,
                    "kind": "fetch",
                    "url": "https://example.org/item1",
                    "raw_html": huge_text,
                    "page": {
                        "provider": "direct",
                        "url": "https://example.org/item1",
                        "body": huge_text,
                        "text": huge_text,
                        "truncated": true,
                        "cached": false,
                        "offset": 0,
                        "max_chars": 500000,
                        "next_offset": 500000,
                        "evidence_id": "ev_111111111111",
                        "fetched_at": 1700000001,
                        "served_at": 1700000001
                    }
                },
                {
                    "index": 2,
                    "kind": "fetch",
                    "url": "https://example.org/item2",
                    "page": {
                        "provider": "direct",
                        "url": "https://example.org/item2",
                        "markdown": huge_text,
                        "truncated": true,
                        "cached": false,
                        "offset": 500000,
                        "max_chars": 500000,
                        "next_offset": 1000000,
                        "evidence_id": "ev_222222222222",
                        "fetched_at": 1700000002,
                        "served_at": 1700000002
                    }
                }
            ],
            "request_id": "00000000-0000-0000-0000-000000000001"
        });

        // Budget large enough for item 0 + compacted metadata of items 1 and 2,
        // but much smaller than raw item 1/2 multibyte payloads.
        let budget = 2_000usize;
        let out = apply_mcp_response_budget(batch, budget);
        let out_bytes = serialized_len(&out);
        assert!(
            out_bytes <= budget,
            "compacted response {} must fit within budget {}",
            out_bytes,
            budget
        );
        assert_eq!(out["response_budget_truncated"], json!(true));

        let items = out["results"].as_array().unwrap();
        assert_eq!(items.len(), 3);

        // Item 0 preserved completely intact.
        assert_eq!(items[0]["page"]["markdown"], json!(small_text));
        assert_eq!(items[0]["page"]["evidence_id"], json!("ev_000000000000"));
        assert!(items[0].get("error").is_none());

        // Items 1 & 2 compacted in place: huge bodies stripped, continuations & IDs kept.
        for (idx, expected_ev, expected_next) in [
            (1usize, "ev_111111111111", 500_000u64),
            (2usize, "ev_222222222222", 1_000_000u64),
        ] {
            let item = &items[idx];
            assert_eq!(item["index"], json!(idx));
            assert_eq!(
                item["url"],
                json!(format!("https://example.org/item{}", idx))
            );
            assert_eq!(item["truncated"], json!(true));
            assert_eq!(item["error"]["code"], json!("response_budget_exceeded"));
            assert!(item.get("raw_html").is_none());
            assert!(item["page"].get("body").is_none());
            assert!(item["page"].get("text").is_none());
            assert!(item["page"].get("markdown").is_none());
            assert_eq!(item["page"]["truncated"], json!(true));
            assert_eq!(item["page"]["evidence_id"], json!(expected_ev));
            assert_eq!(item["page"]["next_offset"], json!(expected_next));
        }
    }

    #[test]
    fn toolset_from_query_parses_core_and_full() {
        assert_eq!(
            toolset_from_query(Some("toolset=core")),
            Some(Toolset::Core)
        );
        assert_eq!(
            toolset_from_query(Some("toolset=full")),
            Some(Toolset::Full)
        );
        assert_eq!(
            toolset_from_query(Some("toolset=CORE")),
            Some(Toolset::Core)
        );
        assert_eq!(
            toolset_from_query(Some("foo=bar&toolset=core")),
            Some(Toolset::Core)
        );
        assert_eq!(toolset_from_query(Some("toolset=bogus")), None);
        assert_eq!(toolset_from_query(Some("toolset=")), None);
        assert_eq!(toolset_from_query(Some("other=core")), None);
        assert_eq!(toolset_from_query(None), None);
    }

    async fn send_mcp(app: &Router, uri: &str, payload: Value) -> Value {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-key-123")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn http_mcp_toolset_query_filters_tools_list_but_not_tools_call() {
        let internal = Router::new().route(
            "/v1/research/metrics",
            get(|| async { Json(json!({ "ok": true })) }),
        );
        let app = Router::new()
            .route("/mcp", post(handle_mcp))
            .layer(Extension(Arc::new(McpHttpState::new(internal))));

        let list_payload = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });

        // ?toolset=core advertises exactly the 11 core tools in order.
        let core_resp = send_mcp(&app, "/mcp?toolset=core", list_payload.clone()).await;
        let core_tools = core_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(core_tools.len(), 11);
        let core_names: Vec<&str> = core_tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(core_names, crate::mcp::CORE_TOOL_NAMES);

        // ?toolset=full and default expose all 56 tools.
        let full_resp = send_mcp(&app, "/mcp?toolset=full", list_payload.clone()).await;
        assert_eq!(full_resp["result"]["tools"].as_array().unwrap().len(), 56);
        let default_resp = send_mcp(&app, "/mcp", list_payload.clone()).await;
        assert_eq!(
            default_resp["result"]["tools"].as_array().unwrap().len(),
            tool_definitions_for(Toolset::from_env()).len()
        );
        // Unknown toolset value falls back to the env default (Full when unset).
        let invalid_resp = send_mcp(&app, "/mcp?toolset=bogus", list_payload).await;
        assert_eq!(
            invalid_resp["result"]["tools"].as_array().unwrap().len(),
            tool_definitions_for(Toolset::from_env()).len()
        );

        // tools/call is never filtered: non-core tool still works under ?toolset=core.
        let call_payload = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "research_metrics" }
        });
        let call_resp = send_mcp(&app, "/mcp?toolset=core", call_payload).await;
        assert_eq!(call_resp["result"]["isError"], json!(false));
        let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"ok\": true"), "unexpected text: {}", text);
    }

    #[tokio::test]
    async fn http_mcp_reads_over_16mib_internal_batch_and_compacts_under_budget() {
        // Construct a ~19 MiB multibyte UTF-8 BatchOutcome (> 16 MiB old cap, < 64 MiB internal cap).
        let internal = Router::new().route(
            "/v1/research/batch",
            post(|| async {
                let first_md = "αβγ".repeat(100);
                let chunk_mb = "中".repeat(2_200_000); // ~6.6 MiB per item * 3 = ~19.8 MiB
                let mut results = vec![json!({
                    "index": 0,
                    "kind": "fetch",
                    "url": "https://example.org/0",
                    "page": {
                        "provider": "direct",
                        "url": "https://example.org/0",
                        "markdown": first_md,
                        "truncated": false,
                        "cached": false,
                        "offset": 0,
                        "max_chars": 50000,
                        "evidence_id": "ev_first_ok",
                        "fetched_at": 1700000000,
                        "served_at": 1700000000
                    }
                })];
                for i in 1..=3 {
                    results.push(json!({
                        "index": i,
                        "kind": "fetch",
                        "url": format!("https://example.org/{}", i),
                        "page": {
                            "provider": "direct",
                            "url": format!("https://example.org/{}", i),
                            "body": chunk_mb,
                            "truncated": true,
                            "cached": false,
                            "offset": 0,
                            "max_chars": 500000,
                            "next_offset": 500000,
                            "evidence_id": format!("ev_big_{}", i),
                            "fetched_at": 1700000000,
                            "served_at": 1700000000
                        }
                    }));
                }
                Json(json!({
                    "results": results,
                    "request_id": "00000000-0000-0000-0000-000000000002"
                }))
            }),
        );

        let app = Router::new()
            .route("/mcp", post(handle_mcp))
            .layer(Extension(Arc::new(McpHttpState::new(internal))));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-key-123")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 77,
                    "method": "tools/call",
                    "params": {
                        "name": "research_batch",
                        "arguments": {
                            "urls": [
                                "https://example.org/0",
                                "https://example.org/1",
                                "https://example.org/2",
                                "https://example.org/3"
                            ]
                        }
                    }
                }))
                .unwrap(),
            ))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), MAX_INTERNAL_RESPONSE_BYTES)
            .await
            .unwrap();
        let rpc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rpc["result"]["isError"], json!(false));

        let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
        let inner: Value = serde_json::from_str(text).unwrap();
        assert_eq!(inner["response_budget_truncated"], json!(true));
        let items = inner["results"].as_array().unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0]["page"]["evidence_id"], json!("ev_first_ok"));
        assert!(items[0].get("error").is_none());
        // Item 3 exceeded the 16 MiB budget after items 0..2 consumed ~13.2 MiB
        assert_eq!(items[3]["page"]["evidence_id"], json!("ev_big_3"));
        assert_eq!(items[3]["page"]["next_offset"], json!(500_000));
        assert_eq!(items[3]["truncated"], json!(true));
        assert_eq!(items[3]["error"]["code"], json!("response_budget_exceeded"));
    }
}
