//! Stateless Streamable HTTP MCP endpoint (`POST /mcp`).
//!
//! Dispatches MCP JSON-RPC 2.0 protocol messages (`initialize`, `ping`,
//! `tools/list`, `notifications/*`, and `tools/call`) directly inside the
//! gateway process by invoking an internal Axum sub-router via `tower::ServiceExt::oneshot`.
//! The internal sub-router never mounts `/mcp`, eliminating any possibility of
//! recursion, loopback TCP hops, or SSRF.

use super::{
    format_gateway_response, initialize_result, jsonrpc_error, jsonrpc_ok_resp, prepare_tool_call,
    redact_secrets, tool_definitions, tool_error_result, validate_envelope, EnvelopeOutcome,
    HttpMethod, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
    MCP_PROTOCOL_VERSION,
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

/// Maximum incoming JSON-RPC request body size accepted on `POST /mcp` (2 MiB).
pub const MAX_MCP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum internal sub-router response size buffered for tool formatting (16 MiB).
const MAX_INTERNAL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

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

fn jsonrpc_http_response(status: StatusCode, payload: Value) -> Response {
    (
        status,
        [(
            MCP_PROTOCOL_VERSION_HEADER.clone(),
            HeaderValue::from_static(MCP_PROTOCOL_VERSION),
        )],
        Json(payload),
    )
        .into_response()
}

/// Axum handler for `POST /mcp` implementing stateless Streamable HTTP MCP.
pub async fn handle_mcp(Extension(state): Extension<Arc<McpHttpState>>, req: Request) -> Response {
    let auth = extract_forwarded_auth(req.headers());
    let secret_refs: Vec<&str> = auth.secrets.iter().map(String::as_str).collect();

    let bytes = match axum::body::to_bytes(req.into_body(), MAX_MCP_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return jsonrpc_http_response(
                StatusCode::PAYLOAD_TOO_LARGE,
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
                jsonrpc_error(Value::Null, JSONRPC_PARSE_ERROR, safe_err),
            );
        }
    };

    match validate_envelope(value) {
        Err(err_resp) => jsonrpc_http_response(StatusCode::BAD_REQUEST, err_resp),
        Ok(EnvelopeOutcome::Notification { method, .. }) => {
            tracing::debug!(method = %method, "streamable http mcp notification handled");
            (
                StatusCode::ACCEPTED,
                [(
                    MCP_PROTOCOL_VERSION_HEADER.clone(),
                    HeaderValue::from_static(MCP_PROTOCOL_VERSION),
                )],
            )
                .into_response()
        }
        Ok(EnvelopeOutcome::Request { id, method, params }) => {
            let resp = dispatch_http_request(&state, &auth, id, &method, params.as_ref()).await;
            jsonrpc_http_response(StatusCode::OK, resp)
        }
    }
}

async fn dispatch_http_request(
    state: &McpHttpState,
    auth: &ForwardedAuth,
    req_id: Value,
    method: &str,
    params: Option<&Value>,
) -> Value {
    match method {
        "initialize" => jsonrpc_ok_resp(req_id, initialize_result()),
        "ping" => jsonrpc_ok_resp(req_id, json!({})),
        "tools/list" => jsonrpc_ok_resp(
            req_id,
            json!({
                "tools": tool_definitions()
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
            Some(MCP_PROTOCOL_VERSION)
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
}
