//! Model Context Protocol (MCP) stdio server for the Siera Research Gateway.
//!
//! Exposes the authenticated `/v1/research/*` HTTP endpoints and `/healthz`
//! over newline-delimited JSON-RPC 2.0 on stdin/stdout using only the existing
//! workspace dependencies (`tokio`, `reqwest`, `serde`, `serde_json`, `tracing`).

pub mod dispatch;
pub mod http;
pub mod tools;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use dispatch::{
    build_gateway_request, build_query_string, encode_entity_segment, encode_path_segment,
    execute_http_request, format_gateway_json_value, format_gateway_response, redact_json_value,
    redact_secret, redact_secrets, resolve_target_base_url, tool_error_result, tool_ok_result,
    url_encode, GatewayRequest, HttpMethod, HOSTED_GATEWAY_URL, REQUEST_TIMEOUT,
};
#[allow(unused_imports)]
pub use tools::{
    all_tools, find_tool, is_core_tool, schema_for, tool_definitions, tool_definitions_for,
    ToolKind, ToolSpec, Toolset, CORE_TOOL_NAMES,
};

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;

pub(crate) const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "siera-research-gateway";
const DEFAULT_KEYS_FILE: &str = "/root/research-gateway-keys";

pub(crate) const JSONRPC_PARSE_ERROR: i64 = -32700;
pub(crate) const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub(crate) const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Credential source for authenticated `/v1/research/*` calls.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthSource {
    /// Static API key provided directly via `GATEWAY_API_KEY`.
    ApiKey(String),
    /// Dynamic agent lookup in a keys file (`GATEWAY_AGENT` + `GATEWAY_KEYS_FILE`),
    /// loaded on every authenticated request so key rotations take effect immediately.
    AgentKeyFile { agent: String, keys_file: String },
    /// No credentials configured.
    None,
}

impl fmt::Debug for AuthSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthSource::ApiKey(_) => f.write_str("ApiKey(<redacted>)"),
            AuthSource::AgentKeyFile { agent, keys_file } => f
                .debug_struct("AgentKeyFile")
                .field("agent", agent)
                .field("keys_file", keys_file)
                .field("key", &"<redacted>")
                .finish(),
            AuthSource::None => f.write_str("None"),
        }
    }
}

fn no_auth_message() -> String {
    "No gateway API key configured. Set GATEWAY_API_KEY, or set GATEWAY_AGENT (and optionally GATEWAY_KEYS_FILE)."
        .to_string()
}

impl AuthSource {
    /// Whether any credential source is configured.
    #[allow(dead_code)]
    pub fn is_configured(&self) -> bool {
        !matches!(self, AuthSource::None)
    }

    /// Resolve the active Bearer API key, reloading the keys file on demand for
    /// `AgentKeyFile` so key rotations take effect immediately without restart.
    pub fn resolve(&self) -> Result<String, String> {
        match self {
            AuthSource::ApiKey(key) => {
                let trimmed = key.trim();
                if trimmed.is_empty() {
                    Err(no_auth_message())
                } else {
                    Ok(trimmed.to_string())
                }
            }
            AuthSource::AgentKeyFile { agent, keys_file } => {
                match lookup_agent_key(keys_file, agent) {
                    Ok(Some(key)) => Ok(key),
                    Ok(None) => Err(format!(
                        "GATEWAY_AGENT '{}' was not found in keys file '{}'.",
                        agent, keys_file
                    )),
                    Err(err) => Err(format!("GATEWAY_AGENT '{}' is set, but {}", agent, err)),
                }
            }
            AuthSource::None => Err(no_auth_message()),
        }
    }
}

/// Runtime configuration for the MCP stdio server.
#[derive(Clone, Debug)]
pub struct McpConfig {
    /// Explicit base URL of the research-gateway HTTP server (no trailing slash).
    /// `None` when `GATEWAY_URL` is unset or empty; authenticated calls never
    /// fall back to another host automatically.
    pub gateway_url: Option<String>,
    /// Credential source for `/v1/research/*` calls.
    pub auth: AuthSource,
}

impl McpConfig {
    /// Create a configuration explicitly (primarily for tests and embedding).
    #[allow(dead_code)]
    pub fn new(gateway_url: Option<&str>, api_key: Option<String>) -> Self {
        let auth = match api_key {
            Some(k) if !k.trim().is_empty() => AuthSource::ApiKey(k.trim().to_string()),
            _ => AuthSource::None,
        };
        Self::with_auth_source(gateway_url, auth)
    }

    /// Create a configuration with an explicit [`AuthSource`].
    pub fn with_auth_source(gateway_url: Option<&str>, auth: AuthSource) -> Self {
        let auth = match auth {
            AuthSource::ApiKey(k) if k.trim().is_empty() => AuthSource::None,
            AuthSource::ApiKey(k) => AuthSource::ApiKey(k.trim().to_string()),
            other => other,
        };
        Self {
            gateway_url: normalize_gateway_url(gateway_url),
            auth,
        }
    }

    /// Resolve configuration from environment variables.
    ///
    /// - `GATEWAY_URL`: explicit base URL (trimmed of trailing `/`); when
    ///   unset/empty, `research_health` targets `https://tool.sieralabs.com`
    ///   while authenticated tools refuse to send credentials.
    /// - `GATEWAY_API_KEY`: direct API key (highest precedence).
    /// - `GATEWAY_AGENT` + `GATEWAY_KEYS_FILE` (default `/root/research-gateway-keys`):
    ///   resolves `name=<key>` dynamically from the keys file on each request.
    pub fn from_env() -> Self {
        let explicit_url = std::env::var("GATEWAY_URL").ok();
        let api_key_env = std::env::var("GATEWAY_API_KEY").ok();
        let agent_env = std::env::var("GATEWAY_AGENT").ok();
        let keys_file_env = std::env::var("GATEWAY_KEYS_FILE").ok();

        let auth = resolve_auth_source(
            api_key_env.as_deref(),
            agent_env.as_deref(),
            keys_file_env.as_deref(),
        );

        Self::with_auth_source(explicit_url.as_deref(), auth)
    }

    /// Whether an API key or agent keyfile source is configured.
    #[allow(dead_code)]
    pub fn has_api_key(&self) -> bool {
        self.auth.is_configured()
    }
}

/// Strip trailing slashes and surrounding whitespace from a gateway base URL.
pub fn normalize_base_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

/// Normalize an optional `GATEWAY_URL` into `Some(url)` only when non-empty.
pub fn normalize_gateway_url(raw: Option<&str>) -> Option<String> {
    raw.map(normalize_base_url).filter(|s| !s.is_empty())
}

/// Parse a `name=<key>` keys file, ignoring blank lines and `#` comments.
/// Keeps the first occurrence for each agent name.
pub fn parse_keys_content(content: &str) -> HashMap<String, String> {
    let mut keys = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((name, key)) = trimmed.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let key = key.trim();
        if !name.is_empty() && !key.is_empty() {
            keys.entry(name.to_string())
                .or_insert_with(|| key.to_string());
        }
    }
    keys
}

/// Read `keys_file` and return the key for `agent` without ever exposing key
/// material in errors.
pub fn lookup_agent_key(keys_file: &str, agent: &str) -> Result<Option<String>, String> {
    let content = std::fs::read_to_string(keys_file)
        .map_err(|e| format!("failed to read keys file '{}': {}", keys_file, e))?;
    let keys = parse_keys_content(&content);
    Ok(keys.get(agent).cloned())
}

/// Resolve an [`AuthSource`] from environment-style inputs.
pub fn resolve_auth_source(
    api_key_env: Option<&str>,
    agent_env: Option<&str>,
    keys_file_env: Option<&str>,
) -> AuthSource {
    if let Some(raw_key) = api_key_env {
        let key = raw_key.trim();
        if !key.is_empty() {
            return AuthSource::ApiKey(key.to_string());
        }
    }

    if let Some(raw_agent) = agent_env {
        let agent = raw_agent.trim();
        if !agent.is_empty() {
            let keys_file = keys_file_env
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_KEYS_FILE)
                .to_string();
            return AuthSource::AgentKeyFile {
                agent: agent.to_string(),
                keys_file,
            };
        }
    }

    AuthSource::None
}

pub(crate) enum EnvelopeOutcome {
    Request {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    Notification {
        method: String,
        params: Option<Value>,
    },
}

fn is_valid_jsonrpc_id(id: &Value) -> bool {
    match id {
        Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

fn canonical_id_key(id: &Value) -> Option<String> {
    if is_valid_jsonrpc_id(id) {
        serde_json::to_string(id).ok()
    } else {
        None
    }
}

pub(crate) fn validate_envelope(mut value: Value) -> Result<EnvelopeOutcome, Value> {
    let Some(obj) = value.as_object_mut() else {
        return Err(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected JSON object",
        ));
    };

    let id = match obj.remove("id") {
        None => None,
        Some(id_val) if is_valid_jsonrpc_id(&id_val) => Some(id_val),
        Some(_) => {
            return Err(jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'id' must be a string or integer",
            ));
        }
    };

    let jsonrpc_ok = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|v| v == "2.0");
    if !jsonrpc_ok {
        return Err(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: 'jsonrpc' must be \"2.0\"",
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
        .map(ToString::to_string)
    else {
        return Err(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: missing non-empty string 'method'",
        ));
    };

    let params = obj.remove("params");

    match id {
        Some(id) => Ok(EnvelopeOutcome::Request { id, method, params }),
        None => Ok(EnvelopeOutcome::Notification { method, params }),
    }
}

/// MCP JSON-RPC tool server backed by the research-gateway HTTP API.
pub struct McpServer {
    config: McpConfig,
    client: reqwest::Client,
}

impl McpServer {
    /// Construct an `McpServer` with a default `reqwest::Client`.
    pub fn new(config: McpConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!(
                "siera-research-gateway-mcp/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { config, client }
    }

    /// Construct an `McpServer` with a caller-supplied `reqwest::Client`.
    #[allow(dead_code)]
    pub fn with_client(config: McpConfig, client: reqwest::Client) -> Self {
        Self { config, client }
    }

    /// Access the server configuration.
    #[allow(dead_code)]
    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    /// Handle one newline-delimited JSON-RPC 2.0 line.
    ///
    /// Returns `None` for notifications (valid JSON-RPC 2.0 objects with no
    /// `"id"` field), or `Some(response)` for requests and parse/validation errors.
    #[allow(dead_code)]
    pub async fn handle_line(&self, line: &str) -> Option<Value> {
        let value: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {}", err),
                ));
            }
        };
        self.handle_value(value).await
    }

    /// Handle a parsed JSON-RPC 2.0 message value.
    #[allow(dead_code)]
    pub async fn handle_value(&self, value: Value) -> Option<Value> {
        match validate_envelope(value) {
            Err(err_resp) => Some(err_resp),
            Ok(EnvelopeOutcome::Notification { method, .. }) => {
                tracing::debug!(method = %method, "mcp notification handled");
                None
            }
            Ok(EnvelopeOutcome::Request { id, method, params }) => {
                Some(self.dispatch_request(id, &method, params.as_ref()).await)
            }
        }
    }

    async fn dispatch_request(&self, req_id: Value, method: &str, params: Option<&Value>) -> Value {
        match method {
            "initialize" => jsonrpc_ok_resp(req_id, initialize_result()),
            "ping" => jsonrpc_ok_resp(req_id, json!({})),
            "tools/list" => jsonrpc_ok_resp(
                req_id,
                json!({
                    "tools": tool_definitions_for(Toolset::from_env())
                }),
            ),
            "tools/call" => self.handle_tools_call(req_id, params).await,
            other => jsonrpc_error(
                req_id,
                JSONRPC_METHOD_NOT_FOUND,
                format!("Method not found: {}", other),
            ),
        }
    }

    async fn handle_tools_call(&self, req_id: Value, params: Option<&Value>) -> Value {
        let dispatch = match prepare_tool_call(params) {
            Ok(req) => req,
            Err((code, msg)) => return jsonrpc_error(req_id, code, msg),
        };

        let result = self.execute_gateway_request(dispatch).await;
        jsonrpc_ok_resp(req_id, result)
    }

    /// Execute a built [`GatewayRequest`] using this server's client and config.
    pub async fn execute_gateway_request(&self, dispatch: GatewayRequest) -> Value {
        execute_http_request(
            &self.client,
            self.config.gateway_url.as_deref(),
            &self.config.auth,
            dispatch,
        )
        .await
    }
}

struct InFlightRequest {
    token: u64,
    abort_handle: tokio::task::AbortHandle,
    cancelled: Arc<AtomicBool>,
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &AsyncMutex<W>,
    resp: &Value,
) -> std::io::Result<()> {
    let encoded = serde_json::to_string(resp)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut guard = writer.lock().await;
    guard.write_all(encoded.as_bytes()).await?;
    guard.write_all(b"\n").await?;
    guard.flush().await
}

/// Run the MCP stdio loop against process stdin/stdout.
///
/// Reads configuration from the environment and processes newline-delimited
/// JSON-RPC 2.0 requests until stdin reaches EOF. Returns `Err` on stdio I/O failure.
pub async fn run_mcp_stdio() -> Result<(), String> {
    let config = McpConfig::from_env();
    let server = Arc::new(McpServer::new(config));
    run_stdio_loop(server, tokio::io::stdin(), tokio::io::stdout())
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "mcp stdio loop terminated with I/O error");
            format!("stdio I/O error: {}", err)
        })
}

/// Process newline-delimited JSON-RPC 2.0 messages from `reader` and write
/// responses to `writer` until EOF, running tool requests concurrently while
/// handling `ping` and `notifications/cancelled` immediately.
pub async fn run_stdio_loop<R, W>(
    server: Arc<McpServer>,
    reader: R,
    writer: W,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let writer = Arc::new(AsyncMutex::new(writer));
    let in_flight: Arc<StdMutex<HashMap<String, InFlightRequest>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let write_error: Arc<StdMutex<Option<std::io::Error>>> = Arc::new(StdMutex::new(None));
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut next_token: u64 = 1;

    let mut lines = BufReader::new(reader).lines();
    loop {
        handles.retain(|h| !h.is_finished());
        if let Some(err) = write_error.lock().unwrap().take() {
            for handle in handles {
                handle.abort();
            }
            return Err(err);
        }

        let Some(line) = lines.next_line().await? else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }

        let value: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {}", err),
                );
                write_json_line(&writer, &resp).await?;
                continue;
            }
        };

        match validate_envelope(value) {
            Err(err_resp) => {
                write_json_line(&writer, &err_resp).await?;
            }
            Ok(EnvelopeOutcome::Notification { method, params }) => {
                if method == "notifications/cancelled" {
                    if let Some(id_key) = params
                        .as_ref()
                        .and_then(|p| p.get("requestId"))
                        .and_then(canonical_id_key)
                    {
                        if let Some(entry) = in_flight.lock().unwrap().remove(&id_key) {
                            entry.cancelled.store(true, Ordering::Release);
                            entry.abort_handle.abort();
                        }
                    }
                } else {
                    tracing::debug!(method = %method, "mcp notification handled");
                }
            }
            Ok(EnvelopeOutcome::Request { id, method, params }) => {
                if method == "ping" {
                    let resp = jsonrpc_ok_resp(id, json!({}));
                    write_json_line(&writer, &resp).await?;
                    continue;
                }

                let Some(id_key) = canonical_id_key(&id) else {
                    let resp = jsonrpc_error(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        "Invalid Request: 'id' must be a string or integer",
                    );
                    write_json_line(&writer, &resp).await?;
                    continue;
                };

                let token = next_token;
                next_token = next_token.wrapping_add(1);
                let cancelled = Arc::new(AtomicBool::new(false));

                let mut guard = in_flight.lock().unwrap();
                let handle = tokio::spawn({
                    let server = Arc::clone(&server);
                    let writer = Arc::clone(&writer);
                    let in_flight = Arc::clone(&in_flight);
                    let write_error = Arc::clone(&write_error);
                    let cancelled = Arc::clone(&cancelled);
                    let id_key = id_key.clone();
                    async move {
                        let resp = server.dispatch_request(id, &method, params.as_ref()).await;
                        {
                            let mut map = in_flight.lock().unwrap();
                            if let Some(entry) = map.get(&id_key) {
                                if entry.token == token {
                                    map.remove(&id_key);
                                }
                            }
                        }
                        if cancelled.load(Ordering::Acquire) {
                            return;
                        }
                        if let Err(err) = write_json_line(&writer, &resp).await {
                            let mut err_guard = write_error.lock().unwrap();
                            if err_guard.is_none() {
                                *err_guard = Some(err);
                            }
                        }
                    }
                });
                guard.insert(
                    id_key,
                    InFlightRequest {
                        token,
                        abort_handle: handle.abort_handle(),
                        cancelled,
                    },
                );
                drop(guard);
                handles.push(handle);
            }
        }
    }

    for handle in handles {
        let _ = handle.await;
    }
    if let Some(err) = write_error.lock().unwrap().take() {
        return Err(err);
    }
    Ok(())
}

pub(crate) fn initialize_result() -> Value {
    initialize_result_for(MCP_PROTOCOL_VERSION)
}

pub(crate) fn initialize_result_for(protocol_version: &str) -> Value {
    json!({
        "protocolVersion": protocol_version,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

pub(crate) fn prepare_tool_call(params: Option<&Value>) -> Result<GatewayRequest, (i64, String)> {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return Err((
            JSONRPC_INVALID_PARAMS,
            "Invalid params: expected JSON object".to_string(),
        ));
    };

    let Some(tool_name) = params_obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            JSONRPC_INVALID_PARAMS,
            "Invalid params: missing non-empty tool 'name'".to_string(),
        ));
    };

    let args_obj: Map<String, Value> = match params_obj.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            return Err((
                JSONRPC_INVALID_PARAMS,
                "Invalid params: 'arguments' must be an object".to_string(),
            ));
        }
    };

    let Some(spec) = find_tool(tool_name) else {
        return Err((
            JSONRPC_INVALID_PARAMS,
            format!("Unknown tool: {}", tool_name),
        ));
    };

    build_gateway_request(spec, &args_obj).map_err(|msg| (JSONRPC_INVALID_PARAMS, msg))
}

pub(crate) fn jsonrpc_ok_resp(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub(crate) fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}
