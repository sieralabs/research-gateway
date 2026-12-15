//! Model Context Protocol (MCP) stdio server for the Siera Research Gateway.
//!
//! Exposes the authenticated `/v1/research/*` HTTP endpoints and `/healthz`
//! over newline-delimited JSON-RPC 2.0 on stdin/stdout using only the existing
//! workspace dependencies (`tokio`, `reqwest`, `serde`, `serde_json`, `tracing`).

use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "siera-research-gateway";
const HOSTED_GATEWAY_URL: &str = "https://tool.sieralabs.com";
const DEFAULT_KEYS_FILE: &str = "/root/research-gateway-keys";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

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

fn resolve_target_base_url(
    gateway_url: Option<&str>,
    requires_auth: bool,
) -> Result<&str, &'static str> {
    if requires_auth {
        gateway_url.ok_or(
            "GATEWAY_URL must be explicitly set (e.g. http://127.0.0.1:3100 or https://tool.sieralabs.com) before sending credentials",
        )
    } else {
        Ok(gateway_url.unwrap_or(HOSTED_GATEWAY_URL))
    }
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

/// RFC 3986 percent-encoder for URL path segments and query components.
/// Unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) pass through;
/// all other bytes are encoded as `%XX` uppercase hex.
pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Validate a single URL path segment (rejects empty values and path traversal
/// such as `/`, `\`, `\0`, `.`, or `..`) and return its percent-encoded form.
fn encode_path_segment(raw: &str, field_name: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("'{}' must be a non-empty string", field_name));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!(
            "'{}' contains invalid path characters or traversal sequence",
            field_name
        ));
    }
    Ok(url_encode(trimmed))
}

/// Validate and percent-encode an entity name path segment. Allows `/` (encoded
/// as `%2F`) and embedded `..` (e.g. `@acme/widget`, `Acme..Labs`), rejecting
/// only empty/whitespace-only names, exact `.` or `..`, `\`, or `\0`.
fn encode_entity_segment(raw: &str, field_name: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("'{}' must be a non-empty string", field_name));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(format!(
            "'{}' contains invalid path characters or traversal sequence",
            field_name
        ));
    }
    Ok(url_encode(trimmed))
}

fn build_query_string(params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let joined: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect();
    format!("?{}", joined.join("&"))
}

fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(key) if !key.is_empty() && text.contains(key) => text.replace(key, "[REDACTED]"),
        _ => text.to_string(),
    }
}

/// Recursively redact `secret` inside JSON string values and object keys
/// before `serde_json` serializes/escapes them.
fn redact_json_value(val: &mut Value, secret: &str) {
    if secret.is_empty() {
        return;
    }
    match val {
        Value::String(s) => {
            if s.contains(secret) {
                *s = s.replace(secret, "[REDACTED]");
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_value(item, secret);
            }
        }
        Value::Object(map) => {
            let old_map = std::mem::take(map);
            for (k, mut v) in old_map {
                let new_key = if k.contains(secret) {
                    k.replace(secret, "[REDACTED]")
                } else {
                    k
                };
                redact_json_value(&mut v, secret);
                map.insert(new_key, v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

enum EnvelopeOutcome {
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

fn validate_envelope(mut value: Value) -> Result<EnvelopeOutcome, Value> {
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
            "initialize" => jsonrpc_ok_resp(
                req_id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => jsonrpc_ok_resp(req_id, json!({})),
            "tools/list" => jsonrpc_ok_resp(
                req_id,
                json!({
                    "tools": tool_definitions()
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
        let Some(params_obj) = params.and_then(Value::as_object) else {
            return jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: expected JSON object",
            );
        };

        let Some(tool_name) = params_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: missing non-empty tool 'name'",
            );
        };

        let args_obj: Map<String, Value> = match params_obj.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                return jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: 'arguments' must be an object",
                );
            }
        };

        let Some(spec) = find_tool(tool_name) else {
            return jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                format!("Unknown tool: {}", tool_name),
            );
        };

        let dispatch = match build_gateway_request(spec, &args_obj) {
            Ok(req) => req,
            Err(msg) => {
                return jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, msg);
            }
        };

        let result = self.execute_gateway_request(dispatch).await;
        jsonrpc_ok_resp(req_id, result)
    }

    async fn execute_gateway_request(&self, dispatch: GatewayRequest) -> Value {
        let base_url = match resolve_target_base_url(
            self.config.gateway_url.as_deref(),
            dispatch.requires_auth,
        ) {
            Ok(url) => url,
            Err(msg) => return tool_error_result(msg),
        };
        let api_key = if dispatch.requires_auth {
            match self.config.auth.resolve() {
                Ok(k) => Some(k),
                Err(msg) => return tool_error_result(&msg),
            }
        } else {
            None
        };

        let full_url = format!("{}{}", base_url, dispatch.path_and_query);
        let mut req = match dispatch.method {
            HttpMethod::Get => self.client.get(&full_url),
            HttpMethod::Post => self.client.post(&full_url),
        };

        if let Some(key) = api_key.as_deref() {
            req = req.bearer_auth(key);
        }

        if let Some(body) = dispatch.json_body {
            req = req.json(&body);
        }

        let secret = api_key.as_deref();
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                let safe_msg = redact_secret(&format!("Gateway request failed: {}", err), secret);
                return tool_error_result(&safe_msg);
            }
        };

        let status = resp.status();
        let link_header = resp
            .headers()
            .get(reqwest::header::LINK)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| redact_secret(s, secret));

        let raw_body = match resp.text().await {
            Ok(t) => t,
            Err(err) => {
                let safe_msg = redact_secret(
                    &format!(
                        "Failed to read gateway response (HTTP {}): {}",
                        status.as_u16(),
                        err
                    ),
                    secret,
                );
                return tool_error_result(&safe_msg);
            }
        };

        let formatted = match serde_json::from_str::<Value>(&raw_body) {
            Ok(mut parsed) => {
                if let Some(secret_str) = secret {
                    redact_json_value(&mut parsed, secret_str);
                }
                if let Some(link) = &link_header {
                    if let Value::Object(map) = &mut parsed {
                        map.entry("link_header".to_string())
                            .or_insert_with(|| Value::String(link.clone()));
                        serde_json::to_string_pretty(&parsed).unwrap_or(raw_body)
                    } else {
                        let pretty = serde_json::to_string_pretty(&parsed).unwrap_or(raw_body);
                        format!("Link: {}\n\n{}", link, pretty)
                    }
                } else {
                    serde_json::to_string_pretty(&parsed).unwrap_or(raw_body)
                }
            }
            Err(_) if !raw_body.trim().is_empty() => {
                if let Some(link) = &link_header {
                    format!("Link: {}\n\n{}", link, raw_body)
                } else {
                    raw_body
                }
            }
            Err(_) => {
                if let Some(link) = &link_header {
                    format!("Link: {}\n\nHTTP {}", link, status.as_u16())
                } else {
                    format!("HTTP {}", status.as_u16())
                }
            }
        };
        let safe_text = redact_secret(&formatted, secret);

        let is_error = !status.is_success();
        if is_error {
            tool_error_result(&safe_text)
        } else {
            tool_ok_result(&safe_text)
        }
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

// ---------------------------------------------------------------------------
// JSON-RPC / MCP result helpers
// ---------------------------------------------------------------------------

fn jsonrpc_ok_resp(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn tool_ok_result(text: &str) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": false,
    })
}

fn tool_error_result(text: &str) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": true,
    })
}

// ---------------------------------------------------------------------------
// Tool catalog & request mapping
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum HttpMethod {
    Get,
    Post,
}

#[derive(Clone, Copy)]
enum ToolKind {
    Health,
    Search,
    Fetch,
    Batch,
    EvidenceList,
    EvidenceCreate,
    EvidenceSearch,
    Extract,
    ProfilesCompare,
    WatchList,
    WatchCreate,
    WatchChanges,
    SocialX,
    History,
    Map,
    EntityGet,
    AdvisoryScan,
    Summarize,
    Metrics,
}

struct ToolSpec {
    name: &'static str,
    description: &'static str,
    kind: ToolKind,
}

struct GatewayRequest {
    method: HttpMethod,
    path_and_query: String,
    requires_auth: bool,
    json_body: Option<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpToolDef {
    name: &'static str,
    description: &'static str,
    input_schema: Value,
}

const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "research_health",
        description: "Check research-gateway liveness (GET /healthz, no authentication required).",
        kind: ToolKind::Health,
    },
    ToolSpec {
        name: "research_search",
        description: "Search the web via the gateway (POST /v1/research/search).",
        kind: ToolKind::Search,
    },
    ToolSpec {
        name: "research_fetch",
        description: "Fetch and extract a single web page as markdown or raw body (POST /v1/research/fetch).",
        kind: ToolKind::Fetch,
    },
    ToolSpec {
        name: "research_batch",
        description: "Run up to 20 mixed search/fetch operations in one request (POST /v1/research/batch).",
        kind: ToolKind::Batch,
    },
    ToolSpec {
        name: "research_evidence_list",
        description: "List or query stored evidence rows (GET /v1/research/evidence).",
        kind: ToolKind::EvidenceList,
    },
    ToolSpec {
        name: "research_evidence_create",
        description: "Create a manual evidence record in the gateway store (POST /v1/research/evidence).",
        kind: ToolKind::EvidenceCreate,
    },
    ToolSpec {
        name: "research_evidence_search",
        description: "Full-text search over stored evidence (POST /v1/research/evidence/search).",
        kind: ToolKind::EvidenceSearch,
    },
    ToolSpec {
        name: "research_extract",
        description: "Extract typed competitor/project/company profiles from URLs (POST /v1/research/extract).",
        kind: ToolKind::Extract,
    },
    ToolSpec {
        name: "research_profiles_compare",
        description: "Compare extracted profiles side-by-side by profile IDs (GET /v1/research/profiles/compare).",
        kind: ToolKind::ProfilesCompare,
    },
    ToolSpec {
        name: "research_watch_list",
        description: "List the authenticated agent's page and topic watches (GET /v1/research/watch).",
        kind: ToolKind::WatchList,
    },
    ToolSpec {
        name: "research_watch_create",
        description: "Create a page or topic watch (POST /v1/research/watch).",
        kind: ToolKind::WatchCreate,
    },
    ToolSpec {
        name: "research_watch_changes",
        description: "Fetch changes detected for a watch ID (GET /v1/research/watch/{id}/changes).",
        kind: ToolKind::WatchChanges,
    },
    ToolSpec {
        name: "research_social_x",
        description: "Search X (Twitter) posts with engagement counts (POST /v1/research/social/x).",
        kind: ToolKind::SocialX,
    },
    ToolSpec {
        name: "research_history",
        description: "Query Wayback CDX archive snapshots for a URL (POST /v1/research/history).",
        kind: ToolKind::History,
    },
    ToolSpec {
        name: "research_map",
        description: "Map URLs and path-prefix groups on a site (POST /v1/research/map).",
        kind: ToolKind::Map,
    },
    ToolSpec {
        name: "research_entity_get",
        description: "Get alias-resolved entity rollup, evidence, and counts (GET /v1/research/entity/{name}).",
        kind: ToolKind::EntityGet,
    },
    ToolSpec {
        name: "research_advisory_scan",
        description: "Scan a Cargo.lock or SBOM against OSV and CISA KEV advisories (POST /v1/research/advisory/scan).",
        kind: ToolKind::AdvisoryScan,
    },
    ToolSpec {
        name: "research_summarize",
        description: "Summarize or group stored evidence IDs with validated citations (POST /v1/research/summarize).",
        kind: ToolKind::Summarize,
    },
    ToolSpec {
        name: "research_metrics",
        description: "Read gateway per-route metrics and Firecrawl credit usage (GET /v1/research/metrics).",
        kind: ToolKind::Metrics,
    },
];

fn find_tool(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

fn tool_definitions() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|spec| {
            let def = McpToolDef {
                name: spec.name,
                description: spec.description,
                input_schema: schema_for(spec.kind),
            };
            serde_json::to_value(def).unwrap_or_else(|_| json!({}))
        })
        .collect()
}

fn schema_for(kind: ToolKind) -> Value {
    match kind {
        ToolKind::Health | ToolKind::WatchList | ToolKind::Metrics => json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        ToolKind::Search => json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Search query string (required, non-empty)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "description": "Maximum results to return (default 10, max 50)." },
                "site": { "type": "string", "description": "Optional domain or domain+path filter." },
                "published_after": { "type": "string", "description": "Optional YYYY-MM-DD or ISO 8601 lower bound." },
                "published_before": { "type": "string", "description": "Optional YYYY-MM-DD or ISO 8601 upper bound." },
                "indexed_after": { "type": "string", "description": "Optional YYYY-MM-DD or ISO 8601 acquisition lower bound." },
                "indexed_before": { "type": "string", "description": "Optional YYYY-MM-DD or ISO 8601 acquisition upper bound." },
                "exclude_domains": { "type": "array", "items": { "type": "string" }, "description": "Domains to exclude from results." },
                "mode": { "type": "string", "description": "Optional provider retrieval mode (e.g. 'fast')." },
                "snippet_max_length": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Maximum snippet length in characters." },
                "sort": { "type": "string", "enum": ["relevance", "freshness"], "description": "Result ordering." },
                "offset": { "type": "integer", "minimum": 0, "description": "Zero-based result offset." }
            },
            "required": ["query"],
            "additionalProperties": false
        }),
        ToolKind::Fetch => json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Absolute http/https URL to fetch (required)." },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400, "description": "Freshness bound in seconds; 0 forces a live fetch." },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "description": "Maximum links to return (default 50, 0 for none)." },
                "raw": { "type": "boolean", "description": "Return raw response body without markdown extraction." },
                "offset": { "type": "integer", "minimum": 0, "description": "Zero-based character offset into fetched content." },
                "max_chars": { "type": "integer", "minimum": 1, "description": "Characters to return in this window." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::Batch => json!({
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "oneOf": [
                            {
                                "type": "object",
                                "description": "Fetch item requiring 'url'.",
                                "properties": {
                                    "url": { "type": "string", "description": "Absolute http/https URL to fetch (required)." },
                                    "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                                    "links": { "type": "integer", "minimum": 0, "maximum": 1000 },
                                    "raw": { "type": "boolean" },
                                    "offset": { "type": "integer", "minimum": 0 },
                                    "max_chars": { "type": "integer", "minimum": 1 }
                                },
                                "required": ["url"],
                                "additionalProperties": false
                            },
                            {
                                "type": "object",
                                "description": "Search item requiring 'query'.",
                                "properties": {
                                    "query": { "type": "string", "description": "Search query string (required)." },
                                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                                    "site": { "type": "string" },
                                    "published_after": { "type": "string" },
                                    "published_before": { "type": "string" },
                                    "indexed_after": { "type": "string" },
                                    "indexed_before": { "type": "string" },
                                    "exclude_domains": { "type": "array", "items": { "type": "string" } },
                                    "mode": { "type": "string" },
                                    "snippet_max_length": { "type": "integer", "minimum": 1, "maximum": 10000 },
                                    "sort": { "type": "string", "enum": ["relevance", "freshness"] },
                                    "offset": { "type": "integer", "minimum": 0 }
                                },
                                "required": ["query"],
                                "additionalProperties": false
                            }
                        ]
                    },
                    "description": "Explicit search/fetch operation items (each item must specify either 'url' or 'query')."
                },
                "urls": { "type": "array", "items": { "type": "string" }, "description": "Shorthand list of URLs to fetch." },
                "queries": { "type": "array", "items": { "type": "string" }, "description": "Shorthand list of search queries." },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000 },
                "raw": { "type": "boolean" },
                "offset": { "type": "integer", "minimum": 0 },
                "max_chars": { "type": "integer", "minimum": 1 }
            },
            "additionalProperties": false
        }),
        ToolKind::EvidenceList => json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum rows to return (1-50 for plain list; 1-100 when an intel filter such as scope/entity/source/host/q/url/url_contains is set)." },
                "scope": { "type": "string", "enum": ["own", "team", "all"], "description": "Visibility scope." },
                "entity": { "type": "string", "description": "Filter by entity name." },
                "source": { "type": "string", "description": "Filter by source tag." },
                "host": { "type": "string", "description": "Exact host filter." },
                "q": { "type": "string", "description": "Word-search query over evidence." },
                "url": { "type": "string", "description": "Exact URL lookup (comma-separated supported)." },
                "url_contains": { "type": "string", "description": "Case-insensitive URL/path substring filter." },
                "since": { "type": "integer", "description": "Unix timestamp (seconds) lower bound. Applies only to list/scoped reads (cannot be combined with 'q' or 'url')." }
            },
            "additionalProperties": false
        }),
        ToolKind::EvidenceCreate => json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Evidence source URL (required)." },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "markdown": { "type": "string" },
                "source": { "type": "string" },
                "share": { "type": "string", "enum": ["private", "team"], "description": "Visibility ('private' or 'team')." },
                "entity": { "type": "string", "description": "Optional entity tag." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::EvidenceSearch => json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Full-text search query over stored evidence (required)." },
                "workspace": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1 }
            },
            "required": ["query"],
            "additionalProperties": false
        }),
        ToolKind::Extract => json!({
            "type": "object",
            "properties": {
                "urls": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "URLs to profile (required)." },
                "profile": { "type": "string", "enum": ["hackathon", "project", "company", "custom"], "description": "Extraction preset or 'custom'." },
                "schema": { "type": "object", "description": "Custom JSON schema (used when profile is 'custom')." }
            },
            "required": ["urls"],
            "additionalProperties": false
        }),
        ToolKind::ProfilesCompare => json!({
            "type": "object",
            "properties": {
                "ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 2,
                    "description": "Two or more extracted profile IDs to compare."
                }
            },
            "required": ["ids"],
            "additionalProperties": false
        }),
        ToolKind::WatchCreate => json!({
            "type": "object",
            "properties": {
                "kind": { "type": "string", "enum": ["page", "topic"], "description": "Watch kind: 'page' or 'topic' (required)." },
                "url": { "type": "string", "description": "Target URL (required for 'page' watch)." },
                "query": { "type": "string", "description": "Target query (required for 'topic' watch)." },
                "domains": { "type": "array", "items": { "type": "string" }, "description": "Domain allowlist (topic watches)." },
                "watch_for": { "type": "string", "enum": ["content", "links", "text"], "description": "Change signal (page watches)." },
                "sensitivity": { "type": "string", "enum": ["meaningful", "any"], "description": "Diff sensitivity (page watches)." },
                "interval": { "type": "string", "description": "Poll interval (e.g. '10m', '6h', '1d')." },
                "min_importance": { "type": "integer", "minimum": 1, "maximum": 5, "description": "Importance floor 1..=5 (topic watches)." },
                "name": { "type": "string", "description": "Optional display name." }
            },
            "required": ["kind"],
            "oneOf": [
                {
                    "properties": { "kind": { "const": "page" } },
                    "required": ["kind", "url"]
                },
                {
                    "properties": { "kind": { "const": "topic" } },
                    "required": ["kind", "query"]
                }
            ],
            "additionalProperties": false
        }),
        ToolKind::WatchChanges => json!({
            "type": "object",
            "properties": {
                "id": { "type": "string", "description": "Watch ID (required)." },
                "limit": { "type": "integer", "minimum": 1, "description": "Maximum change items to return." },
                "cursor": { "type": "string", "description": "Pagination cursor from a previous response." }
            },
            "required": ["id"],
            "additionalProperties": false
        }),
        ToolKind::SocialX => json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Keywords, handle, or phrase to search (required)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 25, "description": "Maximum posts (default 10, max 25)." },
                "since": { "type": "string", "description": "Inclusive YYYY-MM-DD lower bound." },
                "until": { "type": "string", "description": "Inclusive YYYY-MM-DD upper bound." },
                "lang": { "type": "string", "description": "ISO language code (2-3 ASCII letters)." },
                "min_engagement": { "type": "integer", "minimum": 0, "description": "Minimum likes + reposts + replies." }
            },
            "required": ["query"],
            "additionalProperties": false
        }),
        ToolKind::History => json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Absolute http(s) URL (required)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum snapshots (default 20, max 200)." },
                "from": { "type": "string", "description": "Optional YYYY-MM-DD or YYYYMMDD lower bound." },
                "to": { "type": "string", "description": "Optional YYYY-MM-DD or YYYYMMDD upper bound." },
                "collapse": { "type": "string", "enum": ["digest", "urlkey", "none"], "description": "Snapshot collapsing mode." },
                "nearest_to": { "type": "string", "description": "Target timestamp (YYYY-MM-DD or YYYYMMDDHHMMSS)." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::Map => json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Absolute http(s) site or page URL (required)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum links (default 100, max 1000)." },
                "mode": { "type": "string", "enum": ["map", "sitemap"], "description": "Discovery mode ('map' or 'sitemap')." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::EntityGet => json!({
            "type": "object",
            "properties": {
                "name": { "type": "string", "description": "Entity name or alias (required)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum evidence hits." },
                "scope": { "type": "string", "enum": ["own", "team", "all"], "description": "Visibility scope." }
            },
            "required": ["name"],
            "additionalProperties": false
        }),
        ToolKind::AdvisoryScan => json!({
            "type": "object",
            "properties": {
                "cargo_lock": { "type": "string", "description": "Contents of Cargo.lock to scan." },
                "sbom": { "description": "SBOM JSON object or JSON-encoded string." }
            },
            "additionalProperties": false
        }),
        ToolKind::Summarize => json!({
            "type": "object",
            "properties": {
                "evidence_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "description": "Stored evidence IDs to summarize (required, max 10 distinct IDs)."
                },
                "task": {
                    "type": "string",
                    "enum": ["ringkas", "kelompokkan_duplikat", "draf_triase"],
                    "description": "Summarization task."
                }
            },
            "required": ["evidence_ids"],
            "additionalProperties": false
        }),
    }
}

fn require_non_empty_str<'a>(args: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    match args.get(field).and_then(Value::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(format!(
            "Invalid params: '{}' must be a non-empty string",
            field
        )),
    }
}

fn require_non_empty_string_array(
    args: &Map<String, Value>,
    field: &str,
) -> Result<Vec<String>, String> {
    let Some(arr) = args.get(field).and_then(Value::as_array) else {
        return Err(format!(
            "Invalid params: '{}' must be a non-empty array of strings",
            field
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(format!(
                "Invalid params: every item in '{}' must be a non-empty string",
                field
            ));
        };
        out.push(s.to_string());
    }
    if out.is_empty() {
        return Err(format!(
            "Invalid params: '{}' must contain at least one item",
            field
        ));
    }
    Ok(out)
}

fn push_optional_str_query(
    args: &Map<String, Value>,
    key: &'static str,
    params: &mut Vec<(&'static str, String)>,
) -> Result<(), String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) => {
            if !s.is_empty() {
                params.push((key, s.clone()));
            }
            Ok(())
        }
        Some(_) => Err(format!("Invalid params: '{}' must be a string", key)),
    }
}

fn push_optional_i64_query(
    args: &Map<String, Value>,
    key: &'static str,
    params: &mut Vec<(&'static str, String)>,
) -> Result<(), String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Number(n)) => {
            if let Some(v) = n.as_i64() {
                params.push((key, v.to_string()));
                Ok(())
            } else {
                Err(format!("Invalid params: '{}' must be an integer", key))
            }
        }
        Some(_) => Err(format!("Invalid params: '{}' must be an integer", key)),
    }
}

fn push_optional_u64_query(
    args: &Map<String, Value>,
    key: &'static str,
    params: &mut Vec<(&'static str, String)>,
) -> Result<(), String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Number(n)) => {
            if let Some(v) = n.as_u64() {
                params.push((key, v.to_string()));
                Ok(())
            } else {
                Err(format!(
                    "Invalid params: '{}' must be a non-negative integer",
                    key
                ))
            }
        }
        Some(_) => Err(format!(
            "Invalid params: '{}' must be a non-negative integer",
            key
        )),
    }
}

fn build_gateway_request(
    spec: &ToolSpec,
    args: &Map<String, Value>,
) -> Result<GatewayRequest, String> {
    match spec.kind {
        ToolKind::Health => Ok(GatewayRequest {
            method: HttpMethod::Get,
            path_and_query: "/healthz".to_string(),
            requires_auth: false,
            json_body: None,
        }),
        ToolKind::Search => {
            require_non_empty_str(args, "query")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/search".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Fetch => {
            require_non_empty_str(args, "url")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/fetch".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Batch => {
            let items = match args.get("items") {
                None | Some(Value::Null) => None,
                Some(Value::Array(arr)) => Some(arr),
                Some(_) => {
                    return Err("Invalid params: 'items' must be an array".to_string());
                }
            };
            if let Some(arr) = items {
                for (idx, item) in arr.iter().enumerate() {
                    let Some(obj) = item.as_object() else {
                        return Err(format!(
                            "Invalid params: 'items[{}]' must be an object",
                            idx
                        ));
                    };
                    let has_url = obj
                        .get("url")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    let has_query = obj
                        .get("query")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if has_url == has_query {
                        return Err(format!(
                            "Invalid params: 'items[{}]' must provide exactly one non-empty 'url' or 'query'",
                            idx
                        ));
                    }
                }
            }
            let has_items = items.is_some_and(|a| !a.is_empty());
            let has_urls = args
                .get("urls")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            let has_queries = args
                .get("queries")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if !has_items && !has_urls && !has_queries {
                return Err(
                    "Invalid params: at least one non-empty 'items', 'urls', or 'queries' array is required"
                        .to_string(),
                );
            }
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/batch".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::EvidenceList => {
            let mut params = Vec::new();
            push_optional_u64_query(args, "limit", &mut params)?;
            push_optional_i64_query(args, "since", &mut params)?;
            push_optional_str_query(args, "scope", &mut params)?;
            push_optional_str_query(args, "entity", &mut params)?;
            push_optional_str_query(args, "source", &mut params)?;
            push_optional_str_query(args, "host", &mut params)?;
            push_optional_str_query(args, "q", &mut params)?;
            push_optional_str_query(args, "url", &mut params)?;
            push_optional_str_query(args, "url_contains", &mut params)?;

            let has_q = params
                .iter()
                .any(|(k, v)| *k == "q" && !v.trim().is_empty());
            let has_url = params
                .iter()
                .any(|(k, v)| *k == "url" && !v.trim().is_empty());
            let has_since = params.iter().any(|(k, _)| *k == "since");
            if has_since && (has_q || has_url) {
                return Err(
                    "Invalid params: 'since' applies only to list/scoped reads and cannot be combined with 'q' or 'url'"
                        .to_string(),
                );
            }

            let has_intel_filter = params.iter().any(|(k, v)| {
                matches!(
                    *k,
                    "q" | "url" | "host" | "entity" | "source" | "scope" | "url_contains"
                ) && !v.is_empty()
            });
            if let Some(limit) = args
                .get("limit")
                .and_then(|v| (!v.is_null()).then_some(v))
                .and_then(Value::as_u64)
            {
                let max_limit = if has_intel_filter { 100 } else { 50 };
                if limit == 0 || limit > max_limit {
                    return Err(format!(
                        "Invalid params: 'limit' must be between 1 and {} ({})",
                        max_limit,
                        if has_intel_filter {
                            "intel filtered read"
                        } else {
                            "plain list without intel filters"
                        }
                    ));
                }
            }

            Ok(GatewayRequest {
                method: HttpMethod::Get,
                path_and_query: format!("/v1/research/evidence{}", build_query_string(&params)),
                requires_auth: true,
                json_body: None,
            })
        }
        ToolKind::EvidenceCreate => {
            require_non_empty_str(args, "url")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/evidence".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::EvidenceSearch => {
            require_non_empty_str(args, "query")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/evidence/search".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Extract => {
            require_non_empty_string_array(args, "urls")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/extract".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::ProfilesCompare => {
            let ids = match args.get("ids") {
                Some(Value::Array(_)) => require_non_empty_string_array(args, "ids")?,
                Some(Value::String(raw)) => {
                    let parsed: Vec<String> = raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect();
                    if parsed.is_empty() {
                        return Err("Invalid params: 'ids' must not be empty".to_string());
                    }
                    parsed
                }
                _ => {
                    return Err("Invalid params: 'ids' must be an array of profile IDs".to_string());
                }
            };
            let query = build_query_string(&[("ids", ids.join(","))]);
            Ok(GatewayRequest {
                method: HttpMethod::Get,
                path_and_query: format!("/v1/research/profiles/compare{}", query),
                requires_auth: true,
                json_body: None,
            })
        }
        ToolKind::WatchList => Ok(GatewayRequest {
            method: HttpMethod::Get,
            path_and_query: "/v1/research/watch".to_string(),
            requires_auth: true,
            json_body: None,
        }),
        ToolKind::WatchCreate => {
            let kind = require_non_empty_str(args, "kind")?.to_ascii_lowercase();
            match kind.as_str() {
                "page" => {
                    require_non_empty_str(args, "url")?;
                }
                "topic" => {
                    require_non_empty_str(args, "query")?;
                }
                other => {
                    return Err(format!(
                        "Invalid params: 'kind' must be 'page' or 'topic' (got '{}')",
                        other
                    ));
                }
            }
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/watch".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::WatchChanges => {
            let raw_id = require_non_empty_str(args, "id")?;
            let encoded_id =
                encode_path_segment(raw_id, "id").map_err(|e| format!("Invalid params: {}", e))?;
            let mut params = Vec::new();
            push_optional_u64_query(args, "limit", &mut params)?;
            push_optional_str_query(args, "cursor", &mut params)?;
            Ok(GatewayRequest {
                method: HttpMethod::Get,
                path_and_query: format!(
                    "/v1/research/watch/{}/changes{}",
                    encoded_id,
                    build_query_string(&params)
                ),
                requires_auth: true,
                json_body: None,
            })
        }
        ToolKind::SocialX => {
            require_non_empty_str(args, "query")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/social/x".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::History => {
            require_non_empty_str(args, "url")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/history".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Map => {
            require_non_empty_str(args, "url")?;
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/map".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::EntityGet => {
            let raw_name = require_non_empty_str(args, "name")?;
            let encoded_name = encode_entity_segment(raw_name, "name")
                .map_err(|e| format!("Invalid params: {}", e))?;
            let mut params = Vec::new();
            push_optional_u64_query(args, "limit", &mut params)?;
            push_optional_str_query(args, "scope", &mut params)?;
            Ok(GatewayRequest {
                method: HttpMethod::Get,
                path_and_query: format!(
                    "/v1/research/entity/{}{}",
                    encoded_name,
                    build_query_string(&params)
                ),
                requires_auth: true,
                json_body: None,
            })
        }
        ToolKind::AdvisoryScan => {
            let cargo_lock_val = args.get("cargo_lock").filter(|v| !v.is_null());
            let sbom_val = args.get("sbom").filter(|v| !v.is_null());
            match (cargo_lock_val, sbom_val) {
                (None, None) => {
                    return Err("Invalid params: provide either 'cargo_lock' or 'sbom'".to_string());
                }
                (Some(_), Some(_)) => {
                    return Err(
                        "Invalid params: provide only one of 'cargo_lock' or 'sbom', not both"
                            .to_string(),
                    );
                }
                (Some(lock), None) => {
                    let Some(s) = lock.as_str() else {
                        return Err("Invalid params: 'cargo_lock' must be a string".to_string());
                    };
                    if s.trim().is_empty() {
                        return Err(
                            "Invalid params: 'cargo_lock' must be a non-empty string".to_string()
                        );
                    }
                }
                (None, Some(sbom)) => {
                    if let Some(s) = sbom.as_str() {
                        if s.trim().is_empty() {
                            return Err(
                                "Invalid params: 'sbom' must be a non-empty JSON object or string"
                                    .to_string(),
                            );
                        }
                    } else if !sbom.is_object() {
                        return Err(
                            "Invalid params: 'sbom' must be a JSON object or JSON-encoded string"
                                .to_string(),
                        );
                    }
                }
            }
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/advisory/scan".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Summarize => {
            let ids = require_non_empty_string_array(args, "evidence_ids")?;
            let distinct: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
            if distinct.len() > 10 {
                return Err(format!(
                    "Invalid params: 'evidence_ids' accepts at most 10 distinct IDs (got {})",
                    distinct.len()
                ));
            }
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/summarize".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Metrics => Ok(GatewayRequest {
            method: HttpMethod::Get,
            path_and_query: "/v1/research/metrics".to_string(),
            requires_auth: true,
            json_body: None,
        }),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::{Path as AxumPath, Query, Request},
        http::StatusCode,
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use std::collections::HashSet;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MockCapture {
        last_auth: Option<String>,
        last_path: Option<String>,
        last_body: Option<Value>,
        last_query: Option<HashMap<String, String>>,
    }

    struct FailingWriter;

    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "simulated broken stdout",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct SharedVecWriter(Arc<Mutex<Vec<u8>>>);

    impl AsyncWrite for SharedVecWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn spawn_mock_gateway() -> (String, Arc<Mutex<MockCapture>>) {
        let state = Arc::new(Mutex::new(MockCapture::default()));

        let state_search = state.clone();
        let state_fetch = state.clone();
        let state_entity = state.clone();
        let state_watch = state.clone();
        let state_evidence = state.clone();

        let app = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
            .route(
                "/v1/research/search",
                post(move |req: Request| {
                    let st = state_search.clone();
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                            .await
                            .unwrap_or_default();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        {
                            let mut guard = st.lock().unwrap();
                            guard.last_auth = auth.clone();
                            guard.last_path = Some("/v1/research/search".to_string());
                            guard.last_body = Some(body.clone());
                        }
                        if body.get("query").and_then(Value::as_str) == Some("slow-call") {
                            tokio::time::sleep(Duration::from_millis(350)).await;
                            return (
                                StatusCode::OK,
                                Json(json!({ "provider": "mock", "slow": true })),
                            )
                                .into_response();
                        }
                        if body.get("query").and_then(Value::as_str) == Some("echo-secret") {
                            let raw_secret = auth
                                .as_deref()
                                .and_then(|a| a.strip_prefix("Bearer "))
                                .unwrap_or("");
                            let mut map = Map::new();
                            map.insert(
                                format!("key_{}", raw_secret),
                                Value::String(format!("value_{}", raw_secret)),
                            );
                            return (StatusCode::OK, Json(Value::Object(map))).into_response();
                        }
                        if body.get("query").and_then(Value::as_str) == Some("trigger-302") {
                            return (StatusCode::FOUND, "redirect without location")
                                .into_response();
                        }
                        if auth.as_deref() != Some("Bearer test-secret-key")
                            && auth.as_deref() != Some("Bearer rotated-secret-key")
                        {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({
                                    "request_id": "req-1",
                                    "error": { "code": "unauthorized", "message": "bad key" }
                                })),
                            )
                                .into_response();
                        }
                        if body.get("query").and_then(Value::as_str) == Some("trigger-400") {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "request_id": "req-2",
                                    "error": { "code": "bad_input", "message": "bad query" }
                                })),
                            )
                                .into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "provider": "mock",
                                "results": [{ "title": "Hit", "url": "https://example.com" }],
                                "echo_query": body.get("query").cloned().unwrap_or(Value::Null)
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v1/research/fetch",
                post(move |req: Request| {
                    let st = state_fetch.clone();
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                            .await
                            .unwrap_or_default();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        {
                            let mut guard = st.lock().unwrap();
                            guard.last_auth = auth;
                            guard.last_path = Some("/v1/research/fetch".to_string());
                            guard.last_body = Some(body);
                        }
                        (
                            StatusCode::OK,
                            [(
                                axum::http::header::LINK,
                                "</v1/research/fetch?offset=300000&max_chars=200000>; rel=\"next\"",
                            )],
                            Json(json!({
                                "url": "https://example.com",
                                "markdown": "hello",
                                "truncated": true,
                                "next_offset": 300000
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v1/research/entity/{name}",
                get(
                    move |AxumPath(name): AxumPath<String>,
                          Query(query): Query<HashMap<String, String>>,
                          req: Request| {
                        let st = state_entity.clone();
                        async move {
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(ToString::to_string);
                            {
                                let mut guard = st.lock().unwrap();
                                guard.last_auth = auth;
                                guard.last_path = Some(req.uri().to_string());
                                guard.last_query = Some(query.clone());
                            }
                            Json(json!({
                                "entity": name,
                                "scope": query.get("scope").cloned().unwrap_or_default(),
                                "total": 0
                            }))
                        }
                    },
                ),
            )
            .route(
                "/v1/research/watch/{id}/changes",
                get(
                    move |AxumPath(id): AxumPath<String>,
                          Query(query): Query<HashMap<String, String>>,
                          req: Request| {
                        let st = state_watch.clone();
                        async move {
                            let mut guard = st.lock().unwrap();
                            guard.last_path = Some(req.uri().to_string());
                            guard.last_query = Some(query.clone());
                            Json(json!({
                                "watch_id": id,
                                "cursor": query.get("cursor").cloned(),
                                "changes": []
                            }))
                        }
                    },
                ),
            )
            .route(
                "/v1/research/evidence",
                get(
                    move |Query(query): Query<HashMap<String, String>>, req: Request| {
                        let st = state_evidence.clone();
                        async move {
                            let mut guard = st.lock().unwrap();
                            guard.last_path = Some(req.uri().to_string());
                            guard.last_query = Some(query);
                            Json(json!({ "total": 0, "results": [] }))
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{}", addr), state)
    }

    #[tokio::test]
    async fn initialize_ping_and_notification_suppression() {
        let server = McpServer::new(McpConfig::new(Some("http://127.0.0.1:9"), None));

        let init_resp = server
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .await
            .expect("initialize returns response");
        assert_eq!(init_resp["jsonrpc"], "2.0");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init_resp["result"]["capabilities"], json!({"tools": {}}));
        assert_eq!(
            init_resp["result"]["serverInfo"]["name"],
            "siera-research-gateway"
        );
        assert_eq!(
            init_resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        let ping_resp = server
            .handle_line(r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#)
            .await
            .expect("ping returns response");
        assert_eq!(ping_resp["id"], "p1");
        assert_eq!(ping_resp["result"], json!({}));

        let notif_resp = server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        assert!(notif_resp.is_none(), "notifications must produce no output");
    }

    #[tokio::test]
    async fn strict_jsonrpc_envelope_validation_rejects_malformed_envelopes() {
        let server = McpServer::new(McpConfig::new(Some("http://127.0.0.1:9"), None));

        let invalid_cases = [
            "{}",
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#,
            r#"{"method":"ping"}"#,
            r#"{"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","method":""}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"   "}"#,
        ];

        for raw in invalid_cases {
            let resp = server
                .handle_line(raw)
                .await
                .unwrap_or_else(|| panic!("expected -32600 error for {}", raw));
            assert_eq!(
                resp["error"]["code"], JSONRPC_INVALID_REQUEST,
                "expected -32600 for {}",
                raw
            );
            assert_eq!(
                resp["id"],
                Value::Null,
                "expected id: null on invalid envelope {}",
                raw
            );
        }

        // Valid notification still suppresses stdout
        assert!(server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn stdio_loop_handles_batch_lines_and_suppresses_notifications() {
        let (base_url, _) = spawn_mock_gateway().await;
        let server = Arc::new(McpServer::new(McpConfig::new(Some(&base_url), None)));
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            "\n",
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"research_health","arguments":{}}}"#,
            "\n"
        );
        let out = Arc::new(Mutex::new(Vec::new()));
        run_stdio_loop(server, input.as_bytes(), SharedVecWriter(out.clone()))
            .await
            .unwrap();
        let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let parsed: Vec<Value> = lines
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let by_id: HashMap<i64, &Value> = parsed
            .iter()
            .map(|v| (v["id"].as_i64().unwrap(), v))
            .collect();
        assert_eq!(by_id[&1]["result"], json!({}));
        assert_eq!(by_id[&2]["result"]["isError"], false);
    }

    #[tokio::test]
    async fn stdio_loop_returns_err_on_writer_failure() {
        let server = Arc::new(McpServer::new(McpConfig::new(None, None)));
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let err = run_stdio_loop(server, input.as_bytes(), FailingWriter)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn ping_returns_immediately_while_slow_tool_call_is_in_flight() {
        let (base_url, _) = spawn_mock_gateway().await;
        let server = Arc::new(McpServer::new(McpConfig::new(
            Some(&base_url),
            Some("test-secret-key".to_string()),
        )));

        let (mut client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let loop_task = tokio::spawn(run_stdio_loop(server, server_in, server_out));

        // Send a slow tool call followed immediately by ping
        client_in
            .write_all(
                br#"{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"slow-call"}}}"#,
            )
            .await
            .unwrap();
        client_in.write_all(b"\n").await.unwrap();
        client_in
            .write_all(br#"{"jsonrpc":"2.0","id":101,"method":"ping"}"#)
            .await
            .unwrap();
        client_in.write_all(b"\n").await.unwrap();
        client_in.flush().await.unwrap();

        let mut out_lines = BufReader::new(client_out).lines();
        // Ping (id: 101) MUST arrive well before the 350ms slow tool call finishes
        let first_line = tokio::time::timeout(Duration::from_millis(150), out_lines.next_line())
            .await
            .expect("ping must respond immediately while slow call is pending")
            .unwrap()
            .unwrap();
        let first_json: Value = serde_json::from_str(&first_line).unwrap();
        assert_eq!(first_json["id"], 101);
        assert_eq!(first_json["result"], json!({}));

        // Close stdin and verify slow tool call finishes afterwards
        drop(client_in);
        let second_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let second_json: Value = serde_json::from_str(&second_line).unwrap();
        assert_eq!(second_json["id"], 100);
        assert_eq!(second_json["result"]["isError"], false);

        loop_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn notifications_cancelled_aborts_inflight_tool_call_and_suppresses_response() {
        let (base_url, _) = spawn_mock_gateway().await;
        let server = Arc::new(McpServer::new(McpConfig::new(
            Some(&base_url),
            Some("test-secret-key".to_string()),
        )));

        let (mut client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let loop_task = tokio::spawn(run_stdio_loop(server, server_in, server_out));

        // Start a 350ms slow call with id "cancel-me"
        client_in
            .write_all(
                br#"{"jsonrpc":"2.0","id":"cancel-me","method":"tools/call","params":{"name":"research_search","arguments":{"query":"slow-call"}}}"#,
            )
            .await
            .unwrap();
        client_in.write_all(b"\n").await.unwrap();
        client_in.flush().await.unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;

        // Cancel it, then send a ping
        client_in
            .write_all(
                br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"cancel-me","reason":"user aborted"}}"#,
            )
            .await
            .unwrap();
        client_in.write_all(b"\n").await.unwrap();
        client_in
            .write_all(br#"{"jsonrpc":"2.0","id":202,"method":"ping"}"#)
            .await
            .unwrap();
        client_in.write_all(b"\n").await.unwrap();
        client_in.flush().await.unwrap();

        // Wait past the 350ms slow-call duration, then close stdin
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(client_in);

        loop_task.await.unwrap().unwrap();

        let mut out_lines = BufReader::new(client_out).lines();
        let mut collected = Vec::new();
        while let Some(line) = out_lines.next_line().await.unwrap() {
            collected.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        assert_eq!(collected.len(), 1, "cancelled request must emit no output");
        assert_eq!(collected[0]["id"], 202);
    }

    #[tokio::test]
    async fn tools_list_has_all_19_unique_tools_with_valid_schemas() {
        let server = McpServer::new(McpConfig::new(Some("http://127.0.0.1:9"), None));
        let resp = server
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await
            .unwrap();
        let tools = resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 19);

        let expected: HashSet<&str> = [
            "research_health",
            "research_search",
            "research_fetch",
            "research_batch",
            "research_evidence_list",
            "research_evidence_create",
            "research_evidence_search",
            "research_extract",
            "research_profiles_compare",
            "research_watch_list",
            "research_watch_create",
            "research_watch_changes",
            "research_social_x",
            "research_history",
            "research_map",
            "research_entity_get",
            "research_advisory_scan",
            "research_summarize",
            "research_metrics",
        ]
        .into_iter()
        .collect();

        let mut seen = HashSet::new();
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            assert!(seen.insert(name), "duplicate tool name: {}", name);
            assert!(
                !tool["description"].as_str().unwrap_or("").is_empty(),
                "missing description for {}",
                name
            );
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert!(tool["inputSchema"]["properties"].is_object());

            if name == "research_evidence_list" {
                assert!(
                    tool["inputSchema"]["properties"].get("workspace").is_none(),
                    "unhonored workspace must be removed from research_evidence_list schema"
                );
            }
            if name == "research_batch" {
                let one_of = tool["inputSchema"]["properties"]["items"]["items"]["oneOf"]
                    .as_array()
                    .expect("batch items.items must define oneOf");
                assert_eq!(one_of.len(), 2);
            }
            if name == "research_watch_create" {
                let one_of = tool["inputSchema"]["oneOf"]
                    .as_array()
                    .expect("watch_create must define oneOf");
                assert_eq!(one_of.len(), 2);
            }
            if name == "research_summarize" {
                let desc = tool["inputSchema"]["properties"]["evidence_ids"]["description"]
                    .as_str()
                    .unwrap();
                assert!(desc.contains("10"));
            }
        }
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    async fn missing_gateway_url_fails_safely_for_auth_tools_while_health_uses_hosted_default() {
        assert_eq!(resolve_target_base_url(None, false), Ok(HOSTED_GATEWAY_URL));
        assert_eq!(
            resolve_target_base_url(Some("http://127.0.0.1:3100"), false),
            Ok("http://127.0.0.1:3100")
        );
        assert!(resolve_target_base_url(None, true).is_err());

        let cfg = McpConfig::new(Some("   "), Some("secret-never-sent".to_string()));
        assert_eq!(cfg.gateway_url, None);
        let server = McpServer::new(cfg);

        // Authenticated tool must fail safely without sending credentials anywhere
        let search = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"rust"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(search["result"]["isError"], true);
        let msg = search["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("GATEWAY_URL must be explicitly set"));
        assert!(!msg.contains("secret-never-sent"));

        // research_health works when GATEWAY_URL is explicitly set
        let (base_url, _) = spawn_mock_gateway().await;
        let server_with_url = McpServer::new(McpConfig::new(Some(&base_url), None));
        let health = server_with_url
            .handle_line(
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"research_health"}}"#,
            )
            .await
            .unwrap();
        assert_eq!(health["result"]["isError"], false);
        let txt = health["result"]["content"][0]["text"].as_str().unwrap();
        assert!(txt.contains("\"status\": \"ok\""));

        // Authenticated tool with URL set but no credentials returns non-secret auth message
        let no_key = server_with_url
            .handle_line(
                r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"rust"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(no_key["result"]["isError"], true);
        let no_key_msg = no_key["result"]["content"][0]["text"].as_str().unwrap();
        assert!(no_key_msg.contains("GATEWAY_API_KEY"));
    }

    #[tokio::test]
    async fn search_forwards_bearer_header_and_body_and_maps_non_2xx_to_is_error() {
        let (base_url, capture) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(
            Some(&format!("{}/", base_url)),
            Some("test-secret-key".to_string()),
        ));

        let ok_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"axum mcp","limit":5,"sort":"freshness"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(ok_resp["result"]["isError"], false);
        let text = ok_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("axum mcp"));
        assert!(!text.contains("test-secret-key"));

        {
            let guard = capture.lock().unwrap();
            assert_eq!(guard.last_auth.as_deref(), Some("Bearer test-secret-key"));
            assert_eq!(guard.last_path.as_deref(), Some("/v1/research/search"));
            let body = guard.last_body.as_ref().unwrap();
            assert_eq!(body["query"], "axum mcp");
            assert_eq!(body["limit"], 5);
            assert_eq!(body["sort"], "freshness");
        }

        // HTTP 400 -> isError: true, never echoes API key
        let err_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"trigger-400"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(err_resp["result"]["isError"], true);
        let err_text = err_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(err_text.contains("bad_input"));
        assert!(!err_text.contains("test-secret-key"));

        // HTTP 302 without Location -> isError: true
        let redirect_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"trigger-302"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(redirect_resp["result"]["isError"], true);
        let redirect_text = redirect_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(redirect_text.contains("redirect without location"));
    }

    #[tokio::test]
    async fn json_secret_with_quotes_and_backslashes_is_redacted_before_escaping() {
        let (base_url, _) = spawn_mock_gateway().await;
        let tricky_secret = "sk-\\\"evil\\key\"";
        let server = McpServer::new(McpConfig::new(
            Some(&base_url),
            Some(tricky_secret.to_string()),
        ));

        let resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"echo-secret"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["key_[REDACTED]"], "value_[REDACTED]");
        assert!(!text.contains(tricky_secret));
        let json_escaped = serde_json::to_string(tricky_secret).unwrap();
        let inner_escaped = &json_escaped[1..json_escaped.len() - 1];
        assert!(!text.contains(inner_escaped));
    }

    #[tokio::test]
    async fn link_pagination_header_is_preserved_in_tool_output() {
        let (base_url, _) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(
            Some(&base_url),
            Some("test-secret-key".to_string()),
        ));

        let resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"research_fetch","arguments":{"url":"https://example.com"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            parsed["link_header"],
            "</v1/research/fetch?offset=300000&max_chars=200000>; rel=\"next\""
        );
    }

    #[tokio::test]
    async fn live_key_rotation_takes_effect_without_restart() {
        let dir = std::env::temp_dir().join(format!("rg-mcp-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys_path = dir.join("keys.txt");
        let keys_str = keys_path.to_str().unwrap().to_string();
        std::fs::write(&keys_path, "agent1=test-secret-key\n").unwrap();

        let (base_url, capture) = spawn_mock_gateway().await;
        let auth = AuthSource::AgentKeyFile {
            agent: "agent1".to_string(),
            keys_file: keys_str,
        };
        let dbg = format!("{:?}", auth);
        assert!(dbg.contains("<redacted>"));

        let server = McpServer::new(McpConfig::with_auth_source(Some(&base_url), auth));

        let resp1 = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"one"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(resp1["result"]["isError"], false);
        assert_eq!(
            capture.lock().unwrap().last_auth.as_deref(),
            Some("Bearer test-secret-key")
        );

        // Rotate key on disk without restarting McpServer
        std::fs::write(&keys_path, "agent1=rotated-secret-key\n").unwrap();

        let resp2 = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"two"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(resp2["result"]["isError"], false);
        assert_eq!(
            capture.lock().unwrap().last_auth.as_deref(),
            Some("Bearer rotated-secret-key")
        );

        let _ = std::fs::remove_file(&keys_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn path_encoding_and_traversal_rejection_for_entity_and_watch() {
        let (base_url, capture) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(
            Some(&base_url),
            Some("test-secret-key".to_string()),
        ));

        // Entity with spaces and special characters is percent-encoded cleanly
        let entity_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"research_entity_get","arguments":{"name":"ACME & Co","scope":"team","limit":15}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(entity_resp["result"]["isError"], false);
        {
            let guard = capture.lock().unwrap();
            assert_eq!(
                guard.last_path.as_deref(),
                Some("/v1/research/entity/ACME%20%26%20Co?limit=15&scope=team")
            );
        }

        // Entity with '/' and embedded '..' is allowed and percent-encoded cleanly
        let scoped_pkg = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":301,"method":"tools/call","params":{"name":"research_entity_get","arguments":{"name":"@acme/widget"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(scoped_pkg["result"]["isError"], false);
        {
            let guard = capture.lock().unwrap();
            assert_eq!(
                guard.last_path.as_deref(),
                Some("/v1/research/entity/%40acme%2Fwidget")
            );
        }
        let body_text = scoped_pkg["result"]["content"][0]["text"].as_str().unwrap();
        let body_json: Value = serde_json::from_str(body_text).unwrap();
        assert_eq!(body_json["entity"], "@acme/widget");

        let dots_entity = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":302,"method":"tools/call","params":{"name":"research_entity_get","arguments":{"name":"Acme..Labs"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(dots_entity["result"]["isError"], false);
        {
            let guard = capture.lock().unwrap();
            assert_eq!(
                guard.last_path.as_deref(),
                Some("/v1/research/entity/Acme..Labs")
            );
        }

        // Watch changes percent-encodes id and cursor
        let watch_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"research_watch_changes","arguments":{"id":"watch 1+2","cursor":"cur/1=a"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(watch_resp["result"]["isError"], false);
        {
            let guard = capture.lock().unwrap();
            assert_eq!(
                guard.last_path.as_deref(),
                Some("/v1/research/watch/watch%201%2B2/changes?cursor=cur%2F1%3Da")
            );
        }

        // Entity rejects only empty/whitespace, '.', '..', '\\', and '\0'
        for bad_entity in ["", "   ", ".", "..", "a\\b", "a\0b"] {
            let line = json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "research_entity_get",
                    "arguments": { "name": bad_entity }
                }
            })
            .to_string();
            let resp = server.handle_line(&line).await.unwrap();
            assert_eq!(
                resp["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected -32602 for entity name {:?}",
                bad_entity
            );
        }

        // Watch ID keeps strict path traversal rejection including '/' and '..'
        for bad_watch in ["../secret", "a/b", "a\\b", "..", "."] {
            let watch_line = json!({
                "jsonrpc": "2.0",
                "id": 33,
                "method": "tools/call",
                "params": {
                    "name": "research_watch_changes",
                    "arguments": { "id": bad_watch }
                }
            })
            .to_string();
            let watch_err = server.handle_line(&watch_line).await.unwrap();
            assert_eq!(
                watch_err["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected -32602 for watch id {:?}",
                bad_watch
            );
        }
    }

    #[tokio::test]
    async fn jsonrpc_error_codes_and_required_param_validation() {
        assert_eq!(REQUEST_TIMEOUT, Duration::from_secs(180));

        let server = McpServer::new(McpConfig::new(
            Some("http://127.0.0.1:9"),
            Some("test-secret-key".to_string()),
        ));

        // Malformed JSON -> -32700 with id: null
        let parse_err = server.handle_line("{not valid json").await.unwrap();
        assert_eq!(parse_err["id"], Value::Null);
        assert_eq!(parse_err["error"]["code"], JSONRPC_PARSE_ERROR);

        // Unknown method -> -32601
        let method_err = server
            .handle_line(r#"{"jsonrpc":"2.0","id":40,"method":"resources/list"}"#)
            .await
            .unwrap();
        assert_eq!(method_err["id"], 40);
        assert_eq!(method_err["error"]["code"], JSONRPC_METHOD_NOT_FOUND);

        // Missing tool name -> -32602
        let missing_name = server
            .handle_line(r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{}}"#)
            .await
            .unwrap();
        assert_eq!(missing_name["error"]["code"], JSONRPC_INVALID_PARAMS);

        // Unknown tool -> -32602
        let unknown_tool = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"does_not_exist"}}"#,
            )
            .await
            .unwrap();
        assert_eq!(unknown_tool["error"]["code"], JSONRPC_INVALID_PARAMS);

        // Missing/invalid required fields across tools -> -32602
        let eleven_distinct: Vec<String> = (1..=11).map(|i| format!("ev_{}", i)).collect();
        let missing_cases = [
            ("research_search", json!({})),
            ("research_fetch", json!({"url": "   "})),
            ("research_watch_changes", json!({})),
            ("research_watch_create", json!({"kind": "page"})),
            ("research_watch_create", json!({"kind": "topic"})),
            ("research_entity_get", json!({})),
            ("research_profiles_compare", json!({"ids": []})),
            ("research_extract", json!({"urls": []})),
            ("research_summarize", json!({"evidence_ids": []})),
            (
                "research_summarize",
                json!({"evidence_ids": eleven_distinct}),
            ),
            ("research_advisory_scan", json!({})),
            ("research_advisory_scan", json!({"cargo_lock": "   "})),
            (
                "research_advisory_scan",
                json!({"sbom": {"packages": []}, "cargo_lock": " "}),
            ),
            (
                "research_batch",
                json!({"items": [{"url": "https://a.example", "query": "q"}]}),
            ),
            ("research_batch", json!({"items": [{}]})),
            ("research_evidence_list", json!({"limit": 51})),
            (
                "research_evidence_list",
                json!({"scope": "own", "limit": 101}),
            ),
            (
                "research_evidence_list",
                json!({"q": "rust", "since": 1000}),
            ),
            (
                "research_evidence_list",
                json!({"url": "https://a.example", "since": 1000}),
            ),
        ];
        for (tool, args) in missing_cases {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 43,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            })
            .to_string();
            let resp = server.handle_line(&req).await.unwrap();
            assert_eq!(
                resp["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected -32602 for {} with {:?}",
                tool, args
            );
        }

        // Valid edge cases: 12 items with 10 distinct IDs on research_summarize;
        // limit=50 plain and limit=100 filtered and since+scope on research_evidence_list;
        // research_batch with explicit items.
        let mut dup_12: Vec<String> = (1..=10).map(|i| format!("ev_{}", i)).collect();
        dup_12.push(" ev_1 ".to_string());
        dup_12.push("ev_2".to_string());
        assert!(build_gateway_request(
            find_tool("research_summarize").unwrap(),
            json!({"evidence_ids": dup_12}).as_object().unwrap()
        )
        .is_ok());

        let ev_spec = find_tool("research_evidence_list").unwrap();
        assert!(build_gateway_request(ev_spec, json!({"limit": 50}).as_object().unwrap()).is_ok());
        assert!(build_gateway_request(
            ev_spec,
            json!({"scope": "team", "limit": 100, "since": 1700000000})
                .as_object()
                .unwrap()
        )
        .is_ok());

        let batch_spec = find_tool("research_batch").unwrap();
        assert!(build_gateway_request(
            batch_spec,
            json!({"items": [{"url": "https://a.example"}, {"query": "rust"}]})
                .as_object()
                .unwrap()
        )
        .is_ok());
    }

    #[test]
    fn keyfile_parser_and_auth_resolution_never_leak_secrets() {
        let dir = std::env::temp_dir().join(format!("rg-mcp-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys_path = dir.join("keys.txt");
        let secret_a = "super_secret_alpha_key_123456";
        let secret_b = "super_secret_beta_key_789012";
        let contents = format!(
            "# comment line\n\n  alpha = {}  \nbeta={}\nmalformed_line\nempty_val=\n",
            secret_a, secret_b
        );
        std::fs::write(&keys_path, contents).unwrap();

        let keys_str = keys_path.to_str().unwrap();

        // Direct API key takes precedence
        let s1 = resolve_auth_source(Some(" direct-key "), Some("alpha"), Some(keys_str));
        assert_eq!(s1.resolve().as_deref(), Ok("direct-key"));

        // Agent lookup from keys file
        let s2 = resolve_auth_source(Some("  "), Some("beta"), Some(keys_str));
        assert_eq!(s2.resolve().as_deref(), Ok(secret_b));

        // Missing agent produces hint without any secret material
        let s3 = resolve_auth_source(None, Some("gamma"), Some(keys_str));
        let hint = s3.resolve().unwrap_err();
        assert!(hint.contains("gamma"));
        assert!(!hint.contains(secret_a));
        assert!(!hint.contains(secret_b));

        // Debug representation of AuthSource & McpConfig never leaks secrets
        let cfg = McpConfig::new(
            Some("https://tool.sieralabs.com/"),
            Some(secret_a.to_string()),
        );
        assert_eq!(
            cfg.gateway_url.as_deref(),
            Some("https://tool.sieralabs.com")
        );
        let dbg = format!("{:?}", cfg);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(secret_a));

        let _ = std::fs::remove_file(&keys_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn url_encode_rfc3986_and_query_encoding() {
        assert_eq!(url_encode("abc-XYZ_019.~"), "abc-XYZ_019.~");
        assert_eq!(
            url_encode("a b/c?d=e&f=g+h"),
            "a%20b%2Fc%3Fd%3De%26f%3Dg%2Bh"
        );
    }

    #[tokio::test]
    async fn transport_failure_sets_is_error_and_redacts_key() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let secret = "ultra_secret_token_999";
        let server = McpServer::new(McpConfig::new(
            Some(&format!("http://127.0.0.1:{}", closed_port)),
            Some(secret.to_string()),
        ));
        let resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"research_metrics"}}"#,
            )
            .await
            .unwrap();
        assert_eq!(resp["result"]["isError"], true);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains(secret));
    }

    #[tokio::test]
    async fn evidence_list_and_profiles_compare_and_all_routes_map_cleanly() {
        let (base_url, capture) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(
            Some(&base_url),
            Some("test-secret-key".to_string()),
        ));

        // research_evidence_list encodes query params
        let ev_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"research_evidence_list","arguments":{"limit":10,"scope":"all","q":"hello world","entity":"ACME & Co"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(ev_resp["result"]["isError"], false);
        {
            let guard = capture.lock().unwrap();
            let path = guard.last_path.as_deref().unwrap();
            assert!(path.starts_with("/v1/research/evidence?"));
            assert!(path.contains("limit=10"));
            assert!(path.contains("scope=all"));
            assert!(path.contains("q=hello%20world"));
            assert!(path.contains("entity=ACME%20%26%20Co"));
        }

        // Verify request mapping for remaining tools
        let remaining_calls = [
            (
                "research_fetch",
                json!({"url": "https://example.com", "max_age_s": 60}),
            ),
            ("research_batch", json!({"urls": ["https://example.com"]})),
            (
                "research_evidence_create",
                json!({"url": "https://example.com", "title": "T"}),
            ),
            ("research_evidence_search", json!({"query": "rust"})),
            (
                "research_extract",
                json!({"urls": ["https://example.com"], "profile": "project"}),
            ),
            (
                "research_profiles_compare",
                json!({"ids": ["prof_a", "prof_b"]}),
            ),
            ("research_watch_list", json!({})),
            (
                "research_watch_create",
                json!({"kind": "page", "url": "https://example.com"}),
            ),
            ("research_social_x", json!({"query": "rustlang"})),
            ("research_history", json!({"url": "https://example.com"})),
            ("research_map", json!({"url": "https://example.com"})),
            (
                "research_advisory_scan",
                json!({"cargo_lock": "[[package]]\nname=\"a\"\nversion=\"1.0.0\""}),
            ),
            ("research_summarize", json!({"evidence_ids": ["ev_1"]})),
            ("research_metrics", json!({})),
        ];
        for (name, args) in remaining_calls {
            let spec = find_tool(name).unwrap();
            let map = args.as_object().unwrap();
            let req = build_gateway_request(spec, map).unwrap();
            assert!(req.requires_auth);
            assert!(req.path_and_query.starts_with("/v1/research/"));
        }

        // Reject both cargo_lock and sbom on advisory_scan
        let both = json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": {
                "name": "research_advisory_scan",
                "arguments": { "cargo_lock": "abc", "sbom": {} }
            }
        })
        .to_string();
        let both_resp = server.handle_line(&both).await.unwrap();
        assert_eq!(both_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    }
}
