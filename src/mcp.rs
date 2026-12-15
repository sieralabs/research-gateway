//! Model Context Protocol (MCP) stdio server for the Siera Research Gateway.
//!
//! Exposes the authenticated `/v1/research/*` HTTP endpoints and `/healthz`
//! over newline-delimited JSON-RPC 2.0 on stdin/stdout using only the existing
//! workspace dependencies (`tokio`, `reqwest`, `serde`, `serde_json`, `tracing`).

use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "siera-research-gateway";
const DEFAULT_LOCAL_GATEWAY_URL: &str = "http://127.0.0.1:3100";
const DEFAULT_FALLBACK_GATEWAY_URL: &str = "https://tool.sieralabs.com";
const DEFAULT_KEYS_FILE: &str = "/root/research-gateway-keys";
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Runtime configuration for the MCP stdio server.
#[derive(Clone)]
pub struct McpConfig {
    /// Base URL of the research-gateway HTTP server (no trailing slash).
    pub gateway_url: String,
    /// Optional Bearer API key for `/v1/research/*` calls. Kept private so it
    /// cannot be serialized or accidentally printed.
    api_key: Option<String>,
    /// Non-secret diagnostic hint when no API key is configured.
    auth_hint: Option<String>,
}

impl fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpConfig")
            .field("gateway_url", &self.gateway_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("auth_hint", &self.auth_hint)
            .finish()
    }
}

impl McpConfig {
    /// Create a configuration explicitly (primarily for tests and embedding).
    #[allow(dead_code)]
    pub fn new(gateway_url: impl Into<String>, api_key: Option<String>) -> Self {
        let gateway_url = normalize_base_url(&gateway_url.into());
        let api_key = api_key.and_then(|k| {
            let trimmed = k.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        let auth_hint = if api_key.is_none() {
            Some(
                "No gateway credentials configured; set GATEWAY_API_KEY or GATEWAY_AGENT."
                    .to_string(),
            )
        } else {
            None
        };
        Self {
            gateway_url,
            api_key,
            auth_hint,
        }
    }

    /// Resolve configuration from environment variables and local gateway probe.
    ///
    /// - `GATEWAY_URL`: explicit base URL; when unset/empty, probes
    ///   `http://127.0.0.1:3100/healthz` (1s timeout) and falls back to
    ///   `https://tool.sieralabs.com`.
    /// - `GATEWAY_API_KEY`: direct API key (highest precedence).
    /// - `GATEWAY_AGENT` + `GATEWAY_KEYS_FILE` (default `/root/research-gateway-keys`):
    ///   looks up `name=<key>` from the keys file.
    pub async fn from_env() -> Self {
        let probe_client = reqwest::Client::builder()
            .timeout(PROBE_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let explicit_url = std::env::var("GATEWAY_URL").ok();
        let gateway_url = resolve_gateway_url(
            explicit_url.as_deref(),
            &probe_client,
            DEFAULT_LOCAL_GATEWAY_URL,
            DEFAULT_FALLBACK_GATEWAY_URL,
        )
        .await;

        let api_key_env = std::env::var("GATEWAY_API_KEY").ok();
        let agent_env = std::env::var("GATEWAY_AGENT").ok();
        let keys_file_env = std::env::var("GATEWAY_KEYS_FILE").ok();

        let (api_key, auth_hint) = resolve_auth(
            api_key_env.as_deref(),
            agent_env.as_deref(),
            keys_file_env.as_deref(),
        );

        Self {
            gateway_url,
            api_key,
            auth_hint,
        }
    }

    /// Whether an API key is available for authenticated endpoints.
    #[allow(dead_code)]
    pub fn has_api_key(&self) -> bool {
        self.api_key.is_some()
    }
}

/// Strip trailing slashes and surrounding whitespace from a gateway base URL.
pub fn normalize_base_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

/// Resolve the gateway base URL using an optional explicit override or by
/// probing `local_base/healthz` within `PROBE_TIMEOUT` before falling back.
pub async fn resolve_gateway_url(
    explicit_url: Option<&str>,
    probe_client: &reqwest::Client,
    local_base: &str,
    fallback_base: &str,
) -> String {
    if let Some(raw) = explicit_url {
        let normalized = normalize_base_url(raw);
        if !normalized.is_empty() {
            return normalized;
        }
    }

    let local = normalize_base_url(local_base);
    let probe_url = format!("{}/healthz", local);
    let healthy = matches!(
        probe_client.get(&probe_url).timeout(PROBE_TIMEOUT).send().await,
        Ok(resp) if resp.status().is_success()
    );
    if healthy {
        local
    } else {
        normalize_base_url(fallback_base)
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

/// Resolve API key + non-secret diagnostic hint from environment-style inputs.
pub fn resolve_auth(
    api_key_env: Option<&str>,
    agent_env: Option<&str>,
    keys_file_env: Option<&str>,
) -> (Option<String>, Option<String>) {
    if let Some(raw_key) = api_key_env {
        let key = raw_key.trim();
        if !key.is_empty() {
            return (Some(key.to_string()), None);
        }
    }

    if let Some(raw_agent) = agent_env {
        let agent = raw_agent.trim();
        if !agent.is_empty() {
            let keys_file = keys_file_env
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_KEYS_FILE);
            return match lookup_agent_key(keys_file, agent) {
                Ok(Some(key)) => (Some(key), None),
                Ok(None) => (
                    None,
                    Some(format!(
                        "GATEWAY_AGENT '{}' was not found in keys file '{}'.",
                        agent, keys_file
                    )),
                ),
                Err(err) => (
                    None,
                    Some(format!("GATEWAY_AGENT '{}' is set, but {}", agent, err)),
                ),
            };
        }
    }

    (
        None,
        Some(
            "No gateway API key configured. Set GATEWAY_API_KEY, or set GATEWAY_AGENT (and optionally GATEWAY_KEYS_FILE)."
                .to_string(),
        ),
    )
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
    /// Returns `None` for notifications (requests with no `"id"` field), or
    /// `Some(response)` for requests and parse/validation errors.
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
    pub async fn handle_value(&self, value: Value) -> Option<Value> {
        let Some(obj) = value.as_object() else {
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: expected JSON object",
            ));
        };

        let id = obj.get("id").cloned();

        let jsonrpc_ok = obj
            .get("jsonrpc")
            .and_then(Value::as_str)
            .is_some_and(|v| v == "2.0");
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return id.map(|req_id| {
                jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: missing string 'method'",
                )
            });
        };
        if !jsonrpc_ok {
            return id.map(|req_id| {
                jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: 'jsonrpc' must be \"2.0\"",
                )
            });
        }

        // Notifications omit `"id"` and must not produce any stdout response.
        let Some(req_id) = id else {
            tracing::debug!(method = %method, "mcp notification handled");
            return None;
        };

        let params = obj.get("params");

        let response = match method {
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
        };

        Some(response)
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

        if dispatch.requires_auth && self.config.api_key.is_none() {
            let msg = self.config.auth_hint.clone().unwrap_or_else(|| {
                "No gateway API key configured. Set GATEWAY_API_KEY or GATEWAY_AGENT.".to_string()
            });
            return jsonrpc_ok_resp(req_id, tool_error_result(&msg));
        }

        let result = self.execute_gateway_request(dispatch).await;
        jsonrpc_ok_resp(req_id, result)
    }

    async fn execute_gateway_request(&self, dispatch: GatewayRequest) -> Value {
        let full_url = format!("{}{}", self.config.gateway_url, dispatch.path_and_query);
        let mut req = match dispatch.method {
            HttpMethod::Get => self.client.get(&full_url),
            HttpMethod::Post => self.client.post(&full_url),
        };

        if dispatch.requires_auth {
            if let Some(key) = &self.config.api_key {
                req = req.bearer_auth(key);
            }
        }

        if let Some(body) = dispatch.json_body {
            req = req.json(&body);
        }

        let secret = self.config.api_key.as_deref();
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                let safe_msg = redact_secret(&format!("Gateway request failed: {}", err), secret);
                return tool_error_result(&safe_msg);
            }
        };

        let status = resp.status();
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
            Ok(parsed) => serde_json::to_string_pretty(&parsed).unwrap_or(raw_body),
            Err(_) if !raw_body.trim().is_empty() => raw_body,
            Err(_) => format!("HTTP {}", status.as_u16()),
        };
        let safe_text = redact_secret(&formatted, secret);

        if status.as_u16() >= 400 {
            tool_error_result(&safe_text)
        } else {
            tool_ok_result(&safe_text)
        }
    }
}

/// Run the MCP stdio loop against process stdin/stdout.
///
/// Reads configuration from the environment, probes the local gateway if
/// `GATEWAY_URL` is unset, and processes newline-delimited JSON-RPC 2.0
/// requests until stdin reaches EOF.
pub async fn run_mcp_stdio() {
    let config = McpConfig::from_env().await;
    let server = McpServer::new(config);
    if let Err(err) = run_stdio_loop(&server, tokio::io::stdin(), tokio::io::stdout()).await {
        tracing::error!(error = %err, "mcp stdio loop terminated with I/O error");
    }
}

/// Process newline-delimited JSON-RPC 2.0 messages from `reader` and write
/// responses to `writer` until EOF.
pub async fn run_stdio_loop<R, W>(
    server: &McpServer,
    reader: R,
    mut writer: W,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_line(&line).await {
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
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
                        "type": "object",
                        "properties": {
                            "url": { "type": "string" },
                            "query": { "type": "string" },
                            "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                            "site": { "type": "string" },
                            "published_after": { "type": "string" },
                            "published_before": { "type": "string" },
                            "indexed_after": { "type": "string" },
                            "indexed_before": { "type": "string" },
                            "exclude_domains": { "type": "array", "items": { "type": "string" } },
                            "mode": { "type": "string" },
                            "snippet_max_length": { "type": "integer", "minimum": 1 },
                            "sort": { "type": "string", "enum": ["relevance", "freshness"] },
                            "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                            "links": { "type": "integer", "minimum": 0, "maximum": 1000 },
                            "raw": { "type": "boolean" },
                            "offset": { "type": "integer", "minimum": 0 },
                            "max_chars": { "type": "integer", "minimum": 1 }
                        }
                    },
                    "description": "Explicit search/fetch operation items."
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
                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum rows to return." },
                "scope": { "type": "string", "enum": ["own", "team", "all"], "description": "Visibility scope." },
                "entity": { "type": "string", "description": "Filter by entity name." },
                "source": { "type": "string", "description": "Filter by source tag." },
                "host": { "type": "string", "description": "Exact host filter." },
                "q": { "type": "string", "description": "Word-search query over evidence." },
                "url": { "type": "string", "description": "Exact URL lookup (comma-separated supported)." },
                "url_contains": { "type": "string", "description": "Case-insensitive URL/path substring filter." },
                "since": { "type": "integer", "description": "Unix timestamp (seconds) lower bound." },
                "workspace": { "type": "string", "description": "Optional workspace filter." }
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
                "url": { "type": "string", "description": "Target URL (for 'page' watch)." },
                "query": { "type": "string", "description": "Target query (for 'topic' watch)." },
                "domains": { "type": "array", "items": { "type": "string" }, "description": "Domain allowlist (topic watches)." },
                "watch_for": { "type": "string", "enum": ["content", "links", "text"], "description": "Change signal (page watches)." },
                "sensitivity": { "type": "string", "enum": ["meaningful", "any"], "description": "Diff sensitivity (page watches)." },
                "interval": { "type": "string", "description": "Poll interval (e.g. '10m', '6h', '1d')." },
                "min_importance": { "type": "integer", "minimum": 1, "maximum": 5, "description": "Importance floor 1..=5 (topic watches)." },
                "name": { "type": "string", "description": "Optional display name." }
            },
            "required": ["kind"],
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
                    "description": "Stored evidence IDs to summarize (required)."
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
            let has_items = args
                .get("items")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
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
            push_optional_str_query(args, "workspace", &mut params)?;
            push_optional_str_query(args, "scope", &mut params)?;
            push_optional_str_query(args, "entity", &mut params)?;
            push_optional_str_query(args, "source", &mut params)?;
            push_optional_str_query(args, "host", &mut params)?;
            push_optional_str_query(args, "q", &mut params)?;
            push_optional_str_query(args, "url", &mut params)?;
            push_optional_str_query(args, "url_contains", &mut params)?;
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
            require_non_empty_str(args, "kind")?;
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
            let encoded_name = encode_path_segment(raw_name, "name")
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
            let has_lock = args
                .get("cargo_lock")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_sbom = args.get("sbom").is_some_and(|v| !v.is_null());
            if !has_lock && !has_sbom {
                return Err("Invalid params: provide either 'cargo_lock' or 'sbom'".to_string());
            }
            if has_lock && has_sbom {
                return Err(
                    "Invalid params: provide only one of 'cargo_lock' or 'sbom', not both"
                        .to_string(),
                );
            }
            Ok(GatewayRequest {
                method: HttpMethod::Post,
                path_and_query: "/v1/research/advisory/scan".to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }
        ToolKind::Summarize => {
            require_non_empty_string_array(args, "evidence_ids")?;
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
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MockCapture {
        last_auth: Option<String>,
        last_path: Option<String>,
        last_body: Option<Value>,
        last_query: Option<HashMap<String, String>>,
    }

    async fn spawn_mock_gateway() -> (String, Arc<Mutex<MockCapture>>) {
        let state = Arc::new(Mutex::new(MockCapture::default()));

        let state_search = state.clone();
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
                        if auth.as_deref() != Some("Bearer test-secret-key") {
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
        let server = McpServer::new(McpConfig::new("http://127.0.0.1:9", None));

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
    async fn stdio_loop_handles_batch_lines_and_suppresses_notifications() {
        let (base_url, _) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(base_url, None));
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            "\n",
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"research_health","arguments":{}}}"#,
            "\n"
        );
        let mut out = Vec::new();
        run_stdio_loop(&server, input.as_bytes(), &mut out)
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        let second: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(first["id"], 1);
        assert_eq!(second["id"], 2);
        assert_eq!(second["result"]["isError"], false);
    }

    #[tokio::test]
    async fn tools_list_has_all_19_unique_tools_with_valid_schemas() {
        let server = McpServer::new(McpConfig::new("http://127.0.0.1:9", None));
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
        }
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    async fn health_works_without_key_and_authenticated_tools_fail_cleanly_without_secret() {
        let (base_url, _) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(base_url, None));

        // Health succeeds without API key
        let health = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"research_health"}}"#,
            )
            .await
            .unwrap();
        assert_eq!(health["result"]["isError"], false);
        let txt = health["result"]["content"][0]["text"].as_str().unwrap();
        assert!(txt.contains("\"status\": \"ok\""));

        // Authenticated tool returns isError: true with non-secret message
        let search = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"research_search","arguments":{"query":"rust"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(search["result"]["isError"], true);
        let msg = search["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("GATEWAY_API_KEY"));
    }

    #[tokio::test]
    async fn search_forwards_bearer_header_and_body_and_maps_4xx_to_is_error() {
        let (base_url, capture) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(
            format!("{}/", base_url),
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
    }

    #[tokio::test]
    async fn path_encoding_and_traversal_rejection_for_entity_and_watch() {
        let (base_url, capture) = spawn_mock_gateway().await;
        let server = McpServer::new(McpConfig::new(
            base_url,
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

        // Path traversal rejected with -32602
        for bad in ["../secret", "a/b", "a\\b", "..", "."] {
            let line = json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "research_entity_get",
                    "arguments": { "name": bad }
                }
            })
            .to_string();
            let resp = server.handle_line(&line).await.unwrap();
            assert_eq!(
                resp["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected -32602 for entity name {:?}",
                bad
            );

            let watch_line = json!({
                "jsonrpc": "2.0",
                "id": 33,
                "method": "tools/call",
                "params": {
                    "name": "research_watch_changes",
                    "arguments": { "id": bad }
                }
            })
            .to_string();
            let watch_err = server.handle_line(&watch_line).await.unwrap();
            assert_eq!(
                watch_err["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected -32602 for watch id {:?}",
                bad
            );
        }
    }

    #[tokio::test]
    async fn jsonrpc_error_codes_and_required_param_validation() {
        let server = McpServer::new(McpConfig::new(
            "http://127.0.0.1:9",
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

        // Missing required fields across tools -> -32602
        let missing_cases = [
            ("research_search", json!({})),
            ("research_fetch", json!({"url": "   "})),
            ("research_watch_changes", json!({})),
            ("research_entity_get", json!({})),
            ("research_profiles_compare", json!({"ids": []})),
            ("research_extract", json!({"urls": []})),
            ("research_summarize", json!({"evidence_ids": []})),
            ("research_advisory_scan", json!({})),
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
    }

    #[tokio::test]
    async fn gateway_url_probe_and_fallback_behavior() {
        let (local_url, _) = spawn_mock_gateway().await;
        let client = reqwest::Client::new();

        // Explicit URL overrides probe and strips trailing slash
        let explicit = resolve_gateway_url(
            Some("https://custom.example.com///"),
            &client,
            &local_url,
            "https://fallback.example.com",
        )
        .await;
        assert_eq!(explicit, "https://custom.example.com");

        // Empty explicit URL probes healthy local gateway
        let probed = resolve_gateway_url(
            Some("   "),
            &client,
            &local_url,
            "https://fallback.example.com",
        )
        .await;
        assert_eq!(probed, local_url);

        // Unreachable local gateway falls back
        let unreachable_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = unreachable_listener.local_addr().unwrap().port();
        drop(unreachable_listener);
        let fallback = resolve_gateway_url(
            None,
            &client,
            &format!("http://127.0.0.1:{}", closed_port),
            "https://tool.sieralabs.com/",
        )
        .await;
        assert_eq!(fallback, "https://tool.sieralabs.com");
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
        let (k1, h1) = resolve_auth(Some(" direct-key "), Some("alpha"), Some(keys_str));
        assert_eq!(k1.as_deref(), Some("direct-key"));
        assert!(h1.is_none());

        // Agent lookup from keys file
        let (k2, h2) = resolve_auth(Some("  "), Some("beta"), Some(keys_str));
        assert_eq!(k2.as_deref(), Some(secret_b));
        assert!(h2.is_none());

        // Missing agent produces hint without any secret material
        let (k3, h3) = resolve_auth(None, Some("gamma"), Some(keys_str));
        assert!(k3.is_none());
        let hint = h3.unwrap();
        assert!(hint.contains("gamma"));
        assert!(!hint.contains(secret_a));
        assert!(!hint.contains(secret_b));

        // Debug representation of McpConfig never leaks api_key
        let cfg = McpConfig::new("https://tool.sieralabs.com", Some(secret_a.to_string()));
        let dbg = format!("{:?}", cfg);
        assert!(dbg.contains("[REDACTED]"));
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
            format!("http://127.0.0.1:{}", closed_port),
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
            base_url,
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
