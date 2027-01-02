//! HTTP request building, URL encoding, execution, and secret redaction for MCP tools.

use super::tools::{schema_for, ToolKind, ToolSpec};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::time::Duration;

/// Hosted fallback URL used only for unauthenticated health checks when
/// `GATEWAY_URL` is unset.
pub const HOSTED_GATEWAY_URL: &str = "https://tool.sieralabs.com";

/// HTTP request timeout matching long-running fetch/summarize calls.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

/// Supported HTTP methods for research-gateway routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Patch,
    Delete,
}

impl HttpMethod {
    /// Uppercase HTTP method token (matches OpenAPI / HTTP verbs).
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Delete => "DELETE",
        }
    }
}

/// Concrete HTTP request produced from an MCP tool invocation.
#[derive(Clone, Debug, PartialEq)]
pub struct GatewayRequest {
    pub method: HttpMethod,
    pub path_and_query: String,
    pub requires_auth: bool,
    pub json_body: Option<Value>,
}

/// Resolve the base URL for an outgoing request. Authenticated tools never fall
/// back to a default host so credentials cannot be sent to an unintended server.
pub fn resolve_target_base_url(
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
pub fn encode_path_segment(raw: &str, field_name: &str) -> Result<String, String> {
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
pub fn encode_entity_segment(raw: &str, field_name: &str) -> Result<String, String> {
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

/// Encode `(key, value)` pairs as a `?k=v&...` query string (empty if `params` is empty).
pub fn build_query_string(params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let joined: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect();
    format!("?{}", joined.join("&"))
}

/// Replace any occurrence of `secret` inside `text` with `[REDACTED]`.
pub fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(key) if !key.is_empty() && text.contains(key) => text.replace(key, "[REDACTED]"),
        _ => text.to_string(),
    }
}

/// Replace any occurrence of every non-empty secret in `secrets` inside `text`
/// with `[REDACTED]`.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for &secret in secrets {
        if !secret.is_empty() && out.contains(secret) {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// Recursively redact `secret` inside JSON string values and object keys
/// before `serde_json` serializes/escapes them.
pub fn redact_json_value(val: &mut Value, secret: &str) {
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

/// Format an MCP success tool result envelope.
pub fn tool_ok_result(text: &str) -> Value {
    serde_json::json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": false,
    })
}

/// Format an MCP error tool result envelope.
pub fn tool_error_result(text: &str) -> Value {
    serde_json::json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": true,
    })
}

fn reject_unknown_keys(
    args: &Map<String, Value>,
    allowed_properties: Option<&Map<String, Value>>,
    context: &str,
) -> Result<(), String> {
    let Some(props) = allowed_properties else {
        return Ok(());
    };
    for key in args.keys() {
        if !props.contains_key(key) {
            return Err(format!(
                "Invalid params: unsupported parameter '{}'{}",
                key, context
            ));
        }
    }
    Ok(())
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

fn encoded_id_from_args(args: &Map<String, Value>) -> Result<String, String> {
    let raw_id = require_non_empty_str(args, "id")?;
    encode_path_segment(raw_id, "id").map_err(|e| format!("Invalid params: {}", e))
}

fn substitute_id_route(route_template: &str, encoded_id: &str) -> String {
    route_template.replace("{id}", encoded_id)
}

fn body_without_id(args: &Map<String, Value>) -> Map<String, Value> {
    let mut body = args.clone();
    body.remove("id");
    body
}

fn require_at_least_one_body_field(
    body: &Map<String, Value>,
    fields: &[&str],
) -> Result<(), String> {
    let has_any = fields
        .iter()
        .any(|f| body.get(*f).is_some_and(|v| !v.is_null()));
    if has_any {
        Ok(())
    } else {
        Err(format!(
            "Invalid params: at least one of {} must be provided",
            fields.join(", ")
        ))
    }
}

fn validate_nested_object(
    obj: &Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "Invalid params: unsupported parameter '{}' in {}",
                key, context
            ));
        }
    }
    Ok(())
}

fn validate_disclosure_patch_body(body: &Map<String, Value>) -> Result<(), String> {
    require_at_least_one_body_field(
        body,
        &[
            "status",
            "program",
            "title",
            "report_id",
            "version",
            "consent",
            "closed_automatically",
            "policy",
        ],
    )?;
    if let Some(consent_val) = body.get("consent").filter(|v| !v.is_null()) {
        let Some(consent_obj) = consent_val.as_object() else {
            return Err("Invalid params: 'consent' must be an object".to_string());
        };
        validate_nested_object(consent_obj, &["by", "version"], "consent")?;
        require_non_empty_str(consent_obj, "by")?;
        require_non_empty_str(consent_obj, "version")?;
    }
    if let Some(policy_val) = body.get("policy").filter(|v| !v.is_null()) {
        let Some(policy_obj) = policy_val.as_object() else {
            return Err("Invalid params: 'policy' must be an object".to_string());
        };
        validate_nested_object(policy_obj, &["permits", "note"], "policy")?;
        if !policy_obj.get("permits").is_some_and(Value::is_boolean) {
            return Err("Invalid params: 'policy.permits' must be a boolean".to_string());
        }
    }
    Ok(())
}

/// Validate MCP tool arguments and translate them into a concrete gateway HTTP request.
pub fn build_gateway_request(
    spec: &ToolSpec,
    args: &Map<String, Value>,
) -> Result<GatewayRequest, String> {
    let schema = schema_for(spec.kind);
    reject_unknown_keys(
        args,
        schema.get("properties").and_then(Value::as_object),
        "",
    )?;

    match spec.kind {
        ToolKind::Guide | ToolKind::Health => Ok(GatewayRequest {
            method: spec.method,
            path_and_query: spec.route_template.to_string(),
            requires_auth: false,
            json_body: None,
        }),
        ToolKind::WatchList
        | ToolKind::Metrics
        | ToolKind::EvidenceRetentionList
        | ToolKind::MonitorList
        | ToolKind::ScopeList
        | ToolKind::PolicyVersionsList => Ok(GatewayRequest {
            method: spec.method,
            path_and_query: spec.route_template.to_string(),
            requires_auth: true,
            json_body: None,
        }),

        ToolKind::EvidenceGet
        | ToolKind::EvidenceDelete
        | ToolKind::MonitorDelete
        | ToolKind::MonitorCheck
        | ToolKind::WatchDelete
        | ToolKind::ScopeGet
        | ToolKind::ScopeDelete
        | ToolKind::PolicyVersionGet
        | ToolKind::AuthReviewGet
        | ToolKind::DisclosureGet
        | ToolKind::DisclosureExport => {
            let encoded_id = encoded_id_from_args(args)?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: substitute_id_route(spec.route_template, &encoded_id),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::Search | ToolKind::AisaSearch | ToolKind::EvidenceSearch | ToolKind::SocialX => {
            require_non_empty_str(args, "query")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::Fetch
        | ToolKind::EvidenceCreate
        | ToolKind::EvidenceIntakeReview
        | ToolKind::MonitorCreate
        | ToolKind::History
        | ToolKind::Map => {
            require_non_empty_str(args, "url")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::FetchBatch => {
            let Some(urls) = args.get("urls").and_then(Value::as_array) else {
                return Err(
                    "Invalid params: 'urls' must be a non-empty array of strings".to_string(),
                );
            };
            if urls.is_empty() {
                return Err("Invalid params: 'urls' must contain at least one item".to_string());
            }
            if !urls.iter().all(Value::is_string) {
                return Err("Invalid params: every item in 'urls' must be a string".to_string());
            }
            if urls.len() > 20 {
                return Err(format!(
                    "Invalid params: 'urls' accepts at most 20 URLs (got {})",
                    urls.len()
                ));
            }
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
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
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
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
                method: spec.method,
                path_and_query: format!("{}{}", spec.route_template, build_query_string(&params)),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::EvidenceUpdate => {
            let encoded_id = encoded_id_from_args(args)?;
            let body = body_without_id(args);
            require_at_least_one_body_field(
                &body,
                &["title", "snippet", "program", "share", "entity"],
            )?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: substitute_id_route(spec.route_template, &encoded_id),
                requires_auth: true,
                json_body: Some(Value::Object(body)),
            })
        }

        ToolKind::EvidenceRetentionSet => {
            require_non_empty_str(args, "program")?;
            let Some(days) = args.get("retention_days").and_then(Value::as_i64) else {
                return Err(
                    "Invalid params: 'retention_days' must be an integer between 0 and 3650"
                        .to_string(),
                );
            };
            if !(0..=3650).contains(&days) {
                return Err(
                    "Invalid params: 'retention_days' must be between 0 and 3650".to_string(),
                );
            }
            if let Some(backup_val) = args.get("backup_days").filter(|v| !v.is_null()) {
                let Some(backup_days) = backup_val.as_i64() else {
                    return Err(
                        "Invalid params: 'backup_days' must be an integer between 0 and 3650"
                            .to_string(),
                    );
                };
                if !(0..=3650).contains(&backup_days) {
                    return Err(
                        "Invalid params: 'backup_days' must be between 0 and 3650".to_string()
                    );
                }
            }
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::EvidenceRetentionClose => {
            require_non_empty_str(args, "program")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::AuditEventsList => {
            let mut params = Vec::new();
            push_optional_str_query(args, "evidence_id", &mut params)?;
            push_optional_u64_query(args, "limit", &mut params)?;
            push_optional_i64_query(args, "since", &mut params)?;
            if let Some(limit) = args
                .get("limit")
                .and_then(|v| (!v.is_null()).then_some(v))
                .and_then(Value::as_u64)
            {
                if limit == 0 || limit > 50 {
                    return Err("Invalid params: 'limit' must be between 1 and 50".to_string());
                }
            }
            if let Some(since) = args
                .get("since")
                .and_then(|v| (!v.is_null()).then_some(v))
                .and_then(Value::as_i64)
            {
                if since < 0 {
                    return Err("Invalid params: 'since' must be >= 0".to_string());
                }
            }
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: format!("{}{}", spec.route_template, build_query_string(&params)),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::Extract => {
            require_non_empty_string_array(args, "urls")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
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
                method: spec.method,
                path_and_query: format!("{}{}", spec.route_template, query),
                requires_auth: true,
                json_body: None,
            })
        }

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
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::WatchChanges => {
            let encoded_id = encoded_id_from_args(args)?;
            let mut params = Vec::new();
            push_optional_u64_query(args, "limit", &mut params)?;
            push_optional_str_query(args, "cursor", &mut params)?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: format!(
                    "{}{}",
                    substitute_id_route(spec.route_template, &encoded_id),
                    build_query_string(&params)
                ),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::HistoryGet => {
            let url = require_non_empty_str(args, "url")?;
            let mut params = vec![("url", url.to_string())];
            push_optional_u64_query(args, "limit", &mut params)?;
            push_optional_str_query(args, "from", &mut params)?;
            push_optional_str_query(args, "to", &mut params)?;
            push_optional_str_query(args, "collapse", &mut params)?;
            push_optional_str_query(args, "nearest_to", &mut params)?;
            if let Some(limit) = args
                .get("limit")
                .and_then(|v| (!v.is_null()).then_some(v))
                .and_then(Value::as_u64)
            {
                if limit == 0 || limit > 200 {
                    return Err("Invalid params: 'limit' must be between 1 and 200".to_string());
                }
            }
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: format!("{}{}", spec.route_template, build_query_string(&params)),
                requires_auth: true,
                json_body: None,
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
                method: spec.method,
                path_and_query: format!(
                    "{}{}",
                    spec.route_template.replace("{name}", &encoded_name),
                    build_query_string(&params)
                ),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::EntitiesMerge => {
            require_non_empty_str(args, "from")?;
            require_non_empty_str(args, "into")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::ScopeCreate => {
            require_non_empty_str(args, "program_name")?;
            require_non_empty_str(args, "url")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::PolicyVersionCreate => {
            require_non_empty_str(args, "program_name")?;
            require_non_empty_str(args, "source_url")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::AuthReviewsList | ToolKind::AdvisoryFindings => {
            let mut params = Vec::new();
            push_optional_str_query(args, "status", &mut params)?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: format!("{}{}", spec.route_template, build_query_string(&params)),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::AuthReviewResolve => {
            let encoded_id = encoded_id_from_args(args)?;
            let body = body_without_id(args);
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: substitute_id_route(spec.route_template, &encoded_id),
                requires_auth: true,
                json_body: Some(Value::Object(body)),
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
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::AdvisoryVerify => {
            require_non_empty_str(args, "finding_id")?;
            require_non_empty_string_array(args, "evidence_ids")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::ReportDraft => {
            require_non_empty_string_array(args, "finding_ids")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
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
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::TriageDraft => {
            let ids = require_non_empty_string_array(args, "finding_ids")?;
            let distinct: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
            if distinct.len() > 10 {
                return Err(format!(
                    "Invalid params: 'finding_ids' accepts at most 10 distinct IDs (got {})",
                    distinct.len()
                ));
            }
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::DisclosureList => {
            let mut params = Vec::new();
            push_optional_str_query(args, "status", &mut params)?;
            push_optional_str_query(args, "channel", &mut params)?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: format!("{}{}", spec.route_template, build_query_string(&params)),
                requires_auth: true,
                json_body: None,
            })
        }

        ToolKind::DisclosureCreate => {
            require_non_empty_str(args, "channel")?;
            require_non_empty_str(args, "version")?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: spec.route_template.to_string(),
                requires_auth: true,
                json_body: Some(Value::Object(args.clone())),
            })
        }

        ToolKind::DisclosureUpdate => {
            let encoded_id = encoded_id_from_args(args)?;
            let body = body_without_id(args);
            validate_disclosure_patch_body(&body)?;
            Ok(GatewayRequest {
                method: spec.method,
                path_and_query: substitute_id_route(spec.route_template, &encoded_id),
                requires_auth: true,
                json_body: Some(Value::Object(body)),
            })
        }
    }
}

/// Format a parsed JSON gateway response value, `Link` pagination header, and
/// status into an MCP `tools/call` result envelope while redacting all supplied secrets.
pub fn format_gateway_json_value(
    status_code: u16,
    is_success: bool,
    link_header: Option<&str>,
    mut parsed: Value,
    secrets: &[&str],
) -> Value {
    let clean_link = link_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact_secrets(s, secrets));

    for &secret_str in secrets {
        redact_json_value(&mut parsed, secret_str);
    }
    let formatted = if let Value::Object(map) = &mut parsed {
        if let Some(link) = &clean_link {
            map.entry("link_header".to_string())
                .or_insert_with(|| Value::String(link.clone()));
        }
        if !is_success {
            map.entry("http_status".to_string())
                .or_insert_with(|| serde_json::json!(status_code));
        }
        serde_json::to_string_pretty(&parsed).unwrap_or_default()
    } else {
        let pretty = serde_json::to_string_pretty(&parsed).unwrap_or_default();
        match (clean_link.as_deref(), is_success) {
            (Some(link), false) => format!("HTTP {}\nLink: {}\n\n{}", status_code, link, pretty),
            (Some(link), true) => format!("Link: {}\n\n{}", link, pretty),
            (None, false) => format!("HTTP {}\n\n{}", status_code, pretty),
            (None, true) => pretty,
        }
    };
    let safe_text = redact_secrets(&formatted, secrets);

    if is_success {
        tool_ok_result(&safe_text)
    } else {
        tool_error_result(&safe_text)
    }
}

/// Format a gateway HTTP response body, `Link` pagination header, and status
/// into an MCP `tools/call` result envelope while redacting all supplied secrets.
pub fn format_gateway_response(
    status_code: u16,
    is_success: bool,
    link_header: Option<&str>,
    raw_body: &str,
    secrets: &[&str],
) -> Value {
    if let Ok(parsed) = serde_json::from_str::<Value>(raw_body) {
        return format_gateway_json_value(status_code, is_success, link_header, parsed, secrets);
    }

    let clean_link = link_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact_secrets(s, secrets));

    let formatted = if !raw_body.trim().is_empty() {
        match (clean_link.as_deref(), is_success) {
            (Some(link), false) => format!("HTTP {}\nLink: {}\n\n{}", status_code, link, raw_body),
            (Some(link), true) => format!("Link: {}\n\n{}", link, raw_body),
            (None, false) => format!("HTTP {}\n\n{}", status_code, raw_body),
            (None, true) => raw_body.to_string(),
        }
    } else if let Some(link) = &clean_link {
        format!("Link: {}\n\nHTTP {}", link, status_code)
    } else {
        format!("HTTP {}", status_code)
    };
    let safe_text = redact_secrets(&formatted, secrets);

    if is_success {
        tool_ok_result(&safe_text)
    } else {
        tool_error_result(&safe_text)
    }
}

/// Execute a built [`GatewayRequest`] against the configured gateway URL and
/// return an MCP `tools/call` result object with secret redaction and `Link`
/// pagination header preservation.
pub async fn execute_http_request(
    client: &reqwest::Client,
    gateway_url: Option<&str>,
    auth: &super::AuthSource,
    dispatch: GatewayRequest,
) -> Value {
    let base_url = match resolve_target_base_url(gateway_url, dispatch.requires_auth) {
        Ok(url) => url,
        Err(msg) => return tool_error_result(msg),
    };
    let api_key = if dispatch.requires_auth {
        match auth.resolve() {
            Ok(k) => Some(k),
            Err(msg) => return tool_error_result(&msg),
        }
    } else {
        None
    };

    let full_url = format!("{}{}", base_url, dispatch.path_and_query);
    let mut req = match dispatch.method {
        HttpMethod::Get => client.get(&full_url),
        HttpMethod::Post => client.post(&full_url),
        HttpMethod::Patch => client.patch(&full_url),
        HttpMethod::Delete => client.delete(&full_url),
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
        .map(ToString::to_string);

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

    let secrets: Vec<&str> = secret.into_iter().collect();
    format_gateway_response(
        status.as_u16(),
        status.is_success(),
        link_header.as_deref(),
        &raw_body,
        &secrets,
    )
}
