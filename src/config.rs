//! Configuration, loaded once at startup.
//!
//! Provider keys (SEARCH_API_KEY, FIRECRAWL_API_KEY, AISA_API_KEY,
//! META_API_KEY) are supplied via
//! systemd LoadCredential: the unit sets LoadCredential=gateway-env:/root/
//! research-gateway.env and systemd exposes the file at
//! $CREDENTIALS_DIRECTORY/gateway-env. For local non-systemd runs the same
//! file is read from /root/research-gateway.env. A plain environment
//! variable (if exported) takes precedence over the file.
//!
//! Key values must never be logged or returned in responses; Config
//! deliberately does not derive Debug.

use std::collections::HashMap;
use std::env;

pub struct Config {
    /// Bind address for the HTTP listener. Default: 0.0.0.0:3100
    pub bind: String,
    /// Path to the per-agent keys file. Default: /root/research-gateway-keys
    pub keys_file: String,
    /// SQLite database path. Default: /var/lib/research-gateway/gateway.db
    /// (systemd StateDirectory=research-gateway); override with
    /// GATEWAY_DB_PATH for local runs.
    pub db_path: String,
    /// Search provider API keys in rotation order (secrets; never log):
    /// SEARCH_API_KEY first, then the raw key read at startup from the
    /// file named by SEARCH_API_KEY_2_FILE, then SEARCH_API_KEY_3_FILE.
    /// The fallback keys live in their own files (not in the env file)
    /// so the operator can fill them without editing gateway config.
    /// A missing, empty, or placeholder file is skipped (fail closed:
    /// an empty/fake key is never sent upstream). May be empty: then
    /// only the free public endpoints are used and the keyed retry
    /// path is skipped. On 402/429 the gateway rotates to the next key.
    pub search_api_keys: Vec<String>,
    /// Search provider API base URL (SEARCH_API_BASE_URL; not a secret).
    /// No default: the operator sets it to the search provider's API root
    /// (e.g. https://api.example.com); all endpoint URLs are derived from
    /// it. When empty the search/fetch upstream calls fail.
    pub search_api_base_url: String,
    /// Name of the attribution header the search provider expects on its
    /// public endpoints (SEARCH_API_TITLE_HEADER; not a secret). No
    /// default: the operator sets it to the header name documented by the
    /// search provider. When empty the header is not sent.
    pub search_api_title_header: String,
    /// Firecrawl API keys in rotation order (FIRECRAWL_API_KEY, then
    /// FIRECRAWL_API_KEY_2). Secrets; never log. May be empty: then the
    /// Firecrawl fallback is skipped entirely and the search provider's
    /// result is
    /// returned as-is. On 402/429 the gateway rotates to the next key.
    pub firecrawl_api_keys: Vec<String>,
    /// Meta LLM API key (META_API_KEY; secret; never log). May be empty:
    /// the LLM summarize endpoints then return 503 llm_not_configured
    /// instead of failing (Fable phase 3).
    pub meta_api_key: String,
    /// AIsa API key (AISA_API_KEY; secret; never log). May be empty:
    /// /v1/research/aisa/search then answers 503 aisa_not_configured.
    pub aisa_api_key: String,
    /// AIsa base URL (AISA_BASE_URL; not a secret). Default
    /// https://api.aisa.one; overridable so tests can point the client
    /// at a local mock.
    pub aisa_base_url: String,
    /// AIsa search route path (AISA_SEARCH_PATH; not a secret). No
    /// default: the operator sets it to the search route documented by
    /// the AIsa API. When empty /v1/research/aisa/search answers
    /// 503 aisa_not_configured.
    pub aisa_search_path: String,
    /// Per-call AIsa price ceiling in USD (AISA_MAX_CALL_USD), sent as
    /// X-AISA-Max-Price-USD on every call. Default 0.05 (catalog
    /// estimate for the search route is ~$0.016).
    pub aisa_max_call_usd: f64,
    /// Per-agent daily AIsa lookup cap (AISA_AGENT_DAILY_CAP) —
    /// enforced, durable in SQLite, resets at UTC midnight. Default 50.
    pub aisa_agent_daily_cap: i64,
    /// AIsa X (Twitter) search route path (AISA_X_PATH; not a secret).
    /// No default: the operator sets it to the X route documented by the
    /// AIsa API. When empty /v1/research/social/x answers from provider
    /// search and marks the response degraded.
    pub aisa_x_path: String,
    /// Wayback CDX endpoint (WAYBACK_CDX_URL; not a secret). Default is
    /// the public Internet Archive one; overridable for tests.
    pub wayback_cdx_url: String,
}

/// Parse a KEY=VALUE env file. Ignores blank lines, comments (#), and
/// lines without '='. Strips optional surrounding quotes from values.
fn parse_env_file(path: &str) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    let Ok(content) = std::fs::read_to_string(path) else {
        return vars;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let mut value = value.trim().to_string();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        if !name.is_empty() && !value.is_empty() {
            vars.insert(name.to_string(), value);
        }
    }
    vars
}

/// True when a configured value is an obvious placeholder rather than a
/// real key (e.g. copied from .env.example). Placeholders are skipped so
/// a fake key is never sent upstream. Markers are long/specific so a
/// real random key cannot plausibly contain one.
fn is_placeholder_key(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const MARKERS: [&str; 10] = [
        "changeme",
        "change-me",
        "placeholder",
        "your-api-key",
        "your_api_key",
        "replace-me",
        "replace_me",
        "insert-key",
        "<",
        ">",
    ];
    MARKERS.iter().any(|m| lower.contains(m)) || lower.chars().any(|c| c.is_whitespace())
}

/// Normalize one candidate search key: trim, strip optional surrounding
/// quotes, and reject empty/placeholder values. None = skip this key.
fn sanitize_search_key(raw: &str) -> Option<String> {
    let mut value = raw.trim().to_string();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value = value[1..value.len() - 1].trim().to_string();
    }
    if value.is_empty() || is_placeholder_key(&value) {
        None
    } else {
        Some(value)
    }
}

/// Read one fallback search key from a file holding the raw key only
/// (first non-empty, non-comment line; a `NAME=value` line is also
/// accepted). Missing/unreadable/empty/placeholder files yield None:
/// the gateway simply runs without that fallback key.
fn read_search_key_file(path: &str) -> Option<String> {
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let value = match line.split_once('=') {
            // Only a SEARCH_API_KEY*= prefix is treated as NAME=value;
            // a raw key may itself contain '=' (e.g. base64 padding).
            Some((name, value)) if name.trim().starts_with("SEARCH_API_KEY") => value,
            _ => line,
        };
        return sanitize_search_key(value);
    }
    None
}

/// Assemble search keys in rotation order: primary first, then each
/// fallback key file in order. Duplicates are dropped so the same key
/// is never retried as its own fallback.
fn collect_search_api_keys(primary: &str, key_files: &[&str]) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let mut push = |candidate: Option<String>| {
        if let Some(key) = candidate {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    };
    push(sanitize_search_key(primary));
    for path in key_files {
        push(read_search_key_file(path));
    }
    keys
}

impl Config {
    pub fn load() -> Config {
        // LoadCredential: systemd copies the file into $CREDENTIALS_DIRECTORY.
        // Fall back to the source path for local non-systemd runs.
        let credential_file = match env::var("CREDENTIALS_DIRECTORY") {
            Ok(dir) if !dir.is_empty() => format!("{}/gateway-env", dir),
            _ => "/root/research-gateway.env".to_string(),
        };
        let file_vars = parse_env_file(&credential_file);
        let get = |name: &str| -> String {
            env::var(name)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| file_vars.get(name).cloned())
                .unwrap_or_default()
        };

        let search_primary = get("SEARCH_API_KEY");
        let search_key_files = [get("SEARCH_API_KEY_2_FILE"), get("SEARCH_API_KEY_3_FILE")];

        Config {
            bind: env::var("GATEWAY_BIND").unwrap_or_else(|_| "0.0.0.0:3100".to_string()),
            keys_file: env::var("GATEWAY_KEYS_FILE")
                .unwrap_or_else(|_| "/root/research-gateway-keys".to_string()),
            db_path: env::var("GATEWAY_DB_PATH")
                .unwrap_or_else(|_| "/var/lib/research-gateway/gateway.db".to_string()),
            search_api_keys: collect_search_api_keys(
                &search_primary,
                &[&search_key_files[0], &search_key_files[1]],
            ),
            search_api_base_url: get("SEARCH_API_BASE_URL"),
            search_api_title_header: get("SEARCH_API_TITLE_HEADER"),
            firecrawl_api_keys: ["FIRECRAWL_API_KEY", "FIRECRAWL_API_KEY_2"]
                .iter()
                .map(|name| get(name))
                .filter(|k| !k.is_empty())
                .collect(),
            meta_api_key: get("META_API_KEY"),
            aisa_api_key: get("AISA_API_KEY"),
            aisa_base_url: env::var("AISA_BASE_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "https://api.aisa.one".to_string()),
            aisa_search_path: get("AISA_SEARCH_PATH"),
            aisa_max_call_usd: env::var("AISA_MAX_CALL_USD")
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(crate::aisa::AISA_DEFAULT_MAX_CALL_USD),
            aisa_agent_daily_cap: env::var("AISA_AGENT_DAILY_CAP")
                .ok()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(crate::aisa::AISA_DEFAULT_AGENT_DAILY_CAP),
            aisa_x_path: get("AISA_X_PATH"),
            wayback_cdx_url: {
                let v = get("WAYBACK_CDX_URL");
                if v.trim().is_empty() {
                    crate::history::DEFAULT_WAYBACK_CDX_URL.to_string()
                } else {
                    v
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_key_file(name: &str, content: Option<&str>) -> String {
        let path = std::env::temp_dir().join(format!(
            "research-gateway-key-test-{}-{}.txt",
            std::process::id(),
            name
        ));
        match content {
            Some(c) => std::fs::write(&path, c).expect("write temp key file"),
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn fallback_key_file_absent_empty_and_placeholder_are_skipped() {
        let absent = temp_key_file("absent", None);
        let empty = temp_key_file("empty", Some(""));
        let blank = temp_key_file("blank", Some("  \n\n"));
        let placeholder = temp_key_file("placeholder", Some("changeme-search-api-key-3\n"));
        let angle = temp_key_file("angle", Some("<paste-key-here>\n"));
        for path in [&absent, &empty, &blank, &placeholder, &angle] {
            assert_eq!(read_search_key_file(path), None, "path {path}");
        }
        assert_eq!(read_search_key_file(""), None);
        // With no primary either, the gateway runs keyless (public only).
        assert!(collect_search_api_keys("", &[&absent, &empty]).is_empty());
    }

    #[test]
    fn fallback_key_file_valid_key_is_read_and_trimmed() {
        let quoted = temp_key_file("valid", Some("\n  \"sk-live-fallback-key-0123456789\" \n"));
        assert_eq!(
            read_search_key_file(&quoted).as_deref(),
            Some("sk-live-fallback-key-0123456789")
        );
        let named = temp_key_file(
            "named",
            Some("# fallback\nSEARCH_API_KEY_3=sk-live-named-key-0123456789\n"),
        );
        assert_eq!(
            read_search_key_file(&named).as_deref(),
            Some("sk-live-named-key-0123456789")
        );
    }

    #[test]
    fn search_keys_rotate_primary_then_files_and_dedupe() {
        let second = temp_key_file("second", Some("sk-key-two-0123456789\n"));
        let third = temp_key_file("third", Some("sk-key-three-0123456789\n"));
        let duplicate = temp_key_file("duplicate", Some("sk-key-primary-0123456789\n"));
        assert_eq!(
            collect_search_api_keys("sk-key-primary-0123456789", &[&second, &third, &duplicate]),
            vec![
                "sk-key-primary-0123456789".to_string(),
                "sk-key-two-0123456789".to_string(),
                "sk-key-three-0123456789".to_string(),
            ]
        );
        // A placeholder primary never blocks a real fallback key.
        assert_eq!(
            collect_search_api_keys("changeme-search-api-key", &[&third]),
            vec!["sk-key-three-0123456789".to_string()]
        );
    }
}
