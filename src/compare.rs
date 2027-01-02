//! Compare/track lane: competitor profiles (typed extraction) and rival
//! watches (provider monitors).
//!
//! Two capabilities share one module because they answer one question —
//! "how do we differ from them, and what changed?":
//!
//! * `POST /v1/research/extract` runs one URL list through a fixed set of
//!   competitor fields (hackathon / project / company / summary preset, or
//!   a custom JSON schema) and stores one profile per URL. Every field value
//!   cites the evidence id of the capture it came from, including fields the
//!   extractor could not fill (they are marked empty, never omitted).
//! * `GET /v1/research/profiles/compare` lines two or more stored profiles
//!   up field by field: one row per field, one cell per profile, each cell
//!   carrying its own evidence id.
//! * `POST|GET|DELETE /v1/research/watch` and `GET /v1/research/watch/{id}/changes`
//!   turn the provider's monitors into a built-in rival tracker: page
//!   watches return every detected change version, topic watches return
//!   every new page above an importance floor. Every returned change is
//!   saved as evidence once and re-served with the same evidence id.
//!
//! Provider facts this module relies on (keenable OpenAPI + live API,
//! checked 2026-12-04): POST /v1/fetch accepts `content.schema` (root type
//! object, <= 20,000 chars) and answers `structured` / `answer_error`;
//! POST /v1/monitors creates a `page` or `search` monitor, with the
//! schedule as `{"type":"interval","value":"6h"}` (10m..90d) and the
//! domain filter as `search.include_domains` — a flat `schedule.interval`
//! or `search.domains` is rejected as an unsupported option;
//! GET /v1/monitors/{id}/versions lists page change versions,
//! GET /v1/monitors/{id}/results lists new search results with
//! `min_importance`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::SearchEndpoint;
use crate::core::{
    classify_public_target, guard_public_target, CoreError, Deps, PublicTargetRejection,
};
use crate::store::{ProfileRow, Store, WatchCreateReservation, WatchPendingCreate, WatchRow};
use crate::upstream::{
    MonitorCall, MonitorCreateBody, MonitorPageTarget, MonitorSchedule, MonitorSearchTarget,
    MonitorWire, ProviderAnswerError, ProviderFetchItem, SearchProviderClient, UpstreamOutcome,
    MAX_MARKDOWN_CHARS, WATCH_NEEDS_KEY,
};

/// Routes as they appear in metrics (one label per endpoint).
pub const ROUTE_EXTRACT: &str = "/v1/research/extract";
pub const ROUTE_WATCH: &str = "/v1/research/watch";

/// The provider accepts 10 URLs per typed-extraction call; matches the
/// keyless fetch cap so the fallback path can serve the same request.
pub const MAX_EXTRACT_URLS: usize = 10;
/// Root-schema budget from the provider contract.
pub const MAX_SCHEMA_CHARS: usize = 20_000;
/// A matrix with more columns than this is unreadable anyway.
pub const MAX_SCHEMA_FIELDS: usize = 40;
/// Two columns is the minimum that can be compared; 10 keeps a matrix
/// readable and the response inside the gateway's body budget.
pub const MAX_COMPARE_PROFILES: usize = 10;
/// Page watches poll every 6 h by default: pages change on human time
/// scales, and 4 checks a day is enough to catch a pricing or feature
/// page edit before the next planning cycle.
pub const DEFAULT_PAGE_INTERVAL: &str = "6h";
/// Topic watches poll every 12 h: new posts appear slower than page
/// edits and each check costs a full search.
pub const DEFAULT_TOPIC_INTERVAL: &str = "12h";
/// Provider minimum monitor interval.
pub const MIN_INTERVAL_MINUTES: u64 = 10;
/// Provider maximum monitor interval (90 days).
pub const MAX_INTERVAL_MINUTES: u64 = 90 * 24 * 60;
/// Default importance floor for topic watches (1 = everything, 5 = big
/// news only).
pub const DEFAULT_MIN_IMPORTANCE: u8 = 3;
/// Newest-first page size for /changes.
pub const DEFAULT_CHANGES_LIMIT: u32 = 20;
pub const MAX_CHANGES_LIMIT: u32 = 50;

/// Profile presets, i.e. the field sets agents ask for most.
pub const PRESET_HACKATHON: &str = "hackathon";
pub const PRESET_PROJECT: &str = "project";
pub const PRESET_COMPANY: &str = "company";
pub const PRESET_SUMMARY: &str = "summary";
pub const PRESET_CUSTOM: &str = "custom";

// ---------------------------------------------------------------------------
// Requests / responses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ExtractRequest {
    /// URLs to profile (1..=MAX_EXTRACT_URLS). Duplicates are collapsed
    /// in request order.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Preset name: hackathon | project | company | summary | custom.
    #[serde(default)]
    pub profile: Option<String>,
    /// Root JSON schema (required when `profile` is "custom"; rejected
    /// together with a preset so the request cannot be ambiguous).
    #[serde(default)]
    pub schema: Option<Value>,
}

/// One extracted cell. `evidence_id` is the capture the value came from;
/// it is present even when `empty` is true, because the capture is also
/// the proof that the field was not found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractField {
    pub name: String,
    pub value: Value,
    pub empty: bool,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldError {
    pub code: String,
    pub message: String,
}

/// One URL's profile. A URL that failed to fetch still gets a row (with
/// every field empty) so a matrix never silently loses a column.
#[derive(Debug, Clone, Serialize)]
pub struct ExtractedProfile {
    pub profile_id: String,
    pub url: String,
    /// "ok" | "partial" (captured, some fields empty) | "failed".
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<FieldError>,
    pub fields: Vec<ExtractField>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractOutcome {
    pub profile: String,
    pub ok: usize,
    pub failed: usize,
    pub profiles: Vec<ExtractedProfile>,
}

/// One column of the comparison: what the profile is, not what it says.
#[derive(Debug, Clone, Serialize)]
pub struct CompareColumn {
    pub profile_id: String,
    pub url: String,
    pub profile: String,
    pub status: String,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareCell {
    pub profile_id: String,
    pub value: Value,
    pub empty: bool,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareRow {
    pub field: String,
    pub cells: Vec<CompareCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareOutcome {
    pub profiles: Vec<CompareColumn>,
    pub fields: Vec<String>,
    pub rows: Vec<CompareRow>,
    /// How many cells are empty: the size of the gap to close.
    pub empty_cells: usize,
}

#[derive(Debug, Clone)]
pub struct CompareRequest {
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WatchCreateRequest {
    /// "page" (watch one URL) or "topic" (watch a query).
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    /// Topic watches only: keep results to these domains.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Page watches only: what counts as a change (content|links|text).
    #[serde(default)]
    pub watch_for: Option<String>,
    /// Page watches only: meaningful (default) or any.
    #[serde(default)]
    pub sensitivity: Option<String>,
    /// Poll interval ("10m", "6h", "1d"); defaults per kind.
    #[serde(default)]
    pub interval: Option<String>,
    /// Topic watches only: importance floor 1..=5 (default 3).
    #[serde(default)]
    pub min_importance: Option<u8>,
    /// Display name; defaults to the target.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchView {
    pub watch_id: String,
    pub kind: String,
    pub target: String,
    pub name: Option<String>,
    pub interval: String,
    pub monitor_id: String,
    pub status: String,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_for: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_importance: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchListOutcome {
    pub count: usize,
    pub watches: Vec<WatchView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeItem {
    pub item_id: String,
    /// None when the capture behind this change was purged and the poll
    /// must not recreate it; clients see an explicit null.
    pub evidence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub importance: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notified: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangesOutcome {
    pub watch_id: String,
    pub kind: String,
    pub monitor_id: String,
    pub status: String,
    pub has_more: bool,
    pub next_cursor: Option<String>,
    pub changes: Vec<ChangeItem>,
}

// ---------------------------------------------------------------------------
// Schemas (presets + custom validation)
// ---------------------------------------------------------------------------

/// The field set for one preset. Every property is nullable so the
/// extractor can say "not on this page" instead of inventing a value.
pub fn preset_schema(kind: &str) -> Option<Value> {
    let fields: Vec<(&str, &str)> = match kind {
        PRESET_HACKATHON => vec![
            ("name", "Event name as shown on the page"),
            ("organizer", "Company or community that runs the event"),
            (
                "prize_pool",
                "Total prize value as stated, e.g. \"$50,000\"",
            ),
            (
                "deadline",
                "Submission or registration deadline as stated, ISO date when unambiguous",
            ),
            ("location", "Venue city and country, or \"online\""),
            (
                "eligibility",
                "Who may enter, one sentence (students, open to all, region-limited)",
            ),
            ("apply_url", "Registration or submission URL"),
        ],
        PRESET_PROJECT => vec![
            ("name", "Project name"),
            ("description", "One-sentence description of what it does"),
            ("repo_url", "Source repository URL"),
            ("stars", "GitHub stars as a number, if shown"),
            ("license", "License identifier as stated"),
            ("language", "Primary implementation language"),
            ("last_release", "Most recent release tag and its date"),
        ],
        PRESET_COMPANY => vec![
            ("name", "Company name"),
            ("website", "Primary website URL"),
            ("industry", "Industry or product category, one or two words"),
            ("headquarters", "Headquarters city and country"),
            ("founded", "Founding year"),
            ("employee_count", "Employee count or range as stated"),
            ("funding_total", "Total funding raised as stated"),
            (
                "description",
                "One-sentence description of what the company sells",
            ),
        ],
        PRESET_SUMMARY => vec![
            ("summary", "Short plain-language summary of the page"),
            (
                "key_facts",
                "Most important facts stated on the page, as a short list",
            ),
            (
                "entities",
                "People, organizations, products, and places named on the page",
            ),
            (
                "dates",
                "Dates, deadlines, and time ranges stated on the page",
            ),
            ("open_questions", "Questions the page leaves unanswered"),
        ],
        _ => return None,
    };
    let mut properties = serde_json::Map::new();
    for (name, description) in fields {
        properties.insert(
            name.to_string(),
            json!({"type": ["string", "null"], "description": description}),
        );
    }
    Some(json!({
        "type": "object",
        "properties": properties,
    }))
}

/// Resolve the request into (profile name, schema). Rejects preset+custom
/// mixtures, unknown presets, and schemas the provider cannot honour.
pub fn resolve_schema(req: &ExtractRequest) -> Result<(String, Value), CoreError> {
    let named = req
        .profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    match (named.as_deref(), req.schema.as_ref()) {
        (Some(PRESET_CUSTOM), Some(schema)) => {
            validate_custom_schema(schema)?;
            Ok((PRESET_CUSTOM.to_string(), schema.clone()))
        }
        (Some(PRESET_CUSTOM), None) => Err(CoreError::BadInput(format!(
            "profile \"{}\" needs a `schema` object",
            PRESET_CUSTOM
        ))),
        (Some(name), Some(_)) => Err(CoreError::BadInput(format!(
            "pass either a preset profile (\"{}\") or a custom schema, not both",
            name
        ))),
        (Some(name), None) => match preset_schema(name) {
            Some(schema) => Ok((name.to_string(), schema)),
            None => Err(CoreError::BadInput(format!(
                "unknown profile \"{}\"; use one of hackathon, project, company, summary, custom",
                name
            ))),
        },
        (None, Some(schema)) => {
            validate_custom_schema(schema)?;
            Ok((PRESET_CUSTOM.to_string(), schema.clone()))
        }
        (None, None) => Err(CoreError::BadInput(
            "`profile` is required: one of hackathon, project, company, summary, custom (with `schema`)"
                .to_string(),
        )),
    }
}

/// A custom schema must be a root object with 1..=MAX_SCHEMA_FIELDS
/// properties, inside the provider's 20,000-character budget.
pub fn validate_custom_schema(schema: &Value) -> Result<(), CoreError> {
    let obj = schema.as_object().ok_or_else(|| {
        CoreError::BadInput("`schema` must be a JSON Schema object at the root".to_string())
    })?;
    match obj.get("type").and_then(Value::as_str) {
        Some("object") => {}
        Some(other) => {
            return Err(CoreError::BadInput(format!(
                "`schema.type` must be \"object\" (got \"{}\"); the extractor returns one object per URL",
                other
            )))
        }
        None => {
            return Err(CoreError::BadInput(
                "`schema.type` must be \"object\"".to_string(),
            ))
        }
    }
    let properties = obj
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            CoreError::BadInput("`schema.properties` must be a non-empty object".to_string())
        })?;
    if properties.is_empty() {
        return Err(CoreError::BadInput(
            "`schema.properties` must be a non-empty object".to_string(),
        ));
    }
    if properties.len() > MAX_SCHEMA_FIELDS {
        return Err(CoreError::BadInput(format!(
            "`schema.properties` has {} fields; the maximum is {}",
            properties.len(),
            MAX_SCHEMA_FIELDS
        )));
    }
    for (name, spec) in properties {
        if name.trim().is_empty() {
            return Err(CoreError::BadInput(
                "`schema.properties` has an empty field name".to_string(),
            ));
        }
        if !spec.is_object() {
            return Err(CoreError::BadInput(format!(
                "`schema.properties.{}` must be a schema object (e.g. {{\"type\": \"string\"}})",
                name
            )));
        }
    }
    let len = serde_json::to_string(schema)
        .map(|s| s.chars().count())
        .unwrap_or(usize::MAX);
    if len > MAX_SCHEMA_CHARS {
        return Err(CoreError::BadInput(format!(
            "`schema` is {} characters; the maximum is {}",
            len, MAX_SCHEMA_CHARS
        )));
    }
    Ok(())
}

/// Validate + dedupe the URL list (order preserved, max 10).
pub fn validate_urls(raw: &[String]) -> Result<Vec<String>, CoreError> {
    if raw.is_empty() {
        return Err(CoreError::BadInput(
            "`urls` must list at least one URL".to_string(),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    for candidate in raw {
        let url = candidate.trim();
        if url.is_empty() {
            return Err(CoreError::BadInput(
                "`urls` contains an empty entry".to_string(),
            ));
        }
        if url.chars().count() > 2048 {
            return Err(CoreError::BadInput(
                "a URL is longer than 2048 characters".to_string(),
            ));
        }
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(CoreError::BadInput(format!("not an http(s) URL: {}", url)));
        }
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or("");
        if rest.is_empty() || rest.starts_with('/') || rest.contains(char::is_whitespace) {
            return Err(CoreError::BadInput(format!("not a valid URL: {}", url)));
        }
        if seen.insert(url.to_string()) {
            urls.push(url.to_string());
        }
    }
    if urls.len() > MAX_EXTRACT_URLS {
        return Err(CoreError::BadInput(format!(
            "{} distinct URLs; the maximum is {} per call",
            urls.len(),
            MAX_EXTRACT_URLS
        )));
    }
    Ok(urls)
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

/// Value counts as empty when it is null, an empty string, an empty
/// array/object, or the literal string "null"/"unknown" the LLM
/// occasionally emits for a missing field. Those two sentinels count as
/// empty only when the field's own schema does not allow them as literal
/// values, so a real "unknown" answer from an enum is kept.
fn is_empty_value(value: &Value, field_schema: Option<&Value>) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return !schema_allows_value(field_schema, value);
            }
            let sentinel = t.eq_ignore_ascii_case("null") || t.eq_ignore_ascii_case("unknown");
            sentinel && !schema_allows(field_schema, t)
        }
        Value::Array(a) => a.is_empty() && !schema_allows_value(field_schema, value),
        Value::Object(o) => o.is_empty() && !schema_allows_value(field_schema, value),
        _ => false,
    }
}

/// True when the field schema names this exact JSON value as an answer
/// (enum member or const), so `[]` for `{"const":[]}` is data, not a miss.
fn schema_allows_value(field_schema: Option<&Value>, candidate: &Value) -> bool {
    let Some(schema) = field_schema else {
        return false;
    };
    if let Some(list) = schema.get("enum").and_then(Value::as_array) {
        if list.iter().any(|v| v == candidate) {
            return true;
        }
    }
    schema.get("const").map(|c| c == candidate).unwrap_or(false)
}

/// True when the field schema lists this exact string as an allowed value
/// (enum member or const).
fn schema_allows(field_schema: Option<&Value>, candidate: &str) -> bool {
    let Some(schema) = field_schema else {
        return false;
    };
    if let Some(list) = schema.get("enum").and_then(Value::as_array) {
        if list.iter().any(|v| v.as_str() == Some(candidate)) {
            return true;
        }
    }
    schema.get("const").and_then(Value::as_str) == Some(candidate)
}

fn field_names(schema: &Value) -> Vec<String> {
    schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

/// Extract a per-URL failure into the gateway's shape. The provider has
/// used both {"error": {"code", "message"}} and the flatter
/// {"error": "Not found", "code", "message"}; keep the specific code and
/// long message instead of collapsing either one to fetch_failed.
fn error_of(value: &Value) -> FieldError {
    let nested = value.get("error").filter(|err| err.is_object());
    let err = nested.unwrap_or(value);
    let code = err
        .get("code")
        .or_else(|| value.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("fetch_failed");
    let message = err
        .get("message")
        .or_else(|| value.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            value
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| err.as_str().map(str::to_string))
        .unwrap_or_else(|| "the provider could not fetch this URL".to_string());
    FieldError {
        code: code.to_string(),
        message,
    }
}

fn empty_fields(names: &[String]) -> Vec<ExtractField> {
    names
        .iter()
        .map(|name| ExtractField {
            name: name.clone(),
            value: Value::Null,
            empty: true,
            evidence_id: None,
        })
        .collect()
}

fn profile_error(code: &str, message: impl Into<String>) -> FieldError {
    FieldError {
        code: code.to_string(),
        message: message.into(),
    }
}

/// Normalize a URL for equivalence matching: scheme and host are
/// case-insensitive. Path and query keep their exact case and non-root
/// trailing slashes because both can identify different resources. Only
/// the root slash is canonicalized away.
fn normalize_url(url: &str) -> String {
    let t = url.trim();
    let Some((scheme, rest)) = t.split_once("://") else {
        return t.to_string();
    };
    let split_at = [rest.find('/'), rest.find('?')].into_iter().flatten().min();
    let (authority, path) = match split_at {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let path = if path == "/" { "" } else { path };
    format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase(),
        path
    )
}

/// Hand each requested URL the provider item that belongs to it.
///
/// The provider answers one item per requested URL in request order, so a
/// batch of equal length is paired by position. A shorter response is
/// matched by exact URL first, then by an unambiguous canonical equivalent
/// (scheme/host case or the root slash). One redirected leftover can be
/// paired positionally; anything ambiguous stays unclaimed and becomes a
/// failed row rather than citing another page.
fn assign_items(urls: &[String], items: Vec<ProviderFetchItem>) -> Vec<Option<ProviderFetchItem>> {
    let mut slots: Vec<Option<ProviderFetchItem>> = items.into_iter().map(Some).collect();
    let mut assigned: Vec<Option<ProviderFetchItem>> = urls.iter().map(|_| None).collect();
    if slots.len() == urls.len() {
        for (pos, slot) in slots.iter_mut().enumerate() {
            assigned[pos] = slot.take();
        }
        return assigned;
    }

    let mut exact: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, slot) in slots.iter().enumerate() {
        if let Some(url) = slot.as_ref().and_then(|i| i.url.as_deref()) {
            exact.entry(url.trim().to_string()).or_default().push(idx);
        }
    }
    for (pos, url) in urls.iter().enumerate() {
        if let Some(indices) = exact.get(url.trim()) {
            for &i in indices {
                if slots[i].is_some() {
                    assigned[pos] = slots[i].take();
                    break;
                }
            }
        }
    }

    for (pos, url) in urls.iter().enumerate() {
        if assigned[pos].is_some() {
            continue;
        }
        let key = normalize_url(url);
        let request_matches = urls
            .iter()
            .enumerate()
            .filter(|(other_pos, other)| {
                assigned[*other_pos].is_none() && normalize_url(other) == key
            })
            .count();
        let item_matches: Vec<usize> = slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let item_url = slot.as_ref()?.url.as_deref()?;
                (slot.is_some() && normalize_url(item_url) == key).then_some(idx)
            })
            .collect();
        if request_matches == 1 && item_matches.len() == 1 {
            let idx = item_matches[0];
            assigned[pos] = slots[idx].take();
        }
    }

    let remaining: Vec<usize> = (0..slots.len()).filter(|&i| slots[i].is_some()).collect();
    let unmatched: Vec<usize> = (0..urls.len()).filter(|&i| assigned[i].is_none()).collect();
    if remaining.len() == 1 && unmatched.len() == 1 {
        assigned[unmatched[0]] = slots[remaining[0]].take();
    }
    assigned
}

fn core_error_message(error: &CoreError) -> String {
    match error {
        CoreError::BadInput(message)
        | CoreError::NotFound(message)
        | CoreError::Conflict(message) => message.clone(),
        CoreError::RateLimited { message, .. } => message.clone(),
        CoreError::Upstream { message, .. } => message.clone(),
    }
}

fn target_rejection_item(url: &str, code: &str, message: String) -> ProviderFetchItem {
    ProviderFetchItem {
        url: Some(url.to_string()),
        title: None,
        content: String::new(),
        total_chars: None,
        published_at: None,
        links: Vec::new(),
        truncated: false,
        error: Some(json!({
            "code": code,
            "message": message,
        })),
        structured: None,
        answer_error: None,
    }
}

/// Run typed extraction for one URL list. Never fails because one URL
/// failed: every requested URL comes back as a row.
pub async fn extract(deps: &Deps<'_>, req: &ExtractRequest) -> Result<ExtractOutcome, CoreError> {
    let (profile, schema) = resolve_schema(req)?;
    let urls = validate_urls(&req.urls)?;
    let mut preflight_rejections: HashMap<usize, ProviderFetchItem> = HashMap::new();
    let mut fetch_urls = Vec::new();
    let mut fetch_positions = Vec::new();
    for (pos, url) in urls.iter().enumerate() {
        if deps.enforce_public_targets {
            match guard_public_target(url).await {
                Ok(()) => {}
                Err(e) => {
                    preflight_rejections.insert(
                        pos,
                        target_rejection_item(url, "target_not_public", core_error_message(&e)),
                    );
                    continue;
                }
            }
        }
        fetch_positions.push(pos);
        fetch_urls.push(url.clone());
    }
    let names = field_names(&schema);
    let started = Instant::now();

    if !fetch_urls.is_empty() {
        if let Some(retry) = deps
            .limits
            .charge_search_global(SearchEndpoint::Fetch, fetch_urls.len() as u64)
        {
            return Err(CoreError::rate_limited(
                "search provider global rate limit exceeded, try again shortly",
                Some(retry),
            ));
        }
    }

    let max_chars = MAX_MARKDOWN_CHARS as u32;
    let (items, backend) = if fetch_urls.is_empty() {
        (Vec::new(), "preflight")
    } else if deps.search.has_key() {
        let mut first_keyed_attempt = true;
        let keyed = loop {
            if first_keyed_attempt {
                first_keyed_attempt = false;
            } else if let Some(retry) = deps
                .limits
                .charge_search_global(SearchEndpoint::Fetch, fetch_urls.len() as u64)
            {
                for (pos, url) in fetch_positions.iter().copied().zip(fetch_urls.iter()) {
                    preflight_rejections.insert(
                        pos,
                        target_rejection_item(
                            url,
                            "rate_limited",
                            format!(
                                "search provider global rate limit exceeded; retry after {} seconds",
                                retry
                            ),
                        ),
                    );
                }
                fetch_positions.clear();
                fetch_urls.clear();
                break UpstreamOutcome::Ok(Vec::new());
            }
            let outcome = deps
                .search
                .extract_keyed(&fetch_urls, &schema, max_chars)
                .await;
            if let Some((bad_index, error)) = private_url_rejection_index(&outcome) {
                if bad_index < fetch_urls.len() {
                    let url = fetch_urls.remove(bad_index);
                    let original_pos = fetch_positions.remove(bad_index);
                    preflight_rejections.insert(
                        original_pos,
                        target_rejection_item(&url, &error.code, error.message),
                    );
                    if fetch_urls.is_empty() {
                        break UpstreamOutcome::Ok(Vec::new());
                    }
                    continue;
                }
            }
            break outcome;
        };
        match keyed {
            UpstreamOutcome::Ok(items) => (items, "fetch-keyed"),
            other => {
                record_extract_failure(deps, &other);
                if let Some(items) = page_level_rejection_items(&other, &fetch_urls) {
                    (items, "fetch-keyed")
                } else {
                    if let Some(retry) = deps
                        .limits
                        .charge_search_global(SearchEndpoint::Fetch, fetch_urls.len() as u64)
                    {
                        return Err(CoreError::rate_limited(
                            "search provider global rate limit exceeded, try again shortly",
                            Some(retry),
                        ));
                    }
                    match deps
                        .search
                        .extract_public(&fetch_urls, &schema, max_chars)
                        .await
                    {
                        UpstreamOutcome::Ok(items) => (items, "fetch-public"),
                        other => {
                            record_extract_failure(deps, &other);
                            if let Some(items) = page_level_rejection_items(&other, &fetch_urls) {
                                (items, "fetch-public")
                            } else {
                                return Err(extract_failure(other));
                            }
                        }
                    }
                }
            }
        }
    } else {
        match deps
            .search
            .extract_public(&fetch_urls, &schema, max_chars)
            .await
        {
            UpstreamOutcome::Ok(items) => (items, "fetch-public"),
            other => {
                record_extract_failure(deps, &other);
                if let Some(items) = page_level_rejection_items(&other, &fetch_urls) {
                    (items, "fetch-public")
                } else {
                    return Err(extract_failure(other));
                }
            }
        }
    };
    deps.metrics.record_latency(
        ROUTE_EXTRACT,
        started.elapsed().as_micros().min(u64::MAX as u128) as u64,
    );
    deps.metrics.record_provider(ROUTE_EXTRACT, backend);

    let assigned = assign_items(&fetch_urls, items);
    let mut assigned_by_position: HashMap<usize, Option<ProviderFetchItem>> = HashMap::new();
    for (pos, item) in fetch_positions.iter().copied().zip(assigned) {
        assigned_by_position.insert(pos, item);
    }

    let mut profiles = Vec::with_capacity(urls.len());
    for (pos, requested) in urls.iter().enumerate() {
        let item = if let Some(item) = preflight_rejections.remove(&pos) {
            Some(item)
        } else {
            assigned_by_position.remove(&pos).flatten()
        };
        profiles.push(profile_one(deps, requested, item, &profile, &schema, &names).await);
    }
    let failed = profiles.iter().filter(|p| p.status == "failed").count();
    let ok = profiles.len() - failed;
    Ok(ExtractOutcome {
        profile,
        ok,
        failed,
        profiles,
    })
}

fn record_extract_failure<T>(deps: &Deps<'_>, outcome: &UpstreamOutcome<T>) {
    match outcome {
        UpstreamOutcome::RateLimited { .. } => deps.metrics.record_upstream_429(ROUTE_EXTRACT),
        UpstreamOutcome::QuotaExhausted => deps.metrics.record_upstream_402(ROUTE_EXTRACT),
        _ => {}
    }
}

/// Whole-call target failures happen when every URL failed the same way
/// (the documented example is one blocked URL returning 403 target_blocked).
/// They are page failures, not credential or schema failures, so convert them
/// back into one failed row per requested URL and preserve the provider code.
fn private_url_rejection_index(
    outcome: &UpstreamOutcome<Vec<ProviderFetchItem>>,
) -> Option<(usize, FieldError)> {
    let UpstreamOutcome::Status {
        error: Some(body), ..
    } = outcome
    else {
        return None;
    };
    let error = error_of(body);
    if error.code != "private_url_not_allowed" {
        return None;
    }
    let nested = body.get("error").filter(|e| e.is_object()).unwrap_or(body);
    let param = nested
        .get("param")
        .or_else(|| body.get("param"))
        .and_then(Value::as_str)?;
    let digits: String = param.strip_prefix("urls[")?.strip_suffix(']')?.to_string();
    Some((digits.parse().ok()?, error))
}

fn page_level_rejection_items(
    outcome: &UpstreamOutcome<Vec<ProviderFetchItem>>,
    urls: &[String],
) -> Option<Vec<ProviderFetchItem>> {
    let UpstreamOutcome::Status {
        error: Some(body), ..
    } = outcome
    else {
        return None;
    };
    let error = error_of(body);
    if !matches!(
        error.code.as_str(),
        "target_blocked"
            | "target_paywalled"
            | "target_wrong_page"
            | "target_http_error"
            | "content_not_extracted"
            | "target_timeout"
            | "target_unreachable"
            | "page_not_found"
    ) {
        return None;
    }
    Some(
        urls.iter()
            .map(|url| ProviderFetchItem {
                url: Some(url.clone()),
                title: None,
                content: String::new(),
                total_chars: None,
                published_at: None,
                links: Vec::new(),
                truncated: false,
                error: Some(json!({
                    "code": error.code.clone(),
                    "message": error.message.clone(),
                })),
                structured: None,
                answer_error: None,
            })
            .collect(),
    )
}

fn extract_failure(outcome: UpstreamOutcome<Vec<ProviderFetchItem>>) -> CoreError {
    match outcome {
        UpstreamOutcome::RateLimited { retry_after_s } => {
            CoreError::rate_limited("search provider rate limited the extraction", retry_after_s)
        }
        UpstreamOutcome::Timeout => {
            CoreError::timeout("search provider timed out during extraction")
        }
        UpstreamOutcome::QuotaExhausted => {
            CoreError::upstream("search provider quota exhausted during extraction")
        }
        UpstreamOutcome::Status { status: 400, .. } => CoreError::BadInput(
            "search provider rejected the extraction request (400); check the schema limits"
                .to_string(),
        ),
        UpstreamOutcome::Status { status, .. } => CoreError::upstream(format!(
            "search provider returned status {} during extraction",
            status
        )),
        UpstreamOutcome::Transport(e) => {
            CoreError::upstream(format!("search provider failed during extraction: {}", e))
        }
        UpstreamOutcome::Ok(_) => unreachable!("called only on failure"),
    }
}

/// Turn one provider item into one stored profile row.
async fn profile_one(
    deps: &Deps<'_>,
    requested: &str,
    item: Option<ProviderFetchItem>,
    profile: &str,
    schema: &Value,
    names: &[String],
) -> ExtractedProfile {
    let Some(item) = item else {
        let stored = deps.store.profile_put(
            deps.agent,
            requested,
            profile,
            &serde_json::to_string(schema).unwrap_or_default(),
            &serde_json::to_string(&empty_fields(names)).unwrap_or_else(|_| "[]".to_string()),
            None,
            "failed",
        );
        let (profile_id, _) = match stored {
            Ok(row) => (row.id, ()),
            Err(e) => {
                tracing::warn!(event = "profile_save_failed", error = %e, "profiles");
                (String::new(), ())
            }
        };
        return ExtractedProfile {
            profile_id,
            url: requested.to_string(),
            status: "failed".to_string(),
            evidence_id: None,
            error: Some(profile_error(
                "no_result",
                "the provider returned no item for this URL",
            )),
            fields: empty_fields(names),
        };
    };

    if let Some(err) = item.error.as_ref() {
        let error = error_of(err);
        let stored = deps.store.profile_put(
            deps.agent,
            requested,
            profile,
            &serde_json::to_string(schema).unwrap_or_default(),
            &serde_json::to_string(&empty_fields(names)).unwrap_or_else(|_| "[]".to_string()),
            None,
            "failed",
        );
        let profile_id = stored.map(|r| r.id).unwrap_or_default();
        return ExtractedProfile {
            profile_id,
            url: requested.to_string(),
            status: "failed".to_string(),
            evidence_id: None,
            error: Some(error),
            fields: empty_fields(names),
        };
    }

    // The capture is always saved, even when extraction failed: the
    // markdown is the proof of what the page said.
    let final_url = item.url.clone().unwrap_or_else(|| requested.to_string());
    let markdown = if item.content.trim().is_empty() {
        item.structured
            .as_ref()
            .map(|s| serde_json::to_string(s).unwrap_or_default())
            .unwrap_or_default()
    } else {
        item.content.clone()
    };
    let mut evidence_save_error = None;
    let evidence_id = if markdown.trim().is_empty() {
        None
    } else {
        match deps.store.evidence_put(
            deps.agent,
            // The requested URL and final URL are both part of the dedup
            // key: identical markdown served from two different redirect
            // destinations is not the same capture.
            &format!("{}\n{}\n{}", requested, final_url, markdown),
            requested,
            Some(final_url.as_str()),
            item.title.as_deref(),
            None,
            None,
            "extract",
            &markdown,
            Some(item.truncated),
        ) {
            Ok(id) => Some(id),
            Err(e) => {
                tracing::warn!(event = "evidence_save_failed", error = %e, "extract");
                evidence_save_error = Some(e);
                None
            }
        }
    };

    let structured = item.structured.as_ref().and_then(Value::as_object);
    let mut fields = Vec::with_capacity(names.len());
    let mut any_empty = false;
    for name in names {
        let value = structured
            .and_then(|o| o.get(name))
            .cloned()
            .unwrap_or(Value::Null);
        let field_schema = schema.get("properties").and_then(|p| p.get(name));
        let empty = is_empty_value(&value, field_schema);
        any_empty |= empty;
        fields.push(ExtractField {
            name: name.clone(),
            value: if empty { Value::Null } else { value },
            empty,
            evidence_id: evidence_id.clone(),
        });
    }

    let (status, error) = if let Some(storage_error) = evidence_save_error {
        (
            "failed".to_string(),
            Some(profile_error(
                "evidence_save_failed",
                format!(
                    "the capture could not be stored; retry the extraction: {}",
                    storage_error
                ),
            )),
        )
    } else {
        match (&item.answer_error, evidence_id.is_some()) {
            (Some(err), true) => ("partial".to_string(), Some(answer_error(err))),
            // The provider reported an error and nothing was captured, so no
            // evidence backs this row: it is failed, not partial.
            (Some(err), false) => ("failed".to_string(), Some(answer_error(err))),
            (None, false) => (
                "failed".to_string(),
                Some(profile_error(
                    "empty_capture",
                    "the provider returned neither content nor a structured result",
                )),
            ),
            (None, true) if any_empty => ("partial".to_string(), None),
            (None, true) => ("ok".to_string(), None),
        }
    };

    let stored = deps.store.profile_put(
        deps.agent,
        requested,
        profile,
        &serde_json::to_string(schema).unwrap_or_default(),
        &serde_json::to_string(&fields).unwrap_or_else(|_| "[]".to_string()),
        evidence_id.as_deref(),
        &status,
    );
    // A row that could not be stored has no profile_id, so the caller must
    // not be told "ok": report the storage error against this URL. A row
    // that was stored reports the citations that were actually committed
    // (a capture purged mid-request leaves none), never the pre-insert view.
    let (profile_id, status, error, evidence_id, fields) = match stored {
        Ok(row) => {
            // The row is authoritative: when its citation was gone at insert
            // time the store downgraded it, and the caller is told to retry
            // rather than handed an uncited "ok".
            let downgraded = status != "failed" && row.status == "failed";
            (
                row.id,
                row.status.clone(),
                if downgraded {
                    Some(profile_error(
                        "evidence_purged",
                        "the capture behind this profile was purged mid-request; retry the extraction",
                    ))
                } else {
                    error
                },
                row.evidence_id,
                parse_fields(&row.fields_json),
            )
        }
        Err(e) => {
            tracing::warn!(event = "profile_save_failed", error = %e, "profiles");
            (
                String::new(),
                "failed".to_string(),
                Some(profile_error(
                    "profile_save_failed",
                    format!("the profile row could not be stored: {}", e),
                )),
                None,
                fields,
            )
        }
    };

    ExtractedProfile {
        profile_id,
        url: requested.to_string(),
        status,
        evidence_id,
        error,
        fields,
    }
}

fn answer_error(err: &ProviderAnswerError) -> FieldError {
    let code = if err.code.trim().is_empty() {
        "extract_failed".to_string()
    } else {
        err.code.clone()
    };
    let message = if err.message.trim().is_empty() {
        "the extractor could not fill this schema for this page".to_string()
    } else {
        err.message.clone()
    };
    FieldError { code, message }
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

fn parse_fields(fields_json: &str) -> Vec<ExtractField> {
    serde_json::from_str::<Vec<ExtractField>>(fields_json).unwrap_or_default()
}

/// Line stored profiles up field by field. Pure: takes the rows already
/// loaded and scoped to the caller's workspace.
pub fn build_matrix(profiles: &[ProfileRow]) -> CompareOutcome {
    let mut field_order: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for profile in profiles {
        for field in parse_fields(&profile.fields_json) {
            if seen.insert(field.name.clone()) {
                field_order.push(field.name);
            }
        }
    }

    let mut rows = Vec::with_capacity(field_order.len());
    let mut empty_cells = 0;
    for name in &field_order {
        let mut cells = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let field = parse_fields(&profile.fields_json)
                .into_iter()
                .find(|f| &f.name == name);
            let (value, empty, evidence_id) = match field {
                Some(f) => (f.value, f.empty, f.evidence_id),
                // The profile was extracted with a schema that lacks this
                // field: an explicit empty cell, not a missing one.
                None => (Value::Null, true, profile.evidence_id.clone()),
            };
            if empty {
                empty_cells += 1;
            }
            cells.push(CompareCell {
                profile_id: profile.id.clone(),
                value: if empty { Value::Null } else { value },
                empty,
                evidence_id,
            });
        }
        rows.push(CompareRow {
            field: name.clone(),
            cells,
        });
    }

    CompareOutcome {
        profiles: profiles
            .iter()
            .map(|p| CompareColumn {
                profile_id: p.id.clone(),
                url: p.url.clone(),
                profile: p.profile_kind.clone(),
                status: p.status.clone(),
                evidence_id: p.evidence_id.clone(),
            })
            .collect(),
        fields: field_order,
        rows,
        empty_cells,
    }
}

/// Load + validate the requested profile ids, then build the matrix.
/// Profiles of another agent are indistinguishable from missing ones.
pub fn compare(deps: &Deps<'_>, req: &CompareRequest) -> Result<CompareOutcome, CoreError> {
    let mut ids: Vec<String> = Vec::new();
    for raw in &req.ids {
        let id = raw.trim();
        if id.is_empty() {
            continue;
        }
        if !ids.iter().any(|x| x == id) {
            ids.push(id.to_string());
        }
    }
    if ids.len() < 2 {
        return Err(CoreError::BadInput(
            "`ids` needs at least two distinct profile ids".to_string(),
        ));
    }
    if ids.len() > MAX_COMPARE_PROFILES {
        return Err(CoreError::BadInput(format!(
            "{} ids; the maximum is {} per comparison",
            ids.len(),
            MAX_COMPARE_PROFILES
        )));
    }
    let mut rows = Vec::with_capacity(ids.len());
    for (id, row) in ids
        .iter()
        .zip(deps.store.profiles_get_many(deps.agent, &ids))
    {
        match row {
            Some(p) => rows.push(p),
            None => return Err(CoreError::NotFound(format!("unknown profile id: {}", id))),
        }
    }
    Ok(build_matrix(&rows))
}

// ---------------------------------------------------------------------------
// Watches
// ---------------------------------------------------------------------------

/// Parse "10m" / "6h" / "1d" / "2w" into minutes.
pub fn parse_interval(raw: &str) -> Option<u64> {
    let text = raw.trim().to_ascii_lowercase();
    let mut chars = text.chars();
    let unit = chars.next_back()?;
    let num = chars.as_str();
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u64 = num.parse().ok()?;
    if value == 0 {
        return None;
    }
    let minutes = match unit {
        'm' => value,
        'h' => value.checked_mul(60)?,
        'd' => value.checked_mul(60 * 24)?,
        'w' => value.checked_mul(60 * 24 * 7)?,
        _ => return None,
    };
    Some(minutes)
}

/// Validate one watch request and turn it into a provider body.
/// Returns (provider body, local kind, target, interval, name, watch_for,
/// sensitivity, min_importance).
pub struct WatchSpec {
    pub body: MonitorCreateBody,
    pub kind: String,
    pub target: String,
    pub interval: String,
    pub name: String,
    pub watch_for: Option<String>,
    pub sensitivity: Option<String>,
    pub min_importance: i64,
}

/// Serializable local half of a pending monitor create. It is what the
/// original caller asked for, kept so an uncertain provider create can be
/// completed later without asking the client to retry first.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WatchSpecSnapshot {
    kind: String,
    target: String,
    interval: String,
    name: String,
    watch_for: Option<String>,
    sensitivity: Option<String>,
    min_importance: i64,
}

impl From<&WatchSpec> for WatchSpecSnapshot {
    fn from(spec: &WatchSpec) -> Self {
        Self {
            kind: spec.kind.clone(),
            target: spec.target.clone(),
            interval: spec.interval.clone(),
            name: spec.name.clone(),
            watch_for: spec.watch_for.clone(),
            sensitivity: spec.sensitivity.clone(),
            min_importance: spec.min_importance,
        }
    }
}

impl WatchSpecSnapshot {
    fn into_spec(self, body: MonitorCreateBody) -> WatchSpec {
        WatchSpec {
            body,
            kind: self.kind,
            target: self.target,
            interval: self.interval,
            name: self.name,
            watch_for: self.watch_for,
            sensitivity: self.sensitivity,
            min_importance: self.min_importance,
        }
    }
}

pub fn watch_spec(req: &WatchCreateRequest) -> Result<WatchSpec, CoreError> {
    let kind = req.kind.trim().to_ascii_lowercase();
    let interval_raw = req
        .interval
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let interval = match (&kind[..], interval_raw) {
        ("page", None) => DEFAULT_PAGE_INTERVAL.to_string(),
        ("topic" | "search", None) => DEFAULT_TOPIC_INTERVAL.to_string(),
        (_, Some(i)) => i,
        _ => {
            return Err(CoreError::BadInput(
                "`kind` must be page or topic".to_string(),
            ))
        }
    };
    let Some(minutes) = parse_interval(&interval) else {
        return Err(CoreError::BadInput(format!(
            "`interval` must look like 10m, 6h, 1d or 1w (got \"{}\")",
            interval
        )));
    };
    if minutes < MIN_INTERVAL_MINUTES {
        return Err(CoreError::BadInput(format!(
            "`interval` must be at least {}m",
            MIN_INTERVAL_MINUTES
        )));
    }
    if minutes > MAX_INTERVAL_MINUTES {
        return Err(CoreError::BadInput(
            "`interval` must be at most 90d".to_string(),
        ));
    }

    match &kind[..] {
        "page" => {
            let url = req
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CoreError::BadInput("a page watch needs `url`".to_string()))?;
            let lower = url.to_ascii_lowercase();
            if !(lower.starts_with("http://") || lower.starts_with("https://"))
                || url.chars().count() > 2048
            {
                return Err(CoreError::BadInput(format!("not an http(s) URL: {}", url)));
            }
            let watch_for = match req
                .watch_for
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                Some(v) => {
                    let v = v.to_ascii_lowercase();
                    if !matches!(v.as_str(), "content" | "links" | "text") {
                        return Err(CoreError::BadInput(
                            "`watch_for` must be content, links or text".to_string(),
                        ));
                    }
                    Some(v)
                }
                None => None,
            };
            let sensitivity = match req
                .sensitivity
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                Some(v) => {
                    let v = v.to_ascii_lowercase();
                    if !matches!(v.as_str(), "meaningful" | "any") {
                        return Err(CoreError::BadInput(
                            "`sensitivity` must be meaningful or any".to_string(),
                        ));
                    }
                    Some(v)
                }
                None => None,
            };
            // Provider default is meaningful; advertise it instead of
            // leaving the field blank.
            let sensitivity = Some(sensitivity.unwrap_or_else(|| "meaningful".to_string()));
            let name = display_name(req.name.as_deref(), url);
            let body = MonitorCreateBody {
                name: name.clone(),
                kind: "page".to_string(),
                page: Some(MonitorPageTarget {
                    url: url.to_string(),
                    watch_for: watch_for.clone(),
                    sensitivity: sensitivity.clone(),
                }),
                search: None,
                schedule: MonitorSchedule::interval(interval.clone()),
                metadata: None,
            };
            Ok(WatchSpec {
                body,
                kind: "page".to_string(),
                target: url.to_string(),
                interval,
                name,
                watch_for,
                sensitivity,
                min_importance: DEFAULT_MIN_IMPORTANCE as i64,
            })
        }
        "topic" | "search" => {
            let query = req
                .query
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CoreError::BadInput("a topic watch needs `query`".to_string()))?;
            if query.chars().count() > 400 {
                return Err(CoreError::BadInput(
                    "`query` is longer than 400 characters".to_string(),
                ));
            }
            if req.domains.len() > 10 {
                return Err(CoreError::BadInput(
                    "`domains` accepts at most 10 entries".to_string(),
                ));
            }
            let mut domains = Vec::new();
            for domain in &req.domains {
                let d = domain.trim().trim_start_matches("*.").to_ascii_lowercase();
                if d.is_empty()
                    || d.contains('/')
                    || d.contains(char::is_whitespace)
                    || !d.contains('.')
                {
                    return Err(CoreError::BadInput(format!(
                        "not a bare domain: {}",
                        domain
                    )));
                }
                if !domains.iter().any(|x: &String| x == &d) {
                    domains.push(d);
                }
            }
            domains.sort();
            let importance = req.min_importance.unwrap_or(DEFAULT_MIN_IMPORTANCE);
            if !(1..=5).contains(&importance) {
                return Err(CoreError::BadInput(
                    "`min_importance` must be 1..=5".to_string(),
                ));
            }
            let name = display_name(req.name.as_deref(), query);
            let body = MonitorCreateBody {
                name: name.clone(),
                kind: "search".to_string(),
                page: None,
                search: Some(MonitorSearchTarget {
                    query: query.to_string(),
                    domains: if domains.is_empty() {
                        None
                    } else {
                        Some(domains)
                    },
                }),
                schedule: MonitorSchedule::interval(interval.clone()),
                metadata: None,
            };
            Ok(WatchSpec {
                body,
                kind: "topic".to_string(),
                target: query.to_string(),
                interval,
                name,
                watch_for: None,
                sensitivity: None,
                min_importance: importance as i64,
            })
        }
        _ => Err(CoreError::BadInput(
            "`kind` must be page or topic".to_string(),
        )),
    }
}

fn display_name(name: Option<&str>, fallback: &str) -> String {
    match name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) if n.chars().count() <= 120 => n.to_string(),
        Some(n) => n.chars().take(120).collect(),
        None => fallback.chars().take(120).collect(),
    }
}

fn watch_view(row: &WatchRow) -> WatchView {
    WatchView {
        watch_id: row.id.clone(),
        kind: row.kind.clone(),
        target: row.target.clone(),
        name: row.name.clone(),
        interval: row.interval.clone(),
        monitor_id: row.monitor_id.clone(),
        status: row.status.clone(),
        created_at: row.created_at,
        watch_for: row.watch_for.clone(),
        sensitivity: row.sensitivity.clone(),
        min_importance: if row.kind == "topic" {
            Some(row.min_importance)
        } else {
            None
        },
    }
}

/// Map one provider monitor call onto the gateway's error contract.
fn monitor_result<T>(call: MonitorCall<T>, action: &str) -> Result<T, CoreError> {
    match call {
        MonitorCall::Ok(v) => Ok(v),
        MonitorCall::RateLimited { retry_after_s } => Err(CoreError::rate_limited(
            format!("search provider rate limited the {} call", action),
            retry_after_s,
        )),
        MonitorCall::Unavailable { message } => Err(CoreError::upstream(message)),
        MonitorCall::Rejected {
            status,
            code,
            message,
        } => match status {
            400 | 422 => Err(CoreError::BadInput(format!(
                "{} rejected by the provider ({} {}): {}",
                action, status, code, message
            ))),
            401 => Err(CoreError::upstream(format!(
                "the provider rejected the gateway's API key ({} {}): {}; watches need a valid key",
                status, code, message
            ))),
            403 if code == "monitor_limit_reached" => Err(CoreError::Conflict(format!(
                "{} refused by the provider monitor limit: {}",
                action, message
            ))),
            403 if matches!(code.as_str(), "invalid_api_key" | "missing_api_key" | "unauthorized") => {
                Err(CoreError::upstream(format!(
                    "the provider rejected the gateway's API key ({} {}): {}; watches need a valid key",
                    status, code, message
                )))
            }
            402 | 409 => Err(CoreError::Conflict(format!(
                "{} refused by the provider ({}): {}",
                action, code, message
            ))),
            404 => Err(CoreError::NotFound(format!(
                "{} target not found upstream ({})",
                action, message
            ))),
            _ => Err(CoreError::upstream(format!(
                "{} failed upstream ({} {}): {}",
                action, status, code, message
            ))),
        },
    }
}

/// Extract the error half of a monitor call that is already known not to
/// be a success, without requiring the success type to implement Debug.
fn monitor_failure<T>(call: MonitorCall<T>, action: &str) -> CoreError {
    match monitor_result(call, action) {
        Err(e) => e,
        Ok(_) => CoreError::upstream("provider monitor call unexpectedly succeeded"),
    }
}

/// Retry the provider deletes that failed when a watch create was refused,
/// so a rate limited cleanup does not leave a monitor nobody can list.
async fn sweep_orphan_monitors(deps: &Deps<'_>) {
    for monitor_id in deps.store.watch_orphan_list(deps.agent) {
        match deps.search.monitor_delete(&monitor_id).await {
            MonitorCall::Ok(()) | MonitorCall::Rejected { status: 404, .. } => {
                if let Err(e) = deps.store.watch_orphan_drop(&monitor_id) {
                    tracing::warn!(event = "watch_orphan_drop_failed", error = %e, "watch");
                }
            }
            other => {
                if let Err(err) = monitor_result(other, "watch orphan cleanup") {
                    tracing::warn!(
                        event = "watch_orphan_cleanup_still_failing",
                        error = ?err,
                        "watch"
                    );
                }
            }
        }
    }
}

/// Pause legacy duplicate monitors without deleting their provider-side
/// history. Migration leaves the local watch rows visible and queues their
/// monitor IDs here; the runtime retries failures instead of forgetting them.
pub async fn sweep_legacy_watch_pauses(search: &SearchProviderClient, store: &Store) {
    for pending in store.watch_pause_pending_list() {
        match search.monitor_pause(&pending.monitor_id).await {
            MonitorCall::Ok(_) => {
                match store.watch_pause_mark_active(&pending.workspace, &pending.watch_id) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        tracing::warn!(event = "legacy_watch_pause_status_failed", error = %e, "watch");
                        continue;
                    }
                }
                if let Err(e) = store.watch_pause_pending_drop(&pending.monitor_id) {
                    tracing::warn!(event = "legacy_watch_pause_drop_failed", error = %e, "watch");
                }
            }
            MonitorCall::Rejected { status: 404, .. } => {
                match store.watch_pause_mark_disabled(&pending.workspace, &pending.watch_id) {
                    Ok(true) => {
                        if let Err(e) = store.watch_pause_pending_drop(&pending.monitor_id) {
                            tracing::warn!(event = "legacy_watch_pause_drop_failed", error = %e, "watch");
                        }
                    }
                    Ok(false) => continue,
                    Err(e) => {
                        tracing::warn!(event = "legacy_watch_missing_status_failed", error = %e, "watch");
                        continue;
                    }
                }
            }
            MonitorCall::RateLimited { .. } => break,
            other => {
                if let Err(err) = monitor_result(other, "legacy watch pause") {
                    tracing::warn!(
                        event = "legacy_watch_pause_failed",
                        error = ?err,
                        monitor_id = %pending.monitor_id,
                        "watch"
                    );
                }
            }
        }
    }
}

const WATCH_CREATE_METADATA_KEY: &str = "research_gateway_create";

/// Logical identity of one watch configuration. The provider body already
/// carries the target, schedule, display name, page options, and normalized
/// domain filter; the local importance floor is added because it changes
/// what this gateway returns even when the upstream monitor body is equal.
fn watch_logical_key(workspace: &str, spec: &WatchSpec) -> String {
    let body_json = serde_json::to_string(&spec.body).unwrap_or_default();
    let digest = Store::sha256_hex(
        format!("{}\n{}\n{}", workspace, body_json, spec.min_importance).as_bytes(),
    );
    format!("rgwl-{}", &digest[..48])
}

/// A fresh provider idempotency key for one create operation. Unlike the
/// logical key, this deliberately changes for a new create after deletion,
/// so the provider cannot replay a response for a monitor we have deleted.
fn new_watch_operation_key() -> String {
    format!("rgw-op-{}", uuid::Uuid::new_v4().simple())
}

fn body_with_create_metadata(body: &MonitorCreateBody, key: &str) -> MonitorCreateBody {
    let mut with_metadata = body.clone();
    let mut metadata = BTreeMap::new();
    metadata.insert(WATCH_CREATE_METADATA_KEY.to_string(), key.to_string());
    with_metadata.metadata = Some(metadata);
    with_metadata
}

fn drop_pending_create(deps: &Deps<'_>, key: &str) {
    if let Err(e) = deps.store.watch_pending_drop(key) {
        tracing::warn!(event = "watch_pending_drop_failed", error = %e, "watch");
    }
}

fn equivalent_watch(deps: &Deps<'_>, logical_key: &str) -> Option<WatchRow> {
    deps.store
        .watch_list(deps.agent)
        .into_iter()
        .find(|row| row.logical_key == logical_key && row.status != "deleting")
}

async fn lookup_monitor_by_create_key(
    deps: &Deps<'_>,
    key: &str,
) -> Result<Option<MonitorWire>, CoreError> {
    let listed = monitor_result(
        deps.search
            .monitor_list_by_metadata(WATCH_CREATE_METADATA_KEY, key)
            .await,
        "watch pending lookup",
    )?;
    Ok(listed.data.into_iter().find(|m| !m.id.trim().is_empty()))
}

/// Delete a provider monitor that could not be represented locally. A
/// failed delete is queued in watch_orphans, never silently forgotten.
async fn cleanup_unstored_monitor(deps: &Deps<'_>, monitor_id: &str) {
    match deps.search.monitor_delete(monitor_id).await {
        MonitorCall::Ok(()) | MonitorCall::Rejected { status: 404, .. } => {}
        other => {
            if let Err(err) = monitor_result(other, "watch orphan cleanup") {
                tracing::warn!(
                    event = "watch_orphan_cleanup_failed",
                    error = ?err,
                    "watch"
                );
                if let Err(err) = deps.store.watch_orphan_put(deps.agent, monitor_id) {
                    tracing::warn!(
                        event = "watch_orphan_queue_failed",
                        error = %err,
                        "watch"
                    );
                }
            }
        }
    }
}

/// Persist the local watch for a provider monitor. If a concurrent retry
/// already persisted the same monitor, that row wins and the monitor is
/// never deleted from underneath it.
const PENDING_DNS_DEFERRED_MSG: &str = "url host does not resolve";

async fn persist_watch_for_monitor(
    deps: &Deps<'_>,
    spec: &WatchSpec,
    logical_key: &str,
    monitor: &MonitorWire,
    idempotency_key: &str,
) -> Result<WatchRow, CoreError> {
    // Validate the target again at the commit point. Recovery may have
    // retained the pending operation after a stale negative metadata lookup;
    // without this check a late successful provider response could commit an
    // active watch whose target has since been classified as private.
    if deps.enforce_public_targets && spec.kind == "page" {
        match classify_public_target(&spec.target).await {
            Ok(()) => {}
            Err(PublicTargetRejection::Unresolvable) => {
                // DNS is inconclusive: keep the pending row so a later pass can
                // adopt or clean up the monitor once classification succeeds.
                return Err(CoreError::BadInput(PENDING_DNS_DEFERRED_MSG.to_string()));
            }
            Err(policy_error) => {
                match deps
                    .store
                    .watch_pending_orphan(deps.agent, idempotency_key, &monitor.id)
                {
                    Ok(true) => cleanup_unstored_monitor(deps, &monitor.id).await,
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(event = "watch_pending_orphan_failed", error = %err, "watch")
                    }
                }
                return Err(match policy_error {
                    PublicTargetRejection::Invalid => {
                        CoreError::BadInput("url must be an absolute http(s) URL".to_string())
                    }
                    PublicTargetRejection::Private => {
                        CoreError::BadInput("url points to a private or local address".to_string())
                    }
                    PublicTargetRejection::Unresolvable => unreachable!(),
                });
            }
        }
    }
    let status = monitor
        .status
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "active".to_string());
    match deps.store.watch_put_if_pending(
        deps.agent,
        &spec.kind,
        &spec.target,
        logical_key,
        Some(spec.name.as_str()),
        spec.watch_for.as_deref(),
        spec.sensitivity.as_deref(),
        &spec.interval,
        spec.min_importance,
        &monitor.id,
        &status,
        idempotency_key,
    ) {
        Ok(row) => Ok(deps.store.watch_get(deps.agent, &row.id).unwrap_or(row)),
        Err(e) => {
            if let Some(existing) = deps.store.watch_by_monitor(deps.agent, &monitor.id) {
                drop_pending_create(deps, idempotency_key);
                return Ok(existing);
            }
            if let Some(existing) = deps.store.watch_by_logical(deps.agent, logical_key) {
                match deps
                    .store
                    .watch_pending_orphan(deps.agent, idempotency_key, &monitor.id)
                {
                    Ok(true) => cleanup_unstored_monitor(deps, &monitor.id).await,
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(event = "watch_pending_orphan_failed", error = %err, "watch")
                    }
                }
                if existing.status == "deleting" {
                    return Err(CoreError::Conflict(
                        "this watch is being deleted; retry the create after the delete finishes"
                            .to_string(),
                    ));
                }
                return Ok(existing);
            }
            match deps
                .store
                .watch_pending_orphan(deps.agent, idempotency_key, &monitor.id)
            {
                Ok(true) => cleanup_unstored_monitor(deps, &monitor.id).await,
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!(event = "watch_pending_orphan_failed", error = %err, "watch")
                }
            }
            Err(CoreError::Conflict(format!("watch not stored: {}", e)))
        }
    }
}

fn pending_spec(pending: &WatchPendingCreate) -> Option<WatchSpec> {
    let body = serde_json::from_str::<MonitorCreateBody>(&pending.body_json).ok()?;
    let snapshot = serde_json::from_str::<WatchSpecSnapshot>(&pending.spec_json).ok()?;
    Some(snapshot.into_spec(body))
}

/// Resolve one uncertain create. The metadata lookup is authoritative even
/// after the provider's 24-hour idempotency window; when no monitor exists,
/// replaying the same body with the same Idempotency-Key is safe.
async fn resolve_pending_watch_create(
    deps: &Deps<'_>,
    pending: &WatchPendingCreate,
) -> Result<Option<WatchRow>, CoreError> {
    let spec = pending_spec(pending);
    let mut monitor = lookup_monitor_by_create_key(deps, &pending.idempotency_key).await?;
    if let (Some(spec), Some(found)) = (spec.as_ref(), monitor.as_ref()) {
        if deps.enforce_public_targets && spec.kind == "page" {
            if let Err(policy_error) = classify_public_target(&spec.target).await {
                tracing::warn!(
                    event = "watch_pending_policy_cleanup",
                    error = ?policy_error,
                    "watch"
                );
                if policy_error == PublicTargetRejection::Unresolvable {
                    // DNS is inconclusive rather than a confirmed violation:
                    // keep the operation for a later recovery without blocking
                    // this unrelated create, and never delete recoverable history.
                    return Ok(None);
                }
                if deps
                    .store
                    .watch_pending_orphan(deps.agent, &pending.idempotency_key, &found.id)
                    .map_err(CoreError::upstream)?
                {
                    cleanup_unstored_monitor(deps, &found.id).await;
                }
                return Ok(None);
            }
        }
    }
    if monitor.is_none() {
        let Ok(body) = serde_json::from_str::<MonitorCreateBody>(&pending.body_json) else {
            tracing::warn!(event = "watch_pending_body_corrupt", "watch");
            drop_pending_create(deps, &pending.idempotency_key);
            return Ok(None);
        };
        if spec.is_none() {
            tracing::warn!(event = "watch_pending_spec_corrupt", "watch");
            // With no monitor upstream there is nothing to clean up, but the
            // unverifiable body must not be replayed without its target
            // snapshot. If a monitor is found upstream instead, the later
            // corrupt-spec branch still deletes it before retiring the row.
            drop_pending_create(deps, &pending.idempotency_key);
            return Ok(None);
        }
        if let Some(spec) = spec.as_ref() {
            if deps.enforce_public_targets && spec.kind == "page" {
                match classify_public_target(&spec.target).await {
                    Ok(()) => {}
                    Err(PublicTargetRejection::Unresolvable) => {
                        // Inconclusive DNS: keep the operation recoverable, but
                        // let this unrelated create continue.
                        return Ok(None);
                    }
                    Err(_) => {
                        // The negative metadata lookup is not final while the
                        // original create can still be in flight upstream.
                        // Keep the operation key so a later recovery pass can
                        // adopt or clean up a monitor that appears after this
                        // lookup. This branch returns before any replay, so
                        // the policy-violating body is not submitted again.
                        return Ok(None);
                    }
                }
            }
        }
        match deps
            .search
            .monitor_create(&body, &pending.idempotency_key)
            .await
        {
            MonitorCall::Ok(found) => monitor = Some(found),
            MonitorCall::Rejected { status, .. } if status < 500 => {
                // A definitive rejection means the original request did not
                // produce a recoverable monitor.
                drop_pending_create(deps, &pending.idempotency_key);
                return Ok(None);
            }
            other => {
                return Err(monitor_failure(other, "pending watch create"));
            }
        }
    }

    let Some(monitor) = monitor else {
        drop_pending_create(deps, &pending.idempotency_key);
        return Ok(None);
    };
    if monitor.id.trim().is_empty() {
        return Err(CoreError::upstream(
            "the provider created a monitor without an id",
        ));
    }

    let Some(spec) = spec else {
        tracing::warn!(event = "watch_pending_spec_corrupt", "watch");
        cleanup_unstored_monitor(deps, &monitor.id).await;
        drop_pending_create(deps, &pending.idempotency_key);
        return Ok(None);
    };
    let stored = persist_watch_for_monitor(
        deps,
        &spec,
        &pending.logical_key,
        &monitor,
        &pending.idempotency_key,
    )
    .await;
    match stored {
        Err(CoreError::BadInput(message)) if message == PENDING_DNS_DEFERRED_MSG => {
            // Recovery must not reject an unrelated create when DNS becomes
            // inconclusive only at the commit point; the pending row remains
            // for a later reconciliation pass.
            Ok(None)
        }
        other => other.map(Some),
    }
}

/// Finish older uncertain creates before issuing a new one. If the provider
/// cannot be queried, the new create is refused rather than risking another
/// unattributed monitor.
async fn resolve_pending_watch_creates(
    deps: &Deps<'_>,
    except_logical_key: Option<&str>,
) -> Result<(), CoreError> {
    for pending in deps.store.watch_pending_list(deps.agent) {
        if except_logical_key == Some(pending.logical_key.as_str()) {
            continue;
        }
        resolve_pending_watch_create(deps, &pending).await?;
    }
    Ok(())
}

pub async fn watch_create(
    deps: &Deps<'_>,
    req: &WatchCreateRequest,
) -> Result<WatchView, CoreError> {
    if !deps.search.has_key() {
        return Err(CoreError::upstream(WATCH_NEEDS_KEY));
    }
    sweep_orphan_monitors(deps).await;
    let spec = watch_spec(req)?;
    if deps.enforce_public_targets && spec.kind == "page" {
        guard_public_target(&spec.target).await?;
    }
    let logical_key = watch_logical_key(deps.agent, &spec);

    // Repeating the exact same normalized watch is idempotent at the
    // gateway too. In particular, a client retry after a successful-but-lost
    // response gets the original row rather than a duplicate monitor.
    if let Some(row) = equivalent_watch(deps, &logical_key) {
        return Ok(watch_view(&row));
    }

    resolve_pending_watch_creates(deps, Some(&logical_key)).await?;

    let operation_key = new_watch_operation_key();
    let provider_body = body_with_create_metadata(&spec.body, &operation_key);
    let body_json = serde_json::to_string(&provider_body)
        .map_err(|e| CoreError::upstream(format!("watch create body cannot serialize: {}", e)))?;
    let spec_json = serde_json::to_string(&WatchSpecSnapshot::from(&spec))
        .map_err(|e| CoreError::upstream(format!("watch create spec cannot serialize: {}", e)))?;
    let (pending, fresh) = match deps
        .store
        .watch_pending_get_or_put(
            deps.agent,
            &logical_key,
            &operation_key,
            &body_json,
            &spec_json,
        )
        .map_err(CoreError::upstream)?
    {
        WatchCreateReservation::ExistingWatch(row) => return Ok(watch_view(&row)),
        WatchCreateReservation::DeletingWatch => {
            return Err(CoreError::Conflict(
                "this watch is being deleted; retry the create after the delete finishes"
                    .to_string(),
            ))
        }
        WatchCreateReservation::Pending(pending, fresh) => (pending, fresh),
    };
    let key = pending.idempotency_key.clone();
    let provider_body = if fresh {
        provider_body
    } else {
        serde_json::from_str::<MonitorCreateBody>(&pending.body_json)
            .map_err(|e| CoreError::upstream(format!("pending watch body is corrupt: {}", e)))?
    };

    // A row that already existed belongs to an uncertain earlier attempt:
    // look up its operation metadata before replaying the create. A fresh
    // row cannot have a monitor yet, so it goes straight to create.
    let mut monitor = if fresh {
        None
    } else {
        lookup_monitor_by_create_key(deps, &key).await?
    };
    if monitor.is_none() {
        match deps.search.monitor_create(&provider_body, &key).await {
            MonitorCall::Ok(created) => monitor = Some(created),
            rejected @ MonitorCall::Rejected { status, .. } if status < 500 => {
                drop_pending_create(deps, &key);
                return Err(monitor_failure(rejected, "watch create"));
            }
            other => {
                return Err(monitor_failure(other, "watch create"));
            }
        }
    }

    let monitor = monitor.expect("monitor is always set after create");
    if monitor.id.trim().is_empty() {
        return Err(CoreError::upstream(
            "the provider created a monitor without an id",
        ));
    }
    let row = persist_watch_for_monitor(deps, &spec, &logical_key, &monitor, &key).await?;
    Ok(watch_view(&row))
}

pub fn watch_list(deps: &Deps<'_>) -> WatchListOutcome {
    let rows = deps.store.watch_list(deps.agent);
    WatchListOutcome {
        count: rows.len(),
        watches: rows.iter().map(watch_view).collect(),
    }
}

static WATCH_DELETE_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

/// Delete a watch and its provider monitor. A monitor already gone
/// upstream (404) still removes the local row, so a stale watch can
/// always be cleaned up.
pub async fn watch_delete(deps: &Deps<'_>, id: &str) -> Result<(), CoreError> {
    // Serialize live deletes in this process without persisting ownership in
    // SQLite. The row is read only after this lock: a queued retry cannot
    // carry a stale logical key across a completed delete and recreate.
    let _delete_guard = WATCH_DELETE_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let row = deps
        .store
        .watch_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("unknown watch id: {}", id)))?;
    let prior_status = deps
        .store
        .watch_mark_deleting(deps.agent, id)
        .map_err(CoreError::upstream)?
        .unwrap_or_else(|| row.status.clone());
    match deps.search.monitor_delete(&row.monitor_id).await {
        MonitorCall::Ok(()) | MonitorCall::Rejected { status: 404, .. } => {}
        other => {
            // A definitive sub-500 refusal proves the monitor still exists.
            // RateLimited is mapped separately from Rejected but is also a
            // refusal: unlike a transport failure or 5xx, the provider did
            // not accept this DELETE. Never resurrect an earlier `deleting`
            // row, though, because the 429 says nothing about that earlier
            // ambiguous attempt.
            let definite_refusal = prior_status != "deleting"
                && (matches!(&other, MonitorCall::Rejected { status, .. } if *status < 500)
                    || matches!(&other, MonitorCall::RateLimited { .. }));
            let result = monitor_result(other, "watch delete");
            // A transport/timeout or 5xx outcome can mean the provider
            // deleted the monitor but the response was lost. Keep `deleting`
            // then; the retry is idempotent through upstream 404. Restore
            // only after a definitive provider refusal proves the monitor
            // still exists.
            if definite_refusal {
                if let Err(e) = deps.store.watch_status_set(deps.agent, id, &prior_status) {
                    tracing::warn!(event = "watch_status_restore_failed", error = %e, "watch");
                }
            }
            result?;
        }
    }
    deps.store
        .watch_pending_drop_logical(deps.agent, &row.logical_key)
        .map_err(CoreError::upstream)?;
    deps.store
        .watch_delete(deps.agent, id)
        .map_err(CoreError::upstream)?;
    Ok(())
}

/// Markdown capture for a page change version: the version's own words
/// (summary, items, diff) are what the provider exposes, so that text is
/// the evidence.
fn version_capture(url: &str, version_id: &str, v: &crate::upstream::MonitorVersion) -> String {
    let mut text = String::new();
    text.push_str(&format!("# Change {}\n\n", version_id));
    text.push_str(&format!("Source: {}\n", url));
    if !v.fetched_at.trim().is_empty() {
        text.push_str(&format!("Fetched: {}\n", v.fetched_at));
    }
    text.push('\n');
    if let Some(summary) = v.summary.as_deref().filter(|s| !s.trim().is_empty()) {
        text.push_str(summary.trim());
        text.push_str("\n\n");
    }
    for item in &v.items {
        text.push_str(&format!("- {}\n", item.trim()));
    }
    if !v.items.is_empty() {
        text.push('\n');
    }
    if let Some(diff) = v.diff.as_ref() {
        let rendered = serde_json::to_string_pretty(diff).unwrap_or_default();
        let clipped: String = rendered.chars().take(4_000).collect();
        text.push_str("```diff\n");
        text.push_str(clipped.trim_end());
        text.push_str("\n```\n");
    }
    text
}

/// Page watch: every change version, each saved as evidence once.
async fn page_changes(
    deps: &Deps<'_>,
    watch: &WatchRow,
    limit: u32,
    cursor: Option<&str>,
) -> Result<ChangesOutcome, CoreError> {
    let list = monitor_result(
        deps.search
            .monitor_versions(&watch.monitor_id, limit, cursor)
            .await,
        "watch changes",
    )?;
    let mut changes = Vec::with_capacity(list.data.len());
    for version in &list.data {
        let item_id = if version.id.trim().is_empty() {
            format!("v{}", version.version)
        } else {
            version.id.clone()
        };
        let evidence_id = match deps.store.watch_item_get(&watch.id, &item_id) {
            // Already linked by an earlier page: reuse the citation.
            Some(Some(id)) => Some(id),
            // The capture was purged and a purge marker is in place: report
            // the change with no citation instead of recreating it.
            Some(None) => None,
            None => {
                let capture = version_capture(&watch.target, &item_id, version);
                let _evidence_write_guard = deps.store.watch_evidence_lock();
                if let Some(citation) = deps.store.watch_item_get(&watch.id, &item_id) {
                    citation
                } else {
                    match deps.store.evidence_put_watch_item(
                        deps.agent,
                        &capture,
                        &watch.target,
                        version.title.as_deref(),
                        version.summary.as_deref(),
                        "watch",
                        &capture,
                        &watch.id,
                        &item_id,
                    ) {
                        Ok(citation) => citation,
                        Err(e) => {
                            // Stop before the cursor moves past this change: a
                            // retry of the same page must serve it again instead
                            // of silently dropping it.
                            tracing::warn!(event = "evidence_save_failed", error = %e, "watch");
                            return Err(CoreError::upstream(format!(
                            "could not save evidence for change {}; retry this page with the same cursor: {}",
                            item_id, e
                        )));
                        }
                    }
                }
            }
        };
        changes.push(ChangeItem {
            item_id,
            evidence_id,
            version: Some(version.version),
            url: Some(watch.target.clone()),
            title: version.title.clone(),
            summary: version.summary.clone(),
            items: version.items.clone(),
            diff: version.diff.clone(),
            fetched_at: Some(version.fetched_at.clone()).filter(|s| !s.trim().is_empty()),
            matched_at: None,
            importance: None,
            notified: Some(version.notified),
        });
    }
    Ok(ChangesOutcome {
        watch_id: watch.id.clone(),
        kind: watch.kind.clone(),
        monitor_id: watch.monitor_id.clone(),
        status: watch.status.clone(),
        has_more: list.has_more,
        next_cursor: list.next_cursor,
        changes,
    })
}

/// Topic watch: new pages above the importance floor, saved as light
/// evidence (url + title + summary), the same shape search results get.
async fn topic_changes(
    deps: &Deps<'_>,
    watch: &WatchRow,
    limit: u32,
    cursor: Option<&str>,
) -> Result<ChangesOutcome, CoreError> {
    let floor = u8::try_from(watch.min_importance)
        .ok()
        .filter(|m| (1..=5).contains(m));
    let list = monitor_result(
        deps.search
            .monitor_results(&watch.monitor_id, floor, limit, cursor)
            .await,
        "watch changes",
    )?;
    let mut changes = Vec::with_capacity(list.data.len());
    for result in &list.data {
        if result.url.trim().is_empty() {
            continue;
        }
        let item_id = match result
            .matched_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(matched_at) => format!("{}|{}", result.url, matched_at),
            None if !result.id.trim().is_empty() => format!("{}|id:{}", result.url, result.id),
            None => format!("{}|missing-matched-at", result.url),
        };
        let evidence_id = match deps.store.watch_item_get(&watch.id, &item_id) {
            Some(Some(id)) => Some(id),
            Some(None) => None,
            None => {
                let title = result.title.clone().unwrap_or_default();
                let snippet = result.summary.clone().unwrap_or_default();
                // Namespace watch captures from ordinary web-search captures:
                // identical text found through both lanes must not let the
                // later search relabel the watch citation's provenance.
                let hashed = serde_json::to_string(&json!(["watch", result.url, title, snippet]))
                    .unwrap_or_default();
                let _evidence_write_guard = deps.store.watch_evidence_lock();
                if let Some(citation) = deps.store.watch_item_get(&watch.id, &item_id) {
                    citation
                } else {
                    match deps.store.evidence_put_watch_item(
                        deps.agent,
                        &hashed,
                        &result.url,
                        Some(title.as_str()).filter(|t| !t.is_empty()),
                        Some(snippet.as_str()).filter(|s| !s.is_empty()),
                        "watch",
                        "",
                        &watch.id,
                        &item_id,
                    ) {
                        Ok(citation) => citation,
                        Err(e) => {
                            // Stop before the cursor moves past this change: a
                            // retry of the same page must serve it again instead
                            // of silently dropping it.
                            tracing::warn!(event = "evidence_save_failed", error = %e, "watch");
                            return Err(CoreError::upstream(format!(
                            "could not save evidence for change {}; retry this page with the same cursor: {}",
                            item_id, e
                        )));
                        }
                    }
                }
            }
        };
        changes.push(ChangeItem {
            item_id,
            evidence_id,
            version: None,
            url: Some(result.url.clone()),
            title: result.title.clone(),
            summary: result.summary.clone(),
            items: Vec::new(),
            diff: None,
            fetched_at: None,
            matched_at: result.matched_at.clone().filter(|s| !s.trim().is_empty()),
            importance: result.importance,
            notified: None,
        });
    }
    Ok(ChangesOutcome {
        watch_id: watch.id.clone(),
        kind: watch.kind.clone(),
        monitor_id: watch.monitor_id.clone(),
        status: watch.status.clone(),
        has_more: list.has_more,
        next_cursor: list.next_cursor,
        changes,
    })
}

pub async fn watch_changes(
    deps: &Deps<'_>,
    id: &str,
    limit: u32,
    cursor: Option<&str>,
) -> Result<ChangesOutcome, CoreError> {
    let limit = limit.clamp(1, MAX_CHANGES_LIMIT);
    let watch = deps
        .store
        .watch_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("unknown watch id: {}", id)))?;
    let started = Instant::now();
    let outcome = if watch.kind == "topic" {
        topic_changes(deps, &watch, limit, cursor).await
    } else {
        page_changes(deps, &watch, limit, cursor).await
    };
    deps.metrics.record_latency(
        ROUTE_WATCH,
        started.elapsed().as_micros().min(u64::MAX as u128) as u64,
    );
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn profiles_from(store: &Store, rows: &[(&str, &str, &str)]) -> Vec<ProfileRow> {
        rows.iter()
            .map(|(url, kind, fields)| {
                // Cite a real capture: profile_put clears a citation to an
                // id that does not exist, so the fixture stores one first.
                let ev = store
                    .evidence_put(
                        "agent-a", url, url, None, None, None, None, "fetch", "body", None,
                    )
                    .expect("evidence put");
                let fields = fields.replace("ev_1", &ev).replace("ev_2", &ev);
                store
                    .profile_put("agent-a", url, kind, "{}", &fields, Some(&ev), "ok")
                    .expect("profile put")
            })
            .collect()
    }

    #[test]
    fn presets_are_objects_with_nullable_fields() {
        for kind in [
            PRESET_HACKATHON,
            PRESET_PROJECT,
            PRESET_COMPANY,
            PRESET_SUMMARY,
        ] {
            let schema = preset_schema(kind).expect("preset");
            let props = schema["properties"].as_object().expect("properties");
            assert!(props.len() >= 5, "{} has too few fields", kind);
            for (name, spec) in props {
                assert_eq!(
                    spec["type"],
                    serde_json::json!(["string", "null"]),
                    "{} field {} must be nullable",
                    kind,
                    name
                );
                assert!(
                    spec["description"].as_str().unwrap_or("").len() > 5,
                    "{} field {} needs a description",
                    kind,
                    name
                );
            }
            assert!(validate_custom_schema(&schema).is_ok());
        }
        assert!(preset_schema("nope").is_none());
    }

    #[test]
    fn summary_preset_has_key_fact_fields_and_resolves() {
        let schema = preset_schema(PRESET_SUMMARY).expect("summary preset");
        let props = schema["properties"].as_object().expect("properties");
        for field in [
            "summary",
            "key_facts",
            "entities",
            "dates",
            "open_questions",
        ] {
            let spec = props
                .get(field)
                .unwrap_or_else(|| panic!("missing field {}", field));
            assert_eq!(
                spec["type"],
                serde_json::json!(["string", "null"]),
                "summary field {} must be nullable",
                field
            );
            assert!(
                spec["description"].as_str().unwrap_or("").len() > 5,
                "summary field {} needs a description",
                field
            );
        }

        let summary_only = ExtractRequest {
            profile: Some("summary".into()),
            ..Default::default()
        };
        let (kind, resolved) = resolve_schema(&summary_only).expect("summary resolves");
        assert_eq!(kind, "summary");
        assert_eq!(resolved, schema);

        let unknown = ExtractRequest {
            profile: Some("nope".into()),
            ..Default::default()
        };
        let err = match resolve_schema(&unknown) {
            Err(CoreError::BadInput(msg)) => msg,
            other => panic!("expected bad input, got {:?}", other),
        };
        assert!(
            err.contains("hackathon, project, company, summary, custom"),
            "unknown-profile error must list summary: {}",
            err
        );

        let err = match resolve_schema(&ExtractRequest::default()) {
            Err(CoreError::BadInput(msg)) => msg,
            other => panic!("expected bad input, got {:?}", other),
        };
        assert!(
            err.contains("hackathon, project, company, summary, custom (with `schema`)"),
            "missing-profile error must list summary: {}",
            err
        );
    }

    #[test]
    fn resolve_schema_rejects_ambiguity_and_bad_customs() {
        let preset_only = ExtractRequest {
            profile: Some("company".into()),
            ..Default::default()
        };
        let (kind, schema) = resolve_schema(&preset_only).expect("preset resolves");
        assert_eq!(kind, "company");
        assert!(schema["properties"]["headquarters"].is_object());

        let both = ExtractRequest {
            profile: Some("company".into()),
            schema: Some(json!({"type": "object", "properties": {"a": {"type": "string"}}})),
            ..Default::default()
        };
        assert!(matches!(resolve_schema(&both), Err(CoreError::BadInput(_))));

        let custom_without_schema = ExtractRequest {
            profile: Some("custom".into()),
            ..Default::default()
        };
        assert!(matches!(
            resolve_schema(&custom_without_schema),
            Err(CoreError::BadInput(_))
        ));

        let implicit_custom = ExtractRequest {
            schema: Some(json!({"type": "object", "properties": {"a": {"type": "string"}}})),
            ..Default::default()
        };
        assert_eq!(
            resolve_schema(&implicit_custom).expect("custom").0,
            "custom"
        );

        assert!(matches!(
            resolve_schema(&ExtractRequest::default()),
            Err(CoreError::BadInput(_))
        ));
    }

    #[test]
    fn custom_schema_limits_are_enforced() {
        let not_object = json!({"type": "array", "properties": {}});
        assert!(matches!(
            validate_custom_schema(&not_object),
            Err(CoreError::BadInput(_))
        ));

        let no_props = json!({"type": "object", "properties": {}});
        assert!(matches!(
            validate_custom_schema(&no_props),
            Err(CoreError::BadInput(_))
        ));

        let mut props = serde_json::Map::new();
        for i in 0..=MAX_SCHEMA_FIELDS {
            props.insert(format!("f{}", i), json!({"type": "string"}));
        }
        let too_many = json!({"type": "object", "properties": props});
        assert!(matches!(
            validate_custom_schema(&too_many),
            Err(CoreError::BadInput(_))
        ));

        let mut big = serde_json::Map::new();
        big.insert(
            "a".to_string(),
            json!({"type": "string", "description": "x".repeat(MAX_SCHEMA_CHARS)}),
        );
        let too_long = json!({"type": "object", "properties": big});
        assert!(matches!(
            validate_custom_schema(&too_long),
            Err(CoreError::BadInput(_))
        ));

        let not_schemas = json!({"type": "object", "properties": {"a": 1}});
        assert!(matches!(
            validate_custom_schema(&not_schemas),
            Err(CoreError::BadInput(_))
        ));
    }

    #[test]
    fn urls_are_validated_and_deduped_in_order() {
        let ok = validate_urls(&[
            "https://a.example/x".to_string(),
            "https://a.example/x".to_string(),
            "http://b.example".to_string(),
        ])
        .expect("valid");
        assert_eq!(ok, vec!["https://a.example/x", "http://b.example"]);

        assert!(validate_urls(&[]).is_err());
        assert!(validate_urls(&["ftp://x.example".to_string()]).is_err());
        assert!(validate_urls(&["https://".to_string()]).is_err());
        assert!(validate_urls(&["https://a b.example".to_string()]).is_err());
        let many: Vec<String> = (0..=MAX_EXTRACT_URLS)
            .map(|i| format!("https://x{}.example", i))
            .collect();
        assert!(validate_urls(&many).is_err());
    }

    #[test]
    fn empty_values_are_recognised() {
        assert!(is_empty_value(&Value::Null, None));
        assert!(is_empty_value(&json!(""), None));
        assert!(is_empty_value(&json!("  "), None));
        assert!(is_empty_value(&json!("null"), None));
        assert!(is_empty_value(&json!("UNKNOWN"), None));
        assert!(is_empty_value(&json!([]), None));
        assert!(!is_empty_value(&json!("Acme"), None));
        assert!(!is_empty_value(&json!(0), None));
        assert!(!is_empty_value(&json!(false), None));
    }

    #[test]
    fn a_schema_allowed_sentinel_is_a_real_answer() {
        let allows_unknown = json!({ "type": "string", "enum": ["known", "unknown"] });
        assert!(!is_empty_value(&json!("unknown"), Some(&allows_unknown)));
        assert!(is_empty_value(&json!("null"), Some(&allows_unknown)));
        let allows_null = json!({ "const": "null" });
        assert!(!is_empty_value(&json!("null"), Some(&allows_null)));
    }

    /// Round 6: `[]` and `{}` are answers when the schema names them, so a
    /// "no public prices" extraction is data rather than a missing field.
    #[test]
    fn a_schema_allowed_empty_container_is_a_real_answer() {
        let allows_empty_list = json!({ "type": "array", "const": [] });
        assert!(!is_empty_value(&json!([]), Some(&allows_empty_list)));
        assert!(!is_empty_value(&json!([1]), Some(&allows_empty_list)));

        let allows_empty_object = json!({ "type": "object", "enum": [{}] });
        assert!(!is_empty_value(&json!({}), Some(&allows_empty_object)));

        // Without a matching schema the empty container stays a miss.
        assert!(is_empty_value(&json!([]), Some(&allows_empty_object)));
        assert!(is_empty_value(&json!([]), None));
    }

    #[test]
    fn matrix_lists_union_of_fields_with_explicit_empties() {
        let store = Store::open(":memory:").expect("store");
        let company = serde_json::to_string(&vec![
            ExtractField {
                name: "name".into(),
                value: json!("Acme"),
                empty: false,
                evidence_id: Some("ev_1".into()),
            },
            ExtractField {
                name: "founded".into(),
                value: Value::Null,
                empty: true,
                evidence_id: Some("ev_1".into()),
            },
        ])
        .unwrap();
        let project = serde_json::to_string(&vec![
            ExtractField {
                name: "name".into(),
                value: json!("Widget"),
                empty: false,
                evidence_id: Some("ev_2".into()),
            },
            ExtractField {
                name: "stars".into(),
                value: json!("1200"),
                empty: false,
                evidence_id: Some("ev_2".into()),
            },
        ])
        .unwrap();
        let rows = profiles_from(
            &store,
            &[
                ("https://a.example", "company", company.as_str()),
                ("https://b.example", "project", project.as_str()),
            ],
        );
        let matrix = build_matrix(&rows);
        assert_eq!(matrix.fields, vec!["name", "founded", "stars"]);
        assert_eq!(matrix.rows.len(), 3);
        assert_eq!(matrix.profiles.len(), 2);
        let names = &matrix.rows[0];
        assert_eq!(names.field, "name");
        for (idx, cell) in names.cells.iter().enumerate() {
            assert_eq!(
                cell.evidence_id.as_deref(),
                rows[idx].evidence_id.as_deref(),
                "each populated name cell must cite its own profile capture"
            );
        }
        let founded = &matrix.rows[1];
        assert!(founded.cells[0].empty);
        assert!(
            founded.cells[1].empty,
            "a field the schema lacks is an explicit empty"
        );
        assert_eq!(founded.cells[1].value, Value::Null);
        assert_eq!(
            matrix.rows[2].cells[0].evidence_id.as_deref(),
            rows[0].evidence_id.as_deref()
        );
        assert_eq!(
            matrix.rows[2].cells[1].evidence_id.as_deref(),
            rows[1].evidence_id.as_deref()
        );
        assert_eq!(matrix.empty_cells, 3);
    }

    #[test]
    fn blank_string_const_is_data_not_empty() {
        let schema = json!({"type": "string", "const": ""});
        assert!(!is_empty_value(
            &Value::String(String::new()),
            Some(&schema)
        ));
        assert!(is_empty_value(&Value::String(String::new()), None));
    }

    #[test]
    fn compare_requires_two_known_ids() {
        let store = Store::open(":memory:").expect("store");
        let one = store
            .profile_put(
                "agent-a",
                "https://a.example",
                "company",
                "{}",
                "[]",
                None,
                "ok",
            )
            .unwrap();
        // The store-level scoping is covered by the store tests; here the
        // id validation is what matters, so check both branches directly.
        assert!(one.id.starts_with("prof_"));
        assert!(Store::open(":memory:")
            .unwrap()
            .profile_get("agent-a", "prof_missing")
            .is_none());
    }

    #[test]
    fn intervals_parse_with_limits() {
        assert_eq!(parse_interval("10m"), Some(10));
        assert_eq!(parse_interval("6H"), Some(360));
        assert_eq!(parse_interval("1d"), Some(1440));
        assert_eq!(parse_interval("2w"), Some(20160));
        assert_eq!(parse_interval("0m"), None);
        assert_eq!(parse_interval("6"), None);
        assert_eq!(parse_interval("6y"), None);
        assert_eq!(parse_interval(""), None);
    }

    fn watch_req(kind: &str) -> WatchCreateRequest {
        WatchCreateRequest {
            kind: kind.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn watch_spec_defaults_and_validation() {
        let mut page = watch_req("page");
        page.url = Some("https://rival.example/pricing".into());
        let spec = watch_spec(&page).expect("page spec");
        assert_eq!(spec.kind, "page");
        assert_eq!(spec.interval, DEFAULT_PAGE_INTERVAL);
        assert_eq!(spec.sensitivity.as_deref(), Some("meaningful"));
        assert_eq!(spec.body.kind, "page");
        assert!(spec.body.search.is_none());

        let mut topic = watch_req("topic");
        topic.query = Some("ai agent platform".into());
        topic.domains = vec!["Rival.example".into(), "*.rival.example".into()];
        let spec = watch_spec(&topic).expect("topic spec");
        assert_eq!(spec.kind, "topic");
        assert_eq!(spec.interval, DEFAULT_TOPIC_INTERVAL);
        assert_eq!(spec.min_importance, DEFAULT_MIN_IMPORTANCE as i64);
        let domains = spec.body.search.as_ref().unwrap().domains.clone().unwrap();
        assert_eq!(domains, vec!["rival.example".to_string()]);

        let mut bad_interval = watch_req("page");
        bad_interval.url = Some("https://rival.example".into());
        bad_interval.interval = Some("5m".into());
        assert!(matches!(
            watch_spec(&bad_interval),
            Err(CoreError::BadInput(_))
        ));

        let mut bad_kind = watch_req("repo");
        bad_kind.url = Some("https://rival.example".into());
        assert!(matches!(watch_spec(&bad_kind), Err(CoreError::BadInput(_))));

        let mut bad_sensitivity = watch_req("page");
        bad_sensitivity.url = Some("https://rival.example".into());
        bad_sensitivity.sensitivity = Some("loud".into());
        assert!(matches!(
            watch_spec(&bad_sensitivity),
            Err(CoreError::BadInput(_))
        ));

        let mut bad_importance = watch_req("topic");
        bad_importance.query = Some("x".into());
        bad_importance.min_importance = Some(9);
        assert!(matches!(
            watch_spec(&bad_importance),
            Err(CoreError::BadInput(_))
        ));

        let mut bad_domain = watch_req("topic");
        bad_domain.query = Some("x".into());
        bad_domain.domains = vec!["https://rival.example/path".into()];
        assert!(matches!(
            watch_spec(&bad_domain),
            Err(CoreError::BadInput(_))
        ));
    }

    #[test]
    fn provider_rejections_map_onto_the_error_contract() {
        let err = monitor_result::<()>(
            MonitorCall::Rejected {
                status: 400,
                code: "invalid_request".into(),
                message: "interval must be at least 10 minutes".into(),
            },
            "watch create",
        )
        .unwrap_err();
        match err {
            CoreError::BadInput(msg) => assert!(msg.contains("10 minutes")),
            other => panic!("expected bad input, got {:?}", other),
        }

        let err = monitor_result::<()>(
            MonitorCall::Rejected {
                status: 409,
                code: "limit_reached".into(),
                message: "monitor room is full".into(),
            },
            "watch create",
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(_)));

        let err = monitor_result::<()>(
            MonitorCall::Unavailable {
                message: "watches need the keyed search provider".into(),
            },
            "watch create",
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Upstream { .. }));
    }

    #[test]
    fn version_capture_keeps_the_version_words() {
        let version = crate::upstream::MonitorVersion {
            id: "ver_7".into(),
            version: 7,
            fetched_at: "2026-12-04T00:00:00Z".into(),
            title: Some("Pricing".into()),
            summary: Some("Enterprise price raised".into()),
            items: vec!["+ $999".into()],
            diff: Some(json!({"changed": true})),
            notified: true,
        };
        let capture = version_capture("https://rival.example/pricing", "ver_7", &version);
        assert!(capture.contains("# Change ver_7"));
        assert!(capture.contains("Enterprise price raised"));
        assert!(capture.contains("- + $999"));
        assert!(capture.contains("Source: https://rival.example/pricing"));
    }

    /// Scheme and host are case-insensitive, the path is not: two pages that
    /// differ only in path case must not collapse into one matching key.
    #[test]
    fn url_normalization_keeps_path_case() {
        assert_eq!(
            normalize_url("HTTPS://Example.COM/A/"),
            "https://example.com/A/"
        );
        assert_ne!(
            normalize_url("https://example.com/A"),
            normalize_url("https://example.com/a")
        );
        assert_eq!(
            normalize_url("https://example.com"),
            normalize_url("https://example.com/")
        );

        let urls = vec![
            "https://x.example/A".to_string(),
            "https://x.example/a".to_string(),
        ];
        let item = crate::upstream::ProviderFetchItem {
            url: Some("https://x.example/a".to_string()),
            title: None,
            content: "later page".to_string(),
            total_chars: None,
            published_at: None,
            links: vec![],
            truncated: false,
            error: None,
            structured: None,
            answer_error: None,
        };
        let assigned = assign_items(&urls, vec![item]);
        assert!(
            assigned[0].is_none(),
            "the capital-path URL must not take the lowercase page"
        );
        assert_eq!(assigned[1].as_ref().unwrap().content, "later page");
    }

    /// The provider answers in request order, so a reordered equal batch is
    /// paired by position, a shorter batch falls back to URL matching even
    /// when the reported URL differs by a trailing slash, and a genuinely
    /// ambiguous leftover is left unclaimed instead of guessed.
    #[test]
    fn items_are_assigned_to_the_request_that_asked_for_them() {
        let item = |url: &str| crate::upstream::ProviderFetchItem {
            url: Some(url.to_string()),
            title: None,
            content: url.to_string(),
            total_chars: None,
            published_at: None,
            links: vec![],
            truncated: false,
            error: None,
            structured: None,
            answer_error: None,
        };
        let urls = vec![
            "https://a.example".to_string(),
            "https://b.example".to_string(),
        ];

        let ordered = assign_items(
            &urls,
            vec![item("https://b.example"), item("https://a.example")],
        );
        assert_eq!(ordered[0].as_ref().unwrap().content, "https://b.example");
        assert_eq!(ordered[1].as_ref().unwrap().content, "https://a.example");

        let redirected = assign_items(&urls, vec![item("https://a.example/")]);
        assert_eq!(
            redirected[0].as_ref().unwrap().content,
            "https://a.example/"
        );
        assert!(redirected[1].is_none(), "the unanswered URL has no item");

        // A non-root trailing slash is not a safe equivalence. With two
        // requests differing only that way and one response, neither side
        // may claim the capture by guessing.
        let slash_urls = vec![
            "https://a.example/pricing".to_string(),
            "https://a.example/pricing/".to_string(),
        ];
        let slash = assign_items(&slash_urls, vec![item("https://a.example/pricing/")]);
        assert!(
            slash[0].is_none(),
            "the non-slash URL must not cite the slash page"
        );
        assert!(slash[1].is_some(), "the exact slash URL keeps its page");

        // Counts differ and no reported URL matches: nothing may be
        // guessed, so every row stays unanswered.
        let three = vec![
            "https://a.example".to_string(),
            "https://b.example".to_string(),
            "https://c.example".to_string(),
        ];
        let ambiguous = assign_items(
            &three,
            vec![item("https://other.example"), item("https://third.example")],
        );
        assert!(
            ambiguous.iter().all(Option::is_none),
            "no guessing when counts and URLs both disagree"
        );
    }
    /// A failed orphan transition must leave the pending reservation in
    /// place: once the transient store failure clears, the same operation can
    /// recover the monitor instead of losing track of it.
    #[tokio::test]
    async fn failed_orphan_claim_keeps_the_pending_operation_recoverable() {
        let path = std::env::temp_dir().join(format!(
            "rgw-compare-orphan-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(path.to_str().unwrap()).unwrap();
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_watch_orphan_insert
                 BEFORE INSERT ON watch_orphans
                 BEGIN SELECT RAISE(ABORT, 'injected orphan failure'); END;",
            )
            .unwrap();
        }

        for i in 0..200 {
            let result = store.watch_put(
                "tester",
                "page",
                &format!("https://cap.example/{}", i),
                &format!("logical-cap-{}", i),
                None,
                None,
                None,
                "6h",
                3,
                &format!("mon-cap-{}", i),
                "active",
            );
            if result.is_err() {
                break;
            }
        }
        assert!(matches!(
            store
                .watch_pending_get_or_put("tester", "logical-op", "op-key", "{}", "{}")
                .unwrap(),
            WatchCreateReservation::Pending(_, true)
        ));

        let search = SearchProviderClient::new(
            "http://127.0.0.1:9".to_string(),
            String::new(),
            "test-key".to_string(),
        );
        let firecrawl = crate::upstream::FirecrawlClient::new(Vec::new());
        let direct = crate::upstream::DirectFetchClient::new();
        let limits = crate::auth::UpstreamLimits::new();
        let metrics = crate::metrics::Metrics::new();
        let singleflight = crate::core::FetchFlight::new();
        let deps = Deps {
            search: &search,
            firecrawl: &firecrawl,
            direct: &direct,
            store: &store,
            limits: &limits,
            metrics: &metrics,
            singleflight: &singleflight,
            agent: "tester",
            enforce_public_targets: false,
        };
        let spec = watch_spec(&WatchCreateRequest {
            kind: "page".to_string(),
            url: Some("https://owned.example/pricing".to_string()),
            ..WatchCreateRequest::default()
        })
        .unwrap();
        let monitor = MonitorWire {
            id: "mon-recoverable".to_string(),
            status: Some("active".to_string()),
        };

        let err = persist_watch_for_monitor(&deps, &spec, "logical-op", &monitor, "op-key")
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(_)));
        assert!(store
            .watch_pending_list("tester")
            .iter()
            .any(|p| p.idempotency_key == "op-key"));
        assert!(store.watch_orphan_list("tester").is_empty());

        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch("DROP TRIGGER fail_watch_orphan_insert")
                .unwrap();
        }
        for row in store.watch_list("tester") {
            store.watch_delete("tester", &row.id).unwrap();
        }

        let row = persist_watch_for_monitor(&deps, &spec, "logical-op", &monitor, "op-key")
            .await
            .unwrap();
        assert_eq!(row.monitor_id, "mon-recoverable");
        assert!(store.watch_pending_list("tester").is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn flat_per_url_errors_keep_the_provider_code_and_message() {
        let err = error_of(&json!({
            "error": "Not found",
            "code": "page_not_found",
            "message": "The page does not exist at this URL. Check that the URL is correct."
        }));
        assert_eq!(err.code, "page_not_found");
        assert!(err.message.contains("does not exist"));

        let nested = error_of(&json!({
            "error": {"code": "target_blocked", "message": "The site refused the fetcher"}
        }));
        assert_eq!(nested.code, "target_blocked");
        assert!(nested.message.contains("refused"));
    }

    #[test]
    fn whole_call_target_rejection_becomes_per_url_failures() {
        let outcome = UpstreamOutcome::Status {
            status: 403,
            error: Some(json!({
                "error": "Forbidden",
                "code": "target_blocked",
                "message": "The site refused Keenable's fetcher."
            })),
        };
        let urls = vec!["https://blocked.example/a".to_string()];
        let items = page_level_rejection_items(&outcome, &urls).expect("page failure rows");
        assert_eq!(items.len(), 1);
        let error = items[0].error.as_ref().unwrap();
        assert_eq!(error["code"], json!("target_blocked"));
        assert!(error["message"].as_str().unwrap().contains("refused"));
    }

    #[test]
    fn whole_call_credential_rejection_stays_a_request_error() {
        let outcome = UpstreamOutcome::Status {
            status: 403,
            error: Some(json!({
                "error": "Forbidden",
                "code": "invalid_api_key",
                "message": "The key is revoked."
            })),
        };
        let urls = vec!["https://blocked.example/a".to_string()];
        assert!(page_level_rejection_items(&outcome, &urls).is_none());
    }

    #[test]
    fn published_schema_allows_the_nulls_the_payload_emits() {
        let spec = crate::docs::openapi_json();
        let schemas = &spec["components"]["schemas"];
        for (schema, field) in [
            ("ExtractField", "evidence_id"),
            ("ProfileColumn", "evidence_id"),
            ("CompareCell", "evidence_id"),
            ("WatchChangesResponse", "next_cursor"),
            ("Watch", "name"),
        ] {
            assert_eq!(
                schemas[schema]["properties"][field]["nullable"],
                json!(true),
                "{}.{} must be nullable",
                schema,
                field
            );
        }

        let field = ExtractField {
            name: "name".into(),
            value: Value::Null,
            empty: true,
            evidence_id: None,
        };
        let payload = serde_json::to_value(&field).expect("field serializes");
        assert!(payload["evidence_id"].is_null(), "payload emits null");
    }
}
