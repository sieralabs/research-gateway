//! MCP tool catalog, metadata, and JSON Schema definitions.

use super::dispatch::HttpMethod;
use serde::Serialize;
use serde_json::{json, Value};

/// Identifier for every MCP tool exposed by the gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ToolKind {
    Guide,
    Health,
    Search,
    Fetch,
    FetchBatch,
    Batch,
    AisaSearch,
    EvidenceList,
    EvidenceCreate,
    EvidenceSearch,
    EvidenceIntakeReview,
    EvidenceGet,
    EvidenceUpdate,
    EvidenceDelete,
    EvidenceRetentionList,
    EvidenceRetentionSet,
    EvidenceRetentionClose,
    AuditEventsList,
    MonitorList,
    MonitorCreate,
    MonitorDelete,
    MonitorCheck,
    Extract,
    ProfilesCompare,
    WatchList,
    WatchCreate,
    WatchDelete,
    WatchChanges,
    SocialX,
    History,
    HistoryGet,
    Map,
    EntityGet,
    EntitiesMerge,
    ScopeList,
    ScopeCreate,
    ScopeGet,
    ScopeDelete,
    PolicyVersionsList,
    PolicyVersionCreate,
    PolicyVersionGet,
    AuthReviewsList,
    AuthReviewGet,
    AuthReviewResolve,
    AdvisoryScan,
    AdvisoryVerify,
    AdvisoryFindings,
    ReportDraft,
    Summarize,
    TriageDraft,
    DisclosureList,
    DisclosureCreate,
    DisclosureGet,
    DisclosureUpdate,
    DisclosureExport,
    Metrics,
}

/// Static specification pairing an MCP tool name with its HTTP method, route
/// template, description, and schema kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub method: HttpMethod,
    pub route_template: &'static str,
    pub kind: ToolKind,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpToolDef {
    name: &'static str,
    title: String,
    description: String,
    input_schema: Value,
    annotations: ToolAnnotations,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolAnnotations {
    read_only_hint: bool,
    idempotent_hint: bool,
    open_world_hint: bool,
}

/// Toolset profile selecting which tools `tools/list` advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Toolset {
    /// All registered tools (default).
    #[default]
    Full,
    /// Small-context profile with the 11 core tools only.
    Core,
}

impl Toolset {
    /// Parse `"core"` / `"full"` (case-insensitive) into a [`Toolset`];
    /// anything else returns `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("core") {
            Some(Self::Core)
        } else if trimmed.eq_ignore_ascii_case("full") {
            Some(Self::Full)
        } else {
            None
        }
    }

    /// Read `GATEWAY_MCP_TOOLSET`; unset, empty, or invalid → [`Toolset::Full`].
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var("GATEWAY_MCP_TOOLSET").ok().as_deref())
    }

    /// Pure env-value parser used by [`Toolset::from_env`].
    pub(crate) fn from_env_value(raw: Option<&str>) -> Self {
        raw.and_then(Self::parse).unwrap_or(Self::Full)
    }
}

/// The 11-tool small-context profile, in `tools/list` order.
pub const CORE_TOOL_NAMES: &[&str] = &[
    "research_guide",
    "research_health",
    "research_search",
    "research_fetch",
    "research_fetch_batch",
    "research_batch",
    "research_extract",
    "research_history",
    "research_evidence_create",
    "research_evidence_search",
    "research_summarize",
];

/// Whether `name` is part of the core toolset profile.
#[allow(dead_code)]
pub fn is_core_tool(name: &str) -> bool {
    CORE_TOOL_NAMES.contains(&name)
}

/// Humanized display title for a tool name (`research_fetch_batch` → `"Fetch batch"`).
fn tool_title(name: &str) -> String {
    let stripped = name.strip_prefix("research_").unwrap_or(name);
    let spaced = stripped.replace('_', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(spaced.len());
            out.extend(first.to_uppercase());
            for c in chars {
                out.extend(c.to_lowercase());
            }
            out
        }
        None => String::new(),
    }
}

/// Compact output shape hint appended to core tool descriptions.
fn output_hint(kind: ToolKind) -> &'static str {
    match kind {
        ToolKind::Guide => " Output: {version, title, markdown}.",
        ToolKind::Health => " Output: {status: \"ok\"} (no request_id).",
        ToolKind::Search => " Output: {provider, results:[{url, title, snippet, published_at (string|null), acquired_at?, evidence_id?}], offset, limit, next_offset?, request_id}.",
        ToolKind::Fetch => " Output: {provider, url, final_url?, title?, markdown, truncated, cached, links:[{url, text}]?, total_chars?, published_at?, status?, headers?, body?, offset, max_chars, next_offset?, hint?, evidence_id?, fetched_at, served_at, request_id}.",
        ToolKind::FetchBatch => " Output: {provider, results:[{url, page?, error?}], request_id}.",
        ToolKind::Batch => " Output: {results:[{index, kind, url?, query?, search?, page?, error?}], request_id}.",
        ToolKind::Extract => " Output: {profile, ok, failed, profiles:[{profile_id, url, status, evidence_id?, error?, fields:[{name, value, empty, evidence_id?}]}], request_id}.",
        ToolKind::History => " Output: {url, snapshots:[{timestamp, iso, url, status?, digest?, mime?, wayback_url}], total, truncated, nearest?, collapse, source, request_id}.",
        ToolKind::EvidenceCreate => " Output: {id, request_id}.",
        ToolKind::EvidenceSearch => " Output: {workspace, query, total, results:[{id, url, title?, snippet?, fetched_at, published_at?}], request_id}.",
        ToolKind::Summarize => " Output: {ringkasan, evidence_ids, belum_diketahui, claims:[{text, evidence_id, quote?}], model, usage?, processed, skipped:[{evidence_id, reason}], request_id}.",
        _ => "",
    }
}

const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "research_guide",
        description: "Read this first: 10-minute usage guide for the research gateway (GET /v1/research/guide, no authentication required).",
        method: HttpMethod::Get,
        route_template: "/v1/research/guide",
        kind: ToolKind::Guide,
    },
    ToolSpec {
        name: "research_health",
        description: "Check research-gateway liveness (GET /healthz, no authentication required).",
        method: HttpMethod::Get,
        route_template: "/healthz",
        kind: ToolKind::Health,
    },
    ToolSpec {
        name: "research_search",
        description: "Search the web via the gateway (POST /v1/research/search). Results are de-duplicated by canonical URL and each result carries an evidence_id when its light-evidence save succeeds (absent if saving fails).",
        method: HttpMethod::Post,
        route_template: "/v1/research/search",
        kind: ToolKind::Search,
    },
    ToolSpec {
        name: "research_fetch",
        description: "Fetch and extract a single web page as markdown or raw body (POST /v1/research/fetch). Saves evidence (evidence_id); links default to 10; truncated pages return next_offset and hint.",
        method: HttpMethod::Post,
        route_template: "/v1/research/fetch",
        kind: ToolKind::Fetch,
    },
    ToolSpec {
        name: "research_fetch_batch",
        description: "Fetch up to 10 URLs (20 with a provider key) in one call with per-URL cache reuse and errors (POST /v1/research/fetch/batch). Links default to 10.",
        method: HttpMethod::Post,
        route_template: "/v1/research/fetch/batch",
        kind: ToolKind::FetchBatch,
    },
    ToolSpec {
        name: "research_batch",
        description: "Run up to 20 mixed search/fetch operations in one request (POST /v1/research/batch).",
        method: HttpMethod::Post,
        route_template: "/v1/research/batch",
        kind: ToolKind::Batch,
    },
    ToolSpec {
        name: "research_aisa_search",
        description: "Run cited web search via AIsa for user reviews or complaints (POST /v1/research/aisa/search).",
        method: HttpMethod::Post,
        route_template: "/v1/research/aisa/search",
        kind: ToolKind::AisaSearch,
    },
    ToolSpec {
        name: "research_evidence_list",
        description: "List or query stored evidence rows (GET /v1/research/evidence).",
        method: HttpMethod::Get,
        route_template: "/v1/research/evidence",
        kind: ToolKind::EvidenceList,
    },
    ToolSpec {
        name: "research_evidence_create",
        description: "Create a manual evidence record in the gateway store (POST /v1/research/evidence).",
        method: HttpMethod::Post,
        route_template: "/v1/research/evidence",
        kind: ToolKind::EvidenceCreate,
    },
    ToolSpec {
        name: "research_evidence_search",
        description: "Full-text search over stored evidence (POST /v1/research/evidence/search).",
        method: HttpMethod::Post,
        route_template: "/v1/research/evidence/search",
        kind: ToolKind::EvidenceSearch,
    },
    ToolSpec {
        name: "research_evidence_intake_review",
        description: "Review and locally redact bounty evidence before storing it (POST /v1/research/evidence/intake-review).",
        method: HttpMethod::Post,
        route_template: "/v1/research/evidence/intake-review",
        kind: ToolKind::EvidenceIntakeReview,
    },
    ToolSpec {
        name: "research_evidence_get",
        description: "Fetch one full stored evidence item by ID (GET /v1/research/evidence/{id}).",
        method: HttpMethod::Get,
        route_template: "/v1/research/evidence/{id}",
        kind: ToolKind::EvidenceGet,
    },
    ToolSpec {
        name: "research_evidence_update",
        description: "Update stored evidence metadata, program tag, share visibility, or entity tag (PATCH /v1/research/evidence/{id}).",
        method: HttpMethod::Patch,
        route_template: "/v1/research/evidence/{id}",
        kind: ToolKind::EvidenceUpdate,
    },
    ToolSpec {
        name: "research_evidence_delete",
        description: "Delete an unreferenced evidence item by ID (DELETE /v1/research/evidence/{id}).",
        method: HttpMethod::Delete,
        route_template: "/v1/research/evidence/{id}",
        kind: ToolKind::EvidenceDelete,
    },
    ToolSpec {
        name: "research_evidence_retention_list",
        description: "Sweep expired retention cases and list per-program retention policies (GET /v1/research/evidence/retention).",
        method: HttpMethod::Get,
        route_template: "/v1/research/evidence/retention",
        kind: ToolKind::EvidenceRetentionList,
    },
    ToolSpec {
        name: "research_evidence_retention_set",
        description: "Set or update the retention policy for a bug-bounty program (POST /v1/research/evidence/retention).",
        method: HttpMethod::Post,
        route_template: "/v1/research/evidence/retention",
        kind: ToolKind::EvidenceRetentionSet,
    },
    ToolSpec {
        name: "research_evidence_retention_close",
        description: "Close a program case and stamp retention expiry timestamps (POST /v1/research/evidence/retention/close).",
        method: HttpMethod::Post,
        route_template: "/v1/research/evidence/retention/close",
        kind: ToolKind::EvidenceRetentionClose,
    },
    ToolSpec {
        name: "research_audit_events_list",
        description: "List workspace evidence access and export audit events (GET /v1/research/audit-events).",
        method: HttpMethod::Get,
        route_template: "/v1/research/audit-events",
        kind: ToolKind::AuditEventsList,
    },
    ToolSpec {
        name: "research_monitor_list",
        description: "List manual URL monitors and their latest check status (GET /v1/research/monitor).",
        method: HttpMethod::Get,
        route_template: "/v1/research/monitor",
        kind: ToolKind::MonitorList,
    },
    ToolSpec {
        name: "research_monitor_create",
        description: "Register a URL for manual change monitoring (POST /v1/research/monitor).",
        method: HttpMethod::Post,
        route_template: "/v1/research/monitor",
        kind: ToolKind::MonitorCreate,
    },
    ToolSpec {
        name: "research_monitor_delete",
        description: "Delete a manual URL monitor by ID (DELETE /v1/research/monitor/{id}).",
        method: HttpMethod::Delete,
        route_template: "/v1/research/monitor/{id}",
        kind: ToolKind::MonitorDelete,
    },
    ToolSpec {
        name: "research_monitor_check",
        description: "Run an immediate fetch and line diff check for a monitor (POST /v1/research/monitor/{id}/check).",
        method: HttpMethod::Post,
        route_template: "/v1/research/monitor/{id}/check",
        kind: ToolKind::MonitorCheck,
    },
    ToolSpec {
        name: "research_extract",
        description: "Extract typed fields from 1-10 URLs using a preset (hackathon, project, company, summary) or a custom JSON schema (POST /v1/research/extract).",
        method: HttpMethod::Post,
        route_template: "/v1/research/extract",
        kind: ToolKind::Extract,
    },
    ToolSpec {
        name: "research_profiles_compare",
        description: "Compare extracted profiles side-by-side by profile IDs (GET /v1/research/profiles/compare).",
        method: HttpMethod::Get,
        route_template: "/v1/research/profiles/compare",
        kind: ToolKind::ProfilesCompare,
    },
    ToolSpec {
        name: "research_watch_list",
        description: "List the authenticated agent's page and topic watches (GET /v1/research/watch).",
        method: HttpMethod::Get,
        route_template: "/v1/research/watch",
        kind: ToolKind::WatchList,
    },
    ToolSpec {
        name: "research_watch_create",
        description: "Create a page or topic watch (POST /v1/research/watch).",
        method: HttpMethod::Post,
        route_template: "/v1/research/watch",
        kind: ToolKind::WatchCreate,
    },
    ToolSpec {
        name: "research_watch_delete",
        description: "Delete a rival watch and its provider monitor (DELETE /v1/research/watch/{id}).",
        method: HttpMethod::Delete,
        route_template: "/v1/research/watch/{id}",
        kind: ToolKind::WatchDelete,
    },
    ToolSpec {
        name: "research_watch_changes",
        description: "Fetch changes detected for a watch ID (GET /v1/research/watch/{id}/changes).",
        method: HttpMethod::Get,
        route_template: "/v1/research/watch/{id}/changes",
        kind: ToolKind::WatchChanges,
    },
    ToolSpec {
        name: "research_social_x",
        description: "Search X (Twitter) posts with engagement counts (POST /v1/research/social/x).",
        method: HttpMethod::Post,
        route_template: "/v1/research/social/x",
        kind: ToolKind::SocialX,
    },
    ToolSpec {
        name: "research_history",
        description: "Query Wayback CDX archive snapshots for a URL (POST /v1/research/history).",
        method: HttpMethod::Post,
        route_template: "/v1/research/history",
        kind: ToolKind::History,
    },
    ToolSpec {
        name: "research_history_get",
        description: "Query Wayback CDX archive snapshots for a URL via query parameters (GET /v1/research/history).",
        method: HttpMethod::Get,
        route_template: "/v1/research/history",
        kind: ToolKind::HistoryGet,
    },
    ToolSpec {
        name: "research_map",
        description: "Map URLs and path-prefix groups on a site (POST /v1/research/map).",
        method: HttpMethod::Post,
        route_template: "/v1/research/map",
        kind: ToolKind::Map,
    },
    ToolSpec {
        name: "research_entity_get",
        description: "Get alias-resolved entity rollup, evidence, and counts (GET /v1/research/entity/{name}).",
        method: HttpMethod::Get,
        route_template: "/v1/research/entity/{name}",
        kind: ToolKind::EntityGet,
    },
    ToolSpec {
        name: "research_entities_merge",
        description: "Transactionally merge one entity into another and record the alias (POST /v1/research/entities/merge).",
        method: HttpMethod::Post,
        route_template: "/v1/research/entities/merge",
        kind: ToolKind::EntitiesMerge,
    },
    ToolSpec {
        name: "research_scope_list",
        description: "List stored bug-bounty scope snapshots (GET /v1/research/scope).",
        method: HttpMethod::Get,
        route_template: "/v1/research/scope",
        kind: ToolKind::ScopeList,
    },
    ToolSpec {
        name: "research_scope_create",
        description: "Fetch a bug-bounty program page and store a scope snapshot (POST /v1/research/scope).",
        method: HttpMethod::Post,
        route_template: "/v1/research/scope",
        kind: ToolKind::ScopeCreate,
    },
    ToolSpec {
        name: "research_scope_get",
        description: "Fetch a stored scope snapshot by ID (GET /v1/research/scope/{id}).",
        method: HttpMethod::Get,
        route_template: "/v1/research/scope/{id}",
        kind: ToolKind::ScopeGet,
    },
    ToolSpec {
        name: "research_scope_delete",
        description: "Delete a stored scope snapshot by ID (DELETE /v1/research/scope/{id}).",
        method: HttpMethod::Delete,
        route_template: "/v1/research/scope/{id}",
        kind: ToolKind::ScopeDelete,
    },
    ToolSpec {
        name: "research_policy_versions_list",
        description: "List latest program policy versions and pending review counts (GET /v1/research/policy-versions).",
        method: HttpMethod::Get,
        route_template: "/v1/research/policy-versions",
        kind: ToolKind::PolicyVersionsList,
    },
    ToolSpec {
        name: "research_policy_version_create",
        description: "Fetch and record a program policy version from its official source (POST /v1/research/policy-versions).",
        method: HttpMethod::Post,
        route_template: "/v1/research/policy-versions",
        kind: ToolKind::PolicyVersionCreate,
    },
    ToolSpec {
        name: "research_policy_version_get",
        description: "Fetch one stored policy version by ID (GET /v1/research/policy-versions/{id}).",
        method: HttpMethod::Get,
        route_template: "/v1/research/policy-versions/{id}",
        kind: ToolKind::PolicyVersionGet,
    },
    ToolSpec {
        name: "research_auth_reviews_list",
        description: "List human authorization reviews in the workspace (GET /v1/research/authorization-reviews).",
        method: HttpMethod::Get,
        route_template: "/v1/research/authorization-reviews",
        kind: ToolKind::AuthReviewsList,
    },
    ToolSpec {
        name: "research_auth_review_get",
        description: "Fetch one authorization review by ID (GET /v1/research/authorization-reviews/{id}).",
        method: HttpMethod::Get,
        route_template: "/v1/research/authorization-reviews/{id}",
        kind: ToolKind::AuthReviewGet,
    },
    ToolSpec {
        name: "research_auth_review_resolve",
        description: "Permanently resolve a pending authorization review (unlocking report/draft export); requires explicit operator authorization when invoked by an AI agent (POST /v1/research/authorization-reviews/{id}/resolve).",
        method: HttpMethod::Post,
        route_template: "/v1/research/authorization-reviews/{id}/resolve",
        kind: ToolKind::AuthReviewResolve,
    },
    ToolSpec {
        name: "research_advisory_scan",
        description: "Scan a Cargo.lock or SBOM against OSV and CISA KEV advisories (POST /v1/research/advisory/scan).",
        method: HttpMethod::Post,
        route_template: "/v1/research/advisory/scan",
        kind: ToolKind::AdvisoryScan,
    },
    ToolSpec {
        name: "research_advisory_verify",
        description: "Verify an advisory finding by linking existing evidence IDs (POST /v1/research/advisory/verify).",
        method: HttpMethod::Post,
        route_template: "/v1/research/advisory/verify",
        kind: ToolKind::AdvisoryVerify,
    },
    ToolSpec {
        name: "research_advisory_findings",
        description: "List advisory findings in the workspace with optional status filter (GET /v1/research/advisory/findings).",
        method: HttpMethod::Get,
        route_template: "/v1/research/advisory/findings",
        kind: ToolKind::AdvisoryFindings,
    },
    ToolSpec {
        name: "research_report_draft",
        description: "Generate a markdown bug-bounty report draft from findings and linked evidence (POST /v1/research/report/draft).",
        method: HttpMethod::Post,
        route_template: "/v1/research/report/draft",
        kind: ToolKind::ReportDraft,
    },
    ToolSpec {
        name: "research_summarize",
        description: "Summarize or group stored evidence IDs with validated citations (POST /v1/research/summarize).",
        method: HttpMethod::Post,
        route_template: "/v1/research/summarize",
        kind: ToolKind::Summarize,
    },
    ToolSpec {
        name: "research_triage_draft",
        description: "Draft an LLM triage summary from findings with linked evidence (POST /v1/research/triage/draft).",
        method: HttpMethod::Post,
        route_template: "/v1/research/triage/draft",
        kind: ToolKind::TriageDraft,
    },
    ToolSpec {
        name: "research_disclosure_list",
        description: "List coordinated disclosure tracking cases in the workspace (GET /v1/research/disclosure-cases).",
        method: HttpMethod::Get,
        route_template: "/v1/research/disclosure-cases",
        kind: ToolKind::DisclosureList,
    },
    ToolSpec {
        name: "research_disclosure_create",
        description: "Open a new coordinated disclosure tracking case (POST /v1/research/disclosure-cases).",
        method: HttpMethod::Post,
        route_template: "/v1/research/disclosure-cases",
        kind: ToolKind::DisclosureCreate,
    },
    ToolSpec {
        name: "research_disclosure_get",
        description: "Fetch one disclosure case and its export gate status (GET /v1/research/disclosure-cases/{id}).",
        method: HttpMethod::Get,
        route_template: "/v1/research/disclosure-cases/{id}",
        kind: ToolKind::DisclosureGet,
    },
    ToolSpec {
        name: "research_disclosure_update",
        description: "Update disclosure case status, metadata, consent, or policy check (PATCH /v1/research/disclosure-cases/{id}).",
        method: HttpMethod::Patch,
        route_template: "/v1/research/disclosure-cases/{id}",
        kind: ToolKind::DisclosureUpdate,
    },
    ToolSpec {
        name: "research_disclosure_export",
        description: "Evaluate the public export gate for a disclosure case without publishing (POST /v1/research/disclosure-cases/{id}/export).",
        method: HttpMethod::Post,
        route_template: "/v1/research/disclosure-cases/{id}/export",
        kind: ToolKind::DisclosureExport,
    },
    ToolSpec {
        name: "research_metrics",
        description: "Read gateway per-route metrics and Firecrawl credit usage (GET /v1/research/metrics).",
        method: HttpMethod::Get,
        route_template: "/v1/research/metrics",
        kind: ToolKind::Metrics,
    },
];

/// Return every registered MCP tool specification.
#[allow(dead_code)]
pub fn all_tools() -> &'static [ToolSpec] {
    TOOLS
}

/// Look up a tool specification by its exact MCP tool name.
pub fn find_tool(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

/// Build the JSON-serializable `tools/list` definitions for the given toolset.
pub fn tool_definitions_for(toolset: Toolset) -> Vec<Value> {
    let specs: Vec<&'static ToolSpec> = match toolset {
        Toolset::Full => TOOLS.iter().collect(),
        Toolset::Core => CORE_TOOL_NAMES
            .iter()
            .filter_map(|name| find_tool(name))
            .collect(),
    };
    specs
        .into_iter()
        .map(|spec| {
            let read_only = matches!(spec.method, HttpMethod::Get);
            let def = McpToolDef {
                name: spec.name,
                title: tool_title(spec.name),
                description: format!("{}{}", spec.description, output_hint(spec.kind)),
                input_schema: schema_for(spec.kind),
                annotations: ToolAnnotations {
                    read_only_hint: read_only,
                    idempotent_hint: read_only,
                    open_world_hint: true,
                },
            };
            serde_json::to_value(def).unwrap_or_else(|_| json!({}))
        })
        .collect()
}

/// Build the JSON-serializable `tools/list` definitions for all registered tools.
#[allow(dead_code)]
pub fn tool_definitions() -> Vec<Value> {
    tool_definitions_for(Toolset::Full)
}

fn empty_object_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

fn id_only_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": { "type": "string", "description": description }
        },
        "required": ["id"],
        "additionalProperties": false
    })
}

fn history_schema() -> Value {
    json!({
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
    })
}

/// Return the JSON Schema for a tool's `arguments` object.
pub fn schema_for(kind: ToolKind) -> Value {
    match kind {
        ToolKind::Guide
        | ToolKind::Health
        | ToolKind::EvidenceRetentionList
        | ToolKind::MonitorList
        | ToolKind::WatchList
        | ToolKind::ScopeList
        | ToolKind::PolicyVersionsList
        | ToolKind::Metrics => empty_object_schema(),

        ToolKind::EvidenceGet => id_only_schema("Evidence ID (required)."),
        ToolKind::EvidenceDelete => id_only_schema("Evidence ID to delete (required)."),
        ToolKind::MonitorDelete => id_only_schema("Monitor ID to delete (required)."),
        ToolKind::MonitorCheck => id_only_schema("Monitor ID to check now (required)."),
        ToolKind::WatchDelete => id_only_schema("Watch ID to delete (required)."),
        ToolKind::ScopeGet => id_only_schema("Scope snapshot ID (required)."),
        ToolKind::ScopeDelete => id_only_schema("Scope snapshot ID to delete (required)."),
        ToolKind::PolicyVersionGet => id_only_schema("Policy version ID (required)."),
        ToolKind::AuthReviewGet => id_only_schema("Authorization review ID (required)."),
        ToolKind::DisclosureGet => id_only_schema("Disclosure case ID (required)."),
        ToolKind::DisclosureExport => {
            id_only_schema("Disclosure case ID to check export gate for (required).")
        }

        ToolKind::History | ToolKind::HistoryGet => history_schema(),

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
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "Maximum links to return (default 10, 0 for none; image/badge/asset links are filtered out and links are canonical-deduped)." },
                "raw": { "type": "boolean", "description": "Return raw response body without markdown extraction." },
                "offset": { "type": "integer", "minimum": 0, "description": "Zero-based character offset into fetched content." },
                "max_chars": { "type": "integer", "minimum": 1, "description": "Characters to return in this window." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::FetchBatch => json!({
            "type": "object",
            "properties": {
                "urls": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 20, "description": "Absolute http/https URLs to fetch (required; max 10 without provider key, 20 with one)." },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400, "description": "Freshness bound in seconds; 0 forces a live fetch." },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "Maximum links to return per page (default 10, 0 for none; image/badge/asset links are filtered out and links are canonical-deduped)." },
                "offset": { "type": "integer", "minimum": 0, "description": "Shared zero-based character offset for every URL." },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "description": "Shared character window for every URL." }
            },
            "required": ["urls"],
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
                                    "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "Maximum links to return (default 10, 0 for none; image/badge/asset links are filtered out and links are canonical-deduped)." },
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
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "Maximum links to return (default 10, 0 for none; image/badge/asset links are filtered out and links are canonical-deduped)." },
                "raw": { "type": "boolean" },
                "offset": { "type": "integer", "minimum": 0 },
                "max_chars": { "type": "integer", "minimum": 1 }
            },
            "additionalProperties": false
        }),
        ToolKind::AisaSearch => json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Search query string (required, non-empty)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 10, "description": "Results per call (default 5, max 10)." },
                "topic": { "type": "string", "enum": ["general", "news"], "description": "Topic filter ('general' or 'news')." },
                "time_range": { "type": "string", "description": "Relative time window: 'day', 'week', 'month', 'year', or 'd..d'." },
                "start_date": { "type": "string", "description": "YYYY-MM-DD lower bound." },
                "end_date": { "type": "string", "description": "YYYY-MM-DD upper bound." },
                "include_domains": { "type": "array", "items": { "type": "string" }, "description": "Domain allowlist." },
                "exclude_domains": { "type": "array", "items": { "type": "string" }, "description": "Domain blocklist." }
            },
            "required": ["query"],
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
        ToolKind::EvidenceIntakeReview => json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Evidence source URL (required)." },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "markdown": { "type": "string", "description": "Evidence markdown (truncated at 20,000 characters after local redaction)." },
                "source": { "type": "string", "enum": ["manual", "search", "firecrawl"] },
                "synthetic": { "type": "boolean", "description": "Declare submission as a synthetic illustration (must be labeled when stored)." },
                "contains_private_data": { "type": "boolean", "description": "Declare presence of private data (held with 409 for original evidence; rejected with 400 for synthetic)." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::EvidenceUpdate => json!({
            "type": "object",
            "properties": {
                "id": { "type": "string", "description": "Evidence ID to update (required)." },
                "title": { "type": "string", "description": "Updated title (empty string clears)." },
                "snippet": { "type": "string", "description": "Updated snippet (empty string clears)." },
                "program": { "type": "string", "description": "Program retention tag (empty string clears)." },
                "share": { "type": "string", "enum": ["private", "team"], "description": "Visibility ('private' or 'team')." },
                "entity": { "type": "string", "description": "Entity tag (empty string clears)." }
            },
            "required": ["id"],
            "additionalProperties": false
        }),
        ToolKind::EvidenceRetentionSet => json!({
            "type": "object",
            "properties": {
                "program": { "type": "string", "description": "Bug-bounty program name (required, max 200 characters)." },
                "retention_days": { "type": "integer", "minimum": 0, "maximum": 3650, "description": "Retention days after case closure (required, 0..=3650)." },
                "backup_days": { "type": "integer", "minimum": 0, "maximum": 3650, "description": "Backup grace days after retention expires (default 30, 0..=3650)." }
            },
            "required": ["program", "retention_days"],
            "additionalProperties": false
        }),
        ToolKind::EvidenceRetentionClose => json!({
            "type": "object",
            "properties": {
                "program": { "type": "string", "description": "Bug-bounty program name to close (required)." }
            },
            "required": ["program"],
            "additionalProperties": false
        }),
        ToolKind::AuditEventsList => json!({
            "type": "object",
            "properties": {
                "evidence_id": { "type": "string", "description": "Optional evidence ID filter." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "description": "Maximum events to return (default 10, max 50)." },
                "since": { "type": "integer", "minimum": 0, "description": "Unix timestamp (seconds) lower bound." }
            },
            "additionalProperties": false
        }),
        ToolKind::MonitorCreate => json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "Absolute http/https URL to monitor (required)." },
                "label": { "type": "string", "description": "Optional display label." },
                "check_interval_s": { "type": "integer", "minimum": 0, "description": "Check interval in seconds (>= 60, or 0/omitted for manual only)." },
                "ignore_pattern": { "type": "string", "description": "Optional substring (max 200 chars); matching lines are excluded from hash and diff checks." }
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        ToolKind::Extract => json!({
            "type": "object",
            "properties": {
                "urls": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "URLs to profile (required)." },
                "profile": { "type": "string", "description": "Extraction preset: hackathon | project | company | summary | custom (with schema). Free-form string so new presets stay compatible with existing clients; the server validates the value." },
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
        ToolKind::EntitiesMerge => json!({
            "type": "object",
            "properties": {
                "from": { "type": "string", "description": "Source entity or alias to merge (required, max 200 UTF-8 bytes)." },
                "into": { "type": "string", "description": "Target canonical entity (required, max 200 UTF-8 bytes, must differ from 'from')." }
            },
            "required": ["from", "into"],
            "additionalProperties": false
        }),
        ToolKind::ScopeCreate => json!({
            "type": "object",
            "properties": {
                "program_name": { "type": "string", "description": "Bug-bounty program name (required)." },
                "url": { "type": "string", "description": "Official program page URL to fetch and parse (required)." }
            },
            "required": ["program_name", "url"],
            "additionalProperties": false
        }),
        ToolKind::PolicyVersionCreate => json!({
            "type": "object",
            "properties": {
                "program_name": { "type": "string", "description": "Bug-bounty program name (required)." },
                "source_url": { "type": "string", "description": "Official source URL for the program rules (required)." },
                "rule_version": { "type": "string", "description": "Optional rule version label (defaults to content-hash prefix)." },
                "rule": { "type": "string", "description": "Optional rule text recorded verbatim as data." },
                "ambiguous": { "type": "boolean", "description": "Mark the policy text as ambiguous, opening a human review." },
                "max_age_s": { "type": "integer", "minimum": 0, "description": "Cache freshness bound in seconds (0 forces a live fetch)." }
            },
            "required": ["program_name", "source_url"],
            "additionalProperties": false
        }),
        ToolKind::AuthReviewsList => json!({
            "type": "object",
            "properties": {
                "status": { "type": "string", "enum": ["pending", "resolved"], "description": "Optional review status filter." }
            },
            "additionalProperties": false
        }),
        ToolKind::AuthReviewResolve => json!({
            "type": "object",
            "properties": {
                "id": { "type": "string", "description": "Authorization review ID to resolve (required)." },
                "note": { "type": "string", "description": "Optional human resolution note." }
            },
            "required": ["id"],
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
        ToolKind::AdvisoryVerify => json!({
            "type": "object",
            "properties": {
                "finding_id": { "type": "string", "description": "Advisory finding ID to verify (required)." },
                "evidence_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "description": "Existing evidence IDs supporting verification (required)."
                }
            },
            "required": ["finding_id", "evidence_ids"],
            "additionalProperties": false
        }),
        ToolKind::AdvisoryFindings => json!({
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["advisori cocok", "temuan terverifikasi"],
                    "description": "Optional finding status filter."
                }
            },
            "additionalProperties": false
        }),
        ToolKind::ReportDraft => json!({
            "type": "object",
            "properties": {
                "finding_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "description": "Finding IDs to include in the report draft (required)."
                },
                "title": { "type": "string", "description": "Optional report title (default 'Laporan Triase Bug Bounty')." },
                "template": { "type": "string", "enum": ["default"], "description": "Optional report template ('default')." }
            },
            "required": ["finding_ids"],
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
        ToolKind::TriageDraft => json!({
            "type": "object",
            "properties": {
                "finding_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": 10,
                    "description": "Finding IDs with linked evidence to draft via LLM (required, max 10 distinct IDs)."
                }
            },
            "required": ["finding_ids"],
            "additionalProperties": false
        }),
        ToolKind::DisclosureList => json!({
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"],
                    "description": "Optional disclosure status filter."
                },
                "channel": {
                    "type": "string",
                    "enum": ["onedoc", "doctolib", "github"],
                    "description": "Optional disclosure channel filter."
                }
            },
            "additionalProperties": false
        }),
        ToolKind::DisclosureCreate => json!({
            "type": "object",
            "properties": {
                "channel": { "type": "string", "enum": ["onedoc", "doctolib", "github"], "description": "Official disclosure channel (required)." },
                "version": { "type": "string", "description": "Current report version (required)." },
                "program": { "type": "string", "description": "Optional program name." },
                "title": { "type": "string", "description": "Optional case title." },
                "report_ref": { "type": "string", "description": "Optional internal draft reference." },
                "report_id": { "type": "string", "description": "Optional report ID on the official channel." }
            },
            "required": ["channel", "version"],
            "additionalProperties": false
        }),
        ToolKind::DisclosureUpdate => json!({
            "type": "object",
            "properties": {
                "id": { "type": "string", "description": "Disclosure case ID to update (required)." },
                "status": {
                    "type": "string",
                    "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"],
                    "description": "Next single-step disclosure status."
                },
                "program": { "type": "string" },
                "title": { "type": "string" },
                "report_id": { "type": "string" },
                "version": { "type": "string", "description": "New report version (invalidates prior consent version match)." },
                "consent": {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "description": "Human approver." },
                        "version": { "type": "string", "description": "Approved report version." }
                    },
                    "required": ["by", "version"],
                    "additionalProperties": false
                },
                "closed_automatically": { "type": "boolean", "description": "Sticky flag indicating platform auto-closure." },
                "policy": {
                    "type": "object",
                    "properties": {
                        "permits": { "type": "boolean", "description": "Program policy check result." },
                        "note": { "type": "string" }
                    },
                    "required": ["permits"],
                    "additionalProperties": false
                }
            },
            "required": ["id"],
            "additionalProperties": false
        }),
    }
}
