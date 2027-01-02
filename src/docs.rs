//! Self-service API documentation (P1 #4): the static quickstart page
//! served at GET /docs (no auth — a new agent must be able to read how
//! to authenticate BEFORE it has a key) and the machine-readable
//! OpenAPI 3.0 spec at GET /openapi.json. Both routes bypass the auth
//! middleware; every documented limit is taken from the code (see the
//! per-file constants referenced in the spec description).

use serde_json::json;

/// The quickstart page (single static HTML file, no external assets).
pub const DOCS_HTML: &str = include_str!("docs.html");

/// OpenAPI 3.0 spec, built as a serde_json value so the response is
/// always valid JSON. Paths, parameters, limits and response shapes
/// mirror src/main.rs (routes), src/core.rs, src/triage.rs, src/llm.rs
/// and src/auth.rs (envelope + status codes).
pub fn openapi_json() -> serde_json::Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Research Gateway",
            "version": "0.2.0",
            "description": "Research gateway for agents: web search, page fetch + evidence storage, advisory triage (OSV + CISA KEV), and LLM summaries (read-only, citations validated in code). Human-friendly quickstart: GET /docs (no auth). Agent guide (contents of docs/agent-guide.md): GET /v1/research/guide (no auth). Search results are de-duplicated by canonical URL and each result carries an evidence_id when its light-evidence save succeeds. Fetch links default to 10 per page (filtered to usable http(s) page links, asset/badge hosts dropped, canonical-deduped) and truncated pages return a hint. MCP clients can request a small-context profile with GATEWAY_MCP_TOOLSET=core or POST /mcp?toolset=core (11 core tools; tools/list entries carry title, annotations, and output hints). Main limits: body 64 KiB (advisory/scan 2 MiB), markdown 20,000 characters, search limit max 50, evidence list max 50, summarize max 10 evidence items (2,000 characters/item), triage/draft max 10 findings, 20 monitors/workspace, scan max 100 packages, fetch cache TTL 24 hours, global search-provider rate 5/sec + 800/hour per endpoint. AIsa search (/v1/research/aisa/search): lookup only (no full extraction), per-agent cap of 50 lookups/day (UTC) ENFORCED, global rate 5/minute, settled cost per call reported in the response. Competitor profiles (/v1/research/extract): max 10 URLs per call, presets hackathon/project/company/summary or custom schema, 40 fields, schema 20,000 characters, every field carries an evidence_id; /v1/research/profiles/compare compares 2-10 profiles. Rival watches (/v1/research/watch): max 100/workspace, interval 10m..90d, changes are stored once as evidence and served again with the same evidence_id."
        },
        "servers": [
            { "url": "https://tool.sieralabs.com", "description": "live" },
            { "url": "http://127.0.0.1:3100", "description": "local server" }
        ],
        "security": [ { "bearerAuth": [] }, { "apiKeyHeader": [] } ],
        "tags": [
            { "name": "public", "description": "No auth" },
            { "name": "mcp", "description": "Stateless Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 endpoint" },
            { "name": "research", "description": "Search + fetch + metrics" },
            { "name": "evidence", "description": "Evidence storage (Fable phase 1)" },
            { "name": "monitor", "description": "Manual URL monitoring" },
            { "name": "profiles", "description": "Competitor profiles from typed extraction (preset/custom schema)" },
            { "name": "watch", "description": "Rival watch: provider-owned page/topic monitors, with changes stored as evidence" },
            { "name": "intel", "description": "Coverage & intel: X/social search, Wayback history, Firecrawl site maps, and entity rollups/merges" },
            { "name": "triase", "description": "Bug bounty triage (Fable phase 2)" },
            { "name": "disclosure", "description": "Coordinated vulnerability disclosure tracking and export gate" },
            { "name": "llm", "description": "Read-only LLM summaries (Fable phase 3)" }
        ],
        "paths": {
            "/healthz": {
                "get": {
                    "tags": ["public"],
                    "summary": "Health check",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "{\"status\":\"ok\"} — no request_id",
                            "content": { "application/json": {} }
                        }
                    }
                }
            },
            "/docs": {
                "get": {
                    "tags": ["public"],
                    "summary": "Quickstart HTML (this page is the main documentation)",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "Static HTML quickstart page (no external assets)",
                            "content": { "text/html": {} }
                        }
                    }
                }
            },
            "/openapi.json": {
                "get": {
                    "tags": ["public"],
                    "summary": "This OpenAPI specification",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "OpenAPI 3.0.3 document (JSON)",
                            "content": { "application/json": {} }
                        }
                    }
                }
            },
            "/mcp": {
                "post": {
                    "tags": ["mcp"],
                    "summary": "Stateless Streamable HTTP MCP endpoint (JSON-RPC 2.0: initialize, ping, tools/list, notifications/*, tools/call)",
                    "description": "Dispatches MCP protocol methods and all 56 gateway tools in-process (max 2 MiB JSON-RPC body, 16 MiB response budget with batch compaction). Supports MCP revisions 2025-06-18, 2025-03-26 (default), and 2024-11-05. tools/list entries carry title, annotations (readOnlyHint/idempotentHint for GET, openWorldHint), and compact output hints on the 11 core tools. Query ?toolset=core|full (or GATEWAY_MCP_TOOLSET) selects the tools advertised by tools/list; tools/call always resolves all 56 tools. initialize, ping, tools/list, notifications/*, and tools/call research_health work without auth; /v1/research/* tool calls require Authorization: Bearer <key> or X-Api-Key: <key>.",
                    "security": [ {}, { "bearerAuth": [] }, { "apiKeyHeader": [] } ],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpJsonRpcRequest" } } }
                    },
                    "responses": {
                        "200": {
                            "description": "JSON-RPC 2.0 response (with MCP-Protocol-Version header, default 2025-03-26)",
                            "headers": {
                                "MCP-Protocol-Version": {
                                    "description": "Negotiated or validated MCP protocol revision (2025-06-18 | 2025-03-26 | 2024-11-05)",
                                    "schema": { "type": "string" }
                                }
                            },
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/McpJsonRpcResponse" }
                                }
                            }
                        },
                        "202": {
                            "description": "JSON-RPC 2.0 notification accepted (empty body, MCP-Protocol-Version header)"
                        },
                        "400": {
                            "description": "Parse error (-32700) or Invalid Request (-32600)",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/McpJsonRpcResponse" }
                                }
                            }
                        },
                        "405": error_ref("method_not_allowed (Allow: POST)"),
                        "413": {
                            "description": "Payload too large (max 2 MiB)",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/McpJsonRpcResponse" }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/research/guide": {
                "get": {
                    "tags": ["public"],
                    "summary": "Agent guide: 10-minute usage guide for agents (contents of docs/agent-guide.md)",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "{version, title, markdown} — guide contents (no request_id)",
                            "content": { "application/json": {} }
                        }
                    }
                }
            },
            "/v1/research/search": {
                "post": {
                    "tags": ["research"],
                    "summary": "Web search (search provider; results are de-duplicated by canonical URL, carry an evidence_id when saved as lightweight evidence, and are automatically stored as lightweight evidence)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SearchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("SearchResponse")
                }
            },
            "/v1/research/fetch": {
                "post": {
                    "tags": ["research"],
                    "summary": "Fetch one page as markdown (24-hour cache, singleflight, Firecrawl fallback; full evidence is automatically stored; links default to 10 and are filtered/deduped; truncated pages return next_offset and hint)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FetchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("FetchResponse")
                }
            },
            "/v1/research/fetch/batch": {
                "post": {
                    "tags": ["research"],
                    "summary": "Fetch up to 10 URLs (20 with a provider key) in one call: per-URL cache reuse, one upstream call for the misses, and {url,error} per dead page instead of a failed batch",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FetchBatchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("FetchBatchResponse")
                }
            },
            "/v1/research/batch": {
                "post": {
                    "tags": ["research"],
                    "summary": "Run up to 20 independent search queries or URL fetches in one call, with per-item results and errors",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/BatchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("BatchResponse")
                }
            },
            "/v1/research/metrics": {
                "get": {
                    "tags": ["research"],
                    "summary": "Route metrics (7 days) + Firecrawl key status + credits per cycle + AIsa usage per agent",
                    "responses": std_responses("MetricsResponse")
                }
            },
            "/v1/research/aisa/search": {
                "post": {
                    "tags": ["research"],
                    "summary": "Cited web search via AIsa (search passthrough) — for finding user reviews/complaints; results are automatically stored as lightweight evidence; per-agent daily cap ENFORCED",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AisaSearchRequest" } } }
                    },
                    "responses": std_responses("AisaSearchResponse")
                }
            },
            "/v1/research/social/x": {
                "post": {
                    "tags": ["intel"],
                    "summary": "X (Twitter) coverage search via AIsa (with engagement counts, per-agent daily cap, and explicit degraded fallback to provider search when AISA_X_PATH is unset or fails); posts are saved as lightweight evidence (source=x)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/XSearchRequest" } } }
                    },
                    "responses": std_responses("XSearchResponse")
                }
            },
            "/v1/research/history": {
                "get": {
                    "tags": ["intel"],
                    "summary": "Wayback CDX archive snapshots for one URL (read-only, cache-free, deduped by content digest)",
                    "parameters": [
                        { "name": "url", "in": "query", "required": true, "schema": { "type": "string" }, "description": "required absolute http(s) URL (max 2,048 UTF-8 bytes)" },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 } },
                        { "name": "from", "in": "query", "required": false, "schema": { "type": "string" }, "description": "YYYY-MM-DD or YYYYMMDD lower bound" },
                        { "name": "to", "in": "query", "required": false, "schema": { "type": "string" }, "description": "YYYY-MM-DD or YYYYMMDD upper bound" },
                        { "name": "collapse", "in": "query", "required": false, "schema": { "type": "string", "enum": ["digest", "urlkey", "none"], "default": "digest" } },
                        { "name": "nearest_to", "in": "query", "required": false, "schema": { "type": "string" }, "description": "YYYY-MM-DD or YYYYMMDDHHMMSS target for nearest snapshot" }
                    ],
                    "responses": std_responses("HistoryResponse")
                },
                "post": {
                    "tags": ["intel"],
                    "summary": "Wayback CDX archive snapshots for one URL (JSON body variant of GET /v1/research/history)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/HistoryRequest" } } }
                    },
                    "responses": std_responses("HistoryResponse")
                }
            },
            "/v1/research/map": {
                "post": {
                    "tags": ["intel"],
                    "summary": "Firecrawl site URL inventory grouped by first path segment (read-only; counts against Firecrawl rate/parallelism/credit ledger)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MapRequest" } } }
                    },
                    "responses": std_responses("MapResponse")
                }
            },
            "/v1/research/entity/{name}": {
                "get": {
                    "tags": ["intel"],
                    "summary": "Alias-resolved entity rollup: visible evidence tagged with the entity plus the caller's monitor/finding counts",
                    "parameters": [
                        {
                            "name": "name",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" },
                            "description": "entity name or alias (max 200 UTF-8 bytes)",
                            "example": "acme.com"
                        },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 } },
                        { "name": "scope", "in": "query", "required": false, "schema": { "type": "string", "enum": ["all", "own", "team"], "default": "all" } }
                    ],
                    "responses": std_responses("EntityResponse")
                }
            },
            "/v1/research/entities/merge": {
                "post": {
                    "tags": ["intel"],
                    "summary": "Transactionally merge one entity into another in the caller's workspace and record the alias",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EntityMergeRequest" } } }
                    },
                    "responses": std_responses("EntityMergeResponse")
                }
            },
            "/v1/research/evidence": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Latest evidence in the calling agent's workspace (the workspace parameter is accepted but ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "integer", "description": "unix timestamp (seconds)" } }
                    ],
                    "responses": std_responses("EvidenceListResponse")
                },
                "post": {
                    "tags": ["evidence"],
                    "summary": "Manual evidence upload (markdown truncated at 20,000 characters)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidenceManualRequest" } } }
                    },
                    "responses": std_responses("EvidenceCreateResponse")
                }
            },
            "/v1/research/evidence/search": {
                "post": {
                    "tags": ["evidence"],
                    "summary": "Full-text search (FTS5) in stored evidence — NOT upstream search",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidenceSearchRequest" } } }
                    },
                    "responses": std_responses("EvidenceSearchResponse")
                }
            },
            "/v1/research/evidence/intake-review": {
                "post": {
                    "tags": ["evidence"],
                    "summary": "Review bounty evidence BEFORE storage: LOCAL redaction (email/phone/IP/sensitive URL parameters; NO external LLM call), synthetic illustrations MUST be labeled, private data (e.g. patient names) -> 409 requesting an edited version / synthetic + private data -> 400 rejected; only the minimally redacted version is stored",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidenceIntakeReviewRequest" } } }
                    },
                    "responses": std_responses("EvidenceIntakeReviewResponse")
                }
            },
            "/v1/research/evidence/retention": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Per-program retention policies in the calling agent's workspace; expired cases are swept first ONLY in the calling agent's workspace (the workspace parameter is ignored; evidence + index/cache derivatives are deleted, items still referenced by findings are skipped and retried on the next sweep)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("RetentionListResponse")
                },
                "post": {
                    "tags": ["evidence"],
                    "summary": "Set/update the retention policy for ONE program (retention is per program, not one global number; rejected after the case is closed)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RetentionPolicyRequest" } } }
                    },
                    "responses": std_responses("RetentionPolicyResponse")
                }
            },
            "/v1/research/evidence/retention/close": {
                "post": {
                    "tags": ["evidence"],
                    "summary": "Close one program's case: closed_at + expires_at (retention period required by the program) + backup_expires_at are stamped once",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RetentionCloseRequest" } } }
                    },
                    "responses": std_responses("RetentionPolicyResponse")
                }
            },
            "/v1/research/audit-events": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Log of who accessed/exported which evidence version when (metadata only — evidence content never enters the log; always the calling agent's workspace, the workspace parameter is ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "evidence_id", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "integer", "description": "unix timestamp (seconds)" } }
                    ],
                    "responses": std_responses("AuditEventsResponse")
                }
            },
            "/v1/research/evidence/{id}": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "One full evidence item (workspace-scoped)",
                    "parameters": [ path_id("evidence", "ev_...") ],
                    "responses": std_responses("EvidenceResponse")
                },
                "patch": {
                    "tags": ["evidence"],
                    "summary": "Correct metadata (title/snippet only; at least one field)",
                    "parameters": [ path_id("evidence", "ev_...") ],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidencePatchRequest" } } }
                    },
                    "responses": std_responses("EvidenceResponse")
                },
                "delete": {
                    "tags": ["evidence"],
                    "summary": "Delete evidence (409 if still referenced by a finding)",
                    "parameters": [ path_id("evidence", "ev_...") ],
                    "responses": std_responses("DeletedResponse")
                }
            },
            "/v1/research/monitor": {
                "get": {
                    "tags": ["monitor"],
                    "summary": "List monitors + latest check status",
                    "responses": std_responses("MonitorListResponse")
                },
                "post": {
                    "tags": ["monitor"],
                    "summary": "Register a URL for manual monitoring (max 20/workspace; check_interval_s >= 60; optional ignore_pattern: substring — matching lines are excluded from hash+diff)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MonitorCreateRequest" } } }
                    },
                    "responses": std_responses("MonitorResponse")
                }
            },
            "/v1/research/monitor/{id}": {
                "delete": {
                    "tags": ["monitor"],
                    "summary": "Delete monitor",
                    "parameters": [ path_id("monitor", "mon_...") ],
                    "responses": std_responses("DeletedResponse")
                }
            },
            "/v1/research/monitor/{id}/check": {
                "post": {
                    "tags": ["monitor"],
                    "summary": "Fetch the URL once NOW, hash diff + line diff (old/new_evidence_id, diff[].kind added/removed, cap 100 lines / 4,000 characters, diff_truncated)",
                    "parameters": [ path_id("monitor", "mon_...") ],
                    "responses": std_responses("MonitorCheckResponse")
                }
            },
            "/v1/research/extract": {
                "post": {
                    "tags": ["profiles"],
                    "summary": "Typed competitor-profile extraction for 1-10 URLs. Presets: hackathon, project, company, summary; or profile=custom + schema (root type object, max 20,000 characters, max 40 fields). Each field carries the evidence_id of the source page capture (including empty fields: empty=true, not omitted). A URL that fails to fetch does not fail the call: one row with status=failed + all fields empty.",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ExtractRequest" } } }
                    },
                    "responses": std_responses("ExtractResponse")
                }
            },
            "/v1/research/profiles/compare": {
                "get": {
                    "tags": ["profiles"],
                    "summary": "Compare 2-10 stored profiles field by field: one row per field, one cell per profile, each cell carrying its own evidence_id. Empty cells are explicit (empty=true). Another agent's profile = 404.",
                    "parameters": [
                        {
                            "name": "ids",
                            "in": "query",
                            "required": true,
                            "schema": { "type": "string" },
                            "description": "comma-separated profile ids (prof_...)",
                            "example": "prof_ab12cd34ef56,prof_99aa88bb77cc"
                        }
                    ],
                    "responses": std_responses("ProfilesCompareResponse")
                }
            },
            "/v1/research/watch": {
                "get": {
                    "tags": ["watch"],
                    "summary": "List watches owned by the calling agent (max 100/workspace) + provider status (the latest status recorded when the watch was created, not a live check)",
                    "description": "status is the value recorded when the watch was created, not a live provider read. Calls to /changes do not refresh the status, so a watch paused on the provider side still appears with the recorded status.",
                    "responses": std_responses("WatchListResponse")
                },
                "post": {
                    "tags": ["watch"],
                    "summary": "Create a rival watch. kind=page (url; watch_for content|links|text, defaults set; sensitivity meaningful|any, default meaningful) or kind=topic (query + optional domains; min_importance 1-5, default 3). interval defaults to 6h (page) / 12h (topic), bounds 10m..90d. Requires SEARCH_API_KEY: the monitor belongs to the provider organization.",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/WatchCreateRequest" } } }
                    },
                    "responses": std_responses("WatchResponse")
                }
            },
            "/v1/research/watch/{id}": {
                "delete": {
                    "tags": ["watch"],
                    "summary": "Delete the watch + its provider monitor (a monitor already missing at the provider is still deleted locally)",
                    "parameters": [ path_id("watch", "watch_ab12cd34ef56") ],
                    "responses": std_responses("DeletedWatchResponse")
                }
            },
            "/v1/research/watch/{id}/changes": {
                "get": {
                    "tags": ["watch"],
                    "summary": "Changes since the watch was created. page: change versions (summary, items, diff, notified). topic: new results above min_importance. Each change is stored ONCE as evidence (source=watch) and returned again with the same evidence_id.",
                    "parameters": [
                        path_id("watch", "watch_ab12cd34ef56"),
                        {
                            "name": "limit",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "integer", "minimum": 1, "maximum": 50, "default": 20 }
                        },
                        {
                            "name": "cursor",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" },
                            "description": "cursor for the next page from next_cursor"
                        }
                    ],
                    "responses": std_responses("WatchChangesResponse")
                }
            },
            "/v1/research/scope": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Scope snapshots for the calling agent's workspace (the workspace parameter is ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("ScopeListResponse")
                },
                "post": {
                    "tags": ["triase"],
                    "summary": "Fetch a bug-bounty program page + store a scope snapshot (conservative parsing)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ScopeCreateRequest" } } }
                    },
                    "responses": std_responses("ScopeResponse")
                }
            },
            "/v1/research/scope/{id}": {
                "get": {
                    "tags": ["triase"],
                    "summary": "One scope snapshot (workspace-scoped)",
                    "parameters": [ path_id("scope", "sc_...") ],
                    "responses": std_responses("ScopeResponse")
                },
                "delete": {
                    "tags": ["triase"],
                    "summary": "Delete scope snapshot",
                    "parameters": [ path_id("scope", "sc_...") ],
                    "responses": std_responses("DeletedResponse")
                }
            },
            "/v1/research/policy-versions": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Latest program rules versions for the calling agent's workspace (official source, retrieval time, version, copy completeness) + count of pending authorization reviews (the workspace parameter is ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("PolicyVersionListResponse")
                },
                "post": {
                    "tags": ["triase"],
                    "summary": "Fetch the program rules version from the official source (through the fetch pipeline + automatic evidence). A TRUNCATED / ambiguous / CHANGED copy opens a human authorization review (original source must be read) and blocks report/draft export",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/PolicyVersionCreateRequest" } } }
                    },
                    "responses": std_responses("PolicyVersionResponse")
                }
            },
            "/v1/research/policy-versions/{id}": {
                "get": {
                    "tags": ["triase"],
                    "summary": "One rules version (workspace-scoped)",
                    "parameters": [ path_id("policy version", "polv_...") ],
                    "responses": std_responses("PolicyVersionGetResponse")
                }
            },
            "/v1/research/authorization-reviews": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Authorization reviews in the calling agent's workspace (pending status blocks export; every row instructs a human to read the original source — missing parts are NOT summarized; the workspace parameter is ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "status", "in": "query", "required": false, "schema": { "type": "string", "enum": ["pending", "resolved"] } }
                    ],
                    "responses": std_responses("AuthorizationReviewListResponse")
                }
            },
            "/v1/research/authorization-reviews/{id}": {
                "get": {
                    "tags": ["triase"],
                    "summary": "One authorization review (workspace-scoped)",
                    "parameters": [ path_id("authorization review", "rev_...") ],
                    "responses": std_responses("AuthorizationReviewResponse")
                }
            },
            "/v1/research/authorization-reviews/{id}/resolve": {
                "post": {
                    "tags": ["triase"],
                    "summary": "A human resolves the review (has read the original source) — removes the export block; a second resolve → 409 (the first resolution is preserved)",
                    "parameters": [ path_id("authorization review", "rev_...") ],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AuthorizationReviewResolveRequest" } } }
                    },
                    "responses": std_responses("AuthorizationReviewResponse")
                }
            },
            "/v1/research/advisory/scan": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Scan Cargo.lock/SBOM → OSV advisories + CISA KEV; findings stored (max 100 packages; body max 2 MiB). The response includes package_scan[] (per-package status: scanned/unsupported/unscannable/failed + finding count) and feeds (OSV/KEV status, KEV version + feed time; a failed feed → status \"unknown\", not clean)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AdvisoryScanRequest" } } }
                    },
                    "responses": std_responses("ScanResponse")
                }
            },
            "/v1/research/advisory/verify": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Upgrade a finding to \"temuan terverifikasi\" with valid evidence (unknown id → 400)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/VerifyRequest" } } }
                    },
                    "responses": std_responses("FindingResponse")
                }
            },
            "/v1/research/advisory/findings": {
                "get": {
                    "tags": ["triase"],
                    "summary": "List findings in the calling agent's workspace (with advisory info; status filter: \"advisori cocok\" / \"temuan terverifikasi\"; the workspace parameter is ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "status", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("FindingsListResponse")
                }
            },
            "/v1/research/report/draft": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Markdown report draft from findings + validated evidence, with audited citations",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ReportDraftRequest" } } }
                    },
                    "responses": std_responses("ReportDraftResponse")
                }
            },
            "/v1/research/summarize": {
                "post": {
                    "tags": ["llm"],
                    "summary": "Summarize 1-10 evidence items (15-30 seconds; unknown ids go into skipped[]; citations validated in code)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SummarizeRequest" } } }
                    },
                    "responses": std_responses("SummarizeResponse")
                }
            },
            "/v1/research/triage/draft": {
                "post": {
                    "tags": ["llm"],
                    "summary": "LLM triage draft from verified findings (max 10; requires linked evidence)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TriageDraftRequest" } } }
                    },
                    "responses": std_responses("TriageDraftResponse")
                }
            },
            "/v1/research/disclosure-cases": {
                "get": {
                    "tags": ["disclosure"],
                    "summary": "List disclosure cases in the calling agent's workspace (status/channel filters; unknown filter value → 400; the workspace parameter is ignored)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "status", "in": "query", "required": false, "schema": { "type": "string", "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"] } },
                        { "name": "channel", "in": "query", "required": false, "schema": { "type": "string", "enum": ["onedoc", "doctolib", "github"] } }
                    ],
                    "responses": std_responses("DisclosureCaseListResponse")
                },
                "post": {
                    "tags": ["disclosure"],
                    "summary": "Open a disclosure tracking case (initial status \"draf siap\"; TRACKING only, does not send/publish anything)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DisclosureCaseCreateRequest" } } }
                    },
                    "responses": std_responses("DisclosureCaseResponse")
                }
            },
            "/v1/research/disclosure-cases/{id}": {
                "get": {
                    "tags": ["disclosure"],
                    "summary": "One case + public export gate (blockers[] always computed from program rules)",
                    "parameters": [path_id("disclosure case", "dsc_0123456789ab")],
                    "responses": std_responses("DisclosureCaseResponse")
                },
                "patch": {
                    "tags": ["disclosure"],
                    "summary": "Update tracking: status transitions advance only one step (draf siap → dikirim privat → ditanggapi → boleh dipublikasikan); \"boleh dipublikasikan\" requires report_id + consent for the exact version and is REJECTED with 409 for automatically closed cases; closed_automatically is sticky",
                    "parameters": [path_id("disclosure case", "dsc_0123456789ab")],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DisclosureCasePatchRequest" } } }
                    },
                    "responses": std_responses("DisclosureCaseResponse")
                }
            },
            "/v1/research/disclosure-cases/{id}/export": {
                "post": {
                    "tags": ["disclosure"],
                    "summary": "Public export gate: 200 when there are no blockers, 409 + blocker list when there are (automatically closed cases NEVER pass; OneDoc/Doctolib are blocked by program rules; GitHub requires the program policy-check result). Never publishes anything",
                    "parameters": [path_id("disclosure case", "dsc_0123456789ab")],
                    "responses": std_responses("DisclosureCaseResponse")
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer", "description": "Authorization: Bearer <agent key>" },
                "apiKeyHeader": { "type": "apiKey", "in": "header", "name": "X-Api-Key", "description": "X-Api-Key: <agent key>" }
            },
            "schemas": component_schemas()
        }
    })
}

/// The components.schemas object: request schemas + response
/// schemas (P2 DM 159) + the shared Error envelope. Kept in its own
/// function so the json! macro nesting stays shallow.
/// Request schemas (one per requestBody) + the shared Error envelope.
fn request_schemas() -> serde_json::Value {
    json!({
        "SearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": { "type": "string", "description": "required, non-empty" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 },
                "site": { "type": "string", "description": "domain, optionally with a path (arxiv.org/list/cs.AI); no scheme, port or query" },
                "published_after": { "type": "string", "description": "YYYY-MM-DD or ISO 8601" },
                "published_before": { "type": "string", "description": "YYYY-MM-DD or ISO 8601" },
                "indexed_after": { "type": "string", "description": "YYYY-MM-DD or ISO 8601; filters on when the provider acquired its copy (wire field acquired_after)" },
                "indexed_before": { "type": "string", "description": "YYYY-MM-DD or ISO 8601; acquired_before" },
                "exclude_domains": { "type": "array", "items": { "type": "string" }, "maxItems": 20, "description": "bare domains to drop from the results" },
                "mode": { "type": "string", "description": "provider retrieval mode, passed through" },
                "snippet_max_length": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "snippet length in characters" },
                "sort": { "type": "string", "enum": ["relevance", "freshness"], "default": "relevance", "description": "freshness sorts newest published_at first, undated results last" },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "zero-based result offset; offset is capped at 50 because the provider exposes one ranked 50-result window" }
            }
        },
        "AisaSearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": { "type": "string", "description": "required, non-empty — e.g. \"<product> complaints\" or \"<service> user reviews\"" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 10, "default": 5, "description": "results per call; this route caps at 10, unlike /v1/research/search which caps at 50" },
                "topic": { "type": "string", "enum": ["general", "news"], "default": "general", "description": "news results carry published_at" },
                "time_range": { "type": "string", "description": "day | week | month | year | d..d" },
                "start_date": { "type": "string", "description": "YYYY-MM-DD" },
                "end_date": { "type": "string", "description": "YYYY-MM-DD" },
                "include_domains": { "type": "array", "items": { "type": "string" } },
                "exclude_domains": { "type": "array", "items": { "type": "string" } }
            }
        },
        "FetchRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string", "description": "absolute http/https URL" },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400, "description": "0 = force fresh (bypass cache, provider reads live via retrieval.max_age_hours=0); default (omitted) = cache up to the 24-hour TTL" },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "links returned per page as {url,text}; default 10, 0 = none; image/badge/asset links are filtered out and links are canonical-deduped" },
                "raw": { "type": "boolean", "default": false, "description": "true = direct credentialess GET; body is untouched UTF-8 text with target status and response headers, never markdown fences or HTML wrapping" },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "zero-based character offset; offset + max_chars must be at most 500000" },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "default": 50000, "description": "characters returned in this response; larger windows can page beyond the default 50000" }
            }
        },
        "FetchBatchRequest": {
            "type": "object",
            "required": ["urls"],
            "properties": {
                "urls": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 20, "description": "up to 10 URLs without a provider key, 20 with one; one dead URL never fails the batch" },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400, "description": "same semantics as /v1/research/fetch" },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "links returned per page as {url,text}; default 10, 0 = none; image/badge/asset links are filtered out and links are canonical-deduped" },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "shared zero-based character offset for every URL" },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "default": 50000, "description": "shared character window for every URL" }
            }
        },
        "BatchRequest": {
            "type": "object",
            "description": "Mixed batch. Use items for per-operation options, or the urls/queries shorthand. At most 20 total operations.",
            "properties": {
                "items": {
                    "type": "array", "maxItems": 20,
                    "items": {
                        "type": "object",
                        "description": "Exactly one of url or query. Search items accept the SearchRequest fields; URL items accept the FetchRequest fields.",
                        "properties": {
                            "url": { "type": "string" },
                            "query": { "type": "string" },
                            "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                            "site": { "type": "string" },
                            "sort": { "type": "string", "enum": ["relevance", "freshness"] },
                            "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                            "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "links returned per page as {url,text}; default 10, 0 = none; image/badge/asset links are filtered out and links are canonical-deduped" },
                            "raw": { "type": "boolean" },
                            "offset": { "type": "integer", "minimum": 0, "description": "result offset for query items; character offset for URL items" },
                            "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000 }
                        }
                    }
                },
                "urls": { "type": "array", "items": { "type": "string" }, "description": "URL shorthand using the shared fetch defaults" },
                "queries": { "type": "array", "items": { "type": "string" }, "description": "query shorthand using default search options; use items form to paginate a search" },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 10, "description": "links returned per page as {url,text}; default 10, 0 = none; image/badge/asset links are filtered out and links are canonical-deduped" },
                "raw": { "type": "boolean", "default": false },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "shared fetch character offset; it does not apply to query shorthand" },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "default": 50000 }
            }
        },
        "EvidenceManualRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "markdown": { "type": "string", "description": "truncated at 20,000 characters" },
                "source": { "type": "string", "enum": ["manual", "search", "firecrawl"] }
            }
        },
        "EvidenceSearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "workspace": { "type": "string" },
                "query": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 }
            }
        },
        "EvidenceIntakeReviewRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "markdown": { "type": "string", "description": "truncated at 20,000 characters (AFTER local redaction)" },
                "source": { "type": "string", "enum": ["manual", "search", "firecrawl"] },
                "synthetic": { "type": "boolean", "description": "synthetic illustration (not original evidence) — MUST be labeled when stored" },
                "contains_private_data": { "type": "boolean", "description": "declaration that private data is present (e.g. patient names): original evidence is held (409, requesting an edited version), synthetic evidence is rejected (400); nothing is stored" }
            }
        },
        "EvidenceIntakeReviewResponse": {
            "type": "object",
            "required": ["id", "decision", "synthetic", "synthetic_labeled", "redactions", "llm_forwarded", "request_id"],
            "properties": {
                "id": { "type": "string", "description": "evidence id of the minimally redacted version (ev_..., dedup via the redacted version's content_hash)" },
                "decision": { "type": "string", "enum": ["stored"] },
                "synthetic": { "type": "boolean" },
                "synthetic_labeled": { "type": "boolean" },
                "redactions": {
                    "type": "object",
                    "required": ["emails", "phone_numbers", "ip_addresses", "url_parameters"],
                    "properties": {
                        "emails": { "type": "integer" },
                        "phone_numbers": { "type": "integer" },
                        "ip_addresses": { "type": "integer" },
                        "url_parameters": { "type": "integer" }
                    }
                },
                "llm_forwarded": { "type": "boolean", "description": "always false — the intake path never forwards evidence to an external LLM" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidencePatchRequest": {
            "type": "object",
            "description": "at least one field; an empty string clears the value",
            "properties": {
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "program": { "type": "string", "description": "program tag (retention); an empty string removes the tag (untagged = never retention-purged)" }
            }
        },
        "RetentionPolicyRequest": {
            "type": "object",
            "required": ["program", "retention_days"],
            "properties": {
                "program": { "type": "string", "description": "bug-bounty program name (max 200 characters)" },
                "retention_days": { "type": "integer", "minimum": 0, "maximum": 3650, "description": "retention period (days) after the case is closed; 0 = purge on the next sweep" },
                "backup_days": { "type": "integer", "minimum": 0, "maximum": 3650, "default": 30, "description": "backup grace period AFTER the retention period ends (backup_expires_at)" }
            }
        },
        "RetentionCloseRequest": {
            "type": "object",
            "required": ["program"],
            "properties": {
                "program": { "type": "string" }
            }
        },
        "MonitorCreateRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string" },
                "label": { "type": "string" },
                "check_interval_s": { "type": "integer", "description": ">= 60; 0/omitted = manual only" },
                "ignore_pattern": { "type": "string", "description": "optional substring, max 200 characters; lines containing the pattern are excluded from hash + diff checks (ignore noisy sections); changing the pattern = delete + recreate the monitor" }
            }
        },
        "ScopeCreateRequest": {
            "type": "object",
            "required": ["program_name", "url"],
            "properties": {
                "program_name": { "type": "string" },
                "url": { "type": "string" }
            }
        },
        "PolicyVersionCreateRequest": {
            "type": "object",
            "required": ["program_name", "source_url"],
            "properties": {
                "program_name": { "type": "string", "description": "program name (e.g. doctolib-public-bug-bounty-program)" },
                "source_url": { "type": "string", "description": "official source URL for the program rules (read by a human while review is pending)" },
                "rule_version": { "type": "string", "description": "rules version label (optional; defaults to the content-hash prefix)" },
                "rule": { "type": "string", "description": "rules recorded VERBATIM as data (not a code exception), e.g. GitHub safe harbor: SIERA internal approval does not extend permission to third-party services" },
                "ambiguous": { "type": "boolean", "description": "caller marker: the rules text is ambiguous → requires human review" },
                "max_age_s": { "type": "integer", "description": "cache freshness bound (0 = force a live fetch)" }
            }
        },
        "AuthorizationReviewResolveRequest": {
            "type": "object",
            "description": "Resolve body ({} is allowed); optional human note.",
            "properties": {
                "note": { "type": "string", "description": "human note when resolving the review (e.g. contents of the original source)" }
            }
        },
        "AdvisoryScanRequest": {
            "type": "object",
            "description": "Exactly one of cargo_lock or sbom (both → 400); body max 2 MiB; max 100 packages",
            "properties": {
                "cargo_lock": { "type": "string", "description": "contents of the Cargo.lock file" },
                "sbom": { "description": "SBOM JSON object or a JSON string containing one" }
            }
        },
        "VerifyRequest": {
            "type": "object",
            "required": ["finding_id", "evidence_ids"],
            "properties": {
                "finding_id": { "type": "string" },
                "evidence_ids": { "type": "array", "items": { "type": "string" } }
            }
        },
        "ReportDraftRequest": {
            "type": "object",
            "required": ["finding_ids"],
            "properties": {
                "finding_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "title": { "type": "string", "default": "Laporan Triase Bug Bounty" },
                "template": { "type": "string", "enum": ["default"] }
            }
        },
        "SummarizeRequest": {
            "type": "object",
            "required": ["evidence_ids"],
            "properties": {
                "evidence_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10 },
                "task": { "type": "string", "enum": ["ringkas", "kelompokkan_duplikat", "draf_triase"], "default": "ringkas" }
            }
        },
        "TriageDraftRequest": {
            "type": "object",
            "required": ["finding_ids"],
            "properties": {
                "finding_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10 }
            }
        },
        "DisclosureCaseCreateRequest": {
            "type": "object",
            "required": ["channel", "version"],
            "properties": {
                "channel": { "type": "string", "enum": ["onedoc", "doctolib", "github"], "description": "official channel (github = GitHub on HackerOne)" },
                "program": { "type": "string", "description": "program name (optional)" },
                "title": { "type": "string" },
                "report_ref": { "type": "string", "description": "internal reference (e.g. report draft id), not a platform id" },
                "report_id": { "type": "string", "description": "report ID in the official channel, if already known" },
                "version": { "type": "string", "description": "current report version — later consent must name exactly the same version" }
            }
        },
        "DisclosureConsent": {
            "type": "object",
            "required": ["by", "version"],
            "properties": {
                "by": { "type": "string", "description": "human who approved" },
                "version": { "type": "string", "description": "approved report version" }
            }
        },
        "DisclosurePolicy": {
            "type": "object",
            "required": ["permits"],
            "properties": {
                "permits": { "type": "boolean", "description": "result of the program POLICY check (GitHub on HackerOne) — not a generic deadline" },
                "note": { "type": "string" }
            }
        },
        "DisclosureCasePatchRequest": {
            "type": "object",
            "description": "at least one field; status transitions advance only one step; closed_automatically is sticky",
            "properties": {
                "status": { "type": "string", "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"] },
                "program": { "type": "string" },
                "title": { "type": "string" },
                "report_id": { "type": "string" },
                "version": { "type": "string", "description": "new version — invalidates the old consent match" },
                "consent": { "$ref": "#/components/schemas/DisclosureConsent" },
                "closed_automatically": { "type": "boolean", "description": "true = the platform closed the case automatically; sticky, such cases may never be announced publicly" },
                "policy": { "$ref": "#/components/schemas/DisclosurePolicy" }
            }
        },
        // -------------------- response schemas (P2 DM 159) ----------
        // 200 response shapes per operation, taken from the
        // Serialize structs in src/core.rs, src/store.rs, src/triage.rs,
        // src/llm.rs and the metrics handler (src/main.rs); the
        // request_id field is added by ok_with_request_id on
        // ALL 200 responses. Optional fields (skip_serializing_if)
        // are absent from the response when empty, not null.
        "Error": {
            "type": "object",
            "required": ["request_id", "error"],
            "properties": {
                "request_id": { "type": "string", "format": "uuid" },
                "error": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "string", "description": "bad_input | unauthorized | not_found | method_not_allowed | conflict | rate_limited | internal | upstream_error | llm_bad_output | llm_not_configured | upstream_timeout" },
                        "message": { "type": "string" },
                        "retry_after_s": { "type": "integer", "description": "only on 429" }
                    }
                }
            }
        }
    })
}

/// Response schemas: search/fetch/metrics + evidence + monitor + scope.
fn response_schemas_research() -> serde_json::Value {
    json!({
        "SearchResultItem": {
            "type": "object",
            "required": ["url", "title", "snippet", "published_at"],
            "properties": {
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "published_at": { "type": "string", "nullable": true, "description": "publication time when the provider knows it; always present, null when unknown" },
                "acquired_at": { "type": "string", "description": "when the provider acquired its copy — the honest age of the snippet, and what indexed_after/indexed_before filter on" },
                "evidence_id": { "type": "string", "description": "light evidence item saved for this search result (absent when it could not be saved)" }
            }
        },
        "SearchResponse": {
            "type": "object",
            "required": ["provider", "results", "offset", "limit", "request_id"],
            "properties": {
                "provider": { "type": "string" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/SearchResultItem" } },
                "offset": { "type": "integer", "description": "result offset applied to this response" },
                "limit": { "type": "integer", "description": "result window requested for this response" },
                "next_offset": { "type": "integer", "description": "offset for the next result page when another result is known inside the provider window" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "AisaResultItem": {
            "type": "object",
            "required": ["url", "title", "snippet"],
            "properties": {
                "url": { "type": "string", "description": "source page (citation)" },
                "title": { "type": "string" },
                "snippet": { "type": "string", "description": "short excerpt from the page (max 2,000 characters; not full extraction)" },
                "score": { "type": "number", "description": "relevance 0..1 from upstream, when reported" },
                "published_at": { "type": "string", "description": "present on news results: publication date" }
            }
        },
        "AisaSearchResponse": {
            "type": "object",
            "required": ["provider", "query", "results", "cost_usd", "cost_known", "lookups_today", "daily_cap", "request_id"],
            "properties": {
                "provider": { "type": "string", "description": "always \"aisa-search\"" },
                "query": { "type": "string" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/AisaResultItem" } },
                "cost_usd": { "type": "number", "nullable": true, "description": "SETTLED cost of this call (X-AISA-Customer-Cost-Micros-USD header); null = not reported (does NOT mean free)" },
                "cost_known": { "type": "boolean" },
                "lookups_today": { "type": "integer", "description": "lookups by this agent today (UTC), including this one" },
                "daily_cap": { "type": "integer", "description": "enforced per-agent daily cap (default 50)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "FetchPage": {
            "type": "object",
            "required": ["provider", "url", "truncated", "cached", "offset", "max_chars"],
            "properties": {
                "provider": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string", "description": "final URL after redirects, when reported upstream" },
                "title": { "type": "string" },
                "markdown": { "type": "string", "description": "extracted markdown; omitted on raw responses" },
                "body": { "type": "string", "description": "untouched target body for raw:true" },
                "status": { "type": "integer", "description": "target HTTP status for raw:true" },
                "headers": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string" } }, "description": "target response headers for raw:true; lowercase names, separate values" },
                "truncated": { "type": "boolean", "nullable": true },
                "cached": { "type": "boolean" },
                "links": { "type": "array", "items": { "type": "object", "properties": { "url": { "type": "string" }, "text": { "type": "string" } } }, "description": "the page's own links as the provider reported them (default 10; filtered to usable http(s) page links, asset/badge hosts dropped, canonical-deduped); the key is absent on cache hits, so a caller that needs links sends max_age_s: 0" },
                "total_chars": { "type": "integer", "description": "page length before max_chars; equal to the markdown length when nothing was cut; absent on cache hits and incomplete raw reads" },
                "offset": { "type": "integer" },
                "max_chars": { "type": "integer" },
                "next_offset": { "type": "integer", "description": "offset for the next page when truncated is true" },
                "hint": { "type": "string", "description": "present when truncated=true: how to continue (offset=next_offset or research_extract with profile=summary)" },
                "published_at": { "type": "string", "nullable": true, "description": "absent on cache hits" },
                "evidence_id": { "type": "string", "description": "full evidence item stored automatically (absent when it could not be stored)" }
            }
        },
        "FetchResponse": {
            "type": "object",
            "required": ["provider", "url", "truncated", "cached", "offset", "max_chars", "request_id"],
            "properties": {
                "provider": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string", "description": "final URL after redirects, when reported upstream" },
                "title": { "type": "string" },
                "markdown": { "type": "string", "description": "extracted markdown; omitted on raw responses" },
                "body": { "type": "string", "description": "untouched target body for raw:true" },
                "status": { "type": "integer", "description": "target HTTP status for raw:true" },
                "headers": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string" } }, "description": "target response headers for raw:true; lowercase names, separate values" },
                "truncated": { "type": "boolean", "nullable": true },
                "cached": { "type": "boolean" },
                "links": { "type": "array", "items": { "type": "object", "properties": { "url": { "type": "string" }, "text": { "type": "string" } } }, "description": "the page's own links as the provider reported them (default 10; filtered to usable http(s) page links, asset/badge hosts dropped, canonical-deduped); the key is absent on cache hits, so a caller that needs links sends max_age_s: 0" },
                "total_chars": { "type": "integer", "description": "page length before max_chars; equal to the markdown length when nothing was cut; absent on cache hits and incomplete raw reads" },
                "offset": { "type": "integer" },
                "max_chars": { "type": "integer" },
                "next_offset": { "type": "integer", "description": "offset for the next page when truncated is true" },
                "hint": { "type": "string", "description": "present when truncated=true: how to continue (offset=next_offset or research_extract with profile=summary)" },
                "published_at": { "type": "string", "nullable": true, "description": "absent on cache hits" },
                "evidence_id": { "type": "string", "description": "full evidence item stored automatically (absent when it could not be stored)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "FetchBatchResponse": {
            "type": "object",
            "required": ["provider", "results", "request_id"],
            "properties": {
                "provider": { "type": "string" },
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["url"],
                        "properties": {
                            "url": { "type": "string" },
                            "page": { "$ref": "#/components/schemas/FetchPage", "description": "present when the page was fetched; a batch item carries no request_id of its own" },
                            "error": { "type": "object", "properties": { "code": { "type": "string" }, "message": { "type": "string" } }, "description": "present when this URL failed; the rest of the batch still succeeded" }
                        }
                    }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "BatchResponse": {
            "type": "object",
            "required": ["results", "request_id"],
            "properties": {
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["index", "kind"],
                        "properties": {
                            "index": { "type": "integer" },
                            "kind": { "type": "string", "enum": ["search", "fetch", "invalid"] },
                            "url": { "type": "string" },
                            "query": { "type": "string" },
                            "search": {
                                "type": "object",
                                "required": ["provider", "results", "offset", "limit"],
                                "properties": {
                                    "provider": { "type": "string" },
                                    "results": { "type": "array", "items": { "$ref": "#/components/schemas/SearchResultItem" } },
                                    "offset": { "type": "integer" },
                                    "limit": { "type": "integer" },
                                    "next_offset": { "type": "integer" }
                                },
                                "description": "search result for a query item; unlike the standalone endpoint it carries no request_id of its own"
                            },
                            "page": { "$ref": "#/components/schemas/FetchPage" },
                            "error": { "type": "object", "properties": { "code": { "type": "string" }, "message": { "type": "string" } } }
                        }
                    }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "MetricsResponse": {
            "type": "object",
            "required": ["metrics", "firecrawl_keys", "firecrawl_credits", "aisa", "request_id"],
            "properties": {
                "metrics": {
                    "type": "object",
                    "required": ["today", "days", "latency"],
                    "properties": {
                        "today": { "type": "string", "description": "today's UTC date (YYYY-MM-DD)" },
                        "days": {
                            "type": "array",
                            "description": "last 7 UTC days, newest first (in-memory; reset by restart)",
                            "items": {
                                "type": "object",
                                "required": ["date", "routes", "agents"],
                                "properties": {
                                    "date": { "type": "string" },
                                    "routes": {
                                        "type": "object",
                                        "description": "route -> counter",
                                        "additionalProperties": {
                                            "type": "object",
                                            "required": ["requests", "cache_hits", "cache_misses", "agent_429", "upstream_429", "upstream_402", "fallback_fired", "fallback_skipped", "providers"],
                                            "properties": {
                                                "requests": { "type": "integer" },
                                                "cache_hits": { "type": "integer" },
                                                "cache_misses": { "type": "integer" },
                                                "agent_429": { "type": "integer" },
                                                "upstream_429": { "type": "integer" },
                                                "upstream_402": { "type": "integer" },
                                                "fallback_fired": { "type": "integer" },
                                                "fallback_skipped": { "type": "object", "additionalProperties": { "type": "integer" }, "description": "reason -> count" },
                                                "providers": { "type": "object", "additionalProperties": { "type": "integer" }, "description": "provider -> count" }
                                            }
                                        }
                                    },
                                    "agents": {
                                        "type": "object",
                                        "description": "agent -> daily usage",
                                        "additionalProperties": {
                                            "type": "object",
                                            "required": ["requests", "over_reference_rate"],
                                            "properties": {
                                                "requests": { "type": "integer" },
                                                "over_reference_rate": { "type": "integer" }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "latency": {
                            "type": "object",
                            "description": "route -> recent latency samples",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["samples", "p50_us", "p95_us"],
                                "properties": {
                                    "samples": { "type": "integer" },
                                    "p50_us": { "type": "integer" },
                                    "p95_us": { "type": "integer" }
                                }
                            }
                        }
                    }
                },
                "firecrawl_keys": {
                    "type": "object",
                    "required": ["count", "active", "keys"],
                    "properties": {
                        "count": { "type": "integer" },
                        "active": { "type": "string", "nullable": true, "description": "active key label (firecrawl-N), null when absent" },
                        "keys": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["label", "active", "exhausted_402"],
                                "properties": {
                                    "label": { "type": "string", "description": "label only; the key value is NEVER included" },
                                    "active": { "type": "boolean" },
                                    "exhausted_402": { "type": "boolean" }
                                }
                            }
                        }
                    }
                },
                "firecrawl_credits": {
                    "type": "object",
                    "required": ["cycle", "cap_reference", "note", "total_used", "per_agent"],
                    "properties": {
                        "cycle": { "type": "string", "description": "billing cycle YYYY-MM" },
                        "cap_reference": {
                            "type": "object",
                            "required": ["per_agent", "total"],
                            "properties": {
                                "per_agent": { "type": "integer" },
                                "total": { "type": "integer" }
                            }
                        },
                        "note": { "type": "string" },
                        "total_used": { "type": "integer" },
                        "per_agent": {
                            "type": "object",
                            "description": "agent -> credit usage this cycle",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["used", "remaining_vs_cap", "cap_reference"],
                                "properties": {
                                    "used": { "type": "integer" },
                                    "remaining_vs_cap": { "type": "integer" },
                                    "cap_reference": { "type": "integer" }
                                }
                            }
                        }
                    }
                },
                "aisa": {
                    "type": "object",
                    "required": ["configured", "day", "cap_enforced", "per_agent"],
                    "properties": {
                        "configured": { "type": "boolean", "description": "AISA_API_KEY configured" },
                        "day": { "type": "string", "description": "UTC daily window (YYYY-MM-DD)" },
                        "cap_enforced": {
                            "type": "object",
                            "required": ["per_agent_per_day", "global_per_min"],
                            "properties": {
                                "per_agent_per_day": { "type": "integer", "description": "ENFORCED (429 when exceeded)" },
                                "global_per_min": { "type": "integer" }
                            }
                        },
                        "per_agent": {
                            "type": "object",
                            "description": "agent -> lookups + settled cost today",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["lookups", "cost_usd", "remaining_vs_cap"],
                                "properties": {
                                    "lookups": { "type": "integer" },
                                    "cost_usd": { "type": "number" },
                                    "remaining_vs_cap": { "type": "integer" }
                                }
                            }
                        }
                    }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidenceSummary": {
            "type": "object",
            "description": "One evidence item without the markdown body (list + FTS search results).",
            "required": ["id", "url", "fetched_at"],
            "properties": {
                "id": { "type": "string" },
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "published_at": { "type": "string" }
            }
        },
        "Evidence": {
            "type": "object",
            "description": "One full evidence item (markdown included).",
            "required": ["id", "workspace", "url", "content_hash", "fetched_at", "truncated", "markdown"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "content_hash": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "published_at": { "type": "string" },
                "source": { "type": "string", "description": "manual | search | firecrawl" },
                "truncated": { "type": "boolean", "nullable": true, "description": "whether this capture's markdown was truncated at the cap; null = unknown (old capture from before the flag existed)" },
                "program": { "type": "string", "description": "program tag (per-program retention); absent = untagged" },
                "markdown": { "type": "string" }
            }
        },
        "EvidenceResponse": {
            "description": "Full evidence + request_id (response of GET and PATCH /v1/research/evidence/{id}).",
            "allOf": [
                { "$ref": "#/components/schemas/Evidence" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "EvidenceListResponse": {
            "type": "object",
            "required": ["workspace", "total", "evidence", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "evidence": { "type": "array", "items": { "$ref": "#/components/schemas/EvidenceSummary" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidenceCreateResponse": {
            "type": "object",
            "required": ["id", "request_id"],
            "properties": {
                "id": { "type": "string", "description": "id of the stored evidence (ev_..., dedup via content_hash)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidenceSearchResponse": {
            "type": "object",
            "required": ["workspace", "query", "total", "results", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "query": { "type": "string" },
                "total": { "type": "integer" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/EvidenceSummary" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "DeletedResponse": {
            "type": "object",
            "description": "Response for evidence/monitor/scope deletion.",
            "required": ["deleted", "request_id"],
            "properties": {
                "deleted": { "type": "string", "description": "id just deleted" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "RetentionPolicy": {
            "type": "object",
            "description": "Retention policy for one program (retention is per program, not one global number).",
            "required": ["id", "workspace", "program", "retention_days", "backup_days", "created_at", "updated_at"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "program": { "type": "string" },
                "retention_days": { "type": "integer", "description": "retention period (days) after the case is closed" },
                "backup_days": { "type": "integer", "description": "backup grace period after the retention period ends" },
                "closed_at": { "type": "integer", "description": "unix timestamp (seconds); absent = case not yet closed" },
                "expires_at": { "type": "integer", "description": "closed_at + retention_days; purges start here" },
                "backup_expires_at": { "type": "integer", "description": "expires_at + backup_days; backups must already be deleted" },
                "purged_at": { "type": "integer", "description": "unix timestamp of the latest purge sweep" },
                "created_at": { "type": "integer" },
                "updated_at": { "type": "integer" }
            }
        },
        "RetentionPolicyResponse": {
            "type": "object",
            "required": ["policy", "request_id"],
            "properties": {
                "policy": { "$ref": "#/components/schemas/RetentionPolicy" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "RetentionPurge": {
            "type": "object",
            "description": "Sweep result for one expired case.",
            "required": ["program", "purged_evidence", "skipped_referenced", "cache_deleted", "purged_at"],
            "properties": {
                "program": { "type": "string" },
                "purged_evidence": { "type": "integer", "description": "evidence deleted (FTS follows via trigger)" },
                "skipped_referenced": { "type": "integer", "description": "evidence HELD BACK because it is still referenced by a finding — retried on the next sweep" },
                "cache_deleted": { "type": "integer", "description": "fetch_cache rows (derivatives) deleted for the same URL" },
                "purged_at": { "type": "integer" }
            }
        },
        "RetentionListResponse": {
            "type": "object",
            "required": ["workspace", "policies", "purged", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "policies": { "type": "array", "items": { "$ref": "#/components/schemas/RetentionPolicy" } },
                "purged": { "type": "array", "items": { "$ref": "#/components/schemas/RetentionPurge" }, "description": "sweep results for this call (closed + expired + not yet purged cases)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "AuditEvent": {
            "type": "object",
            "description": "One evidence access/export event — without evidence content (only who/which version/when).",
            "required": ["id", "workspace", "evidence_id", "action", "agent", "at"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "evidence_id": { "type": "string" },
                "action": { "type": "string", "description": "access | export | retention_purge" },
                "agent": { "type": "string" },
                "at": { "type": "integer", "description": "unix timestamp (seconds)" }
            }
        },
        "AuditEventsResponse": {
            "type": "object",
            "required": ["workspace", "total", "events", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "evidence_id": { "type": "string", "description": "filter for this call (absent when unfiltered)" },
                "total": { "type": "integer" },
                "events": { "type": "array", "items": { "$ref": "#/components/schemas/AuditEvent" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Monitor": {
            "type": "object",
            "description": "One monitored URL (manual checks; no scheduler yet).",
            "required": ["id", "workspace", "url", "created_at"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "url": { "type": "string" },
                "label": { "type": "string" },
                "last_hash": { "type": "string" },
                "last_checked_at": { "type": "integer", "description": "unix timestamp (seconds), absent before the first check" },
                "last_changed": { "type": "boolean", "description": "whether the LATEST check found a change" },
                "created_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "check_interval_s": { "type": "integer" },
                "ignore_pattern": { "type": "string", "description": "substring; matching lines are excluded from hash + diff" },
                "last_evidence_id": { "type": "string", "description": "evidence id of the latest successful check capture" }
            }
        },
        "MonitorResponse": {
            "description": "Newly created monitor + request_id.",
            "allOf": [
                { "$ref": "#/components/schemas/Monitor" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "MonitorListResponse": {
            "type": "object",
            "required": ["monitors", "request_id"],
            "properties": {
                "monitors": { "type": "array", "items": { "$ref": "#/components/schemas/Monitor" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "MonitorCheckResponse": {
            "type": "object",
            "required": ["changed", "new_hash", "fetched_at", "diff", "diff_truncated", "request_id"],
            "properties": {
                "changed": { "type": "boolean" },
                "old_hash": { "type": "string", "description": "hash of the previous capture (absent on the first check)" },
                "new_hash": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "old_evidence_id": { "type": "string", "description": "old side of the diff (absent on the first check)" },
                "new_evidence_id": { "type": "string", "description": "new side of the diff — this check's capture" },
                "diff": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["kind", "content"],
                        "properties": {
                            "kind": { "type": "string", "enum": ["added", "removed"] },
                            "content": { "type": "string" }
                        }
                    },
                    "description": "max 100 lines / 4,000 characters of content"
                },
                "diff_truncated": { "type": "boolean", "description": "true when the diff was truncated by the cap" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Scope": {
            "type": "object",
            "description": "One program scope snapshot (fields that fail parsing are absent; raw_markdown is always present).",
            "required": ["id", "workspace", "url", "fetched_at", "raw_markdown", "content_hash", "permission_label"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "program_name": { "type": "string" },
                "url": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "scope_in": { "type": "string" },
                "scope_out": { "type": "string" },
                "restrictions": { "type": "string" },
                "raw_markdown": { "type": "string" },
                "content_hash": { "type": "string" },
                "permission_label": { "type": "string", "description": "conservative parse result for program permission (e.g. limited in-scope)" }
            }
        },
        "ScopeResponse": {
            "description": "Snapshot scope + request_id (response of POST and GET /v1/research/scope).",
            "allOf": [
                { "$ref": "#/components/schemas/Scope" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "ScopeListResponse": {
            "type": "object",
            "required": ["workspace", "total", "scopes", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "scopes": { "type": "array", "items": { "$ref": "#/components/schemas/Scope" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "PolicyVersion": {
            "type": "object",
            "required": ["id", "workspace", "program_name", "source_url", "fetched_at", "rule_version", "content_hash", "status", "raw_markdown", "created_at"],
            "properties": {
                "id": { "type": "string", "description": "polv_ + 12 hex — one row per program per workspace (LATEST version)" },
                "workspace": { "type": "string" },
                "program_name": { "type": "string" },
                "source_url": { "type": "string", "description": "official source of the program rules (URL)" },
                "fetched_at": { "type": "integer", "description": "original retrieval time (unix seconds)" },
                "rule_version": { "type": "string", "description": "rules version label (defaults to the content-hash prefix)" },
                "content_hash": { "type": "string" },
                "complete": { "type": "boolean", "nullable": true, "description": "whether the copy is complete; null = unknown (old capture, NEVER claimed complete)" },
                "status": { "type": "string", "enum": ["current", "changed", "truncated", "ambiguous"], "description": "verdict at retrieval time; anything other than current opens a human review" },
                "raw_markdown": { "type": "string", "description": "verbatim copy of the rules (may be truncated — check complete)" },
                "rule_text": { "type": "string", "description": "rules recorded VERBATIM as data (not a code exception)" },
                "created_at": { "type": "integer", "description": "unix timestamp (seconds)" }
            }
        },
        "AuthorizationReview": {
            "type": "object",
            "required": ["id", "workspace", "program_name", "policy_version_id", "reason", "source_url", "status", "required_action", "created_at"],
            "properties": {
                "id": { "type": "string", "description": "rev_ + 12 hex — one row per (program, reason)" },
                "workspace": { "type": "string" },
                "program_name": { "type": "string" },
                "policy_version_id": { "type": "string", "description": "rules version that triggered the review" },
                "reason": { "type": "string", "enum": ["truncated", "changed", "ambiguous"] },
                "source_url": { "type": "string", "description": "original source that a human must read" },
                "status": { "type": "string", "enum": ["pending", "resolved"], "description": "pending blocks report/draft export" },
                "required_action": { "type": "string", "description": "\"perlu baca sumber asli\" — missing parts are NOT summarized by the gateway" },
                "created_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "resolved_at": { "type": "integer", "description": "unix timestamp (seconds), when the human resolved it" },
                "resolved_note": { "type": "string", "description": "human note at resolution time" }
            }
        },
        "PolicyVersionResponse": {
            "type": "object",
            "required": ["policy_version", "review_required", "request_id"],
            "properties": {
                "policy_version": { "$ref": "#/components/schemas/PolicyVersion" },
                "review_required": { "type": "boolean", "description": "true = this capture opens a human authorization review" },
                "review": { "$ref": "#/components/schemas/AuthorizationReview", "description": "the review that was opened (only when review_required)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "PolicyVersionGetResponse": {
            "description": "One rules version + request_id (response of GET /v1/research/policy-versions/{id}).",
            "allOf": [
                { "$ref": "#/components/schemas/PolicyVersion" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "PolicyVersionListResponse": {
            "type": "object",
            "required": ["workspace", "total", "pending_reviews", "policy_versions", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "pending_reviews": { "type": "integer", "description": "pending reviews in this workspace — non-zero blocks export" },
                "policy_versions": { "type": "array", "items": { "$ref": "#/components/schemas/PolicyVersion" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "AuthorizationReviewResponse": {
            "description": "One authorization review + request_id (response of GET by id and POST resolve).",
            "allOf": [
                { "$ref": "#/components/schemas/AuthorizationReview" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "AuthorizationReviewListResponse": {
            "type": "object",
            "required": ["workspace", "total", "pending", "reviews", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "pending": { "type": "integer", "description": "pending reviews in this workspace — non-zero blocks export" },
                "reviews": { "type": "array", "items": { "$ref": "#/components/schemas/AuthorizationReview" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
    })
}

/// Response schemas: advisory scan/verify/findings, report draft, LLM summarize + triage draft.
fn response_schemas_triage() -> serde_json::Value {
    json!({
        "ScanPkg": {
            "type": "object",
            "required": ["finding_id", "package", "installed_version", "status"],
            "properties": {
                "finding_id": { "type": "string" },
                "package": { "type": "string" },
                "installed_version": { "type": "string" },
                "status": { "type": "string" }
            }
        },
        "ScanTemuan": {
            "type": "object",
            "description": "One advisory (merged per advisory; one advisory affecting many packages appears ONCE).",
            "required": ["advisory_id", "source", "kev", "status", "packages"],
            "properties": {
                "advisory_id": { "type": "string", "description": "canonical id (CVE when available, otherwise GHSA/OSV id)" },
                "cve_id": { "type": "string" },
                "severity": { "type": "string" },
                "cvss": { "type": "string", "description": "CVSS vector from OSV details" },
                "summary": { "type": "string" },
                "aliases": { "type": "array", "items": { "type": "string" } },
                "source": { "type": "string" },
                "kev": { "type": "boolean", "description": "advisory is present in CISA KEV" },
                "status": { "type": "string" },
                "packages": { "type": "array", "items": { "$ref": "#/components/schemas/ScanPkg" } }
            }
        },
        "UnscannablePkg": {
            "type": "object",
            "required": ["name", "reason"],
            "properties": {
                "name": { "type": "string", "description": "best-effort identifier: name, purl, or (unnamed)" },
                "reason": { "type": "string" }
            }
        },
        "PkgScanEntry": {
            "type": "object",
            "description": "One uploaded package + its result — 'scanned and clean' can be distinguished from 'never checked'.",
            "required": ["name", "status", "temuan_count"],
            "properties": {
                "name": { "type": "string", "nullable": true },
                "version": { "type": "string" },
                "ecosystem": { "type": "string" },
                "status": { "type": "string", "enum": ["scanned", "unsupported", "unscannable", "failed"] },
                "temuan_count": { "type": "integer", "nullable": true, "description": "number of canonical advisories; null when the package could not be queried" },
                "reason": { "type": "string" }
            }
        },
        "OsvFeedState": {
            "type": "object",
            "required": ["status", "detail_available", "detail_missing"],
            "properties": {
                "status": { "type": "string", "enum": ["ok", "unknown"], "description": "unknown = package is NOT clean; it was never checked" },
                "queried_at": { "type": "integer", "description": "unix timestamp (seconds) of successful querybatch" },
                "detail_available": { "type": "integer" },
                "detail_missing": { "type": "integer" },
                "error": { "type": "string" }
            }
        },
        "KevFeedState": {
            "type": "object",
            "required": ["status", "count"],
            "properties": {
                "status": { "type": "string", "enum": ["ok", "stale", "unknown"] },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "version": { "type": "string", "description": "KEV feed catalogVersion" },
                "count": { "type": "integer", "description": "number of CVEs in the set used by this scan" },
                "error": { "type": "string" }
            }
        },
        "ScanResponse": {
            "type": "object",
            "required": ["workspace", "packages_scanned", "temuan", "unscannable", "kev_warning", "package_scan", "feeds", "note", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "packages_scanned": { "type": "integer", "description": "only packages actually queried against OSV" },
                "temuan": { "type": "array", "items": { "$ref": "#/components/schemas/ScanTemuan" } },
                "unscannable": { "type": "array", "items": { "$ref": "#/components/schemas/UnscannablePkg" } },
                "kev_warning": { "type": "string", "nullable": true, "description": "KEV feed warning (stale/unknown), null when healthy" },
                "detail_warning": { "type": "string", "description": "warning that OSV detail fetching was limited/failed" },
                "package_scan": { "type": "array", "items": { "$ref": "#/components/schemas/PkgScanEntry" } },
                "feeds": {
                    "type": "object",
                    "required": ["osv", "kev"],
                    "properties": {
                        "osv": { "$ref": "#/components/schemas/OsvFeedState" },
                        "kev": { "$ref": "#/components/schemas/KevFeedState" }
                    }
                },
                "note": { "type": "string" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "FindingView": {
            "type": "object",
            "description": "One finding + advisory info (join) + KEV status.",
            "required": ["id", "workspace", "package", "installed_version", "status", "evidence_ids", "created_at", "updated_at", "advisory_id", "kev"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "package": { "type": "string" },
                "installed_version": { "type": "string" },
                "status": { "type": "string", "description": "status values: \"advisori cocok\" | \"temuan terverifikasi\"" },
                "evidence_ids": { "type": "array", "items": { "type": "string" }, "description": "linked evidence (empty before verification)" },
                "created_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "updated_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "advisory_id": { "type": "string", "description": "OSV advisory id (e.g. GHSA-...), not an internal id" },
                "cve_id": { "type": "string" },
                "ecosystem": { "type": "string" },
                "severity": { "type": "string" },
                "cvss": { "type": "string", "description": "CVSS vector from OSV details" },
                "summary": { "type": "string" },
                "source": { "type": "string" },
                "aliases": { "type": "array", "items": { "type": "string" } },
                "kev": { "type": "boolean" }
            }
        },
        "FindingResponse": {
            "description": "Newly verified finding + request_id (response of POST /v1/research/advisory/verify).",
            "allOf": [
                { "$ref": "#/components/schemas/FindingView" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "FindingsListResponse": {
            "type": "object",
            "required": ["workspace", "total", "findings", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "findings": { "type": "array", "items": { "$ref": "#/components/schemas/FindingView" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Citation": {
            "type": "object",
            "description": "Provenance of one evidence item cited by the draft.",
            "required": ["evidence_id", "url", "fetched_at", "content_hash", "truncated"],
            "properties": {
                "evidence_id": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string" },
                "provider": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "content_hash": { "type": "string" },
                "truncated": { "type": "boolean", "nullable": true }
            }
        },
        "ReportDraftResponse": {
            "type": "object",
            "required": ["draft_markdown", "finding_ids", "evidence_ids", "belum_diketahui", "citations", "request_id"],
            "properties": {
                "draft_markdown": { "type": "string" },
                "finding_ids": { "type": "array", "items": { "type": "string" } },
                "evidence_ids": { "type": "array", "items": { "type": "string" } },
                "belum_diketahui": { "type": "array", "items": { "type": "string" }, "description": "ids that could not be confirmed from evidence" },
                "citations": { "type": "array", "items": { "$ref": "#/components/schemas/Citation" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Claim": {
            "type": "object",
            "description": "One claim + its citation; evidence_id is validated IN CODE against the input.",
            "required": ["text", "evidence_id"],
            "properties": {
                "text": { "type": "string" },
                "evidence_id": { "type": "string" },
                "quote": { "type": "string", "description": "short quote from the evidence as an anchor" }
            }
        },
        "SkippedSource": {
            "type": "object",
            "required": ["evidence_id", "reason"],
            "properties": {
                "evidence_id": { "type": "string" },
                "reason": { "type": "string" }
            }
        },
        "LlmUsage": {
            "type": "object",
            "required": ["input_tokens", "output_tokens"],
            "properties": {
                "input_tokens": { "type": "integer" },
                "output_tokens": { "type": "integer" }
            }
        },
        "SummarizeResponse": {
            "type": "object",
            "required": ["ringkasan", "evidence_ids", "belum_diketahui", "claims", "model", "processed", "skipped", "request_id"],
            "properties": {
                "ringkasan": { "type": "string" },
                "evidence_ids": { "type": "array", "items": { "type": "string" }, "description": "validated subset of the request's evidence_ids" },
                "belum_diketahui": { "type": "array", "items": { "type": "string" } },
                "claims": { "type": "array", "items": { "$ref": "#/components/schemas/Claim" } },
                "model": { "type": "string" },
                "usage": { "$ref": "#/components/schemas/LlmUsage" },
                "processed": { "type": "array", "items": { "type": "string" }, "description": "ids actually sent to the prompt" },
                "skipped": { "type": "array", "items": { "$ref": "#/components/schemas/SkippedSource" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "TriageDraftResponse": {
            "type": "object",
            "required": ["ringkasan", "finding_ids", "evidence_ids", "belum_diketahui", "model", "request_id"],
            "properties": {
                "ringkasan": { "type": "string" },
                "finding_ids": { "type": "array", "items": { "type": "string" } },
                "evidence_ids": { "type": "array", "items": { "type": "string" } },
                "belum_diketahui": { "type": "array", "items": { "type": "string" } },
                "model": { "type": "string" },
                "usage": { "$ref": "#/components/schemas/LlmUsage" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "DisclosureExportGate": {
            "type": "object",
            "required": ["exportable", "blockers"],
            "properties": {
                "exportable": { "type": "boolean" },
                "blockers": { "type": "array", "items": { "type": "string" }, "description": "blocking reasons; empty = export allowed (the decision still belongs to a human)" }
            }
        },
        "DisclosureCase": {
            "type": "object",
            "required": ["id", "workspace", "channel", "status", "version", "closed_automatically", "created_at", "updated_at", "export"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "channel": { "type": "string", "enum": ["onedoc", "doctolib", "github"] },
                "program": { "type": "string" },
                "title": { "type": "string" },
                "report_ref": { "type": "string" },
                "report_id": { "type": "string" },
                "status": { "type": "string", "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"] },
                "version": { "type": "string" },
                "consented_version": { "type": "string" },
                "consented_by": { "type": "string" },
                "consented_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "closed_automatically": { "type": "boolean", "description": "sticky — automatically closed cases may never be announced publicly" },
                "policy_permits": { "type": "boolean", "description": "result of the program policy check (GitHub on HackerOne); null = not checked yet" },
                "policy_note": { "type": "string" },
                "policy_checked_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "submitted_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "created_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "updated_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "export": { "$ref": "#/components/schemas/DisclosureExportGate" }
            }
        },
        "DisclosureCaseResponse": {
            "description": "Disclosure case + export gate + request_id (response of POST/PATCH/GET /v1/research/disclosure-cases/{id} and POST .../export).",
            "allOf": [
                { "$ref": "#/components/schemas/DisclosureCase" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "DisclosureCaseListResponse": {
            "type": "object",
            "required": ["workspace", "total", "cases", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "cases": { "type": "array", "items": { "$ref": "#/components/schemas/DisclosureCase" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
    })
}

/// components.schemas for the compare/track lane (profiles + watch).
fn response_schemas_compare() -> serde_json::Value {
    json!({
        "ExtractRequest": {
            "type": "object",
            "required": ["urls"],
            "properties": {
                "urls": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": 10,
                    "description": "http(s) URLs to profile; duplicates are merged"
                },
                "profile": {
                    "type": "string",
                    "description": "field preset (hackathon, project, company, summary) or 'custom'; required unless the caller directly sends schema. Free-form string so new presets stay compatible with generated clients; the server validates the value."
                },
                "schema": {
                    "type": "object",
                    "description": "JSON Schema root type=object (max 20,000 characters, max 40 fields). Cannot be combined with a preset."
                }
            }
        },
        "ExtractField": {
            "type": "object",
            "required": ["name", "value", "empty"],
            "properties": {
                "name": { "type": "string", "nullable": true },
                "value": { "description": "extracted value; null when empty" },
                "empty": {
                    "type": "boolean",
                    "description": "true = provider did not find this field; the cell remains present rather than being omitted"
                },
                "evidence_id": {
                    "type": "string",
                    "nullable": true,
                    "description": "evidence reference for the page capture analyzed for this value; when empty, this id identifies the capture where the extractor worked (not proof that the field truly does not exist), and null when no capture was stored (for example the URL could not be fetched or the capture could not be saved)"
                }
            }
        },
        "ExtractProfile": {
            "type": "object",
            "required": ["profile_id", "url", "status", "fields"],
            "properties": {
                "profile_id": { "type": "string", "description": "prof_..." },
                "url": { "type": "string" },
                "status": { "type": "string", "enum": ["ok", "partial", "failed"] },
                "evidence_id": { "type": "string", "nullable": true, "description": "page capture; null when status=failed" },
                "error": {
                    "type": "object",
                    "properties": {
                        "code": { "type": "string" },
                        "message": { "type": "string" }
                    }
                },
                "fields": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ExtractField" }
                }
            }
        },
        "ExtractResponse": {
            "type": "object",
            "required": ["profile", "ok", "failed", "profiles", "request_id"],
            "properties": {
                "profile": { "type": "string" },
                "ok": { "type": "integer" },
                "failed": { "type": "integer" },
                "profiles": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ExtractProfile" }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "ProfileColumn": {
            "type": "object",
            "properties": {
                "profile_id": { "type": "string" },
                "url": { "type": "string" },
                "profile": { "type": "string" },
                "status": { "type": "string" },
                "evidence_id": { "type": "string", "nullable": true }
            }
        },
        "CompareCell": {
            "type": "object",
            "required": ["profile_id", "value", "empty"],
            "properties": {
                "profile_id": { "type": "string" },
                "value": { "description": "null when empty" },
                "empty": { "type": "boolean" },
                "evidence_id": { "type": "string", "nullable": true }
            }
        },
        "CompareRow": {
            "type": "object",
            "required": ["field", "cells"],
            "properties": {
                "field": { "type": "string" },
                "cells": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/CompareCell" }
                }
            }
        },
        "ProfilesCompareResponse": {
            "type": "object",
            "required": ["profiles", "fields", "rows", "empty_cells", "request_id"],
            "properties": {
                "profiles": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ProfileColumn" }
                },
                "fields": { "type": "array", "items": { "type": "string" } },
                "rows": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/CompareRow" }
                },
                "empty_cells": { "type": "integer", "description": "number of empty cells: size of the gap that must be closed" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "WatchCreateRequest": {
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": { "type": "string", "enum": ["page", "topic"] },
                "url": { "type": "string", "description": "required for kind=page" },
                "query": { "type": "string", "maxLength": 400, "description": "required for kind=topic" },
                "domains": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 10,
                    "description": "restrict topic results to these domains (bare domains, no scheme)"
                },
                "watch_for": { "type": "string", "enum": ["content", "links", "text"] },
                "sensitivity": { "type": "string", "enum": ["meaningful", "any"], "default": "meaningful" },
                "interval": { "type": "string", "description": "10m..90d; default 6h (page) / 12h (topic)", "example": "6h" },
                "min_importance": { "type": "integer", "minimum": 1, "maximum": 5, "default": 3 },
                "name": { "type": "string", "maxLength": 120 }
            }
        },
        "Watch": {
            "type": "object",
            "required": ["watch_id", "kind", "target", "interval", "monitor_id", "status", "created_at"],
            "properties": {
                "watch_id": { "type": "string", "description": "watch_..." },
                "kind": { "type": "string" },
                "target": { "type": "string", "description": "URL (page) or query (topic)" },
                "name": { "type": "string", "nullable": true },
                "interval": { "type": "string" },
                "monitor_id": { "type": "string", "description": "monitor id at the provider" },
                "status": { "type": "string", "enum": ["active", "paused", "completed", "disabled", "deleting"] },
                "created_at": { "type": "integer" },
                "watch_for": { "type": "string" },
                "sensitivity": { "type": "string" },
                "min_importance": { "type": "integer" }
            }
        },
        "WatchResponse": {
            "type": "object",
            "required": ["watch", "request_id"],
            "properties": {
                "watch": { "$ref": "#/components/schemas/Watch" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "WatchListResponse": {
            "type": "object",
            "required": ["count", "watches", "request_id"],
            "properties": {
                "count": { "type": "integer" },
                "watches": { "type": "array", "items": { "$ref": "#/components/schemas/Watch" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "ChangeItem": {
            "type": "object",
            "required": ["item_id", "evidence_id"],
            "properties": {
                "item_id": { "type": "string", "description": "version id (page) or url|matched_at (topic)" },
                "evidence_id": { "type": "string", "nullable": true, "description": "evidence capture for this change; null if the capture has already been retention-purged" },
                "version": { "type": "integer" },
                "url": { "type": "string" },
                "title": { "type": "string" },
                "summary": { "type": "string" },
                "items": { "type": "array", "items": { "type": "string" } },
                "diff": { "description": "line diff from the provider (page)" },
                "fetched_at": { "type": "string" },
                "matched_at": { "type": "string" },
                "importance": { "type": "integer" },
                "notified": { "type": "boolean" }
            }
        },
        "WatchChangesResponse": {
            "type": "object",
            "required": ["watch_id", "kind", "monitor_id", "status", "has_more", "changes", "request_id"],
            "properties": {
                "watch_id": { "type": "string" },
                "kind": { "type": "string" },
                "monitor_id": { "type": "string" },
                "status": { "type": "string" },
                "has_more": { "type": "boolean" },
                "next_cursor": { "type": "string", "nullable": true },
                "changes": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ChangeItem" }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "DeletedWatchResponse": {
            "type": "object",
            "required": ["watch_id", "deleted", "request_id"],
            "properties": {
                "watch_id": { "type": "string" },
                "deleted": { "type": "boolean" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        }
    })
}

/// components.schemas for the coverage/intel lane (social/x, history, map, entity).
fn schemas_intel() -> serde_json::Value {
    json!({
        "XSearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": { "type": "string", "description": "required, non-empty keywords, handle, or phrase (max 512 chars)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 25, "default": 10 },
                "since": { "type": "string", "description": "YYYY-MM-DD lower bound (inclusive)" },
                "until": { "type": "string", "description": "YYYY-MM-DD upper bound (inclusive)" },
                "lang": { "type": "string", "description": "2-3 ASCII letter ISO language code" },
                "min_engagement": { "type": "integer", "minimum": 0, "description": "minimum likes + reposts + replies (posts with all three unknown are kept)" }
            }
        },
        "XPost": {
            "type": "object",
            "required": ["url", "text"],
            "properties": {
                "url": { "type": "string" },
                "id": { "type": "string" },
                "author": { "type": "string" },
                "text": { "type": "string", "description": "post text or snippet (max 2,000 characters)" },
                "created_at": { "type": "string" },
                "likes": { "type": "integer" },
                "reposts": { "type": "integer" },
                "replies": { "type": "integer" },
                "views": { "type": "integer" },
                "evidence_id": { "type": "string", "description": "id of the lightweight evidence row saved for this post (source=x)" }
            }
        },
        "XFilters": {
            "type": "object",
            "properties": {
                "lang": { "type": "string" },
                "since": { "type": "string" },
                "until": { "type": "string" },
                "min_engagement": { "type": "integer" }
            }
        },
        "XSearchResponse": {
            "type": "object",
            "required": ["provider", "query", "results", "degraded", "cost_known", "lookups_today", "daily_cap", "filters", "request_id"],
            "properties": {
                "provider": { "type": "string", "enum": ["aisa-x", "search"] },
                "query": { "type": "string" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/XPost" } },
                "degraded": { "type": "boolean" },
                "fallback": { "type": "string", "description": "present when degraded (\"search\")" },
                "note": { "type": "string", "description": "operator-facing reason when degraded" },
                "cost_usd": { "type": "number", "description": "settled USD cost when reported upstream (absent when unknown)" },
                "cost_known": { "type": "boolean" },
                "lookups_today": { "type": "integer" },
                "daily_cap": { "type": "integer" },
                "filters": { "$ref": "#/components/schemas/XFilters" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "HistoryRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string", "description": "required absolute http(s) URL (max 2,048 UTF-8 bytes)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 },
                "from": { "type": "string", "description": "YYYY-MM-DD or YYYYMMDD lower bound" },
                "to": { "type": "string", "description": "YYYY-MM-DD or YYYYMMDD upper bound" },
                "collapse": { "type": "string", "enum": ["digest", "urlkey", "none"], "default": "digest" },
                "nearest_to": { "type": "string", "description": "YYYY-MM-DD or YYYYMMDDHHMMSS target for nearest snapshot" }
            }
        },
        "Snapshot": {
            "type": "object",
            "required": ["timestamp", "iso", "url", "wayback_url"],
            "properties": {
                "timestamp": { "type": "string", "description": "CDX timestamp YYYYMMDDHHMMSS (UTC)" },
                "iso": { "type": "string", "description": "ISO-8601 UTC timestamp" },
                "url": { "type": "string", "description": "original archived URL" },
                "status": { "type": "string", "description": "HTTP status code from CDX" },
                "digest": { "type": "string", "description": "content digest from CDX" },
                "mime": { "type": "string", "description": "MIME type from CDX" },
                "wayback_url": { "type": "string", "description": "Wayback playback URL for this capture" }
            }
        },
        "HistoryResponse": {
            "type": "object",
            "required": ["url", "snapshots", "total", "truncated", "collapse", "source", "request_id"],
            "properties": {
                "url": { "type": "string" },
                "snapshots": { "type": "array", "items": { "$ref": "#/components/schemas/Snapshot" } },
                "total": { "type": "integer" },
                "truncated": { "type": "boolean" },
                "nearest": { "$ref": "#/components/schemas/Snapshot", "description": "snapshot closest to nearest_to when requested and snapshots are non-empty" },
                "collapse": { "type": "string", "enum": ["digest", "urlkey", "none"] },
                "source": { "type": "string", "description": "always \"wayback-cdx\"" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "MapRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string", "description": "required absolute http(s) URL (max 2,048 UTF-8 bytes)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                "mode": { "type": "string", "enum": ["map", "sitemap"], "default": "map" }
            }
        },
        "MapGroup": {
            "type": "object",
            "required": ["prefix", "count"],
            "properties": {
                "prefix": { "type": "string", "description": "first path segment (empty string for root)" },
                "count": { "type": "integer" }
            }
        },
        "MapResponse": {
            "type": "object",
            "required": ["url", "total", "links", "groups", "sitemap_only", "hit_limit", "source", "request_id"],
            "properties": {
                "url": { "type": "string" },
                "total": { "type": "integer" },
                "links": { "type": "array", "items": { "type": "string" } },
                "groups": { "type": "array", "items": { "$ref": "#/components/schemas/MapGroup" } },
                "sitemap_only": { "type": "boolean" },
                "hit_limit": { "type": "boolean" },
                "source": { "type": "string", "description": "always \"firecrawl-map\"" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "IntelHit": {
            "type": "object",
            "required": ["id", "workspace", "url", "fetched_at", "visibility"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (seconds)" },
                "published_at": { "type": "string" },
                "source": { "type": "string" },
                "visibility": { "type": "string", "enum": ["private", "team"] },
                "entity": { "type": "string" },
                "score": { "type": "number", "description": "relevance score (present on ranked search results)" },
                "highlight": { "type": "string", "description": "snippet with matched words wrapped in <em>...</em> (present on ranked search results)" }
            }
        },
        "EntityCounts": {
            "type": "object",
            "required": ["monitors", "findings"],
            "properties": {
                "monitors": { "type": "integer" },
                "findings": { "type": "integer" }
            }
        },
        "EntityResponse": {
            "type": "object",
            "required": ["entity", "scope", "total", "results", "counts", "request_id"],
            "properties": {
                "entity": { "type": "string", "description": "canonical entity after alias resolution" },
                "scope": { "type": "string", "enum": ["all", "own", "team"] },
                "total": { "type": "integer" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/IntelHit" } },
                "counts": { "$ref": "#/components/schemas/EntityCounts" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EntityMergeRequest": {
            "type": "object",
            "required": ["from", "into"],
            "properties": {
                "from": { "type": "string", "description": "source entity/alias to fold (max 200 UTF-8 bytes)" },
                "into": { "type": "string", "description": "canonical target entity (max 200 UTF-8 bytes, must differ from from)" }
            }
        },
        "EntityMergeResponse": {
            "type": "object",
            "required": ["from", "into", "evidence_retagged", "aliases_repointed", "request_id"],
            "properties": {
                "from": { "type": "string" },
                "into": { "type": "string" },
                "evidence_retagged": { "type": "integer" },
                "aliases_repointed": { "type": "integer" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        }
    })
}

fn schemas_mcp() -> serde_json::Value {
    json!({
        "McpJsonRpcRequest": {
            "type": "object",
            "required": ["jsonrpc", "method"],
            "properties": {
                "jsonrpc": { "type": "string", "enum": ["2.0"] },
                "id": { "description": "JSON-RPC request id (string or integer; omit for notifications)" },
                "method": { "type": "string", "description": "initialize | ping | tools/list | tools/call | notifications/*" },
                "params": { "type": "object" }
            }
        },
        "McpJsonRpcResponse": {
            "type": "object",
            "required": ["jsonrpc", "id"],
            "properties": {
                "jsonrpc": { "type": "string", "enum": ["2.0"] },
                "id": { "nullable": true, "description": "matching request id (null on parse/envelope error)" },
                "result": { "type": "object" },
                "error": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "integer" },
                        "message": { "type": "string" }
                    }
                }
            }
        }
    })
}

/// components.schemas: the merged request + response + Error schemas.
/// Split across functions so each json! expansion stays small enough for
/// the default macro recursion limit.
fn component_schemas() -> serde_json::Value {
    let mut out = request_schemas();
    for part in [
        response_schemas_research(),
        response_schemas_triage(),
        response_schemas_compare(),
        schemas_intel(),
        schemas_mcp(),
    ] {
        if let (serde_json::Value::Object(dst), serde_json::Value::Object(src)) = (&mut out, part) {
            for (k, v) in src {
                dst.insert(k, v);
            }
        }
    }
    out
}

fn path_id(what: &str, example: &str) -> serde_json::Value {
    json!({
        "name": "id",
        "in": "path",
        "required": true,
        "schema": { "type": "string" },
        "description": format!("id {}", what),
        "example": example
    })
}

/// The standard response block: 200 (fields + request_id, schema
/// per operation) plus the shared error statuses
/// (400/401/404/405/409/429/502/503/504).
fn std_responses(schema: &str) -> serde_json::Value {
    json!({
        "200": {
            "description": "Success: result fields + request_id",
            "content": {
                "application/json": {
                    "schema": { "$ref": format!("#/components/schemas/{}", schema) }
                }
            }
        },
        "400": error_ref("bad_input"),
        "401": error_ref("unauthorized"),
        "404": error_ref("not_found"),
        "405": error_ref("method_not_allowed"),
        "409": error_ref("conflict"),
        "429": error_ref("rate_limited (with retry_after_s)"),
        "502": error_ref("upstream_error / llm_bad_output"),
        "503": error_ref("llm_not_configured"),
        "504": error_ref("upstream_timeout")
    })
}

/// Standard responses for the paginated research operations. The Link
/// header is present only when a next page is known. Its target is a
/// continuation descriptor for this POST API (repeat the original JSON body
/// with the encoded pagination fields changed), not a GET URL.
fn std_responses_with_pagination_link(schema: &str) -> serde_json::Value {
    let mut responses = std_responses(schema);
    responses["200"]["headers"] = json!({
        "Link": {
            "description": "RFC 8288 pagination link with rel=\"next\", present only when a next page is known. Examples: </v1/research/fetch?offset=50000&max_chars=50000>; rel=\"next\" and </v1/research/search?offset=10&limit=10>; rel=\"next\". Batch responses can carry multiple comma-separated link-values; item=N identifies the zero-based batch item. Repeat the original JSON POST body with these pagination fields changed. urls/queries batch shorthand cannot carry a search cursor; use items form with an item-level offset. Fetch capture is bounded at 500000 characters, so a missing link is not proof that content beyond that boundary does not exist.",
            "schema": { "type": "string" }
        }
    });
    responses
}

fn error_ref(description: &str) -> serde_json::Value {
    json!({
        "description": description,
        "content": {
            "application/json": { "schema": { "$ref": "#/components/schemas/Error" } }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn collect_refs(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(r)) = map.get("$ref") {
                    out.push(r.clone());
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

    #[test]
    fn openapi_all_refs_resolve_to_component_schemas() {
        let spec = openapi_json();
        let schemas = spec["components"]["schemas"]
            .as_object()
            .expect("components.schemas must be an object");

        let mut refs = Vec::new();
        collect_refs(&spec, &mut refs);
        assert!(!refs.is_empty(), "OpenAPI spec must contain $ref entries");

        for r in refs {
            let name = r
                .strip_prefix("#/components/schemas/")
                .unwrap_or_else(|| panic!("$ref {:?} must target #/components/schemas/<Name>", r));
            let target = schemas
                .get(name)
                .unwrap_or_else(|| panic!("unresolved $ref {:?}: schema {:?} missing", r, name));
            assert!(
                target.is_object(),
                "schema {:?} referenced by {:?} must be an object",
                name,
                r
            );
        }
    }

    #[test]
    fn openapi_every_operation_has_valid_response_schemas_and_consistent_tags() {
        let spec = openapi_json();
        let schemas = spec["components"]["schemas"]
            .as_object()
            .expect("components.schemas must be an object");

        let declared_tags_arr = spec["tags"]
            .as_array()
            .expect("top-level tags must be an array");
        let mut declared_tags = BTreeSet::new();
        for tag in declared_tags_arr {
            let name = tag["name"]
                .as_str()
                .expect("each top-level tag must have a string name");
            assert!(
                declared_tags.insert(name.to_string()),
                "duplicate top-level tag {:?}",
                name
            );
        }

        let mut used_tags = BTreeSet::new();
        let paths = spec["paths"].as_object().expect("paths must be an object");
        assert!(!paths.is_empty());

        for (path, item) in paths {
            let item_obj = item
                .as_object()
                .unwrap_or_else(|| panic!("path {:?} must be an object", path));
            let mut op_count = 0usize;
            for (method, op) in item_obj {
                if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    continue;
                }
                op_count += 1;

                let op_tags = op["tags"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{} {} must declare tags", method, path));
                assert!(
                    !op_tags.is_empty(),
                    "{} {} tags must not be empty",
                    method,
                    path
                );
                for t in op_tags {
                    let t_name = t
                        .as_str()
                        .unwrap_or_else(|| panic!("{} {} tag must be a string", method, path));
                    assert!(
                        declared_tags.contains(t_name),
                        "{} {} uses undeclared tag {:?}",
                        method,
                        path,
                        t_name
                    );
                    used_tags.insert(t_name.to_string());
                }

                if let Some(req_body) = op.get("requestBody") {
                    let schema = &req_body["content"]["application/json"]["schema"];
                    if let Some(r) = schema["$ref"].as_str() {
                        let name = r.strip_prefix("#/components/schemas/").unwrap_or_else(|| {
                            panic!("{} {} requestBody $ref {:?} invalid", method, path, r)
                        });
                        assert!(
                            schemas.contains_key(name),
                            "{} {} requestBody $ref {:?} missing",
                            method,
                            path,
                            name
                        );
                    } else {
                        assert!(
                            schema.is_object(),
                            "{} {} requestBody must specify a JSON schema",
                            method,
                            path
                        );
                    }
                }

                let responses = op["responses"]
                    .as_object()
                    .unwrap_or_else(|| panic!("{} {} must define responses", method, path));
                let ok_resp = responses
                    .get("200")
                    .unwrap_or_else(|| panic!("{} {} must define 200 response", method, path));

                if path.starts_with("/v1/") && path != "/v1/research/guide" {
                    let ref_str = ok_resp["content"]["application/json"]["schema"]["$ref"]
                        .as_str()
                        .unwrap_or_else(|| {
                            panic!(
                                "{} {} 200 response must reference a schema via $ref",
                                method, path
                            )
                        });
                    let schema_name = ref_str
                        .strip_prefix("#/components/schemas/")
                        .unwrap_or_else(|| {
                            panic!(
                                "{} {} 200 $ref {:?} must be local schema",
                                method, path, ref_str
                            )
                        });
                    assert!(
                        schemas.contains_key(schema_name),
                        "{} {} 200 schema {:?} missing",
                        method,
                        path,
                        schema_name
                    );

                    for err_code in [
                        "400", "401", "404", "405", "409", "429", "502", "503", "504",
                    ] {
                        let err_ref = responses.get(err_code).and_then(|r| {
                            r["content"]["application/json"]["schema"]["$ref"].as_str()
                        });
                        assert_eq!(
                            err_ref,
                            Some("#/components/schemas/Error"),
                            "{} {} must document {} Error schema",
                            method,
                            path,
                            err_code
                        );
                    }
                } else if path == "/mcp" {
                    assert_eq!(
                        op["security"],
                        json!([{}, { "bearerAuth": [] }, { "apiKeyHeader": [] }]),
                        "MCP {} {} must declare optional auth",
                        method,
                        path
                    );
                    assert_eq!(
                        ok_resp["content"]["application/json"]["schema"]["$ref"].as_str(),
                        Some("#/components/schemas/McpJsonRpcResponse"),
                        "MCP {} {} 200 must reference McpJsonRpcResponse",
                        method,
                        path
                    );
                } else {
                    assert_eq!(
                        op["security"],
                        json!([]),
                        "public {} {} must declare security: []",
                        method,
                        path
                    );
                    assert!(
                        ok_resp["content"].is_object(),
                        "public {} {} must define 200 content",
                        method,
                        path
                    );
                }
            }
            assert!(
                op_count > 0,
                "path {:?} must declare at least one HTTP operation",
                path
            );
        }

        assert_eq!(
            declared_tags, used_tags,
            "declared top-level tags must match tags used on operations"
        );
    }

    #[test]
    fn docs_html_playground_enforces_xss_and_storage_invariants() {
        assert!(DOCS_HTML.contains("Interactive API Playground"));
        assert!(DOCS_HTML.contains("type=\"password\""));
        assert!(DOCS_HTML.contains("autocomplete=\"off\""));
        assert!(DOCS_HTML.contains("GET /healthz"));
        assert!(DOCS_HTML.contains("GET /openapi.json"));
        assert!(DOCS_HTML.contains("POST /v1/research/search"));
        assert!(DOCS_HTML.contains("POST /v1/research/fetch"));
        assert!(DOCS_HTML.contains("GET /v1/research/evidence?limit=5"));
        assert!(DOCS_HTML.contains("GET /v1/research/metrics"));

        let script_start = DOCS_HTML
            .find("<script>")
            .expect("docs.html must contain playground <script>");
        let script_end = DOCS_HTML[script_start..]
            .find("</script>")
            .expect("docs.html <script> must close");
        let script = &DOCS_HTML[script_start..script_start + script_end];

        assert!(script.contains("textContent"));
        assert!(script.contains("startsWith(\"/\")"));
        assert!(script.contains("startsWith(\"//\")"));
        assert!(script.contains("resp.redirected"));
        assert!(script.contains("resp.url"));
        assert!(script.contains("Redirected to: "));
        assert!(!script.contains("redirect: \"manual\""));
        assert!(!script.contains("redirect:\"manual\""));

        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "localStorage",
            "sessionStorage",
            "document.cookie",
        ] {
            assert!(
                !script.contains(forbidden),
                "playground script must never use {:?}",
                forbidden
            );
        }
    }
}
