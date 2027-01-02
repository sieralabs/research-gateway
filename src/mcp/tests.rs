//! Unit, integration, and OpenAPI parity tests for the MCP server.

use super::*;
use axum::{
    extract::{Path as AxumPath, Query, Request},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, patch, post},
    Json, Router,
};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockCapture {
    last_method: Option<String>,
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

async fn capture_request(st: &Arc<Mutex<MockCapture>>, req: Request) -> Value {
    let method = req.method().as_str().to_string();
    let path = req.uri().to_string();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    let mut guard = st.lock().unwrap();
    guard.last_method = Some(method);
    guard.last_auth = auth;
    guard.last_path = Some(path);
    guard.last_body = Some(body.clone());
    body
}

async fn spawn_mock_gateway() -> (String, Arc<Mutex<MockCapture>>) {
    let state = Arc::new(Mutex::new(MockCapture::default()));

    let state_search = state.clone();
    let state_fetch = state.clone();
    let state_entity = state.clone();
    let state_watch = state.clone();
    let state_evidence = state.clone();
    let state_ev_id = state.clone();
    let state_disc_id = state.clone();
    let state_disc_export = state.clone();
    let state_auth_resolve = state.clone();
    let state_mon_id = state.clone();
    let state_mon_check = state.clone();
    let state_watch_del = state.clone();
    let state_scope_id = state.clone();
    let state_findings = state.clone();
    let state_history = state.clone();
    let state_aisa = state.clone();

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
                        guard.last_method = Some("POST".to_string());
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
                        return (StatusCode::FOUND, "redirect without location").into_response();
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
                    let _ = capture_request(&st, req).await;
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
                            guard.last_method = Some("GET".to_string());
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
                        guard.last_method = Some("GET".to_string());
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
            "/v1/research/watch/{id}",
            delete(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_watch_del.clone();
                async move {
                    let _ = capture_request(&st, req).await;
                    Json(json!({ "watch_id": id, "deleted": true }))
                }
            }),
        )
        .route(
            "/v1/research/evidence",
            get(
                move |Query(query): Query<HashMap<String, String>>, req: Request| {
                    let st = state_evidence.clone();
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.last_method = Some("GET".to_string());
                        guard.last_path = Some(req.uri().to_string());
                        guard.last_query = Some(query);
                        Json(json!({ "total": 0, "results": [] }))
                    }
                },
            ),
        )
        .route(
            "/v1/research/evidence/{id}",
            get(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_ev_id.clone();
                async move {
                    let _ = capture_request(&st, req).await;
                    Json(json!({ "id": id, "url": "https://example.com" }))
                }
            })
            .patch({
                let st = state.clone();
                move |AxumPath(id): AxumPath<String>, req: Request| {
                    let st = st.clone();
                    async move {
                        let body = capture_request(&st, req).await;
                        Json(json!({ "id": id, "patched": body }))
                    }
                }
            })
            .delete({
                let st = state.clone();
                move |AxumPath(id): AxumPath<String>, req: Request| {
                    let st = st.clone();
                    async move {
                        let _ = capture_request(&st, req).await;
                        Json(json!({ "deleted": id }))
                    }
                }
            }),
        )
        .route(
            "/v1/research/disclosure-cases/{id}",
            patch(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_disc_id.clone();
                async move {
                    let body = capture_request(&st, req).await;
                    Json(json!({ "id": id, "patched": body }))
                }
            }),
        )
        .route(
            "/v1/research/disclosure-cases/{id}/export",
            post(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_disc_export.clone();
                async move {
                    let _ = capture_request(&st, req).await;
                    Json(json!({ "id": id, "export_gate": { "exportable": true, "blockers": [] } }))
                }
            }),
        )
        .route(
            "/v1/research/authorization-reviews/{id}/resolve",
            post(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_auth_resolve.clone();
                async move {
                    let body = capture_request(&st, req).await;
                    Json(json!({ "id": id, "status": "resolved", "body": body }))
                }
            }),
        )
        .route(
            "/v1/research/monitor/{id}",
            delete(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_mon_id.clone();
                async move {
                    let _ = capture_request(&st, req).await;
                    Json(json!({ "deleted": id }))
                }
            }),
        )
        .route(
            "/v1/research/monitor/{id}/check",
            post(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_mon_check.clone();
                async move {
                    let _ = capture_request(&st, req).await;
                    Json(json!({ "id": id, "changed": false }))
                }
            }),
        )
        .route(
            "/v1/research/scope/{id}",
            delete(move |AxumPath(id): AxumPath<String>, req: Request| {
                let st = state_scope_id.clone();
                async move {
                    let _ = capture_request(&st, req).await;
                    Json(json!({ "deleted": id }))
                }
            }),
        )
        .route(
            "/v1/research/advisory/findings",
            get(
                move |Query(query): Query<HashMap<String, String>>, req: Request| {
                    let st = state_findings.clone();
                    async move {
                        let _ = capture_request(&st, req).await;
                        st.lock().unwrap().last_query = Some(query.clone());
                        Json(json!({ "total": 0, "findings": [], "status": query.get("status").cloned() }))
                    }
                },
            ),
        )
        .route(
            "/v1/research/history",
            get(
                move |Query(query): Query<HashMap<String, String>>, req: Request| {
                    let st = state_history.clone();
                    async move {
                        let _ = capture_request(&st, req).await;
                        st.lock().unwrap().last_query = Some(query.clone());
                        Json(json!({ "url": query.get("url").cloned().unwrap_or_default(), "snapshots": [], "total": 0 }))
                    }
                },
            ),
        )
        .route(
            "/v1/research/aisa/search",
            post(move |req: Request| {
                let st = state_aisa.clone();
                async move {
                    let body = capture_request(&st, req).await;
                    Json(json!({ "provider": "aisa-search", "query": body.get("query").cloned().unwrap_or(Value::Null), "results": [] }))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{}", addr), state)
}

#[test]
fn toolset_parse_env_and_core_names() {
    assert_eq!(Toolset::parse("core"), Some(Toolset::Core));
    assert_eq!(Toolset::parse("CORE"), Some(Toolset::Core));
    assert_eq!(Toolset::parse(" full "), Some(Toolset::Full));
    assert_eq!(Toolset::parse("FULL"), Some(Toolset::Full));
    assert_eq!(Toolset::parse("minimal"), None);
    assert_eq!(Toolset::parse(""), None);
    assert_eq!(Toolset::default(), Toolset::Full);

    // Pure env-value parsing: unset / empty / invalid fall back to Full.
    assert_eq!(
        super::tools::Toolset::from_env_value(Some("core")),
        Toolset::Core
    );
    assert_eq!(
        super::tools::Toolset::from_env_value(Some("Full")),
        Toolset::Full
    );
    assert_eq!(super::tools::Toolset::from_env_value(None), Toolset::Full);
    assert_eq!(
        super::tools::Toolset::from_env_value(Some("")),
        Toolset::Full
    );
    assert_eq!(
        super::tools::Toolset::from_env_value(Some("bogus")),
        Toolset::Full
    );

    // Actual env read: invalid value falls back to Full (never affects other tests).
    std::env::set_var("GATEWAY_MCP_TOOLSET", "bogus");
    assert_eq!(Toolset::from_env(), Toolset::Full);
    std::env::remove_var("GATEWAY_MCP_TOOLSET");
    assert_eq!(Toolset::from_env(), Toolset::Full);

    assert_eq!(CORE_TOOL_NAMES.len(), 11);
    for name in CORE_TOOL_NAMES {
        assert!(is_core_tool(name), "{} must be a core tool", name);
        assert!(find_tool(name).is_some(), "{} must exist", name);
    }
    assert!(!is_core_tool("research_metrics"));
    assert!(!is_core_tool("research_evidence_list"));
}

#[test]
fn tool_definitions_for_core_and_full() {
    let full = tool_definitions_for(Toolset::Full);
    assert_eq!(full.len(), 56);
    assert_eq!(tool_definitions().len(), 56);

    let core = tool_definitions_for(Toolset::Core);
    assert_eq!(core.len(), 11);
    let names: Vec<&str> = core
        .iter()
        .map(|def| def["name"].as_str().expect("tool name must be a string"))
        .collect();
    assert_eq!(names, CORE_TOOL_NAMES);

    // tools/call is never filtered: find_tool resolves non-core tools too.
    assert!(find_tool("research_metrics").is_some());
}

#[test]
fn tool_metadata_titles_annotations_and_output_hints() {
    let expected_core_hints: &[(&str, &str)] = &[
        ("research_guide", " Output: {version, title, markdown}."),
        (
            "research_health",
            " Output: {status: \"ok\"} (no request_id).",
        ),
        (
            "research_search",
            " Output: {provider, results:[{url, title, snippet, published_at (string|null), acquired_at?, evidence_id?}], offset, limit, next_offset?, request_id}.",
        ),
        (
            "research_fetch",
            " Output: {provider, url, final_url?, title?, markdown, truncated, cached, links:[{url, text}]?, total_chars?, published_at?, status?, headers?, body?, offset, max_chars, next_offset?, hint?, evidence_id?, fetched_at, served_at, request_id}.",
        ),
        (
            "research_fetch_batch",
            " Output: {provider, results:[{url, page?, error?}], request_id}.",
        ),
        (
            "research_batch",
            " Output: {results:[{index, kind, url?, query?, search?, page?, error?}], request_id}.",
        ),
        (
            "research_extract",
            " Output: {profile, ok, failed, profiles:[{profile_id, url, status, evidence_id?, error?, fields:[{name, value, empty, evidence_id?}]}], request_id}.",
        ),
        (
            "research_history",
            " Output: {url, snapshots:[{timestamp, iso, url, status?, digest?, mime?, wayback_url}], total, truncated, nearest?, collapse, source, request_id}.",
        ),
        ("research_evidence_create", " Output: {id, request_id}."),
        (
            "research_evidence_search",
            " Output: {workspace, query, total, results:[{id, url, title?, snippet?, fetched_at, published_at?}], request_id}.",
        ),
        (
            "research_summarize",
            " Output: {ringkasan, evidence_ids, belum_diketahui, claims:[{text, evidence_id, quote?}], model, usage?, processed, skipped:[{evidence_id, reason}], request_id}.",
        ),
    ];

    let defs = tool_definitions();
    assert_eq!(defs.len(), all_tools().len());
    for (def, spec) in defs.iter().zip(all_tools().iter()) {
        assert_eq!(def["name"], spec.name);
        let title = def["title"].as_str().expect("title must be a string");
        assert!(
            !title.is_empty() && !title.starts_with("research_"),
            "bad title {:?} for {}",
            title,
            spec.name
        );
        let first = title.chars().next().unwrap();
        assert!(
            first.is_ascii_uppercase(),
            "title {:?} for {} must start uppercase",
            title,
            spec.name
        );

        let is_get = spec.method == HttpMethod::Get;
        assert_eq!(def["annotations"]["readOnlyHint"], json!(is_get));
        assert_eq!(def["annotations"]["idempotentHint"], json!(is_get));
        assert_eq!(def["annotations"]["openWorldHint"], json!(true));

        let description = def["description"].as_str().unwrap();
        assert!(description.starts_with(spec.description));
        match expected_core_hints
            .iter()
            .find(|(name, _)| *name == spec.name)
        {
            Some((_, hint)) => {
                assert!(
                    description.contains(" Output: "),
                    "core tool {} must carry an output hint",
                    spec.name
                );
                assert!(
                    description.ends_with(hint),
                    "core tool {} hint mismatch: {:?}",
                    spec.name,
                    description
                );
            }
            None => assert!(
                !description.contains(" Output: "),
                "non-core tool {} must not carry an output hint",
                spec.name
            ),
        }
    }

    // Spot-check humanized titles.
    let title_of = |name: &str| -> String {
        defs.iter()
            .find(|def| def["name"] == name)
            .and_then(|def| def["title"].as_str())
            .unwrap()
            .to_string()
    };
    assert_eq!(title_of("research_guide"), "Guide");
    assert_eq!(title_of("research_health"), "Health");
    assert_eq!(title_of("research_fetch_batch"), "Fetch batch");
    assert_eq!(title_of("research_evidence_create"), "Evidence create");

    // Updated base descriptions.
    let search = find_tool("research_search").unwrap().description;
    assert!(search.contains("canonical URL"));
    assert!(search.contains("evidence_id"));
    let fetch = find_tool("research_fetch").unwrap().description;
    assert!(fetch.contains("links default to 10"));
    assert!(fetch.contains("hint"));
    let fetch_batch = find_tool("research_fetch_batch").unwrap().description;
    assert!(fetch_batch.contains("Links default to 10."));
    let extract = find_tool("research_extract").unwrap().description;
    assert!(extract.contains("summary"));
}

#[test]
fn tool_schemas_links_default_and_extract_summary() {
    let defs = tool_definitions();
    let def = |name: &str| -> &Value {
        defs.iter()
            .find(|d| d["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {}", name))
    };

    for name in ["research_fetch", "research_fetch_batch"] {
        let links = &def(name)["inputSchema"]["properties"]["links"];
        assert_eq!(links["default"], json!(10), "{} links default", name);
        let desc = links["description"].as_str().unwrap();
        assert!(desc.contains("default 10"), "{} links description", name);
        assert!(
            desc.contains("canonical-deduped"),
            "{} links description",
            name
        );
    }

    let batch = def("research_batch");
    assert_eq!(
        batch["inputSchema"]["properties"]["links"]["default"],
        json!(10)
    );
    let item_one_of = batch["inputSchema"]["properties"]["items"]["items"]["oneOf"]
        .as_array()
        .unwrap();
    let fetch_item_links = item_one_of
        .iter()
        .find(|item| item["required"] == json!(["url"]))
        .expect("batch fetch item schema")
        .pointer("/properties/links")
        .expect("batch fetch item links schema");
    assert_eq!(fetch_item_links["default"], json!(10));
    assert!(fetch_item_links["description"]
        .as_str()
        .unwrap()
        .contains("default 10"));

    let profile = &def("research_extract")["inputSchema"]["properties"]["profile"];
    assert_eq!(profile["type"], json!("string"));
    // No strict enum: new presets (e.g. summary) must not be rejected by
    // clients that cached an older tools/list schema.
    assert!(
        profile.get("enum").is_none(),
        "profile schema must stay free-form"
    );
    let profile_desc = profile["description"].as_str().unwrap();
    for preset in ["hackathon", "project", "company", "summary", "custom"] {
        assert!(
            profile_desc.contains(preset),
            "profile description missing {preset}"
        );
    }
}

#[test]
fn openapi_route_and_method_parity_is_exact() {
    let spec = crate::docs::openapi_json();
    let paths = spec["paths"]
        .as_object()
        .expect("openapi_json paths must be an object");

    let mut openapi_pairs: HashSet<(String, String)> = HashSet::new();
    for (path, path_item) in paths {
        if path != "/healthz" && !path.starts_with("/v1/research/") {
            continue;
        }
        let methods_obj = path_item
            .as_object()
            .unwrap_or_else(|| panic!("path item for {} must be an object", path));
        for method in methods_obj.keys() {
            let upper = method.to_ascii_uppercase();
            assert!(
                matches!(upper.as_str(), "GET" | "POST" | "PATCH" | "DELETE" | "PUT"),
                "unexpected key '{}' under openapi path {}",
                method,
                path
            );
            openapi_pairs.insert((path.clone(), upper));
        }
    }

    let mut mcp_pairs: HashSet<(String, String)> = HashSet::new();
    let mut mcp_names: HashSet<&'static str> = HashSet::new();
    for tool in all_tools() {
        assert!(
            mcp_names.insert(tool.name),
            "duplicate MCP tool name: {}",
            tool.name
        );
        let pair = (
            tool.route_template.to_string(),
            tool.method.as_str().to_string(),
        );
        assert!(
            mcp_pairs.insert(pair.clone()),
            "duplicate MCP (route, method) mapping: {:?} on {}",
            pair,
            tool.name
        );
    }

    let missing_from_mcp: Vec<_> = openapi_pairs.difference(&mcp_pairs).collect();
    let extra_in_mcp: Vec<_> = mcp_pairs.difference(&openapi_pairs).collect();
    assert!(
        missing_from_mcp.is_empty(),
        "OpenAPI routes missing from MCP tools: {:?}",
        missing_from_mcp
    );
    assert!(
        extra_in_mcp.is_empty(),
        "MCP tools not present in OpenAPI spec: {:?}",
        extra_in_mcp
    );
    assert_eq!(all_tools().len(), 56);
    assert_eq!(all_tools()[0].name, "research_guide");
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
    let first_line = tokio::time::timeout(Duration::from_millis(150), out_lines.next_line())
        .await
        .expect("ping must respond immediately while slow call is pending")
        .unwrap()
        .unwrap();
    let first_json: Value = serde_json::from_str(&first_line).unwrap();
    assert_eq!(first_json["id"], 101);
    assert_eq!(first_json["result"], json!({}));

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

    client_in
        .write_all(
            br#"{"jsonrpc":"2.0","id":"cancel-me","method":"tools/call","params":{"name":"research_search","arguments":{"query":"slow-call"}}}"#,
        )
        .await
        .unwrap();
    client_in.write_all(b"\n").await.unwrap();
    client_in.flush().await.unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;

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
async fn tools_list_has_all_56_unique_tools_with_valid_schemas() {
    let server = McpServer::new(McpConfig::new(Some("http://127.0.0.1:9"), None));
    let resp = server
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await
        .unwrap();
    let tools = resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 56);

    let expected: HashSet<&str> = [
        "research_guide",
        "research_health",
        "research_search",
        "research_fetch",
        "research_fetch_batch",
        "research_batch",
        "research_aisa_search",
        "research_evidence_list",
        "research_evidence_create",
        "research_evidence_search",
        "research_evidence_intake_review",
        "research_evidence_get",
        "research_evidence_update",
        "research_evidence_delete",
        "research_evidence_retention_list",
        "research_evidence_retention_set",
        "research_evidence_retention_close",
        "research_audit_events_list",
        "research_monitor_list",
        "research_monitor_create",
        "research_monitor_delete",
        "research_monitor_check",
        "research_extract",
        "research_profiles_compare",
        "research_watch_list",
        "research_watch_create",
        "research_watch_delete",
        "research_watch_changes",
        "research_social_x",
        "research_history",
        "research_history_get",
        "research_map",
        "research_entity_get",
        "research_entities_merge",
        "research_scope_list",
        "research_scope_create",
        "research_scope_get",
        "research_scope_delete",
        "research_policy_versions_list",
        "research_policy_version_create",
        "research_policy_version_get",
        "research_auth_reviews_list",
        "research_auth_review_get",
        "research_auth_review_resolve",
        "research_advisory_scan",
        "research_advisory_verify",
        "research_advisory_findings",
        "research_report_draft",
        "research_summarize",
        "research_triage_draft",
        "research_disclosure_list",
        "research_disclosure_create",
        "research_disclosure_get",
        "research_disclosure_update",
        "research_disclosure_export",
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
        assert_eq!(
            tool["inputSchema"]["additionalProperties"],
            Value::Bool(false),
            "tool {} must set additionalProperties: false",
            name
        );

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
async fn path_encoding_and_traversal_rejection_for_entity_watch_and_id_routes() {
    let (base_url, capture) = spawn_mock_gateway().await;
    let server = McpServer::new(McpConfig::new(
        Some(&base_url),
        Some("test-secret-key".to_string()),
    ));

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

    let id_tools = [
        ("research_watch_changes", json!({})),
        ("research_evidence_get", json!({})),
        ("research_evidence_update", json!({"title": "x"})),
        ("research_evidence_delete", json!({})),
        ("research_monitor_delete", json!({})),
        ("research_monitor_check", json!({})),
        ("research_watch_delete", json!({})),
        ("research_scope_get", json!({})),
        ("research_scope_delete", json!({})),
        ("research_policy_version_get", json!({})),
        ("research_auth_review_get", json!({})),
        ("research_auth_review_resolve", json!({})),
        ("research_disclosure_get", json!({})),
        ("research_disclosure_update", json!({"title": "x"})),
        ("research_disclosure_export", json!({})),
    ];

    for (tool_name, extra) in id_tools {
        for bad_id in ["", "   ", "../secret", "a/b", "a\\b", "..", ".", "a\0b"] {
            let mut args = extra.as_object().unwrap().clone();
            args.insert("id".to_string(), Value::String(bad_id.to_string()));
            let line = json!({
                "jsonrpc": "2.0",
                "id": 33,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args
                }
            })
            .to_string();
            let err = server.handle_line(&line).await.unwrap();
            assert_eq!(
                err["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected -32602 for {} with id {:?}",
                tool_name, bad_id
            );
        }
    }
}

#[tokio::test]
async fn jsonrpc_error_codes_and_required_param_validation() {
    assert_eq!(REQUEST_TIMEOUT, Duration::from_secs(180));

    let server = McpServer::new(McpConfig::new(
        Some("http://127.0.0.1:9"),
        Some("test-secret-key".to_string()),
    ));

    let parse_err = server.handle_line("{not valid json").await.unwrap();
    assert_eq!(parse_err["id"], Value::Null);
    assert_eq!(parse_err["error"]["code"], JSONRPC_PARSE_ERROR);

    let method_err = server
        .handle_line(r#"{"jsonrpc":"2.0","id":40,"method":"resources/list"}"#)
        .await
        .unwrap();
    assert_eq!(method_err["id"], 40);
    assert_eq!(method_err["error"]["code"], JSONRPC_METHOD_NOT_FOUND);

    let missing_name = server
        .handle_line(r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(missing_name["error"]["code"], JSONRPC_INVALID_PARAMS);

    let unknown_tool = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"does_not_exist"}}"#,
        )
        .await
        .unwrap();
    assert_eq!(unknown_tool["error"]["code"], JSONRPC_INVALID_PARAMS);

    let eleven_distinct: Vec<String> = (1..=11).map(|i| format!("ev_{}", i)).collect();
    let twenty_one_urls: Vec<String> = (1..=21)
        .map(|i| format!("https://example.com/{}", i))
        .collect();
    let missing_cases = [
        ("research_search", json!({})),
        ("research_fetch", json!({"url": "   "})),
        ("research_fetch_batch", json!({})),
        ("research_fetch_batch", json!({"urls": []})),
        ("research_fetch_batch", json!({"urls": [123]})),
        ("research_fetch_batch", json!({"urls": twenty_one_urls})),
        ("research_aisa_search", json!({})),
        ("research_watch_changes", json!({})),
        ("research_watch_create", json!({"kind": "page"})),
        ("research_watch_create", json!({"kind": "topic"})),
        ("research_entity_get", json!({})),
        ("research_entities_merge", json!({"from": "a"})),
        ("research_entities_merge", json!({"into": "b"})),
        ("research_profiles_compare", json!({"ids": []})),
        ("research_extract", json!({"urls": []})),
        ("research_summarize", json!({"evidence_ids": []})),
        (
            "research_summarize",
            json!({"evidence_ids": eleven_distinct}),
        ),
        ("research_triage_draft", json!({})),
        ("research_triage_draft", json!({"finding_ids": []})),
        (
            "research_triage_draft",
            json!({"finding_ids": eleven_distinct}),
        ),
        ("research_advisory_scan", json!({})),
        ("research_advisory_scan", json!({"cargo_lock": "   "})),
        (
            "research_advisory_scan",
            json!({"sbom": {"packages": []}, "cargo_lock": " "}),
        ),
        ("research_advisory_verify", json!({"finding_id": "f_1"})),
        (
            "research_advisory_verify",
            json!({"finding_id": "f_1", "evidence_ids": []}),
        ),
        ("research_report_draft", json!({})),
        ("research_report_draft", json!({"finding_ids": []})),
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
        ("research_evidence_intake_review", json!({})),
        ("research_evidence_update", json!({"id": "ev_1"})),
        ("research_evidence_retention_set", json!({"program": "p"})),
        (
            "research_evidence_retention_set",
            json!({"program": "p", "retention_days": -1}),
        ),
        (
            "research_evidence_retention_set",
            json!({"program": "p", "retention_days": 30, "backup_days": 4000}),
        ),
        ("research_evidence_retention_close", json!({})),
        ("research_audit_events_list", json!({"limit": 51})),
        ("research_audit_events_list", json!({"since": -5})),
        ("research_monitor_create", json!({})),
        ("research_scope_create", json!({"program_name": "p"})),
        (
            "research_policy_version_create",
            json!({"program_name": "p"}),
        ),
        ("research_disclosure_create", json!({"channel": "github"})),
        ("research_disclosure_update", json!({"id": "dsc_1"})),
        (
            "research_disclosure_update",
            json!({"id": "dsc_1", "consent": {"by": "", "version": "v1"}}),
        ),
        (
            "research_disclosure_update",
            json!({"id": "dsc_1", "policy": {"permits": "yes"}}),
        ),
        ("research_history_get", json!({})),
        (
            "research_history_get",
            json!({"url": "https://example.com", "limit": 201}),
        ),
        // Unknown parameter must be rejected (no silent drop)
        ("research_health", json!({"extra": true})),
        ("research_advisory_findings", json!({"workspace": "other"})),
        ("research_disclosure_list", json!({"workspace": "other"})),
        (
            "research_evidence_retention_list",
            json!({"workspace": "other"}),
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

    let s1 = resolve_auth_source(Some(" direct-key "), Some("alpha"), Some(keys_str));
    assert_eq!(s1.resolve().as_deref(), Ok("direct-key"));

    let s2 = resolve_auth_source(Some("  "), Some("beta"), Some(keys_str));
    assert_eq!(s2.resolve().as_deref(), Ok(secret_b));

    let s3 = resolve_auth_source(None, Some("gamma"), Some(keys_str));
    let hint = s3.resolve().unwrap_err();
    assert!(hint.contains("gamma"));
    assert!(!hint.contains(secret_a));
    assert!(!hint.contains(secret_b));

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
async fn evidence_list_and_all_56_tools_map_cleanly() {
    let (base_url, capture) = spawn_mock_gateway().await;
    let server = McpServer::new(McpConfig::new(
        Some(&base_url),
        Some("test-secret-key".to_string()),
    ));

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

    let calls: &[(&str, Value, HttpMethod, &str)] = &[
        (
            "research_search",
            json!({"query": "rust"}),
            HttpMethod::Post,
            "/v1/research/search",
        ),
        (
            "research_fetch",
            json!({"url": "https://example.com", "max_age_s": 60}),
            HttpMethod::Post,
            "/v1/research/fetch",
        ),
        (
            "research_fetch_batch",
            json!({"urls": ["https://example.com"], "max_chars": 1000}),
            HttpMethod::Post,
            "/v1/research/fetch/batch",
        ),
        (
            "research_batch",
            json!({"urls": ["https://example.com"]}),
            HttpMethod::Post,
            "/v1/research/batch",
        ),
        (
            "research_aisa_search",
            json!({"query": "acme reviews", "limit": 5}),
            HttpMethod::Post,
            "/v1/research/aisa/search",
        ),
        (
            "research_evidence_create",
            json!({"url": "https://example.com", "title": "T"}),
            HttpMethod::Post,
            "/v1/research/evidence",
        ),
        (
            "research_evidence_search",
            json!({"query": "rust"}),
            HttpMethod::Post,
            "/v1/research/evidence/search",
        ),
        (
            "research_evidence_intake_review",
            json!({"url": "https://example.com", "synthetic": true}),
            HttpMethod::Post,
            "/v1/research/evidence/intake-review",
        ),
        (
            "research_evidence_get",
            json!({"id": "ev_1"}),
            HttpMethod::Get,
            "/v1/research/evidence/ev_1",
        ),
        (
            "research_evidence_update",
            json!({"id": "ev_1", "title": "New", "share": "team"}),
            HttpMethod::Patch,
            "/v1/research/evidence/ev_1",
        ),
        (
            "research_evidence_delete",
            json!({"id": "ev_1"}),
            HttpMethod::Delete,
            "/v1/research/evidence/ev_1",
        ),
        (
            "research_evidence_retention_list",
            json!({}),
            HttpMethod::Get,
            "/v1/research/evidence/retention",
        ),
        (
            "research_evidence_retention_set",
            json!({"program": "onedoc", "retention_days": 30, "backup_days": 14}),
            HttpMethod::Post,
            "/v1/research/evidence/retention",
        ),
        (
            "research_evidence_retention_close",
            json!({"program": "onedoc"}),
            HttpMethod::Post,
            "/v1/research/evidence/retention/close",
        ),
        (
            "research_audit_events_list",
            json!({"evidence_id": "ev_1", "limit": 10, "since": 100}),
            HttpMethod::Get,
            "/v1/research/audit-events?evidence_id=ev_1&limit=10&since=100",
        ),
        (
            "research_monitor_list",
            json!({}),
            HttpMethod::Get,
            "/v1/research/monitor",
        ),
        (
            "research_monitor_create",
            json!({"url": "https://example.com", "check_interval_s": 60}),
            HttpMethod::Post,
            "/v1/research/monitor",
        ),
        (
            "research_monitor_delete",
            json!({"id": "mon_1"}),
            HttpMethod::Delete,
            "/v1/research/monitor/mon_1",
        ),
        (
            "research_monitor_check",
            json!({"id": "mon_1"}),
            HttpMethod::Post,
            "/v1/research/monitor/mon_1/check",
        ),
        (
            "research_extract",
            json!({"urls": ["https://example.com"], "profile": "project"}),
            HttpMethod::Post,
            "/v1/research/extract",
        ),
        (
            "research_profiles_compare",
            json!({"ids": ["prof_a", "prof_b"]}),
            HttpMethod::Get,
            "/v1/research/profiles/compare?ids=prof_a%2Cprof_b",
        ),
        (
            "research_watch_list",
            json!({}),
            HttpMethod::Get,
            "/v1/research/watch",
        ),
        (
            "research_watch_create",
            json!({"kind": "page", "url": "https://example.com"}),
            HttpMethod::Post,
            "/v1/research/watch",
        ),
        (
            "research_watch_delete",
            json!({"id": "watch_1"}),
            HttpMethod::Delete,
            "/v1/research/watch/watch_1",
        ),
        (
            "research_social_x",
            json!({"query": "rustlang"}),
            HttpMethod::Post,
            "/v1/research/social/x",
        ),
        (
            "research_history",
            json!({"url": "https://example.com"}),
            HttpMethod::Post,
            "/v1/research/history",
        ),
        (
            "research_history_get",
            json!({"url": "https://example.com", "limit": 5, "collapse": "digest"}),
            HttpMethod::Get,
            "/v1/research/history?url=https%3A%2F%2Fexample.com&limit=5&collapse=digest",
        ),
        (
            "research_map",
            json!({"url": "https://example.com"}),
            HttpMethod::Post,
            "/v1/research/map",
        ),
        (
            "research_entities_merge",
            json!({"from": "ACME Inc", "into": "acme.com"}),
            HttpMethod::Post,
            "/v1/research/entities/merge",
        ),
        (
            "research_scope_list",
            json!({}),
            HttpMethod::Get,
            "/v1/research/scope",
        ),
        (
            "research_scope_create",
            json!({"program_name": "acme", "url": "https://example.com"}),
            HttpMethod::Post,
            "/v1/research/scope",
        ),
        (
            "research_scope_get",
            json!({"id": "sc_1"}),
            HttpMethod::Get,
            "/v1/research/scope/sc_1",
        ),
        (
            "research_scope_delete",
            json!({"id": "sc_1"}),
            HttpMethod::Delete,
            "/v1/research/scope/sc_1",
        ),
        (
            "research_policy_versions_list",
            json!({}),
            HttpMethod::Get,
            "/v1/research/policy-versions",
        ),
        (
            "research_policy_version_create",
            json!({"program_name": "acme", "source_url": "https://example.com/policy"}),
            HttpMethod::Post,
            "/v1/research/policy-versions",
        ),
        (
            "research_policy_version_get",
            json!({"id": "polv_1"}),
            HttpMethod::Get,
            "/v1/research/policy-versions/polv_1",
        ),
        (
            "research_auth_reviews_list",
            json!({"status": "pending"}),
            HttpMethod::Get,
            "/v1/research/authorization-reviews?status=pending",
        ),
        (
            "research_auth_review_get",
            json!({"id": "rev_1"}),
            HttpMethod::Get,
            "/v1/research/authorization-reviews/rev_1",
        ),
        (
            "research_auth_review_resolve",
            json!({"id": "rev_1", "note": "checked"}),
            HttpMethod::Post,
            "/v1/research/authorization-reviews/rev_1/resolve",
        ),
        (
            "research_advisory_scan",
            json!({"cargo_lock": "[[package]]\nname=\"a\"\nversion=\"1.0.0\""}),
            HttpMethod::Post,
            "/v1/research/advisory/scan",
        ),
        (
            "research_advisory_verify",
            json!({"finding_id": "f_1", "evidence_ids": ["ev_1"]}),
            HttpMethod::Post,
            "/v1/research/advisory/verify",
        ),
        (
            "research_advisory_findings",
            json!({"status": "temuan terverifikasi"}),
            HttpMethod::Get,
            "/v1/research/advisory/findings?status=temuan%20terverifikasi",
        ),
        (
            "research_report_draft",
            json!({"finding_ids": ["f_1"], "template": "default"}),
            HttpMethod::Post,
            "/v1/research/report/draft",
        ),
        (
            "research_summarize",
            json!({"evidence_ids": ["ev_1"]}),
            HttpMethod::Post,
            "/v1/research/summarize",
        ),
        (
            "research_triage_draft",
            json!({"finding_ids": ["f_1"]}),
            HttpMethod::Post,
            "/v1/research/triage/draft",
        ),
        (
            "research_disclosure_list",
            json!({"status": "draf siap", "channel": "github"}),
            HttpMethod::Get,
            "/v1/research/disclosure-cases?status=draf%20siap&channel=github",
        ),
        (
            "research_disclosure_create",
            json!({"channel": "github", "version": "1.0"}),
            HttpMethod::Post,
            "/v1/research/disclosure-cases",
        ),
        (
            "research_disclosure_get",
            json!({"id": "dsc_1"}),
            HttpMethod::Get,
            "/v1/research/disclosure-cases/dsc_1",
        ),
        (
            "research_disclosure_update",
            json!({"id": "dsc_1", "status": "dikirim privat", "report_id": "H1-1"}),
            HttpMethod::Patch,
            "/v1/research/disclosure-cases/dsc_1",
        ),
        (
            "research_disclosure_export",
            json!({"id": "dsc_1"}),
            HttpMethod::Post,
            "/v1/research/disclosure-cases/dsc_1/export",
        ),
        (
            "research_metrics",
            json!({}),
            HttpMethod::Get,
            "/v1/research/metrics",
        ),
    ];

    for (name, args, expected_method, expected_path) in calls {
        let spec = find_tool(name).unwrap_or_else(|| panic!("missing tool {}", name));
        let req = build_gateway_request(spec, args.as_object().unwrap())
            .unwrap_or_else(|e| panic!("failed building {}: {}", name, e));
        assert!(req.requires_auth);
        assert_eq!(req.method, *expected_method, "method mismatch for {}", name);
        assert_eq!(
            req.path_and_query, *expected_path,
            "path_and_query mismatch for {}",
            name
        );
    }

    // research_guide is unauthenticated GET with no body.
    let guide_spec = find_tool("research_guide").unwrap();
    assert_eq!(guide_spec.method, HttpMethod::Get);
    assert_eq!(guide_spec.route_template, "/v1/research/guide");
    let guide_req = build_gateway_request(guide_spec, json!({}).as_object().unwrap()).unwrap();
    assert_eq!(guide_req.method, HttpMethod::Get);
    assert_eq!(guide_req.path_and_query, "/v1/research/guide");
    assert!(!guide_req.requires_auth);
    assert_eq!(guide_req.json_body, None);

    // Verify ID-bearing POST/PATCH tools strip 'id' from JSON body and send expected body shape.
    let ev_patch = build_gateway_request(
        find_tool("research_evidence_update").unwrap(),
        json!({"id": "ev_1", "title": "Updated", "program": ""})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ev_patch.json_body,
        Some(json!({"title": "Updated", "program": ""}))
    );

    let disc_patch = build_gateway_request(
        find_tool("research_disclosure_update").unwrap(),
        json!({"id": "dsc_1", "consent": {"by": "alice", "version": "v1"}})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        disc_patch.json_body,
        Some(json!({"consent": {"by": "alice", "version": "v1"}}))
    );

    let auth_resolve_empty = build_gateway_request(
        find_tool("research_auth_review_resolve").unwrap(),
        json!({"id": "rev_1"}).as_object().unwrap(),
    )
    .unwrap();
    assert_eq!(auth_resolve_empty.json_body, Some(json!({})));

    let disc_export = build_gateway_request(
        find_tool("research_disclosure_export").unwrap(),
        json!({"id": "dsc_1"}).as_object().unwrap(),
    )
    .unwrap();
    assert_eq!(disc_export.json_body, None);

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

#[tokio::test]
async fn roundtrip_patch_delete_and_new_route_groups_over_http() {
    let (base_url, capture) = spawn_mock_gateway().await;
    let server = McpServer::new(McpConfig::new(
        Some(&base_url),
        Some("test-secret-key".to_string()),
    ));

    // PATCH /v1/research/evidence/{id} with percent-encoded id and stripped id in body
    let ev_patch_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":70,"method":"tools/call","params":{"name":"research_evidence_update","arguments":{"id":"ev 1+2","title":"Fixed","share":"team"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(ev_patch_resp["result"]["isError"], false);
    {
        let guard = capture.lock().unwrap();
        assert_eq!(guard.last_method.as_deref(), Some("PATCH"));
        assert_eq!(
            guard.last_path.as_deref(),
            Some("/v1/research/evidence/ev%201%2B2")
        );
        assert_eq!(
            guard.last_body,
            Some(json!({"title": "Fixed", "share": "team"}))
        );
    }

    // DELETE /v1/research/evidence/{id}
    let ev_del_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":"research_evidence_delete","arguments":{"id":"ev_99"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(ev_del_resp["result"]["isError"], false);
    {
        let guard = capture.lock().unwrap();
        assert_eq!(guard.last_method.as_deref(), Some("DELETE"));
        assert_eq!(
            guard.last_path.as_deref(),
            Some("/v1/research/evidence/ev_99")
        );
    }

    // PATCH /v1/research/disclosure-cases/{id}
    let disc_patch_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":72,"method":"tools/call","params":{"name":"research_disclosure_update","arguments":{"id":"dsc_7","policy":{"permits":true,"note":"ok"}}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(disc_patch_resp["result"]["isError"], false);
    {
        let guard = capture.lock().unwrap();
        assert_eq!(guard.last_method.as_deref(), Some("PATCH"));
        assert_eq!(
            guard.last_path.as_deref(),
            Some("/v1/research/disclosure-cases/dsc_7")
        );
        assert_eq!(
            guard.last_body,
            Some(json!({"policy": {"permits": true, "note": "ok"}}))
        );
    }

    // POST /v1/research/disclosure-cases/{id}/export
    let disc_export_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":73,"method":"tools/call","params":{"name":"research_disclosure_export","arguments":{"id":"dsc_7"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(disc_export_resp["result"]["isError"], false);
    {
        let guard = capture.lock().unwrap();
        assert_eq!(guard.last_method.as_deref(), Some("POST"));
        assert_eq!(
            guard.last_path.as_deref(),
            Some("/v1/research/disclosure-cases/dsc_7/export")
        );
    }

    // POST /v1/research/authorization-reviews/{id}/resolve (empty object body)
    let auth_resolve_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":74,"method":"tools/call","params":{"name":"research_auth_review_resolve","arguments":{"id":"rev_5"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(auth_resolve_resp["result"]["isError"], false);
    {
        let guard = capture.lock().unwrap();
        assert_eq!(guard.last_method.as_deref(), Some("POST"));
        assert_eq!(
            guard.last_path.as_deref(),
            Some("/v1/research/authorization-reviews/rev_5/resolve")
        );
        assert_eq!(guard.last_body, Some(json!({})));
    }

    // DELETE /v1/research/monitor/{id} and POST /v1/research/monitor/{id}/check
    let mon_del_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":75,"method":"tools/call","params":{"name":"research_monitor_delete","arguments":{"id":"mon_1"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(mon_del_resp["result"]["isError"], false);
    assert_eq!(
        capture.lock().unwrap().last_method.as_deref(),
        Some("DELETE")
    );

    let mon_chk_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":76,"method":"tools/call","params":{"name":"research_monitor_check","arguments":{"id":"mon_1"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(mon_chk_resp["result"]["isError"], false);
    assert_eq!(
        capture.lock().unwrap().last_path.as_deref(),
        Some("/v1/research/monitor/mon_1/check")
    );

    // DELETE /v1/research/watch/{id} and DELETE /v1/research/scope/{id}
    let watch_del_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"research_watch_delete","arguments":{"id":"watch_1"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(watch_del_resp["result"]["isError"], false);
    assert_eq!(
        capture.lock().unwrap().last_path.as_deref(),
        Some("/v1/research/watch/watch_1")
    );

    let scope_del_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":78,"method":"tools/call","params":{"name":"research_scope_delete","arguments":{"id":"sc_1"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(scope_del_resp["result"]["isError"], false);
    assert_eq!(
        capture.lock().unwrap().last_path.as_deref(),
        Some("/v1/research/scope/sc_1")
    );

    // GET /v1/research/advisory/findings, GET /v1/research/history, POST /v1/research/aisa/search
    let findings_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":79,"method":"tools/call","params":{"name":"research_advisory_findings","arguments":{"status":"advisori cocok"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(findings_resp["result"]["isError"], false);
    assert_eq!(
        capture
            .lock()
            .unwrap()
            .last_query
            .as_ref()
            .unwrap()
            .get("status")
            .map(String::as_str),
        Some("advisori cocok")
    );

    let hist_get_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":"research_history_get","arguments":{"url":"https://example.com","limit":10}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(hist_get_resp["result"]["isError"], false);
    assert_eq!(capture.lock().unwrap().last_method.as_deref(), Some("GET"));

    let aisa_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":81,"method":"tools/call","params":{"name":"research_aisa_search","arguments":{"query":"product complaints"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(aisa_resp["result"]["isError"], false);
    assert_eq!(
        capture.lock().unwrap().last_path.as_deref(),
        Some("/v1/research/aisa/search")
    );
}

#[test]
fn fetch_batch_forwards_blank_url_entries_for_per_item_backend_handling() {
    let spec = find_tool("research_fetch_batch").unwrap();
    let args = json!({ "urls": ["https://example.com", ""] });
    let req = build_gateway_request(spec, args.as_object().unwrap())
        .expect("blank URL entry in batch must be forwarded to backend");
    assert_eq!(req.method, HttpMethod::Post);
    assert_eq!(req.path_and_query, "/v1/research/fetch/batch");
    assert!(req.requires_auth);
    assert_eq!(
        req.json_body,
        Some(json!({ "urls": ["https://example.com", ""] }))
    );
}
