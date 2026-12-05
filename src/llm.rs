//! LLM Muse Spark Contributor (Fable phase 3) — READ-ONLY evidence
//! summarizer. The LLM only summarizes/groups/drafts from evidence
//! ALREADY stored in the gateway; it gets NO tools, NO function
//! calling, NO network access, and nothing is ever sent or submitted.
//!
//! Cost guardrails (per call): max 10 evidence items, max 2,000 chars of
//! markdown per item, temperature 0.2, max_tokens 2000, max 3 upstream
//! requests (initial + one transient-failure retry + one strict JSON
//! re-ask). The endpoint is separate and is never called from
//! search/fetch, so the main path cannot slow down because of it.
//!
//! Citation validation is enforced IN CODE, never trusted from the
//! model: the reply must be JSON {"ringkasan", "evidence_ids",
//! "belum_diketahui"}; any evidence_id the model cites that is NOT in
//! the request's input list is DISCARDED (a claim without support
//! falls). A reply that is not parseable JSON is never passed through
//! as raw text — it maps to 502 "llm_bad_output".
//!
//! The Meta API key (META_API_KEY) is a secret held only by
//! MetaMuseClient; never logged, never returned, never sent anywhere
//! other than api.meta.ai as the Authorization header. Logging records
//! only the evidence count and the prompt length — never the key and
//! never the full prompt body.

use crate::core::Deps;
use crate::store::Evidence;
use crate::upstream::UpstreamOutcome;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

pub const META_CHAT_URL: &str = "https://api.meta.ai/v1/chat/completions";
pub const MUSE_MODEL: &str = "muse-spark-1.3-contributor";
/// Local client timeout for the Meta chat call.
pub const MUSE_TIMEOUT_SECS: u64 = 120;
/// Completion token budget per call. The Muse model is a REASONING
/// model: internal reasoning tokens are billed from the SAME budget
/// (verified live 2026-11-29: a 2-evidence prompt burned 1,998
/// reasoning tokens and produced content:null with finish_reason
/// "length" at max_tokens 2,000). 8,000 leaves room for the reasoning
/// AND the JSON reply on multi-evidence prompts.
pub const MUSE_MAX_TOKENS: u32 = 8000;
pub const MUSE_TEMPERATURE: f32 = 0.2;
/// Max evidence items per summarize call (cost guardrail).
pub const MAX_EVIDENCE_PER_CALL: usize = 10;
/// Max findings per triage-draft call (cost guardrail).
pub const MAX_FINDINGS_PER_CALL: usize = 10;
/// Markdown context is cut to this many characters per evidence item.
pub const EVIDENCE_MARKDOWN_CHARS: usize = 2000;
/// Backoff before the single retry of a transient upstream failure.
pub const MUSE_RETRY_BACKOFF_MS: u64 = 500;

pub const TASK_RINGKAS: &str = "ringkas";
pub const TASK_KELOMPOKKAN: &str = "kelompokkan_duplikat";
pub const TASK_DRAF_TRIASE: &str = "draf_triase";

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// POST /v1/research/summarize body.
#[derive(Debug, Clone, Deserialize)]
pub struct SummarizeRequest {
    pub evidence_ids: Vec<String>,
    /// "ringkas" (default) | "kelompokkan_duplikat" | "draf_triase".
    #[serde(default)]
    pub task: Option<String>,
}

/// POST /v1/research/triage/draft body.
#[derive(Debug, Clone, Deserialize)]
pub struct TriageDraftRequest {
    pub finding_ids: Vec<String>,
}

/// Token usage when the Meta API reports it.
#[derive(Debug, Clone, Serialize)]
pub struct LlmUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SummarizeOutcome {
    pub ringkasan: String,
    /// Validated subset of the request's evidence_ids (model citations
    /// outside the input are discarded, never passed through).
    pub evidence_ids: Vec<String>,
    pub belum_diketahui: Vec<String>,
    /// Per-claim citations (P0 #2 (c)): every claim carries an
    /// evidence_id that is validated IN CODE against the request's
    /// input list — a claim citing an id outside the input is DISCARDED,
    /// never forwarded.
    pub claims: Vec<Claim>,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<LlmUsage>,
    /// Ids that were loaded and actually sent in the prompt.
    pub processed: Vec<String>,
    /// Ids from the request that were NOT processed, each with the
    /// reason (e.g. unknown in this workspace).
    pub skipped: Vec<SkippedSource>,
}

/// One cited claim: the claim text, the evidence row it rests on, and
/// a short quote from that evidence as the anchor.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Claim {
    pub text: String,
    pub evidence_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
}

/// One requested evidence id that was not processed, with the reason.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SkippedSource {
    pub evidence_id: String,
    pub reason: String,
}

/// Skip reason for an id that is unknown or belongs to another
/// workspace — the wording is identical on purpose (no existence leak).
pub const SKIP_REASON_NOT_FOUND: &str =
    "evidence id tidak dikenal di workspace ini (tidak ada atau milik workspace lain)";

#[derive(Debug, Clone, Serialize)]
pub struct TriageDraftOutcome {
    pub ringkasan: String,
    pub finding_ids: Vec<String>,
    pub evidence_ids: Vec<String>,
    pub belum_diketahui: Vec<String>,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<LlmUsage>,
}

/// Errors mapped by the HTTP layer (see main.rs llm_error_response).
#[derive(Debug)]
pub enum LlmError {
    /// 503 llm_not_configured — META_API_KEY empty.
    NotConfigured,
    /// 400 bad_input.
    BadInput(String),
    /// 404 not_found.
    NotFound(String),
    /// 502 llm_bad_output — reply was not parseable JSON; the raw text
    /// is never returned to the caller.
    BadOutput,
    /// 429 rate_limited.
    RateLimited { retry_after_s: Option<u64> },
    /// 504 upstream_timeout.
    Timeout,
    /// 502 upstream_error.
    Upstream(String),
}

// ---------------------------------------------------------------------------
// Backend abstraction (so unit tests use a mock, never api.meta.ai)
// ---------------------------------------------------------------------------

/// One completed LLM reply: the message content + optional usage.
pub struct MuseReply {
    pub content: String,
    pub usage: Option<LlmUsage>,
}

/// The LLM backend. Object-safe on purpose: core logic takes
/// `&dyn MuseBackend`, so tests inject a mock and the production path
/// injects MetaMuseClient. No prompt content or key is ever logged.
pub trait MuseBackend: Send + Sync {
    /// False when no API key is configured — the endpoints then return
    /// 503 llm_not_configured instead of calling anything.
    fn is_configured(&self) -> bool;
    fn complete<'a>(
        &'a self,
        prompt: &'a str,
    ) -> Pin<Box<dyn Future<Output = UpstreamOutcome<MuseReply>> + Send + 'a>>;
}

// ---------------------------------------------------------------------------
// Meta Muse client (production backend)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ChatBody {
    model: &'static str,
    messages: Vec<ChatMessage>,
    temperature: f32,
    max_tokens: u32,
}

#[derive(Serialize)]
struct ChatMessage {
    role: &'static str,
    content: String,
}

#[derive(Deserialize)]
struct ChatResponse {
    #[serde(default)]
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<ChatUsage>,
}

#[derive(Deserialize)]
struct ChatChoice {
    #[serde(default)]
    message: Option<ChatMessageOut>,
    /// "stop" | "length" | ... — "length" means the token budget ran
    /// out (content is null when reasoning consumed it all).
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ChatMessageOut {
    /// Null when the token budget was consumed by reasoning before any
    /// visible content was produced (finish_reason "length") — must
    /// decode, never fail the whole response parse.
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    refusal: Option<String>,
}

#[derive(Deserialize)]
struct ChatUsage {
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
}

pub struct MetaMuseClient {
    http: reqwest::Client,
    /// Secret; never log. Empty = LLM endpoints unavailable (503).
    api_key: String,
}

/// Blanket impl so handlers can pass the shared `Arc<MetaMuseClient>`
/// (and mocks can be shared the same way).
impl<T: MuseBackend + ?Sized> MuseBackend for std::sync::Arc<T> {
    fn is_configured(&self) -> bool {
        (**self).is_configured()
    }
    fn complete<'a>(
        &'a self,
        prompt: &'a str,
    ) -> Pin<Box<dyn Future<Output = UpstreamOutcome<MuseReply>> + Send + 'a>> {
        (**self).complete(prompt)
    }
}

impl MetaMuseClient {
    pub fn new(api_key: String) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(MUSE_TIMEOUT_SECS))
                .build()
                .expect("reqwest client"),
            api_key,
        }
    }
}

impl MuseBackend for MetaMuseClient {
    fn is_configured(&self) -> bool {
        !self.api_key.is_empty()
    }

    fn complete<'a>(
        &'a self,
        prompt: &'a str,
    ) -> Pin<Box<dyn Future<Output = UpstreamOutcome<MuseReply>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = reqwest::header::HeaderMap::new();
            // Key value never logged; HeaderValue::from_str cannot leak it.
            if let Ok(v) =
                reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.api_key))
            {
                headers.insert("authorization", v);
            }
            let body = ChatBody {
                model: MUSE_MODEL,
                messages: vec![ChatMessage {
                    role: "user",
                    content: prompt.to_string(),
                }],
                temperature: MUSE_TEMPERATURE,
                max_tokens: MUSE_MAX_TOKENS,
            };
            // send_json maps 429 -> RateLimited and timeouts; the body
            // (prompt) is never logged on failure.
            let out: UpstreamOutcome<ChatResponse> =
                crate::upstream::send_json(&self.http, META_CHAT_URL, headers, &body).await;
            out.map(|r| {
                let choice = r.choices.first();
                // A reasoning overrun (content null, finish_reason
                // "length") or a refusal lands here as EMPTY content —
                // categorized by the caller, never a decode crash.
                if let Some(c) = choice {
                    if c.message
                        .as_ref()
                        .map(|m| m.content.as_deref())
                        .unwrap_or(None)
                        .is_none_or(|s| s.is_empty())
                    {
                        tracing::warn!(
                            finish_reason = c.finish_reason.as_deref().unwrap_or(""),
                            refused = c
                                .message
                                .as_ref()
                                .and_then(|m| m.refusal.as_deref())
                                .map(|x| !x.is_empty())
                                .unwrap_or(false),
                            "llm muse empty content"
                        );
                    }
                }
                let content = choice
                    .and_then(|c| c.message.as_ref())
                    .and_then(|m| m.content.clone())
                    .unwrap_or_default();
                let usage = r
                    .usage
                    .and_then(|u| match (u.prompt_tokens, u.completion_tokens) {
                        (Some(input), Some(output)) => Some(LlmUsage {
                            input_tokens: input,
                            output_tokens: output,
                        }),
                        _ => None,
                    });
                MuseReply { content, usage }
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Prompt construction
// ---------------------------------------------------------------------------

/// Cut to at most `max` characters on a char boundary (markdown may be
/// multibyte; slicing at a byte index could panic or split a grapheme).
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn task_instruction(task: &str) -> &'static str {
    match task {
        TASK_KELOMPOKKAN => {
            "kelompokkan evidence yang membahas hal yang sama atau tumpang tindih \
             (duplikat), sebutkan evidence_id di tiap kelompok"
        }
        TASK_DRAF_TRIASE => {
            "draf bagian triase keamanan (potensi severity, dampak, dan langkah \
             verifikasi lanjutan yang masih perlu dicek) dari evidence di bawah"
        }
        _ => "ringkas evidence di bawah secara padat dan faktual",
    }
}

/// Build the full prompt. `finding_lines` is only used by the triage
/// draft path (phase 2 findings context). Only the truncated evidence
/// travels in the prompt — and only evidence the agent explicitly
/// asked to summarize; nothing else leaves the gateway.
pub fn build_prompt(task: &str, finding_lines: &[String], evidence: &[Evidence]) -> String {
    let mut p = String::new();
    p.push_str("Kamu adalah asisten periset keamanan. Tugas: ");
    p.push_str(task_instruction(task));
    p.push_str(".\n\nAturan wajib (tidak ada pengecualian):\n");
    p.push_str(
        "1. Jawab HANYA satu objek JSON valid, tanpa teks lain, tanpa markdown di sekitarnya:\n",
    );
    p.push_str("   {\"ringkasan\": \"...\", \"evidence_ids\": [\"ev_...\"], \"belum_diketahui\": [\"...\"], \"claims\": [{\"text\": \"...\", \"evidence_id\": \"ev_...\", \"quote\": \"...\"}]}\n");
    p.push_str("2. ringkasan: HANYA dari evidence yang diberikan di bawah. Jangan mengarang, jangan menambahkan pengetahuan luar.\n");
    p.push_str("3. evidence_ids: HANYA id dari daftar evidence yang diberikan di bawah. Jangan membuat id baru.\n");
    p.push_str("4. belum_diketahui: daftar singkat hal yang TIDAK dapat diketahui dari evidence ini (bila tidak ada, gunakan array kosong).\n");
    p.push_str("5. claims: klaim-klaim faktual utama dari evidence; tiap klaim WAJIB membawa evidence_id dari daftar di bawah (jangan pernah mengarang id) dan \"quote\" berupa kutipan pendek (maksimal sekitar 200 karakter) yang menopang klaim itu, disalin dari evidence yang bersangkutan. Bila tidak ada klaim yang bisa ditopang, gunakan array kosong.\n");
    p.push_str("6. Bila sebuah evidence ditandai \"dipotong\", isinya TIDAK lengkap — jangan membuat klaim tentang bagian yang tidak terlihat, dan sebutkan keterbatasan itu di belum_diketahui bila relevan.\n");
    p.push_str("7. Kamu TIDAK punya tools, TIDAK ada function calling, TIDAK ada akses network. Ini murni merangkum teks.\n\n");

    if !finding_lines.is_empty() {
        p.push_str("TEMUAN TRIASE (konteks dari sistem triase bug bounty):\n");
        for line in finding_lines {
            p.push_str("- ");
            p.push_str(line);
            p.push('\n');
        }
        p.push('\n');
    }

    p.push_str(&format!(
        "EVIDENCE ({} item; markdown dipotong maks {} karakter/item):\n",
        evidence.len(),
        EVIDENCE_MARKDOWN_CHARS
    ));
    for ev in evidence {
        p.push_str(&format!(
            "\n### [{}] {}\n",
            ev.id,
            ev.title.clone().unwrap_or_default()
        ));
        p.push_str(&format!("url: {}\n", ev.url));
        if let Some(snippet) = &ev.snippet {
            if !snippet.is_empty() {
                p.push_str(&format!("snippet: {}\n", snippet));
            }
        }
        p.push_str(&format!("fetched_at: {}\n", ev.fetched_at));
        // Completeness marker so the model knows the context was cut
        // (its belum_diketahui/claims must respect it). None = legacy
        // capture stored before the flag existed: unknown, never
        // claimed complete (P1 cache fix).
        match ev.truncated {
            Some(true) => {
                p.push_str(&format!(
                    "markdown (capture dipotong; konten TIDAK lengkap, maks {} karakter/item):\n",
                    EVIDENCE_MARKDOWN_CHARS
                ));
            }
            Some(false) => p.push_str("markdown:\n"),
            None => p.push_str(
                "markdown (status kelengkapan capture TIDAK DIKETAHUI — capture lama sebelum flag tersimpan; jangan asumsikan lengkap):\n",
            ),
        }
        let md = truncate_chars(&ev.markdown, EVIDENCE_MARKDOWN_CHARS);
        if md.chars().count() < ev.markdown.chars().count() && ev.truncated != Some(true) {
            // Cut by the PROMPT budget (not flagged on the capture):
            // still honest about what the model actually sees.
            p.push_str(&format!(
                "(dipotong pada {} karakter untuk prompt; konten tidak lengkap)\n",
                EVIDENCE_MARKDOWN_CHARS
            ));
        }
        p.push_str(&md);
        p.push_str("\n\n");
    }
    p.push_str("Jawab sekarang dengan JSON tersebut.");
    p
}

// ---------------------------------------------------------------------------
// Output parsing + citation validation (enforced in code)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LlmJson {
    ringkasan: String,
    #[serde(default)]
    evidence_ids: Vec<String>,
    #[serde(default)]
    belum_diketahui: Vec<String>,
    #[serde(default)]
    claims: Vec<LlmClaimJson>,
}

#[derive(Debug, Deserialize)]
struct LlmClaimJson {
    text: String,
    #[serde(default)]
    evidence_id: String,
    #[serde(default)]
    quote: Option<String>,
}

/// A model sometimes wraps the JSON in a fenced code block; strip ONE
/// such wrapper so a valid JSON reply still parses. Anything else that
/// is not JSON stays a parse failure (502 llm_bad_output) — the raw
/// text is NEVER returned to the caller.
fn strip_code_fence(raw: &str) -> &str {
    let t = raw.trim();
    let Some(inner) = t.strip_prefix("```") else {
        return t;
    };
    let Some(body) = inner.strip_suffix("```") else {
        return t;
    };
    // Drop the opening fence line when it is a bare language tag
    // (```json), keeping the JSON body intact.
    let body = match body.find('\n') {
        Some(i) if body[..i].chars().all(|c| c.is_ascii_alphanumeric()) => &body[i + 1..],
        _ => body,
    };
    body.trim()
}

/// Repair-parse: find the first balanced JSON object embedded in
/// surrounding prose (a model habit like "Sure! Here is the JSON:
/// {...}"). Tracks brace depth and string escapes so braces inside
/// strings do not confuse the scan. Returns None when no complete
/// object is present. The extracted slice is parsed by the caller; the
/// raw text is never returned to the caller.
fn extract_json_object(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start {
                        return Some(&raw[s..=i]);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// The validated reply: model output with citations intersected with
/// the request's input ids.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedOutput {
    pub ringkasan: String,
    pub evidence_ids: Vec<String>,
    pub belum_diketahui: Vec<String>,
    pub claims: Vec<Claim>,
}

/// Parse the model reply and validate citations. `allowed` is the exact
/// list of evidence ids that were sent in the prompt: any evidence_id
/// in the reply that is NOT in `allowed` is DISCARDED (a claim without
/// support falls — it is dropped, never forwarded). A reply that is a
/// fenced block or has JSON embedded in prose still parses (repair
/// path); anything else returns None (caller maps to 502
/// llm_bad_output and may re-ask once with a stricter instruction).
pub fn parse_llm_output(raw: &str, allowed: &[String]) -> Option<ValidatedOutput> {
    let stripped = strip_code_fence(raw);
    let candidates: [Option<&str>; 2] = [Some(stripped), extract_json_object(raw)];
    for candidate in candidates.into_iter().flatten() {
        if let Some(parsed) = parse_llm_candidate(candidate, allowed) {
            return Some(parsed);
        }
    }
    None
}

/// Parse one JSON candidate with citation validation applied.
fn parse_llm_candidate(candidate: &str, allowed: &[String]) -> Option<ValidatedOutput> {
    let parsed: LlmJson = serde_json::from_str(candidate).ok()?;
    let allowed_set: std::collections::HashSet<&String> = allowed.iter().collect();
    let evidence_ids = parsed
        .evidence_ids
        .into_iter()
        .filter(|id| allowed_set.contains(id))
        .collect();
    // Claims citing an id outside the input are DISCARDED entirely (a
    // claim without support falls) — ids are never invented or remapped.
    let claims = parsed
        .claims
        .into_iter()
        .filter(|c| !c.text.trim().is_empty() && allowed_set.contains(&c.evidence_id))
        .map(|c| Claim {
            text: c.text,
            evidence_id: c.evidence_id,
            quote: c.quote.filter(|q| !q.trim().is_empty()),
        })
        .collect();
    Some(ValidatedOutput {
        ringkasan: parsed.ringkasan,
        evidence_ids,
        belum_diketahui: parsed.belum_diketahui,
        claims,
    })
}

// ---------------------------------------------------------------------------
// Core logic
// ---------------------------------------------------------------------------

/// Normalize + validate the task parameter (default "ringkas").
fn normalize_task(task: Option<&str>) -> Result<&'static str, LlmError> {
    match task.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(TASK_RINGKAS),
        Some(TASK_RINGKAS) => Ok(TASK_RINGKAS),
        Some(TASK_KELOMPOKKAN) => Ok(TASK_KELOMPOKKAN),
        Some(TASK_DRAF_TRIASE) => Ok(TASK_DRAF_TRIASE),
        Some(other) => Err(LlmError::BadInput(format!(
            "task tidak dikenal: \"{}\" (harus \"{}\", \"{}\", atau \"{}\")",
            other, TASK_RINGKAS, TASK_KELOMPOKKAN, TASK_DRAF_TRIASE
        ))),
    }
}

/// Load + workspace-scope the requested evidence. An id that does not
/// exist under the requesting agent's workspace is SKIPPED with a
/// reason (unknown and foreign-workspace ids are indistinguishable —
/// no existence leak); a call in which NO id resolves is a 400.
/// The loaded evidence, the processed ids, and the per-id skip reasons.
type LoadedEvidence = (Vec<Evidence>, Vec<String>, Vec<SkippedSource>);

fn load_evidence(deps: &Deps<'_>, ids: &[String]) -> Result<LoadedEvidence, LlmError> {
    let mut evidence = Vec::with_capacity(ids.len());
    let mut processed: Vec<String> = Vec::with_capacity(ids.len());
    let mut skipped: Vec<SkippedSource> = Vec::new();
    for id in ids {
        match deps.store.evidence_get(id) {
            Some(e) if e.workspace == deps.agent => {
                // The evidence content is exported into the LLM prompt —
                // record it (who/which version/when, never the content).
                deps.store
                    .audit_event_put(
                        deps.agent,
                        &e.id,
                        crate::store::AUDIT_ACTION_EXPORT,
                        deps.agent,
                    )
                    .map_err(|e| LlmError::Upstream(format!("audit store failure: {}", e)))?;
                evidence.push(e);
                processed.push(id.clone());
            }
            _ => skipped.push(SkippedSource {
                evidence_id: id.clone(),
                reason: SKIP_REASON_NOT_FOUND.to_string(),
            }),
        }
    }
    Ok((evidence, processed, skipped))
}

/// Collect the (deduped) evidence ids linked to the given findings.
fn linked_evidence_ids(findings: &[crate::triage::FindingView]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for f in findings {
        for id in &f.joined.evidence_ids {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    ids
}

/// Normalize the id list: trim, drop empties, reject duplicates beyond
/// the per-call cap.
fn normalize_ids(ids: &[String], cap: usize, what: &str) -> Result<Vec<String>, LlmError> {
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        let id = id.trim();
        if id.is_empty() {
            return Err(LlmError::BadInput(format!("{} berisi id kosong", what)));
        }
        if !out.iter().any(|x| x == id) {
            out.push(id.to_string());
        }
    }
    if out.is_empty() {
        return Err(LlmError::BadInput(format!(
            "{} wajib diisi (minimal satu id)",
            what
        )));
    }
    if out.len() > cap {
        return Err(LlmError::BadInput(format!(
            "terlalu banyak {}: {} (maks {} per panggilan)",
            what,
            out.len(),
            cap
        )));
    }
    Ok(out)
}

/// Shared call path: build prompt, call the backend (one retry for a
/// transient upstream failure), validate output, and on an unparseable
/// reply ask ONE strict re-ask before giving up. Only the evidence
/// count, prompt length, attempt number and failure CATEGORY are
/// logged — never the key, never the prompt body, never the reply.
async fn run_backend(
    backend: &dyn MuseBackend,
    task: &str,
    finding_lines: &[String],
    evidence: &[Evidence],
    allowed_ids: &[String],
) -> Result<(ValidatedOutput, Option<LlmUsage>), LlmError> {
    if !backend.is_configured() {
        return Err(LlmError::NotConfigured);
    }
    let prompt = build_prompt(task, finding_lines, evidence);

    // Phase A: up to 2 upstream attempts (initial + one retry when the
    // failure is transient: timeout, transport, upstream 5xx).
    let mut reply: Option<MuseReply> = None;
    for attempt in 1u32..=2 {
        tracing::info!(
            task = task,
            attempt = attempt,
            evidence_count = evidence.len(),
            prompt_chars = prompt.chars().count(),
            "llm muse call"
        );
        match backend.complete(&prompt).await {
            UpstreamOutcome::Ok(r) => {
                reply = Some(r);
                break;
            }
            outcome => {
                let category = outcome_category(&outcome);
                if attempt == 1 && is_transient(&outcome) {
                    tracing::warn!(
                        task = task,
                        attempt = attempt,
                        category = %category,
                        evidence_count = evidence.len(),
                        "llm muse failure (transient, retrying)"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(MUSE_RETRY_BACKOFF_MS))
                        .await;
                    continue;
                }
                tracing::warn!(
                    task = task,
                    attempt = attempt,
                    category = %category,
                    evidence_count = evidence.len(),
                    "llm muse failure"
                );
                return Err(outcome_error(outcome));
            }
        }
    }
    let reply = reply.expect("a successful attempt always sets reply");

    // Phase B: parse (code-fence strip + embedded-JSON repair). One
    // strict re-ask when nothing parses; a second bad reply is 502
    // llm_bad_output — the raw text is NEVER returned to the caller.
    if let Some(validated) = parse_llm_output(&reply.content, allowed_ids) {
        return Ok((validated, reply.usage));
    }
    tracing::warn!(
        task = task,
        attempt = 3,
        category = "bad_output",
        evidence_count = evidence.len(),
        "llm muse failure (unparseable reply, re-asking)"
    );
    let strict = strict_reask_prompt(&prompt);
    match backend.complete(&strict).await {
        UpstreamOutcome::Ok(r) => match parse_llm_output(&r.content, allowed_ids) {
            Some(validated) => Ok((validated, r.usage)),
            None => {
                tracing::warn!(
                    task = task,
                    attempt = 3,
                    category = "bad_output",
                    evidence_count = evidence.len(),
                    "llm muse failure (unparseable after re-ask)"
                );
                Err(LlmError::BadOutput)
            }
        },
        outcome => {
            tracing::warn!(
                task = task,
                attempt = 3,
                category = %outcome_category(&outcome),
                evidence_count = evidence.len(),
                "llm muse failure (re-ask)"
            );
            Err(outcome_error(outcome))
        }
    }
}

/// Short failure category for logging. Category only — never the
/// reply body, never the prompt, never the key.
fn outcome_category<T>(outcome: &UpstreamOutcome<T>) -> String {
    match outcome {
        UpstreamOutcome::Ok(_) => "ok".to_string(),
        UpstreamOutcome::RateLimited { .. } => "rate_limited".to_string(),
        UpstreamOutcome::QuotaExhausted => "quota_exhausted".to_string(),
        UpstreamOutcome::Timeout => "timeout".to_string(),
        UpstreamOutcome::Status { status, .. } => format!("status_{}", status),
        UpstreamOutcome::Transport(_) => "transport".to_string(),
    }
}

/// Transient failures worth one retry: upstream 5xx, transport errors,
/// timeouts. 429 (own bucket), 402 and other 4xx fail immediately.
fn is_transient<T>(outcome: &UpstreamOutcome<T>) -> bool {
    match outcome {
        UpstreamOutcome::Timeout | UpstreamOutcome::Transport(_) => true,
        UpstreamOutcome::Status { status, .. } => (500..600).contains(status),
        _ => false,
    }
}

/// Map a failed upstream attempt to its LlmError variant.
fn outcome_error(outcome: UpstreamOutcome<MuseReply>) -> LlmError {
    match outcome {
        UpstreamOutcome::Ok(_) => unreachable!("called only on a failed attempt"),
        UpstreamOutcome::RateLimited { retry_after_s } => LlmError::RateLimited { retry_after_s },
        UpstreamOutcome::Timeout => LlmError::Timeout,
        UpstreamOutcome::QuotaExhausted => LlmError::Upstream("muse quota exhausted".into()),
        UpstreamOutcome::Status { status, .. } => {
            LlmError::Upstream(format!("muse upstream status {}", status))
        }
        UpstreamOutcome::Transport(e) => {
            LlmError::Upstream(format!("muse transport failure: {}", e))
        }
    }
}

/// The strict re-ask prompt: the original prompt (evidence context
/// included) plus an instruction that the previous reply was discarded
/// because it was not JSON and the answer must be ONLY the JSON object.
fn strict_reask_prompt(prompt: &str) -> String {
    let mut p = String::with_capacity(prompt.len() + 320);
    p.push_str(prompt);
    p.push_str(
        "\n\nBALASAN SEBELUMNYA BUKAN JSON VALID dan sudah dibuang. \
         Jawab ULANG sekarang. Keluarkan HANYA satu objek JSON valid — \
         tanpa kalimat pembuka, tanpa kalimat penutup, tanpa blok kode \
         markdown — dengan bentuk persis: \
         {\"ringkasan\": \"...\", \"evidence_ids\": [\"ev_...\"], \
         \"belum_diketahui\": [\"...\"], \"claims\": [{\"text\": \"...\", \
         \"evidence_id\": \"ev_...\", \"quote\": \"...\"}]}\n",
    );
    p
}

/// POST /v1/research/summarize {evidence_ids[], task?}.
pub async fn summarize(
    backend: &dyn MuseBackend,
    deps: &Deps<'_>,
    req: &SummarizeRequest,
) -> Result<SummarizeOutcome, LlmError> {
    let task = normalize_task(req.task.as_deref())?;
    let ids = normalize_ids(&req.evidence_ids, MAX_EVIDENCE_PER_CALL, "evidence_ids")?;
    let (evidence, processed, skipped) = load_evidence(deps, &ids)?;
    if evidence.is_empty() {
        return Err(LlmError::BadInput(
            "tidak ada evidence id yang dapat diproses (semua tidak dikenal di workspace ini)"
                .into(),
        ));
    }
    let (validated, usage) = run_backend(backend, task, &[], &evidence, &processed).await?;
    Ok(SummarizeOutcome {
        ringkasan: validated.ringkasan,
        evidence_ids: validated.evidence_ids,
        belum_diketahui: validated.belum_diketahui,
        claims: validated.claims,
        model: MUSE_MODEL.to_string(),
        usage,
        processed,
        skipped,
    })
}

/// POST /v1/research/triage/draft {finding_ids[]} — phase 2 findings +
/// their linked evidence, summarized with task "draf_triase". A finding
/// that does not exist in the workspace is a 404; findings without ANY
/// linked evidence are rejected (nothing for the LLM to support a
/// draft from — verify evidence first).
pub async fn triage_draft(
    backend: &dyn MuseBackend,
    deps: &Deps<'_>,
    req: &TriageDraftRequest,
) -> Result<TriageDraftOutcome, LlmError> {
    if !backend.is_configured() {
        return Err(LlmError::NotConfigured);
    }
    let finding_ids = normalize_ids(&req.finding_ids, MAX_FINDINGS_PER_CALL, "finding_ids")?;
    let mut views = Vec::with_capacity(finding_ids.len());
    for fid in &finding_ids {
        let view = crate::triage::finding_view(deps, fid)
            .ok_or_else(|| LlmError::NotFound(format!("finding {} not found", fid)))?;
        views.push(view);
    }
    let evidence_ids = linked_evidence_ids(&views);
    if evidence_ids.is_empty() {
        return Err(LlmError::BadInput(
            "tidak ada evidence terlink pada finding ini — verifikasi dulu lewat \
             /v1/research/advisory/verify"
                .into(),
        ));
    }
    if evidence_ids.len() > MAX_EVIDENCE_PER_CALL {
        return Err(LlmError::BadInput(format!(
            "terlalu banyak evidence terlink: {} (maks {} per panggilan)",
            evidence_ids.len(),
            MAX_EVIDENCE_PER_CALL
        )));
    }
    // Re-check every linked id against the evidence store (workspace
    // scoped): a deleted evidence row is dropped, not guessed at.
    let mut evidence = Vec::with_capacity(evidence_ids.len());
    let mut allowed = Vec::with_capacity(evidence_ids.len());
    for id in &evidence_ids {
        match deps.store.evidence_get(id) {
            Some(e) if e.workspace == deps.agent => {
                // Exported into the LLM prompt — record the audit
                // event (no content, per the audit-log rule).
                deps.store
                    .audit_event_put(
                        deps.agent,
                        &e.id,
                        crate::store::AUDIT_ACTION_EXPORT,
                        deps.agent,
                    )
                    .map_err(|e| LlmError::Upstream(format!("audit store failure: {}", e)))?;
                allowed.push(id.clone());
                evidence.push(e);
            }
            _ => {} // stale link: dropped from the prompt
        }
    }
    if evidence.is_empty() {
        return Err(LlmError::BadInput(
            "evidence terlink tidak ditemukan lagi di evidence store".into(),
        ));
    }
    let finding_lines: Vec<String> = views
        .iter()
        .map(|f| {
            format!(
                "finding {} ({} {} versi {}, status \"{}\", severity {}, cve {}, kev {})",
                f.joined.id,
                f.joined.advisory_id,
                f.joined.package,
                f.joined.installed_version,
                f.joined.status,
                f.joined.severity.clone().unwrap_or_else(|| "-".into()),
                f.joined.cve_id.clone().unwrap_or_else(|| "-".into()),
                f.kev
            )
        })
        .collect();
    let (validated, usage) = run_backend(
        backend,
        TASK_DRAF_TRIASE,
        &finding_lines,
        &evidence,
        &allowed,
    )
    .await?;
    Ok(TriageDraftOutcome {
        ringkasan: validated.ringkasan,
        finding_ids,
        evidence_ids: validated.evidence_ids,
        belum_diketahui: validated.belum_diketahui,
        model: MUSE_MODEL.to_string(),
        usage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Deps, FetchFlight};
    use crate::metrics::Metrics;
    use crate::store::Store;
    use crate::store::EVIDENCE_VISIBILITY_PRIVATE;
    use crate::upstream::{FirecrawlClient, SearchProviderClient};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Same shape as the other harnesses: unconfigured providers + a
    /// temp DB — NOTHING here touches the network.
    struct TestHarness {
        search: SearchProviderClient,
        firecrawl: FirecrawlClient,
        direct: crate::upstream::DirectFetchClient,
        store: Store,
        limits: crate::auth::UpstreamLimits,
        metrics: Metrics,
        flight: FetchFlight,
    }

    impl TestHarness {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("rgw-llm-{}-{}.db", tag, std::process::id()));
            let _ = std::fs::remove_file(&path);
            TestHarness {
                search: SearchProviderClient::new(String::new(), String::new(), String::new()),
                firecrawl: FirecrawlClient::new(Vec::new()),
                direct: crate::upstream::DirectFetchClient::new(),
                store: Store::open(path.to_str().unwrap()).unwrap(),
                limits: crate::auth::UpstreamLimits::new(),
                metrics: Metrics::new(),
                flight: FetchFlight::new(),
            }
        }

        fn deps(&self) -> Deps<'_> {
            Deps {
                search: &self.search,
                firecrawl: &self.firecrawl,
                direct: &self.direct,
                store: &self.store,
                limits: &self.limits,
                metrics: &self.metrics,
                singleflight: &self.flight,
                agent: "tester",
                enforce_public_targets: false,
            }
        }
    }

    /// Mock LLM backend: canned reply, call counter. Never any network.
    struct MockMuse {
        configured: bool,
        reply: String,
        usage: Option<LlmUsage>,
        calls: AtomicUsize,
    }

    impl MockMuse {
        fn ok(reply: &str) -> Self {
            MockMuse {
                configured: true,
                reply: reply.to_string(),
                usage: Some(LlmUsage {
                    input_tokens: 1200,
                    output_tokens: 340,
                }),
                calls: AtomicUsize::new(0),
            }
        }
        fn unconfigured() -> Self {
            MockMuse {
                configured: false,
                reply: String::new(),
                usage: None,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl MuseBackend for MockMuse {
        fn is_configured(&self) -> bool {
            self.configured
        }
        fn complete<'a>(
            &'a self,
            _prompt: &'a str,
        ) -> Pin<Box<dyn Future<Output = UpstreamOutcome<MuseReply>> + Send + 'a>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let reply = self.reply.clone();
            let usage = self.usage.clone();
            Box::pin(async move {
                UpstreamOutcome::Ok(MuseReply {
                    content: reply,
                    usage,
                })
            })
        }
    }

    /// Scripted mock: one step per call, in order (call 1, 2, 3...).
    /// Used by the retry / re-ask regression tests. Never any network.
    /// When the script runs out, the last step repeats (so a call-count
    /// mismatch shows up as a wrong outcome, not a hang).
    #[derive(Clone)]
    enum Step {
        Ok(String),
        RateLimited(Option<u64>),
        Timeout,
        QuotaExhausted,
        Status(u16),
        Transport,
    }

    struct ScriptedMuse {
        steps: std::sync::Mutex<Vec<Step>>,
        calls: AtomicUsize,
    }

    impl ScriptedMuse {
        fn new(steps: Vec<Step>) -> Self {
            ScriptedMuse {
                steps: std::sync::Mutex::new(steps),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl MuseBackend for ScriptedMuse {
        fn is_configured(&self) -> bool {
            true
        }
        fn complete<'a>(
            &'a self,
            _prompt: &'a str,
        ) -> Pin<Box<dyn Future<Output = UpstreamOutcome<MuseReply>> + Send + 'a>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let step = {
                let mut steps = self.steps.lock().unwrap();
                if steps.len() > 1 {
                    steps.remove(0)
                } else {
                    steps.last().cloned().unwrap_or(Step::Transport)
                }
            };
            Box::pin(async move {
                match step {
                    Step::Ok(content) => UpstreamOutcome::Ok(MuseReply {
                        content,
                        usage: Some(LlmUsage {
                            input_tokens: 1200,
                            output_tokens: 340,
                        }),
                    }),
                    Step::RateLimited(retry_after_s) => {
                        UpstreamOutcome::RateLimited { retry_after_s }
                    }
                    Step::Timeout => UpstreamOutcome::Timeout,
                    Step::QuotaExhausted => UpstreamOutcome::QuotaExhausted,
                    Step::Status(status) => UpstreamOutcome::Status {
                        status,
                        error: None,
                    },
                    Step::Transport => {
                        UpstreamOutcome::Transport("scripted transport failure".into())
                    }
                }
            })
        }
    }

    fn ev(h: &TestHarness, markdown: &str) -> String {
        h.store
            .evidence_put(
                "tester",
                markdown,
                "https://example.com/a",
                None,
                Some("Judul Evidence"),
                Some("potongan snippet"),
                None,
                "search",
                markdown,
                None, // truncated: not under test here
            )
            .unwrap()
    }

    // ---------------------------------------------------------------------
    // Endpoint guardrails
    // ---------------------------------------------------------------------

    /// Evidence ids that are unknown (or belong to another workspace —
    /// indistinguishable by design) are SKIPPED, never fabricated; when
    /// NO requested id resolves the call is a 400 and the LLM is never
    /// called. A mixed request still summarizes the resolvable subset.
    #[tokio::test]
    async fn unknown_evidence_ids_rejected_or_skipped_never_invented() {
        let h = TestHarness::new("unknown-id");
        let id = ev(&h, "isi evidence");
        // Same content, different workspace: not visible to "tester".
        let other_ws = h
            .store
            .evidence_put(
                "agent-lain",
                "isi evidence lain",
                "https://example.com/b",
                None,
                None,
                None,
                None,
                "search",
                "isi evidence lain",
                None, // truncated: not under test here
            )
            .unwrap();
        let muse =
            MockMuse::ok("{\"ringkasan\":\"ok\",\"evidence_ids\":[],\"belum_diketahui\":[]}");

        // A request in which NO id resolves -> 400, LLM never called.
        for ids in [
            vec!["ev_000000000000".to_string()],
            vec![other_ws.clone()],
            (0..11)
                .map(|i| format!("ev_{:012x}", i))
                .collect::<Vec<_>>(),
            vec![],
        ] {
            let err = summarize(
                &muse,
                &h.deps(),
                &SummarizeRequest {
                    evidence_ids: ids,
                    task: None,
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, LlmError::BadInput(_)), "got {:?}", err);
        }
        assert_eq!(muse.calls.load(Ordering::SeqCst), 0, "LLM never called");

        // Mixed known + unknown (+ foreign-workspace) -> 200 with the
        // resolvable subset processed and BOTH bad ids skipped.
        let muse = MockMuse::ok(&format!(
            "{{\"ringkasan\":\"ringkasan campuran\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[]}}",
            id
        ));
        let out = summarize(
            &muse,
            &h.deps(),
            &SummarizeRequest {
                evidence_ids: vec![id.clone(), "ev_000000000000".to_string(), other_ws.clone()],
                task: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(out.processed, vec![id.clone()]);
        assert_eq!(
            out.skipped,
            vec![
                SkippedSource {
                    evidence_id: "ev_000000000000".into(),
                    reason: SKIP_REASON_NOT_FOUND.into(),
                },
                SkippedSource {
                    evidence_id: h.store.evidence_list("agent-lain", 10, None).unwrap().0[0]
                        .id
                        .clone(),
                    reason: SKIP_REASON_NOT_FOUND.into(),
                },
            ]
        );
        assert_eq!(out.evidence_ids, vec![id.clone()], "processed id cited");

        // Unknown task -> 400 too (before anything is loaded).
        let err = summarize(
            &muse,
            &h.deps(),
            &SummarizeRequest {
                evidence_ids: vec![id],
                task: Some("tulis_puisi".into()),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LlmError::BadInput(_)), "got {:?}", err);
    }

    /// META_API_KEY empty -> 503 llm_not_configured (never a crash, and
    /// the upstream is never contacted).
    #[tokio::test]
    async fn unconfigured_backend_is_503_not_configured() {
        let h = TestHarness::new("unconfigured");
        let id = ev(&h, "isi evidence");
        let muse = MockMuse::unconfigured();
        let err = summarize(
            &muse,
            &h.deps(),
            &SummarizeRequest {
                evidence_ids: vec![id],
                task: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LlmError::NotConfigured));
        assert_eq!(muse.calls.load(Ordering::SeqCst), 0, "no upstream call");
        // Same guard for the triage draft path.
        let err = triage_draft(
            &muse,
            &h.deps(),
            &TriageDraftRequest {
                finding_ids: vec!["fnd_000000000000".into()],
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LlmError::NotConfigured));
        // The real client reports unconfigured exactly on an empty key.
        assert!(!MetaMuseClient::new(String::new()).is_configured());
        assert!(MetaMuseClient::new("some-key".into()).is_configured());
    }

    // ---------------------------------------------------------------------
    // Output parsing + citation validation
    // ---------------------------------------------------------------------

    /// Valid JSON parses; a broken reply is 502 llm_bad_output (the
    /// raw text is never passed through); ids outside the input list
    /// are DISCARDED, in-list ids survive.
    #[tokio::test]
    async fn llm_output_parsed_and_citations_validated() {
        let allowed = vec!["ev_aaaa11111111".to_string(), "ev_bbbb22222222".to_string()];

        // Valid JSON, one allowed id, one invented id, one out-of-input
        // id -> only the allowed one survives.
        let raw = "{\"ringkasan\":\"dua evidence saling melengkapi\",\
                    \"evidence_ids\":[\"ev_aaaa11111111\",\"ev_karang999999\",\"ev_bbbb22222222\"],\
                    \"belum_diketahui\":[\"versi pasti paket\"]}";
        let out = parse_llm_output(raw, &allowed).expect("valid JSON");
        assert_eq!(out.ringkasan, "dua evidence saling melengkapi");
        assert_eq!(
            out.evidence_ids,
            vec!["ev_aaaa11111111".to_string(), "ev_bbbb22222222".to_string()]
        );
        assert_eq!(out.belum_diketahui, vec!["versi pasti paket".to_string()]);

        // A fenced JSON block still parses (common model habit).
        let fenced = "```json\n{\"ringkasan\":\"r\",\"evidence_ids\":[\"ev_aaaa11111111\"],\"belum_diketahui\":[]}\n```";
        let out = parse_llm_output(fenced, &allowed).expect("fenced JSON");
        assert_eq!(out.ringkasan, "r");
        assert_eq!(out.evidence_ids, vec!["ev_aaaa11111111".to_string()]);

        // Broken output -> 502, never raw text.
        for bad in [
            "maaf, saya tidak bisa merangkum",
            "{\"ringkasan\": \"tidak ditutup\"",
            "",
        ] {
            assert!(
                parse_llm_output(bad, &allowed).is_none(),
                "should fail: {}",
                bad
            );
        }

        // Full endpoint flow with a mock: broken reply -> BadOutput (502),
        // and the response carries only validated fields + usage.
        let h = TestHarness::new("parse");
        ev(&h, "isi evidence");
        let ids: Vec<String> = h
            .store
            .evidence_list("tester", 10, None)
            .unwrap()
            .0
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(ids.len(), 1);

        let bad = MockMuse::ok("ini bukan JSON sama sekali");
        let err = summarize(
            &bad,
            &h.deps(),
            &SummarizeRequest {
                evidence_ids: ids.clone(),
                task: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LlmError::BadOutput), "got {:?}", err);
        // Initial attempt + one strict re-ask; both bad -> 502 envelope.
        assert_eq!(bad.calls.load(Ordering::SeqCst), 2, "LLM called twice");

        let good = MockMuse::ok(&format!(
            "{{\"ringkasan\":\"ringkasan uji\",\"evidence_ids\":[\"{}\",\"ev_karang88888888\"],\"belum_diketahui\":[\"x\"]}}",
            ids[0]
        ));
        let first_id = ids[0].clone();
        let out = summarize(
            &good,
            &h.deps(),
            &SummarizeRequest {
                evidence_ids: ids,
                task: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(out.ringkasan, "ringkasan uji");
        assert_eq!(
            out.evidence_ids,
            vec![first_id],
            "invented id dropped; input id kept"
        );
        assert_eq!(out.belum_diketahui, vec!["x".to_string()]);
        assert_eq!(out.model, MUSE_MODEL);
        let usage = out.usage.expect("usage reported");
        assert_eq!(usage.input_tokens, 1200);
        assert_eq!(usage.output_tokens, 340);
    }

    /// Markdown longer than 2000 chars is cut in the prompt (cost
    /// guardrail); short markdown passes through untouched.
    #[test]
    fn prompt_truncates_markdown_over_2000_chars() {
        let head = "AWAL-DOC ".repeat(100); // 900 chars
        let tail_marker = "PENANDA-EKOR-UNIK";
        let markdown = format!("{}{}{}", head, "Q".repeat(1500), tail_marker);
        let ev = Evidence {
            id: "ev_test12345678".into(),
            workspace: "tester".into(),
            url: "https://example.com/a".into(),
            final_url: None,
            title: Some("Judul".into()),
            snippet: Some("snip".into()),
            content_hash: "h".into(),
            fetched_at: 123,
            published_at: None,
            source: None,
            truncated: Some(false),
            served_at: None,
            program: None,
            visibility: EVIDENCE_VISIBILITY_PRIVATE.into(),
            entity: None,
            markdown,
        };
        let prompt = build_prompt(TASK_RINGKAS, &[], std::slice::from_ref(&ev));
        assert!(prompt.contains("ev_test12345678"), "id present");
        assert!(prompt.contains("https://example.com/a"), "url present");
        assert!(prompt.contains("AWAL-DOC"), "head kept");
        assert!(!prompt.contains(tail_marker), "tail cut beyond 2000 chars");
        // Exact truncation: the prompt holds the first 2000 chars of the
        // markdown, and no more of the "x" run than 2000 - head allows.
        assert!(prompt.contains(&truncate_chars(&ev.markdown, EVIDENCE_MARKDOWN_CHARS)));
        assert_eq!(
            prompt.matches('Q').count(),
            EVIDENCE_MARKDOWN_CHARS - head.chars().count(),
            "markdown cut at exactly 2000 chars"
        );

        // Short markdown is not padded or cut.
        let short = Evidence {
            markdown: "pendek".into(),
            ..ev
        };
        let prompt = build_prompt(
            TASK_KELOMPOKKAN,
            &["finding f1 (advisory, pkg 1.0)".to_string()],
            &[short],
        );
        assert!(prompt.contains("pendek"));
        assert!(
            prompt.contains("finding f1"),
            "finding context only in triage prompt"
        );
        // Task instructions: group vs draft differ from ringkas.
        assert!(prompt.contains("kelompokkan evidence"));
        let draft = build_prompt(TASK_DRAF_TRIASE, &[], &[]);
        assert!(draft.contains("draf bagian triase"));
    }

    // ---------------------------------------------------------------------
    // Transient-failure retry + bad-output handling (Fable P0 #1)
    // ---------------------------------------------------------------------

    fn one_ev(h: &TestHarness) -> String {
        ev(h, "isi evidence untuk retry")
    }

    fn req(ids: Vec<String>) -> SummarizeRequest {
        SummarizeRequest {
            evidence_ids: ids,
            task: None,
        }
    }

    /// A transient upstream failure (502/5xx, transport, timeout) is
    /// retried ONCE and the call then succeeds — the Fable DM 156 case.
    #[tokio::test]
    async fn transient_upstream_failures_are_retried_once() {
        for transient in [
            Step::Status(502),
            Step::Status(503),
            Step::Timeout,
            Step::Transport,
        ] {
            let h = TestHarness::new("retry-transient");
            let id = one_ev(&h);
            let muse = ScriptedMuse::new(vec![
                transient,
                Step::Ok(format!(
                    "{{\"ringkasan\":\"pulih\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[]}}",
                    id
                )),
            ]);
            let out = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
                .await
                .expect("recovered after one transient failure");
            assert_eq!(out.ringkasan, "pulih");
            assert_eq!(out.evidence_ids, vec![id]);
            assert_eq!(muse.calls.load(Ordering::SeqCst), 2, "one retry only");
        }
    }

    /// Non-transient failures (429, 402, 4xx) are NOT retried — the
    /// caller gets the mapped error immediately.
    #[tokio::test]
    async fn non_transient_failures_are_not_retried() {
        let h = TestHarness::new("no-retry");
        let id = one_ev(&h);

        let muse = ScriptedMuse::new(vec![Step::RateLimited(Some(30))]);
        let err = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                LlmError::RateLimited {
                    retry_after_s: Some(30)
                }
            ),
            "got {:?}",
            err
        );
        assert_eq!(muse.calls.load(Ordering::SeqCst), 1, "no retry");

        let muse = ScriptedMuse::new(vec![Step::QuotaExhausted]);
        let err = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
            .await
            .unwrap_err();
        assert!(
            matches!(err, LlmError::Upstream(ref m) if m.contains("quota")),
            "got {:?}",
            err
        );
        assert_eq!(muse.calls.load(Ordering::SeqCst), 1, "no retry");

        let muse = ScriptedMuse::new(vec![Step::Status(401)]);
        let err = summarize(&muse, &h.deps(), &req(vec![id]))
            .await
            .unwrap_err();
        assert!(
            matches!(err, LlmError::Upstream(ref m) if m.contains("401")),
            "got {:?}",
            err
        );
        assert_eq!(muse.calls.load(Ordering::SeqCst), 1, "no retry");
    }

    /// A reply with valid JSON embedded in prose is repair-parsed (no
    /// second call); a fully garbage reply gets ONE strict re-ask, and
    /// a garbage re-ask is 502 llm_bad_output (never raw text).
    #[tokio::test]
    async fn non_json_replies_are_repaired_or_reasked_once() {
        // (a) Embedded JSON in prose -> repair-parsed, single call.
        let h = TestHarness::new("repair");
        let id = one_ev(&h);
        let muse = ScriptedMuse::new(vec![Step::Ok(format!(
            "Tentu! Berikut JSON-nya: {{\"ringkasan\":\"dalam prosa\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[]}} semoga membantu!",
            id
        ))]);
        let out = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
            .await
            .expect("embedded JSON repaired");
        assert_eq!(out.ringkasan, "dalam prosa");
        assert_eq!(
            muse.calls.load(Ordering::SeqCst),
            1,
            "repair needs no re-ask"
        );

        // (b) Garbage, then a good strict re-ask -> 200 on the 2nd call.
        let muse = ScriptedMuse::new(vec![
            Step::Ok("maaf, saya tidak bisa menjawab dalam JSON".to_string()),
            Step::Ok(format!(
                "{{\"ringkasan\":\"via re-ask\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[]}}",
                id
            )),
        ]);
        let out = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
            .await
            .expect("re-ask recovered");
        assert_eq!(out.ringkasan, "via re-ask");
        assert_eq!(muse.calls.load(Ordering::SeqCst), 2);

        // (c) Garbage on both attempts -> BadOutput (502 envelope, the
        // raw text never passed through), exactly 2 calls.
        let muse = ScriptedMuse::new(vec![Step::Ok("blah bukan json".to_string())]);
        let err = summarize(&muse, &h.deps(), &req(vec![id]))
            .await
            .unwrap_err();
        assert!(matches!(err, LlmError::BadOutput), "got {:?}", err);
        assert_eq!(muse.calls.load(Ordering::SeqCst), 2, "initial + one re-ask");
    }

    // ---------------------------------------------------------------------
    // Meta wire shape (live-verified 2026-11-29, Fable P0 #1 root cause)
    // ---------------------------------------------------------------------

    /// The Muse model is a REASONING model: when the completion budget
    /// is consumed by reasoning it answers 200 with
    /// message.content = NULL and finish_reason "length". That shape
    /// MUST decode (content: Option) instead of crashing the response
    /// parse into a transport failure — it maps to an empty reply,
    /// which the re-ask path (with the raised token budget) recovers.
    #[test]
    fn chat_response_decodes_null_content_reasoning_overrun() {
        let raw = serde_json::json!({
            "choices": [{
                "message": {"role": "assistant", "content": null, "refusal": null},
                "finish_reason": "length",
                "index": 0
            }],
            "usage": {
                "prompt_tokens": 1367,
                "completion_tokens": 2000,
                "reasoning_tokens": 1998
            }
        });
        let parsed: ChatResponse = serde_json::from_value(raw).expect("must decode");
        let c = parsed.choices.first().unwrap();
        assert_eq!(c.finish_reason.as_deref(), Some("length"));
        assert!(
            c.message
                .as_ref()
                .and_then(|m| m.content.as_deref())
                .is_none(),
            "null content decodes as None"
        );

        // Refusal shape also decodes (content null, refusal set).
        let raw = serde_json::json!({
            "choices": [{
                "message": {"role": "assistant", "content": null, "refusal": "cannot help"},
                "finish_reason": "stop"
            }]
        });
        let parsed: ChatResponse = serde_json::from_value(raw).expect("must decode");
        assert_eq!(
            parsed.choices[0]
                .message
                .as_ref()
                .and_then(|m| m.refusal.as_deref()),
            Some("cannot help")
        );

        // Normal shape still decodes with content present.
        let raw = serde_json::json!({
            "choices": [{
                "message": {"role": "assistant", "content": "hello"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}
        });
        let parsed: ChatResponse = serde_json::from_value(raw).expect("must decode");
        assert_eq!(
            parsed.choices[0]
                .message
                .as_ref()
                .and_then(|m| m.content.as_deref()),
            Some("hello")
        );

        // The completion budget must exceed the observed reasoning burn
        // (1,998 tokens on the 2-evidence Fable prompt) with room for
        // the JSON reply.
        const { assert!(MUSE_MAX_TOKENS > 4000, "reasoning needs headroom") };
    }

    // ---------------------------------------------------------------------
    // Per-claim citations (Fable P0 #2 (c))
    // ---------------------------------------------------------------------

    /// Claims are validated IN CODE against the request's input list:
    /// a claim citing an id that was NOT in the input is DISCARDED
    /// (never forwarded, ids never invented); a claim citing a PROCESSED
    /// id survives with its quote.
    #[tokio::test]
    async fn claims_validated_against_input_ids() {
        let h = TestHarness::new("claims");
        let id = one_ev(&h);
        let muse = MockMuse::ok(&format!(
            "{{\"ringkasan\":\"r\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[],\"claims\":[             {{\"text\":\"klaim absah\",\"evidence_id\":\"{}\",\"quote\":\"kutipan pendukung\"}},             {{\"text\":\"klaim karangan\",\"evidence_id\":\"ev_karang999999\"}},             {{\"text\":\"klaim tanpa id\",\"evidence_id\":\"\",\"quote\":\"x\"}},             {{\"text\":\"  \",\"evidence_id\":\"{}\",\"quote\":\"y\"}}]}}",
            id, id, id
        ));
        let out = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
            .await
            .expect("valid JSON with claims");
        assert_eq!(
            out.claims,
            vec![Claim {
                text: "klaim absah".into(),
                evidence_id: id.clone(),
                quote: Some("kutipan pendukung".into()),
            }],
            "only the in-input, non-empty claim survives"
        );
        assert_eq!(muse.calls.load(Ordering::SeqCst), 1);
    }

    /// A reply without claims (older model behavior) still parses: the
    /// endpoint answers 200 with an empty claims list, and ringkasan /
    /// evidence_ids / belum_diketahui keep their existing shape.
    #[tokio::test]
    async fn claims_absent_in_reply_still_200() {
        let h = TestHarness::new("claims-absent");
        let id = one_ev(&h);
        let muse = MockMuse::ok(&format!(
            "{{\"ringkasan\":\"tanpa claims\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[]}}",
            id
        ));
        let out = summarize(&muse, &h.deps(), &req(vec![id.clone()]))
            .await
            .expect("claims key is optional");
        assert_eq!(out.ringkasan, "tanpa claims");
        assert_eq!(out.evidence_ids, vec![id]);
        assert!(out.claims.is_empty());
    }

    // ---------------------------------------------------------------------
    // Triage draft (phase 2 findings)
    // ---------------------------------------------------------------------

    /// Unknown finding -> 404; a finding without linked evidence -> 400
    /// (nothing for the LLM to draft from); a verified finding with
    /// evidence drafts with validated citations.
    #[tokio::test]
    async fn triage_draft_validates_findings_and_evidence() {
        let h = TestHarness::new("triage-draft");
        let ev_id = ev(&h, "evidence rentan");

        // Unknown finding id -> 404 (never a draft, never an LLM call).
        let muse = MockMuse::ok("{\"ringkasan\":\"r\",\"evidence_ids\":[],\"belum_diketahui\":[]}");
        let err = triage_draft(
            &muse,
            &h.deps(),
            &TriageDraftRequest {
                finding_ids: vec!["fnd_000000000000".into()],
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LlmError::NotFound(_)), "got {:?}", err);
        assert_eq!(muse.calls.load(Ordering::SeqCst), 0);

        // Real finding, but unverified (no evidence) -> 400.
        let adv = h
            .store
            .advisory_put(
                "tester",
                "GHSA-test-1111",
                Some("CVE-2026-1111"),
                Some("crates-io"),
                "krate",
                Some(">=2.0"),
                Some("high"),
                None,
                Some("ringkasan advisory"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid, _) = h
            .store
            .finding_put("tester", &adv, "krate", "1.2.3")
            .unwrap();
        let err = triage_draft(
            &muse,
            &h.deps(),
            &TriageDraftRequest {
                finding_ids: vec![fid.clone()],
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LlmError::BadInput(_)), "got {:?}", err);
        assert_eq!(muse.calls.load(Ordering::SeqCst), 0);

        // Verify it with evidence, then draft: citations validated.
        h.store
            .finding_verify("tester", &fid, std::slice::from_ref(&ev_id))
            .unwrap();
        let muse = MockMuse::ok(&format!(
            "{{\"ringkasan\":\"draf triase\",\"evidence_ids\":[\"{}\"],\"belum_diketahui\":[\"perlu cek aset\"]}}",
            ev_id
        ));
        let out = triage_draft(
            &muse,
            &h.deps(),
            &TriageDraftRequest {
                finding_ids: vec![fid.clone()],
            },
        )
        .await
        .unwrap();
        assert_eq!(out.ringkasan, "draf triase");
        assert_eq!(out.evidence_ids, vec![ev_id.clone()]);
        assert_eq!(out.belum_diketahui, vec!["perlu cek aset".to_string()]);
        assert_eq!(out.finding_ids, vec![fid]);
        assert_eq!(out.model, MUSE_MODEL);
        assert!(out.usage.is_some());
    }

    /// The request body shape: unknown task values and empty/capped id
    /// lists are rejected before anything is loaded (normalize_ids /
    /// normalize_task are pure — tested directly).
    #[test]
    fn normalize_task_defaults_to_ringkas() {
        assert_eq!(normalize_task(None).unwrap(), TASK_RINGKAS);
        assert_eq!(normalize_task(Some("  ")).unwrap(), TASK_RINGKAS);
        assert_eq!(normalize_task(Some("ringkas")).unwrap(), TASK_RINGKAS);
        assert_eq!(
            normalize_task(Some("kelompokkan_duplikat")).unwrap(),
            TASK_KELOMPOKKAN
        );
        assert_eq!(
            normalize_task(Some("draf_triase")).unwrap(),
            TASK_DRAF_TRIASE
        );
        assert!(normalize_task(Some("hafal")).is_err());

        // Duplicate ids count once toward the cap; empties are rejected.
        let ids = normalize_ids(
            &["ev_a".to_string(), "ev_a".to_string(), "ev_b".to_string()],
            2,
            "evidence_ids",
        )
        .unwrap();
        assert_eq!(ids, vec!["ev_a".to_string(), "ev_b".to_string()]);
        assert!(normalize_ids(&["  ".to_string()], 2, "evidence_ids").is_err());
    }
}
