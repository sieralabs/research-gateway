//! SQLite persistence: fetch cache (24h TTL) and Firecrawl credit
//! accounting (usage only — never a hard block; revised #2).
//!
//! DB path: /var/lib/research-gateway/gateway.db (systemd
//! StateDirectory=research-gateway); overridable via GATEWAY_DB_PATH for
//! local runs.
//!
//! Tables:
//!   fetch_cache(url_hash TEXT PRIMARY KEY, url TEXT, title TEXT,
//!               markdown TEXT, provider TEXT, fetched_at INTEGER)
//!   firecrawl_credits(agent TEXT PRIMARY KEY, cycle TEXT, used INTEGER)
//!
//! The store is sync (rusqlite + a mutex). Queries are single-row and
//! sub-millisecond, so calling them from async handlers is acceptable at
//! this gateway's volume.

use rusqlite::{
    params, params_from_iter, types::Value, Connection, OptionalExtension, Transaction,
    TransactionBehavior,
};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Cache TTL: 24 hours. Stale entries are ignored (a hit only counts
/// while younger than this); they are replaced on the next successful
/// fetch of the same URL.
pub const CACHE_TTL_SECS: u64 = 24 * 3600;

/// Firecrawl credit caps per billing cycle — ACCOUNTING REFERENCES ONLY
/// (revised #2): never enforced anywhere; the metrics endpoint reports
/// usage against them so the coordinator can watch plan limits.
pub const FIRECRAWL_AGENT_CAP: i64 = 150;
pub const FIRECRAWL_TOTAL_CAP: i64 = 900;

pub struct CachedFetch {
    pub url: String,
    /// Final URL after redirects, when the upstream reported one.
    pub final_url: Option<String>,
    pub title: Option<String>,
    pub markdown: String,
    /// Original upstream provider of the cached entry (search-public,
    /// search-keyed, firecrawl) — used as the evidence source on cache
    /// hits, where the fetch outcome's provider is just "cache".
    pub provider: String,
    /// The ORIGINAL upstream fetch time of this entry — the moment the
    /// content was actually pulled from upstream. Cache hits must report
    /// THIS time as fetched_at (a hit never refreshes it).
    pub fetched_at: i64,
    /// Whether the cached markdown was cut at MAX_MARKDOWN_CHARS.
    /// None = legacy entry stored before the flag existed: UNKNOWN
    /// until a forced (live) fetch re-captures and fixes the flag —
    /// never silently promoted to "false" on a cache hit.
    pub truncated: Option<bool>,
}

/// Max monitored URLs per workspace (Fable phase 1: manual checks only).
pub const MONITOR_CAP_PER_WORKSPACE: i64 = 20;

/// Fixed guidance carried by EVERY authorization review (P0
/// policy-versions): the human must read the ORIGINAL source document;
/// the gateway never summarizes or infers the missing parts.
pub const REVIEW_REQUIRED_ACTION: &str =
    "perlu baca sumber asli: baca dokumen resmi di source_url; jangan menyimpulkan bagian yang hilang";

/// One evidence row (full record, markdown included).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Evidence {
    pub id: String,
    pub workspace: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub content_hash: String,
    pub fetched_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Whether the stored markdown was cut at the capture cap — the
    /// completeness flag of THIS capture (provenance, P0 #2 (b)).
    /// None = legacy row stored before the flag existed: UNKNOWN until
    /// a forced (live) fetch of the same content verifies it — never
    /// claimed as "false" (P1 cache fetched_at fix).
    pub truncated: Option<bool>,
    /// When this evidence was LAST served/saved (refresh included).
    /// fetched_at keeps the ORIGINAL capture time; served_at moves on
    /// every response so a cache hit can never make old evidence look
    /// freshly fetched. None = legacy row never refreshed since the
    /// column existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub served_at: Option<i64>,
    /// Free-text program tag (retention, Tugas 3 P1): links this
    /// evidence to the retention policy of the bug-bounty program it
    /// was captured for. None = untagged (never purged by retention).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// Who may read this row: "private" (author workspace only, the
    /// default) or "team" (readable by every valid agent key). The
    /// author workspace stays the OWNER either way — sharing never
    /// changes the id and never widens write access.
    pub visibility: String,
    /// Optional normalized entity tag (usually the apex domain, or the
    /// canonical/organization name) used by the entity rollup and the
    /// entity filter on evidence search.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    pub markdown: String,
}

/// Audit actions (Tugas 3 P1). The audit log records WHO did WHAT to
/// WHICH evidence version and WHEN — never any evidence content.
pub const AUDIT_ACTION_ACCESS: &str = "access";
pub const AUDIT_ACTION_EXPORT: &str = "export";

/// Evidence visibility (shared intel, Item 6). "private" is the default
/// and the only value that existed before sharing shipped; "team" makes
/// a row readable by every valid agent key while the author workspace
/// stays the owner.
pub const EVIDENCE_VISIBILITY_PRIVATE: &str = "private";
pub const EVIDENCE_VISIBILITY_TEAM: &str = "team";

/// Read scopes accepted by the evidence list/search endpoints.
pub const EVIDENCE_SCOPE_OWN: &str = "own";
pub const EVIDENCE_SCOPE_TEAM: &str = "team";
pub const EVIDENCE_SCOPE_ALL: &str = "all";
pub const AUDIT_ACTION_RETENTION_PURGE: &str = "retention_purge";

/// Default backup grace period recorded at case close: backups must be
/// dropped this many days AFTER the retention period ends.
pub const RETENTION_DEFAULT_BACKUP_DAYS: i64 = 30;

/// One audit event (no evidence content by design — NIST SP 800-92:
/// audit records carry the who/what/when, not the data itself).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEvent {
    pub id: String,
    pub workspace: String,
    pub evidence_id: String,
    /// access | export | retention_purge.
    pub action: String,
    pub agent: String,
    /// unix timestamp (seconds).
    pub at: i64,
}

/// One per-program retention policy (Tugas 3 P1: retention is set PER
/// PROGRAM, never one number for everything — different bug-bounty
/// programs impose different obligations).
#[derive(Debug, Clone, serde::Serialize)]
pub struct RetentionPolicy {
    pub id: String,
    pub workspace: String,
    pub program: String,
    /// Retention period in days, from case close: expires_at =
    /// closed_at + retention_days. 0 = purge on the next sweep after
    /// close (obligation is immediate deletion).
    pub retention_days: i64,
    /// Backup grace period in days AFTER expiry: backups must be
    /// dropped by backup_expires_at = expires_at + backup_days.
    pub backup_days: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purged_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Outcome of one retention sweep over a single expired policy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RetentionPurge {
    pub program: String,
    /// Evidence rows deleted (FTS rows follow via the evidence_ad
    /// trigger).
    pub purged_evidence: usize,
    /// Evidence kept because a finding in the same workspace still
    /// cites it (same rule as manual DELETE — findings are never
    /// silently broken); retried on the next sweep.
    pub skipped_referenced: usize,
    /// fetch_cache rows (derivatives) deleted for the purged URLs.
    pub cache_deleted: usize,
    pub purged_at: i64,
}

/// Outcome of a workspace-scoped evidence delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceDeleteOutcome {
    /// Row removed (FTS followed via the evidence_ad trigger).
    Deleted,
    /// No such id in this workspace.
    NotFound,
    /// Kept: findings in the same workspace still cite it.
    ReferencedByFindings(usize),
}

/// Outcome of a case close (retention): the dates are stamped once.
#[derive(Debug, Clone)]
pub enum RetentionCloseOutcome {
    /// closed_at / expires_at / backup_expires_at stamped.
    Closed(RetentionPolicy),
    /// The case of this program was already closed — nothing changed.
    AlreadyClosed,
    /// No policy for this program in this workspace.
    NotFound,
}

/// Evidence without the markdown body (list + FTS search results).
#[derive(Debug, Clone, serde::Serialize)]
pub struct EvidenceSummary {
    pub id: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub fetched_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

/// One monitored URL (phase 1: manual checks only — no scheduler).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Monitor {
    pub id: String,
    pub workspace: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<i64>,
    /// Whether the LAST manual check found the content changed (None
    /// before the first check). Surfaced as "changed?" in the list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_changed: Option<bool>,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_interval_s: Option<i64>,
    /// Optional substring pattern (P2 #5): lines containing it are
    /// excluded from both the change hash and the check diff, so noisy
    /// parts (timestamps, counters, random UUIDs) do not trigger false
    /// changes. None (older monitors) = behavior unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore_pattern: Option<String>,
    /// The evidence id of the LAST successful check's capture — the
    /// "old" side of the next check's diff. None before the first check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_evidence_id: Option<String>,
}

pub struct Store {
    conn: Mutex<Connection>,
    // Serializes watch evidence save+link with evidence deletion. SQLite
    // transactions cannot span the two public calls, so this in-process
    // mutex closes the overlap that would otherwise resurrect a purged row.
    watch_evidence: Mutex<()>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One findings row of a reconciliation bucket (P1 dedup), with the
/// alias identity of its advisory — used for canonical-id matching.
#[derive(Clone)]
struct ReconcileMember {
    finding_id: String,
    advisory_row_id: String,
    osv_advisory_id: String,
    status: String,
    evidence_ids: Vec<String>,
    created_at: i64,
    cve_id: Option<String>,
    aliases: Vec<String>,
}

impl ReconcileMember {
    /// Every identifier of this member's advisory (cve + raw OSV id +
    /// aliases) — two rows are duplicates of one advisory when these
    /// sets overlap.
    fn alias_set(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::with_capacity(self.aliases.len() + 2);
        if let Some(c) = &self.cve_id {
            out.push(c.clone());
        }
        out.push(self.osv_advisory_id.clone());
        for a in &self.aliases {
            if !out.contains(a) {
                out.push(a.clone());
            }
        }
        out
    }
}

impl Store {
    pub(crate) fn watch_evidence_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.watch_evidence
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn open(path: &str) -> Result<Store, String> {
        if let Some(parent) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create db dir {}: {}", parent.display(), e))?;
        }
        let mut conn =
            Connection::open(path).map_err(|e| format!("cannot open db {}: {}", path, e))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS fetch_cache (
                 url_hash  TEXT PRIMARY KEY,
                 url       TEXT NOT NULL,
                 title     TEXT,
                 markdown  TEXT NOT NULL,
                 provider  TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS firecrawl_credits (
                 agent TEXT PRIMARY KEY,
                 cycle TEXT NOT NULL,
                 used  INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS aisa_usage (
                 agent       TEXT PRIMARY KEY,
                 day         TEXT NOT NULL,
                 lookups     INTEGER NOT NULL,
                 cost_micros INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS evidence (
                 id           TEXT PRIMARY KEY,
                 workspace    TEXT NOT NULL DEFAULT 'default',
                 url          TEXT NOT NULL,
                 final_url    TEXT,
                 title        TEXT,
                 snippet      TEXT,
                 content_hash TEXT NOT NULL,
                 fetched_at   INTEGER NOT NULL,
                 published_at TEXT,
                 source       TEXT,
                 visibility   TEXT NOT NULL DEFAULT 'private',
                 entity       TEXT,
                 markdown     TEXT NOT NULL DEFAULT '',
                 UNIQUE(content_hash, workspace)
             );
             CREATE INDEX IF NOT EXISTS idx_evidence_ws_fetched
                 ON evidence(workspace, fetched_at);
             CREATE VIRTUAL TABLE IF NOT EXISTS evidence_fts USING fts5(
                 title, snippet, markdown,
                 content='evidence', content_rowid='rowid'
             );
             CREATE TRIGGER IF NOT EXISTS evidence_ai AFTER INSERT ON evidence BEGIN
                 INSERT INTO evidence_fts(rowid, title, snippet, markdown)
                 VALUES (new.rowid, new.title, new.snippet, new.markdown);
             END;
             CREATE TRIGGER IF NOT EXISTS evidence_ad AFTER DELETE ON evidence BEGIN
                 INSERT INTO evidence_fts(evidence_fts, rowid, title, snippet, markdown)
                 VALUES('delete', old.rowid, old.title, old.snippet, old.markdown);
             END;
             CREATE TRIGGER IF NOT EXISTS evidence_au AFTER UPDATE ON evidence BEGIN
                 INSERT INTO evidence_fts(evidence_fts, rowid, title, snippet, markdown)
                 VALUES('delete', old.rowid, old.title, old.snippet, old.markdown);
                 INSERT INTO evidence_fts(rowid, title, snippet, markdown)
                 VALUES (new.rowid, new.title, new.snippet, new.markdown);
             END;
             CREATE TABLE IF NOT EXISTS monitors (
                 id               TEXT PRIMARY KEY,
                 workspace        TEXT NOT NULL,
                 url              TEXT NOT NULL,
                 label            TEXT,
                 last_hash        TEXT,
                 last_checked_at  INTEGER,
                 last_changed     INTEGER,
                 created_at       INTEGER NOT NULL,
                 check_interval_s INTEGER,
                 ignore_pattern   TEXT,
                 last_evidence_id TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_monitors_ws ON monitors(workspace);
             CREATE TABLE IF NOT EXISTS program_scopes (
                 id              TEXT PRIMARY KEY,
                 workspace       TEXT NOT NULL,
                 program_name    TEXT,
                 url             TEXT NOT NULL,
                 fetched_at      INTEGER NOT NULL,
                 scope_in        TEXT,
                 scope_out       TEXT,
                 restrictions   TEXT,
                 raw_markdown    TEXT NOT NULL DEFAULT '',
                 content_hash    TEXT NOT NULL,
                 permission_label TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_scopes_ws
                 ON program_scopes(workspace, fetched_at);
             CREATE TABLE IF NOT EXISTS advisories (
                 id           TEXT PRIMARY KEY,
                 workspace    TEXT NOT NULL,
                 advisory_id  TEXT NOT NULL,
                 cve_id       TEXT,
                 ecosystem    TEXT,
                 package      TEXT NOT NULL,
                 version_range TEXT,
                 severity     TEXT,
                 cvss         TEXT,
                 summary      TEXT,
                 aliases      TEXT,
                 source       TEXT NOT NULL,
                 published_at TEXT,
                 fetched_at   INTEGER NOT NULL,
                 UNIQUE(workspace, advisory_id, package)
             );
             CREATE INDEX IF NOT EXISTS idx_advisories_ws
                 ON advisories(workspace, advisory_id);
             CREATE TABLE IF NOT EXISTS findings (
                 id               TEXT PRIMARY KEY,
                 workspace        TEXT NOT NULL,
                 advisory_id      TEXT NOT NULL,
                 package          TEXT NOT NULL,
                 installed_version TEXT NOT NULL,
                 status           TEXT NOT NULL,
                 evidence_ids     TEXT,
                 created_at       INTEGER NOT NULL,
                 updated_at       INTEGER NOT NULL,
                 merged_from      TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_findings_ws
                 ON findings(workspace, status);
             CREATE TABLE IF NOT EXISTS kev_cache (
                 id         INTEGER PRIMARY KEY CHECK (id = 1),
                 fetched_at INTEGER NOT NULL,
                 cves       TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS osv_details (
                 osv_id     TEXT PRIMARY KEY,
                 detail     TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_events (
                 id          TEXT PRIMARY KEY,
                 workspace   TEXT NOT NULL,
                 evidence_id TEXT NOT NULL,
                 action      TEXT NOT NULL,
                 agent       TEXT NOT NULL,
                 at          INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_audit_ws_at
                 ON audit_events(workspace, at);
             CREATE INDEX IF NOT EXISTS idx_audit_evidence
                 ON audit_events(evidence_id);
             CREATE TABLE IF NOT EXISTS retention_policies (
                 id                TEXT PRIMARY KEY,
                 workspace          TEXT NOT NULL,
                 program            TEXT NOT NULL,
                 retention_days     INTEGER NOT NULL,
                 backup_days       INTEGER NOT NULL DEFAULT 30,
                 closed_at         INTEGER,
                 expires_at        INTEGER,
                 backup_expires_at INTEGER,
                 purged_at         INTEGER,
                 created_at        INTEGER NOT NULL,
                 updated_at        INTEGER NOT NULL,
                 UNIQUE(workspace, program)
             );
             CREATE TABLE IF NOT EXISTS disclosure_cases (
                 id                  TEXT PRIMARY KEY,
                 workspace           TEXT NOT NULL,
                 channel             TEXT NOT NULL,
                 program             TEXT,
                 title               TEXT,
                 report_ref          TEXT,
                 report_id           TEXT,
                 status              TEXT NOT NULL,
                 version             TEXT NOT NULL,
                 consented_version   TEXT,
                 consented_by        TEXT,
                 consented_at        INTEGER,
                 closed_automatically INTEGER NOT NULL DEFAULT 0,
                 policy_permits      INTEGER,
                 policy_note         TEXT,
                 policy_checked_at   INTEGER,
                 submitted_at        INTEGER,
                 created_at          INTEGER NOT NULL,
                 updated_at          INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_disclosure_ws
                 ON disclosure_cases(workspace, status);
             CREATE TABLE IF NOT EXISTS policy_versions (
                 id           TEXT PRIMARY KEY,
                 workspace    TEXT NOT NULL,
                 program_name TEXT NOT NULL,
                 source_url   TEXT NOT NULL,
                 fetched_at   INTEGER NOT NULL,
                 rule_version TEXT NOT NULL,
                 content_hash TEXT NOT NULL,
                 complete     INTEGER,
                 status       TEXT NOT NULL,
                 raw_markdown TEXT NOT NULL DEFAULT '',
                 rule_text    TEXT,
                 created_at   INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_policy_versions_ws
                 ON policy_versions(workspace, fetched_at);
             CREATE TABLE IF NOT EXISTS authorization_reviews (
                 id                TEXT PRIMARY KEY,
                 workspace         TEXT NOT NULL,
                 program_name      TEXT NOT NULL,
                 policy_version_id TEXT NOT NULL,
                 reason            TEXT NOT NULL,
                 source_url        TEXT NOT NULL,
                 status            TEXT NOT NULL,
                 created_at        INTEGER NOT NULL,
                 resolved_at       INTEGER,
                 resolved_note     TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_auth_reviews_ws
                 ON authorization_reviews(workspace, status);
             CREATE TABLE IF NOT EXISTS profiles (
                 id           TEXT PRIMARY KEY,
                 workspace    TEXT NOT NULL,
                 url          TEXT NOT NULL,
                 profile_kind TEXT NOT NULL,
                 schema_json  TEXT NOT NULL,
                 fields_json  TEXT NOT NULL,
                 evidence_id  TEXT,
                 status       TEXT NOT NULL,
                 created_at   INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_profiles_ws_created
                 ON profiles(workspace, created_at);
             CREATE TABLE IF NOT EXISTS watches (
                 id             TEXT PRIMARY KEY,
                 workspace      TEXT NOT NULL,
                 kind           TEXT NOT NULL,
                 target         TEXT NOT NULL,
                 logical_key    TEXT NOT NULL DEFAULT '',
                 name           TEXT,
                 watch_for      TEXT,
                 sensitivity    TEXT,
                 interval       TEXT NOT NULL,
                 min_importance INTEGER NOT NULL,
                 monitor_id     TEXT NOT NULL,
                 status         TEXT NOT NULL,
                 created_at     INTEGER NOT NULL
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_watches_monitor
                 ON watches(monitor_id);
             CREATE INDEX IF NOT EXISTS idx_watches_ws_created
                 ON watches(workspace, created_at);
             CREATE TABLE IF NOT EXISTS watch_items (
                 watch_id    TEXT NOT NULL,
                 item_key    TEXT NOT NULL,
                 evidence_id TEXT,
                 purged      INTEGER NOT NULL DEFAULT 0,
                 saved_at    INTEGER NOT NULL,
                 PRIMARY KEY (watch_id, item_key)
             );
             CREATE TABLE IF NOT EXISTS watch_orphans (
                 monitor_id TEXT PRIMARY KEY,
                 workspace  TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS watch_pause_pending (
                 monitor_id TEXT PRIMARY KEY,
                 workspace  TEXT NOT NULL,
                 watch_id   TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS watch_pending_creates (
                 idempotency_key TEXT PRIMARY KEY,
                 workspace       TEXT NOT NULL,
                 logical_key     TEXT NOT NULL DEFAULT '',
                 body_json       TEXT NOT NULL,
                 spec_json       TEXT NOT NULL,
                 created_at      INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("cannot create schema: {}", e))?;
        // Logical identity columns are additive: rows written by early
        // versions simply do not match a duplicate-create shortcut.
        let _ = conn.execute(
            "ALTER TABLE watches ADD COLUMN logical_key TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE watch_pending_creates ADD COLUMN logical_key TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_watch_pending_logical ON watch_pending_creates(workspace, logical_key)",
            [],
        );
        // Move duplicate rows created by early versions onto legacy keys.
        // Keeping them visible preserves each monitor's distinct history;
        // queued pauses stop duplicate polling without deleting that history.
        // The scan, rekeying, pause queue, and unique index are one SQLite
        // transaction: an interrupted startup either migrates completely or
        // still looks unmigrated on the next open.
        {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("watch duplicate migration tx failed: {}", e))?;
            let duplicate_rows: Vec<(String, String, String, String)> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, workspace, logical_key, monitor_id FROM watches
                         WHERE logical_key <> ''
                         ORDER BY workspace, logical_key, created_at, id",
                    )
                    .map_err(|e| format!("watch duplicate scan failed: {}", e))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    })
                    .map_err(|e| format!("watch duplicate scan failed: {}", e))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("watch duplicate scan failed: {}", e))?
            };
            let mut kept = std::collections::HashMap::new();
            for (watch_id, workspace, logical_key, monitor_id) in duplicate_rows {
                if kept
                    .insert((workspace.clone(), logical_key.clone()), ())
                    .is_none()
                {
                    continue;
                }
                tx.execute(
                    "UPDATE watches SET logical_key = ?2 WHERE id = ?1",
                    params![watch_id, format!("{}-legacy-{}", logical_key, watch_id)],
                )
                .map_err(|e| format!("watch duplicate legacy migration failed: {}", e))?;
                tx.execute(
                    "INSERT OR IGNORE INTO watch_pause_pending (monitor_id, workspace, watch_id, created_at) VALUES (?1, ?2, ?3, ?4)",
                    params![monitor_id, workspace, watch_id, now_secs() as i64],
                )
                .map_err(|e| format!("watch duplicate pause migration failed: {}", e))?;
            }
            // Recover databases left behind by the non-transactional migration:
            // a rekeyed legacy row without its pause job is still duplicate
            // polling. Original logical keys are hexadecimal, so `-legacy-`
            // can only come from this migration. Paused/disabled rows do not
            // need another provider call.
            tx.execute(
                "INSERT OR IGNORE INTO watch_pause_pending (monitor_id, workspace, watch_id, created_at)
                 SELECT monitor_id, workspace, id, ?1 FROM watches
                 WHERE instr(logical_key, '-legacy-') > 0
                   AND status NOT IN ('paused', 'disabled')",
                params![now_secs() as i64],
            )
            .map_err(|e| format!("watch legacy pause recovery failed: {}", e))?;
            tx.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_watches_logical ON watches(workspace, logical_key) WHERE logical_key <> ''",
                [],
            )
            .map_err(|e| format!("watch logical unique index failed: {}", e))?;
            tx.commit()
                .map_err(|e| format!("watch duplicate migration commit failed: {}", e))?;
        }
        // Migration for DBs created before the advisories.aliases column
        // (Fable QA bug 3): add it idempotently — a duplicate-column
        // error just means it already exists. Existing rows are kept
        // as-is (their aliases stay NULL, never deleted).
        let _ = conn.execute("ALTER TABLE advisories ADD COLUMN aliases TEXT", []);
        // Migration for DBs created before the advisories.cvss column
        // (Fable QA v2 bug 4): the CVSS vector from the OSV detail
        // endpoint, stored next to the severity label.
        let _ = conn.execute("ALTER TABLE advisories ADD COLUMN cvss TEXT", []);
        // Migration for DBs created before the evidence.truncated column
        // (Fable P0 #2 (b): the capture's completeness flag travels with
        // the evidence row). Existing rows keep NULL = false; additive,
        // nothing is ever deleted or rewritten.
        let _ = conn.execute("ALTER TABLE evidence ADD COLUMN truncated INTEGER", []);
        // Same for the fetch cache: final URL after redirects + the
        // truncation flag, so cache hits are honest about completeness.
        let _ = conn.execute("ALTER TABLE fetch_cache ADD COLUMN final_url TEXT", []);
        let _ = conn.execute("ALTER TABLE fetch_cache ADD COLUMN truncated INTEGER", []);
        // Migration for DBs created before the evidence.served_at column
        // (P1 cache fetched_at fix): served_at moves on every response
        // while fetched_at keeps the ORIGINAL capture time. Additive;
        // legacy rows keep NULL (never refreshed since = unknown).
        let _ = conn.execute("ALTER TABLE evidence ADD COLUMN served_at INTEGER", []);
        // Migration for DBs created before the monitors ignore_pattern /
        // last_evidence_id columns (Fable P2 #5): additive, existing rows
        // keep NULL (no pattern -> behavior unchanged, no old capture id).
        let _ = conn.execute("ALTER TABLE monitors ADD COLUMN ignore_pattern TEXT", []);
        let _ = conn.execute("ALTER TABLE monitors ADD COLUMN last_evidence_id TEXT", []);
        // Migration for DBs created before the findings.merged_from column
        // (P1 dedup/reconciliation): JSON record of the LEGACY finding
        // rows (id, advisory id, status, evidence, created_at) absorbed
        // into this row during reconciliation — additive, existing rows
        // keep NULL (never merged).
        let _ = conn.execute("ALTER TABLE findings ADD COLUMN merged_from TEXT", []);
        // Migration "evidence-retention" for DBs created before the
        // evidence.program column (retention per program, Tugas 3 P1):
        // the free-text program tag that links an evidence row to the
        // retention policy of the program it was captured for. Additive;
        // existing rows keep NULL (untagged -> never purged by retention).
        let _ = conn.execute("ALTER TABLE evidence ADD COLUMN program TEXT", []);
        // Migration "shared-intel" for DBs created before the
        // evidence.visibility / evidence.entity columns (Item 6): rows
        // existing before the upgrade stay PRIVATE (the default and the
        // safe answer — sharing is opt-in per row) and untagged.
        let _ = conn.execute(
            "ALTER TABLE evidence ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'",
            [],
        );
        let _ = conn.execute("ALTER TABLE evidence ADD COLUMN entity TEXT", []);
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_evidence_visible ON evidence(visibility, fetched_at)",
            [],
        );
        // Entity aliases (Item 6): a per-workspace alias -> canonical map
        // so "ACME Inc" and "acme.com" roll up to one entity. Additive
        // table; nothing existing is rewritten.
        let _ = conn.execute(
            "CREATE TABLE IF NOT EXISTS entity_aliases (
                 workspace TEXT NOT NULL,
                 alias     TEXT NOT NULL,
                 canonical TEXT NOT NULL,
                 added_at  INTEGER NOT NULL,
                 PRIMARY KEY (workspace, alias)
             )",
            [],
        );
        // watch_items.purged: 1 marks a change whose capture retention
        // removed, so a later /changes poll reports it without a citation
        // instead of recreating the evidence as an untagged row.
        let _ = conn.execute(
            "ALTER TABLE watch_items ADD COLUMN purged INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let store = Store {
            conn: Mutex::new(conn),
            watch_evidence: Mutex::new(()),
        };
        // P1 dedup: one startup pass merging LEGACY duplicate findings
        // (rows created before the canonical-id grouping — one per raw
        // OSV id). Idempotent (a second run finds nothing left) and
        // best-effort: on failure the duplicates stay in place and the
        // scan path (finding_put) reconciles them on the fly.
        let _ = store.reconcile_duplicate_findings();
        Ok(store)
    }

    /// SHA-256 hex of the URL — the cache key.
    pub fn url_hash(url: &str) -> String {
        Self::sha256_hex(url.as_bytes())
    }

    /// SHA-256 hex of arbitrary bytes.
    pub fn sha256_hex(data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{:02x}", b));
        }
        hex
    }

    /// Evidence id: `ev_` + first 12 hex of SHA-256(workspace:content) —
    /// stable and citable. The workspace is folded in so the same content
    /// saved by two different agents yields two distinct rows (dedup is
    /// per (content_hash, workspace)).
    pub fn evidence_id(workspace: &str, content_hash: &str) -> String {
        let id_input = format!("{}:{}", workspace, content_hash);
        format!("ev_{}", &Self::sha256_hex(id_input.as_bytes())[..12])
    }

    /// Look up a cached fetch. Returns None on miss or when the entry is
    /// `max_age_secs` old or older. The caller passes the effective
    /// freshness bound: `CACHE_TTL_SECS` (the 24h default) or a narrower
    /// per-request `max_age_s` (0 is never passed — the caller skips the
    /// cache entirely for live fetches).
    pub fn cache_get(&self, url_hash: &str, max_age_secs: u64) -> Option<CachedFetch> {
        let conn = self.conn.lock().ok()?;
        let row = conn
            .query_row(
                "SELECT url, final_url, title, markdown, provider, fetched_at, truncated
                 FROM fetch_cache WHERE url_hash = ?1",
                params![url_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten()?;
        let (url, final_url, title, markdown, provider, fetched_at, truncated) = row;
        if now_secs().saturating_sub(fetched_at as u64) >= max_age_secs {
            return None;
        }
        Some(CachedFetch {
            url,
            final_url,
            title,
            markdown,
            provider,
            fetched_at,
            truncated: truncated.map(|v| v != 0),
        })
    }

    /// Insert or replace a cache entry (called only after a successful
    /// upstream fetch with adequate content).
    // The wide signature is intentional: one parameter per cache-row
    // column keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn cache_put(
        &self,
        url_hash: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        markdown: &str,
        provider: &str,
        truncated: bool,
    ) {
        let Ok(conn) = self.conn.lock() else { return };
        let _ = conn.execute(
            "INSERT INTO fetch_cache
                 (url_hash, url, final_url, title, markdown, provider, fetched_at, truncated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(url_hash) DO UPDATE SET
                 url = excluded.url,
                 final_url = excluded.final_url,
                 title = excluded.title,
                 markdown = excluded.markdown,
                 provider = excluded.provider,
                 fetched_at = excluded.fetched_at,
                 truncated = excluded.truncated",
            params![
                url_hash,
                url,
                final_url,
                title,
                markdown,
                provider,
                now_secs() as i64,
                truncated as i64
            ],
        );
    }

    /// Test-only: insert a cache row exactly as a LEGACY pre-flag entry
    /// looks (truncated NULL = unknown, arbitrary fetched_at), so tests
    /// can prove an unknown flag is never promoted to "false" on a
    /// cache hit and that the original fetch time survives hits.
    #[cfg(test)]
    pub fn cache_put_legacy_for_test(&self, url: &str, markdown: &str, fetched_at: i64) {
        let Ok(conn) = self.conn.lock() else { return };
        let hash = Self::url_hash(url);
        let _ = conn.execute(
            "INSERT INTO fetch_cache
                 (url_hash, url, title, markdown, provider, fetched_at, truncated)
             VALUES (?1, ?2, NULL, ?3, 'search-public', ?4, NULL)
             ON CONFLICT(url_hash) DO UPDATE SET
                 url = excluded.url,
                 markdown = excluded.markdown,
                 fetched_at = excluded.fetched_at,
                 truncated = NULL",
            params![hash, url, markdown, fetched_at],
        );
    }

    /// Record one Firecrawl credit for `agent` in billing cycle `cycle`
    /// (YYYY-MM), ATOMICALLY: the check-and-increment happens in a single
    /// IMMEDIATE transaction, so concurrent requests cannot double-count.
    ///
    /// ACCOUNTING ONLY (revised #2): the 150/agent + 900/cycle caps are
    /// NEVER enforced here — usage is recorded regardless, and the caps
    /// surface as informational references in the metrics endpoint.
    /// Returns Err only on a DB failure.
    pub fn record_firecrawl_credit(&self, agent: &str, cycle: &str) -> Result<(), String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;

        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT cycle, used FROM firecrawl_credits WHERE agent = ?1",
                params![agent],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("credit select failed: {}", e))?;

        let used_this_cycle = match &row {
            Some((c, used)) if *c == cycle => *used,
            _ => 0,
        };

        let new_used = used_this_cycle + 1;
        if row.is_some() {
            tx.execute(
                "UPDATE firecrawl_credits SET cycle = ?2, used = ?3 WHERE agent = ?1",
                params![agent, cycle, new_used],
            )
        } else {
            tx.execute(
                "INSERT INTO firecrawl_credits (agent, cycle, used) VALUES (?1, ?2, ?3)",
                params![agent, cycle, new_used],
            )
        }
        .map_err(|e| format!("credit update failed: {}", e))?;

        tx.commit()
            .map_err(|e| format!("credit commit failed: {}", e))?;
        Ok(())
    }

    /// Per-agent Firecrawl credit usage for `cycle` (YYYY-MM), ascending
    /// by agent name. Used by the metrics endpoint to report remaining
    /// credits. Never exposes keys — agent names only.
    pub fn firecrawl_credit_usage(&self, cycle: &str) -> Vec<(String, i64)> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let mut stmt = match conn
            .prepare("SELECT agent, used FROM firecrawl_credits WHERE cycle = ?1 ORDER BY agent")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = match stmt.query_map(params![cycle], |r| Ok((r.get(0)?, r.get(1)?))) {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => Vec::new(),
        };
        rows
    }

    // -----------------------------------------------------------------------
    // AIsa usage ledger (per-agent daily lookups + settled cost)
    // -----------------------------------------------------------------------

    /// Reserve ONE AIsa lookup for `agent` on `day` (YYYY-MM-DD UTC),
    /// atomically (IMMEDIATE transaction) against the per-agent daily
    /// cap — the owner's AIsa key rule: caps ON. Returns:
    ///   Ok(Some(used_after_reserve)) when allowed,
    ///   Ok(None)                     when the cap is already reached
    ///                                (nothing is written),
    ///   Err                          on a DB failure.
    /// The reservation is refunded with aisa_refund_lookup when the
    /// upstream call fails, so failed calls never burn the cap.
    pub fn aisa_reserve_lookup(
        &self,
        agent: &str,
        day: &str,
        cap: i64,
    ) -> Result<Option<i64>, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT day, lookups FROM aisa_usage WHERE agent = ?1",
                params![agent],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("aisa usage select failed: {}", e))?;
        let used_today = match &row {
            Some((d, used)) if d == day => *used,
            _ => 0,
        };
        if used_today >= cap {
            return Ok(None);
        }
        let new_used = used_today + 1;
        // Day rollover resets the cost ledger with the lookup counter.
        if row.is_some() {
            tx.execute(
                "UPDATE aisa_usage
                 SET day = ?2,
                     lookups = CASE WHEN day = ?2 THEN lookups + 1 ELSE 1 END,
                     cost_micros = CASE WHEN day = ?2 THEN cost_micros ELSE 0 END
                 WHERE agent = ?1",
                params![agent, day],
            )
        } else {
            tx.execute(
                "INSERT INTO aisa_usage (agent, day, lookups, cost_micros)
                 VALUES (?1, ?2, 1, 0)",
                params![agent, day],
            )
        }
        .map_err(|e| format!("aisa usage update failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("aisa usage commit failed: {}", e))?;
        Ok(Some(new_used))
    }

    /// Give one reserved lookup back (the upstream call failed). Never
    /// drops below zero; the day must match (a reservation from a
    /// previous day is not refunded into today's counter). Returns the
    /// post-refund count for this agent/day, so a caller reporting usage in
    /// the same answer does not quote the pre-refund value.
    pub fn aisa_refund_lookup(&self, agent: &str, day: &str) -> Result<i64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        conn.execute(
            "UPDATE aisa_usage
             SET lookups = MAX(lookups - 1, 0)
             WHERE agent = ?1 AND day = ?2",
            params![agent, day],
        )
        .map_err(|e| format!("aisa usage refund failed: {}", e))?;
        conn.query_row(
            "SELECT lookups FROM aisa_usage WHERE agent = ?1 AND day = ?2",
            params![agent, day],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(|e| format!("aisa usage read failed: {}", e))
        .map(|v| v.unwrap_or(0))
    }

    /// Add a settled cost (micro-USD) to `agent`'s ledger for `day`.
    /// The reservation must already have created the row.
    pub fn aisa_add_cost(&self, agent: &str, day: &str, cost_micros: i64) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        conn.execute(
            "UPDATE aisa_usage
             SET cost_micros = cost_micros + ?3
             WHERE agent = ?1 AND day = ?2",
            params![agent, day, cost_micros],
        )
        .map_err(|e| format!("aisa cost update failed: {}", e))?;
        Ok(())
    }

    /// Lookups + settled cost micros for one agent on `day`. Test-facing
    /// helper for the AIsa ledger assertions.
    #[cfg(test)]
    pub fn aisa_usage_day(&self, agent: &str, day: &str) -> (i64, i64) {
        let Ok(conn) = self.conn.lock() else {
            return (0, 0);
        };
        conn.query_row(
            "SELECT lookups, cost_micros FROM aisa_usage WHERE agent = ?1 AND day = ?2",
            params![agent, day],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0))
    }

    /// Per-agent AIsa usage for `day` (ascending by agent name), for
    /// the metrics endpoint. Never exposes keys — agent names only.
    pub fn aisa_usage(&self, day: &str) -> Vec<(String, i64, i64)> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let mut stmt = match conn.prepare(
            "SELECT agent, lookups, cost_micros FROM aisa_usage
             WHERE day = ?1 ORDER BY agent",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows: Vec<(String, i64, i64)> =
            match stmt.query_map(params![day], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))) {
                Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
                Err(_) => Vec::new(),
            };
        rows
    }

    // -----------------------------------------------------------------------
    // Evidence (Fable phase 1)
    // -----------------------------------------------------------------------

    /// Insert evidence, or refresh the existing row when the same
    /// content_hash already exists in the same workspace (dedup — the
    /// SAME evidence id is returned, never a duplicate row).
    ///
    /// `hashed_content` is the bytes the content_hash is computed over:
    /// the saved markdown for fetched evidence, or url+title+snippet for
    /// light search-result evidence. `markdown` may be empty (light
    /// rows); the dedup key is (content_hash, workspace).
    /// `truncated` is the capture's completeness flag (P0 #2 (b)):
    /// None = unknown/keep the stored value on refresh, Some(flag) = set
    /// it (the flag always travels WITH the capture revision).
    ///
    /// Fetched_at semantics (P1 cache fix): a REAL fetch stamps
    /// fetched_at = now on insert and on dedup refresh.
    // The wide signature is intentional: one parameter per evidence
    // column keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_put(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        snippet: Option<&str>,
        published_at: Option<&str>,
        source: &str,
        markdown: &str,
        truncated: Option<bool>,
    ) -> Result<String, String> {
        self.evidence_put_inner(
            workspace,
            hashed_content,
            url,
            final_url,
            title,
            snippet,
            published_at,
            source,
            markdown,
            truncated,
            None,
            None,
            None,
            None,
            false,
        )
        .map(|id| id.expect("non-watch evidence writes always produce an id"))
    }

    /// Fetch-save variant for generated metadata that must not overwrite a
    /// caller correction on dedup refresh: `snippet` is written on insert
    /// but preserved on update. Other fields keep normal evidence_put
    /// semantics.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_put_preserving_snippet(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        snippet: Option<&str>,
        published_at: Option<&str>,
        source: &str,
        markdown: &str,
        truncated: Option<bool>,
    ) -> Result<String, String> {
        self.evidence_put_inner(
            workspace,
            hashed_content,
            url,
            final_url,
            title,
            snippet,
            published_at,
            source,
            markdown,
            truncated,
            None,
            None,
            None,
            None,
            true,
        )
        .map(|id| id.expect("non-watch evidence writes always produce an id"))
    }

    /// Manual-save variant: the requested share level and entity commit in
    /// the SAME transaction as the row itself. A save that dedups onto an
    /// existing team-shared row must not publish the replacement title or
    /// snippet before the row is narrowed to private again — a reader in
    /// another workspace would briefly see text the owner meant to keep
    /// private.
    // The wide signature is intentional: one parameter per evidence
    // column keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_put_with_intel(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        snippet: Option<&str>,
        published_at: Option<&str>,
        source: &str,
        markdown: &str,
        truncated: Option<bool>,
        visibility: Option<&str>,
        entity: Option<&str>,
    ) -> Result<String, String> {
        self.evidence_put_inner(
            workspace,
            hashed_content,
            url,
            final_url,
            title,
            snippet,
            published_at,
            source,
            markdown,
            truncated,
            None,
            visibility,
            entity,
            None,
            false,
        )
        .map(|id| id.expect("non-watch evidence writes always produce an id"))
    }

    /// Cache-hit variant (P1 cache fetched_at fix): the content came
    /// from the fetch cache, so the evidence keeps its ORIGINAL
    /// fetched_at on dedup refresh — a cache hit must never make old
    /// evidence look freshly fetched. `origin_fetched_at` (the cache
    /// entry's original fetch time) is used only when the row is new
    /// (e.g. the evidence was deleted while the cache entry lived on).
    /// served_at is stamped "now" either way: the response was served
    /// now, and that is exactly what served_at records.
    // The wide signature is intentional: one parameter per evidence
    // column keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_put_preserving_fetch_time(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        snippet: Option<&str>,
        published_at: Option<&str>,
        source: &str,
        markdown: &str,
        truncated: Option<bool>,
        origin_fetched_at: i64,
    ) -> Result<String, String> {
        self.evidence_put_inner(
            workspace,
            hashed_content,
            url,
            final_url,
            title,
            snippet,
            published_at,
            source,
            markdown,
            truncated,
            Some(origin_fetched_at),
            None,
            None,
            None,
            false,
        )
        .map(|id| id.expect("non-watch evidence writes always produce an id"))
    }

    /// Cache-hit variant with insert-only snippet semantics for generated
    /// partial-window metadata; caller edits win on refresh.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_put_preserving_fetch_time_and_snippet(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        snippet: Option<&str>,
        published_at: Option<&str>,
        source: &str,
        markdown: &str,
        truncated: Option<bool>,
        origin_fetched_at: i64,
    ) -> Result<String, String> {
        self.evidence_put_inner(
            workspace,
            hashed_content,
            url,
            final_url,
            title,
            snippet,
            published_at,
            source,
            markdown,
            truncated,
            Some(origin_fetched_at),
            None,
            None,
            None,
            true,
        )
        .map(|id| id.expect("non-watch evidence writes always produce an id"))
    }

    /// Shared body of evidence_put / evidence_put_preserving_fetch_time.
    /// `origin_fetched_at`: None = real fetch (fetched_at = now on insert
    /// AND refresh); Some(t) = cache hit (refresh keeps the existing
    /// fetched_at, insert uses t — the cache entry's original time).
    // The wide signature is intentional: shared body of the two public
    // evidence_put variants (one parameter per column).
    #[allow(clippy::too_many_arguments)]
    fn evidence_put_inner(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        final_url: Option<&str>,
        title: Option<&str>,
        snippet: Option<&str>,
        published_at: Option<&str>,
        source: &str,
        markdown: &str,
        truncated: Option<bool>,
        origin_fetched_at: Option<i64>,
        visibility: Option<&str>,
        entity: Option<&str>,
        watch_link: Option<(&str, &str)>,
        preserve_snippet_on_refresh: bool,
    ) -> Result<Option<String>, String> {
        let content_hash = Self::sha256_hex(hashed_content.as_bytes());
        let id = Self::evidence_id(workspace, &content_hash);
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;

        if let Some((watch_id, item_key)) = watch_link {
            let state: Option<(Option<String>, Option<i64>, i64)> = tx
                .query_row(
                    "SELECT wi.evidence_id, wi.purged, wi.watch_id IS NOT NULL
                     FROM watches w
                     LEFT JOIN watch_items wi
                       ON wi.watch_id = w.id AND wi.item_key = ?2
                     WHERE w.id = ?1 AND w.workspace = ?3",
                    params![watch_id, item_key, workspace],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| format!("watch item transaction check failed: {}", e))?;
            let Some((citation, purged, item_present)) = state else {
                return Ok(None);
            };
            if item_present != 0 {
                if purged.unwrap_or(0) != 0 {
                    return Ok(None);
                }
                let Some(citation) = citation else {
                    return Ok(None);
                };
                let evidence_exists: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM evidence WHERE id = ?1 AND workspace = ?2",
                        params![citation, workspace],
                        |r| r.get(0),
                    )
                    .map_err(|e| format!("watch item evidence check failed: {}", e))?;
                return Ok((evidence_exists > 0).then_some(citation));
            }
        }

        // Alias resolution happens inside this IMMEDIATE transaction, so a
        // concurrent entity_merge cannot commit between "resolve the name"
        // and "write the tag": the row lands on the canonical entity the
        // merge produced, never on a name that went stale in between.
        let entity = entity.and_then(|raw| canonical_in_tx(&tx, workspace, raw));
        let entity = entity.as_deref();

        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM evidence WHERE content_hash = ?1 AND workspace = ?2",
                params![content_hash, workspace],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("evidence select failed: {}", e))?;

        let now = now_secs() as i64;
        // Real fetch: stamp now on insert AND refresh. Cache hit: keep
        // the row's original fetched_at on refresh; a new row starts
        // from the cache entry's original fetch time.
        let (insert_fetched_at, refresh_fetched_at) = match origin_fetched_at {
            None => (now, Some(now)),
            Some(origin) => (origin, None),
        };
        match existing {
            // Same content in the same workspace: keep the SAME evidence
            // (id, url, markdown unchanged), refresh what may have
            // improved (title/snippet/published_at only when newly
            // known) plus source. fetched_at moves only on a REAL fetch
            // (COALESCE: a cache hit passes NULL = keep the original);
            // served_at moves on every save — the response was served
            // now (P1 cache fetched_at fix).
            Some(existing_id) => {
                tx.execute(
                    "UPDATE evidence SET
                         title        = COALESCE(?1, title),
                         snippet      = CASE
                             WHEN ?12 THEN COALESCE(NULLIF(snippet, ''), ?2)
                             ELSE COALESCE(?2, snippet)
                         END,
                         published_at = COALESCE(?3, published_at),
                         final_url    = COALESCE(?4, final_url),
                         source       = ?5,
                         fetched_at   = COALESCE(?6, fetched_at),
                         truncated    = COALESCE(?7, truncated),
                         served_at    = ?8,
                         visibility   = COALESCE(?10, visibility),
                         entity       = COALESCE(?11, entity)
                     WHERE id = ?9",
                    params![
                        title,
                        snippet,
                        published_at,
                        final_url,
                        source,
                        refresh_fetched_at,
                        truncated,
                        now,
                        existing_id,
                        visibility,
                        entity,
                        preserve_snippet_on_refresh
                    ],
                )
                .map_err(|e| format!("evidence update failed: {}", e))?;
                if let Some((watch_id, item_key)) = watch_link {
                    tx.execute(
                        "INSERT INTO watch_items (watch_id, item_key, evidence_id, purged, saved_at)
                         VALUES (?1, ?2, ?3, 0, ?4)",
                        params![watch_id, item_key, existing_id, now],
                    )
                    .map_err(|e| format!("watch item link failed: {}", e))?;
                }
                tx.commit()
                    .map_err(|e| format!("evidence commit failed: {}", e))?;
                Ok(Some(existing_id))
            }
            None => {
                tx.execute(
                    "INSERT INTO evidence
                         (id, workspace, url, final_url, title, snippet,
                          content_hash, fetched_at, published_at, source,
                          markdown, truncated, served_at, visibility, entity)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                             COALESCE(?14, 'private'), ?15)",
                    params![
                        id,
                        workspace,
                        url,
                        final_url,
                        title,
                        snippet,
                        content_hash,
                        insert_fetched_at,
                        published_at,
                        source,
                        markdown,
                        truncated,
                        now,
                        visibility,
                        entity
                    ],
                )
                .map_err(|e| format!("evidence insert failed: {}", e))?;
                if let Some((watch_id, item_key)) = watch_link {
                    tx.execute(
                        "INSERT INTO watch_items (watch_id, item_key, evidence_id, purged, saved_at)
                         VALUES (?1, ?2, ?3, 0, ?4)",
                        params![watch_id, item_key, id, now],
                    )
                    .map_err(|e| format!("watch item link failed: {}", e))?;
                }
                tx.commit()
                    .map_err(|e| format!("evidence commit failed: {}", e))?;
                Ok(Some(id))
            }
        }
    }

    /// Save a watch capture and its saved-item citation in one transaction.
    /// The transaction rechecks that the watch still exists and that the item
    /// has neither a live citation nor a purge marker; `None` means no row
    /// was written because the change is already represented or the watch is gone.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_put_watch_item(
        &self,
        workspace: &str,
        hashed_content: &str,
        url: &str,
        title: Option<&str>,
        snippet: Option<&str>,
        source: &str,
        markdown: &str,
        watch_id: &str,
        item_key: &str,
    ) -> Result<Option<String>, String> {
        self.evidence_put_inner(
            workspace,
            hashed_content,
            url,
            None,
            title,
            snippet,
            None,
            source,
            markdown,
            None,
            None,
            None,
            None,
            Some((watch_id, item_key)),
            false,
        )
    }

    /// Full evidence record by id (markdown included), or None.
    /// NOT workspace-scoped: only for internal callers that already
    /// established ownership (evidence_patch after its scoped update,
    /// tests). HTTP handlers must use evidence_get_scoped.
    pub fn evidence_get(&self, id: &str) -> Option<Evidence> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, url, final_url, title, snippet, content_hash,
                    fetched_at, published_at, source, markdown, truncated, served_at, program,
                    visibility, entity
             FROM evidence WHERE id = ?1",
            params![id],
            map_evidence_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Full evidence record by id (markdown included), ONLY when the
    /// row belongs to `workspace`; None otherwise (unknown id and
    /// another workspace's evidence are indistinguishable by design).
    pub fn evidence_get_scoped(&self, workspace: &str, id: &str) -> Option<Evidence> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, url, final_url, title, snippet, content_hash,
                    fetched_at, published_at, source, markdown, truncated, served_at, program,
                    visibility, entity
             FROM evidence WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            map_evidence_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Full evidence record by id, readable by `agent`: the row belongs
    /// to the agent's workspace OR it was shared with the team
    /// (visibility = 'team'). Unknown ids and rows the agent may not
    /// read are indistinguishable (None for both), as everywhere else.
    pub fn evidence_get_visible(&self, agent: &str, id: &str) -> Option<Evidence> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, url, final_url, title, snippet, content_hash,
                    fetched_at, published_at, source, markdown, truncated, served_at, program,
                    visibility, entity
             FROM evidence
             WHERE id = ?1 AND (workspace = ?2 OR visibility = 'team')",
            params![id, agent],
            map_evidence_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Latest evidence summaries for one workspace (fetched_at DESC),
    /// with the total row count for the same filter.
    pub fn evidence_list(
        &self,
        workspace: &str,
        limit: u32,
        since: Option<i64>,
    ) -> Result<(Vec<EvidenceSummary>, usize), String> {
        let Ok(conn) = self.conn.lock() else {
            return Ok((Vec::new(), 0));
        };
        let since_clause = match since {
            Some(_) => " AND fetched_at > ?2",
            None => "",
        };
        let total: i64 = if since.is_some() {
            conn.query_row(
                &format!(
                    "SELECT count(*) FROM evidence WHERE workspace = ?1{}",
                    since_clause
                ),
                params![workspace, since.unwrap_or(0)],
                |r| r.get(0),
            )
        } else {
            conn.query_row(
                "SELECT count(*) FROM evidence WHERE workspace = ?1",
                params![workspace],
                |r| r.get(0),
            )
        }
        .unwrap_or(0);
        let mut stmt = conn
            .prepare(&format!(
                "SELECT id, url, title, snippet, fetched_at, published_at
                 FROM evidence WHERE workspace = ?1{}
                 ORDER BY fetched_at DESC, id DESC LIMIT ?{}",
                since_clause,
                if since.is_some() { 3 } else { 2 }
            ))
            .map_err(|e| format!("evidence list prepare failed: {}", e))?;
        let map_row = |r: &rusqlite::Row| -> rusqlite::Result<EvidenceSummary> {
            Ok(EvidenceSummary {
                id: r.get(0)?,
                url: r.get(1)?,
                title: r.get(2)?,
                snippet: r.get(3)?,
                fetched_at: r.get(4)?,
                published_at: r.get(5)?,
            })
        };
        let rows = if since.is_some() {
            stmt.query_map(params![workspace, since.unwrap_or(0), limit], map_row)
        } else {
            stmt.query_map(params![workspace, limit], map_row)
        }
        .map_err(|e| format!("evidence list failed: {}", e))?
        .filter_map(|r| r.ok())
        .collect();
        Ok((rows, total as usize))
    }

    /// FTS5 search over title + snippet + markdown, ALWAYS scoped to one
    /// workspace. The raw query is treated as a single phrase (embedded
    /// double quotes doubled for escape) so user input can never break
    /// the MATCH syntax. Returns (summaries, total).
    pub fn evidence_search(
        &self,
        workspace: &str,
        query: &str,
        limit: u32,
    ) -> Result<(Vec<EvidenceSummary>, usize), String> {
        let phrase = format!("\"{}\"", query.replace('"', "\"\""));
        let Ok(conn) = self.conn.lock() else {
            return Ok((Vec::new(), 0));
        };
        let total: i64 = conn
            .query_row(
                "SELECT count(*)
                 FROM evidence e JOIN evidence_fts f ON e.rowid = f.rowid
                 WHERE evidence_fts MATCH ?1 AND e.workspace = ?2",
                params![phrase, workspace],
                |r| r.get(0),
            )
            .map_err(|e| format!("evidence fts count failed: {}", e))?;
        let mut stmt = conn
            .prepare(
                "SELECT e.id, e.url, e.title, e.snippet, e.fetched_at, e.published_at
                 FROM evidence e JOIN evidence_fts f ON e.rowid = f.rowid
                 WHERE evidence_fts MATCH ?1 AND e.workspace = ?2
                 ORDER BY e.fetched_at DESC, e.id DESC LIMIT ?3",
            )
            .map_err(|e| format!("evidence fts prepare failed: {}", e))?;
        let rows: Vec<EvidenceSummary> = stmt
            .query_map(params![phrase, workspace, limit], |r| {
                Ok(EvidenceSummary {
                    id: r.get(0)?,
                    url: r.get(1)?,
                    title: r.get(2)?,
                    snippet: r.get(3)?,
                    fetched_at: r.get(4)?,
                    published_at: r.get(5)?,
                })
            })
            .map_err(|e| format!("evidence fts failed: {}", e))?
            .filter_map(|r| r.ok())
            .collect();
        Ok((rows, total as usize))
    }

    /// Update ONLY the title and/or snippet of one evidence row,
    /// workspace-scoped (metadata correction). `None` leaves the field
    /// unchanged; `Some(v)` sets it (an empty string clears the value).
    /// The evidence_au trigger keeps evidence_fts in sync. Returns
    /// false when no row matched (unknown id OR another workspace's
    /// evidence — indistinguishable by design).
    /// Update evidence metadata (title/snippet/program tag), scoped to
    /// one workspace. `program`: None = leave unchanged, Some("") =
    /// CLEAR the tag (untagged), Some(p) = set the tag. Id, url,
    /// markdown and content_hash are never touched.
    ///
    /// The PATCH endpoint no longer calls this: it writes metadata, share
    /// and entity in one transaction (`evidence_patch_intel`) so a row is
    /// never briefly shared with pre-sanitised text. Kept for the unit
    /// tests that pin the metadata semantics on their own.
    #[cfg(test)]
    pub fn evidence_update_meta(
        &self,
        workspace: &str,
        id: &str,
        title: Option<&str>,
        snippet: Option<&str>,
        program: Option<&str>,
    ) -> Result<bool, String> {
        let Ok(conn) = self.conn.lock() else {
            return Ok(false);
        };
        conn.execute(
            "UPDATE evidence SET
                 title   = COALESCE(?1, title),
                 snippet = COALESCE(?2, snippet),
                 program = CASE WHEN ?3 IS NULL THEN program
                                WHEN ?3 = ''  THEN NULL
                                ELSE ?3 END
             WHERE id = ?4 AND workspace = ?5",
            params![title, snippet, program, id, workspace],
        )
        .map(|n| n > 0)
        .map_err(|e| format!("evidence meta update failed: {}", e))
    }

    /// Delete one evidence row (workspace-scoped) unless a finding in
    /// the SAME workspace still cites it via its evidence_ids JSON
    /// array. The reference check and the delete run in ONE transaction
    /// so they cannot race; the evidence_ad trigger removes the FTS
    /// row. Findings and watch changes both cite captures: findings
    /// through their JSON array (a cite blocks the delete) and
    /// watch_items through the evidence_id column (dropped in the same
    /// transaction, so no change keeps pointing at a deleted capture).
    /// Monitors and program scopes store only URLs.
    pub fn evidence_delete(
        &self,
        workspace: &str,
        id: &str,
    ) -> Result<EvidenceDeleteOutcome, String> {
        let _watch_evidence = self.watch_evidence_lock();
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM evidence WHERE id = ?1 AND workspace = ?2",
                params![id, workspace],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("evidence select failed: {}", e))?;
        if exists.is_none() {
            return Ok(EvidenceDeleteOutcome::NotFound);
        }
        let mut refs = 0usize;
        {
            let mut stmt = tx
                .prepare(
                    "SELECT evidence_ids FROM findings
                     WHERE workspace = ?1 AND evidence_ids IS NOT NULL",
                )
                .map_err(|e| format!("finding refs prepare failed: {}", e))?;
            let rows = stmt
                .query_map(params![workspace], |r| r.get::<_, String>(0))
                .map_err(|e| format!("finding refs query failed: {}", e))?;
            for row in rows {
                let json = row.map_err(|e| format!("finding refs row failed: {}", e))?;
                let cites = serde_json::from_str::<Vec<String>>(&json)
                    .map(|ids| ids.iter().any(|e| e == id))
                    .unwrap_or(false);
                if cites {
                    refs += 1;
                }
            }
        }
        if refs > 0 {
            return Ok(EvidenceDeleteOutcome::ReferencedByFindings(refs));
        }
        // Profiles cite the capture they were built from. Blocking the
        // delete would leave a remedy the API cannot carry out, so the
        // citations are cleared in the same transaction instead; a column
        // without a capture is already a documented state.
        clear_evidence_citation_in_tx(&tx, workspace, id, "profile citation update")?;
        tx.execute(
            // Purge marker, not a delete: a later /changes poll must report
            // the change with no citation rather than recreate the capture.
            "UPDATE watch_items
                SET evidence_id = NULL, purged = 1
              WHERE evidence_id = ?1",
            params![id],
        )
        .map_err(|e| format!("watch item purge marker failed: {}", e))?;
        tx.execute(
            "DELETE FROM evidence WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
        )
        .map_err(|e| format!("evidence delete failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("evidence delete commit failed: {}", e))?;
        Ok(EvidenceDeleteOutcome::Deleted)
    }

    // -----------------------------------------------------------------------
    // Audit events (Tugas 3 P1: who accessed/exported which evidence
    // version, when — never the content itself)
    // -----------------------------------------------------------------------

    /// Record one audit event. Deliberately stores NO evidence content
    /// (no title/snippet/markdown/url): the audit log answers who/what/
    /// when, never what the evidence said.
    pub fn audit_event_put(
        &self,
        workspace: &str,
        evidence_id: &str,
        action: &str,
        agent: &str,
    ) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let now = now_secs() as i64;
        let nonce = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!(
            "ae_{}",
            &Self::sha256_hex(
                format!(
                    "{}|{}|{}|{}|{}",
                    workspace, evidence_id, action, agent, nonce
                )
                .as_bytes()
            )[..12]
        );
        conn.execute(
            "INSERT INTO audit_events (id, workspace, evidence_id, action, agent, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, workspace, evidence_id, action, agent, now],
        )
        .map(|_| ())
        .map_err(|e| format!("audit insert failed: {}", e))
    }

    /// Audit events for one workspace (at DESC), optionally filtered to
    /// one evidence id. Returns (events, total) for the same filter.
    pub fn audit_event_list(
        &self,
        workspace: &str,
        evidence_id: Option<&str>,
        limit: u32,
        since: Option<i64>,
    ) -> Result<(Vec<AuditEvent>, usize), String> {
        let Ok(conn) = self.conn.lock() else {
            return Ok((Vec::new(), 0));
        };
        // One explicit query per filter shape: the placeholder numbering
        // stays in lock-step with the bound parameters.
        let select_from = "SELECT id, workspace, evidence_id, action, agent, at
             FROM audit_events WHERE workspace = ?1";
        let order_limit = " ORDER BY at DESC, id DESC";
        let (rows, total): (Vec<_>, i64) = match (evidence_id, since) {
            (None, None) => {
                let total: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM audit_events WHERE workspace = ?1",
                        params![workspace],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let rows = Self::audit_select(
                    &conn,
                    &format!("{}{} LIMIT ?2", select_from, order_limit),
                    params![workspace, limit],
                )?;
                (rows, total)
            }
            (Some(ev), None) => {
                let total: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM audit_events
                         WHERE workspace = ?1 AND evidence_id = ?2",
                        params![workspace, ev],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let rows = Self::audit_select(
                    &conn,
                    &format!(
                        "{} AND evidence_id = ?2{} LIMIT ?3",
                        select_from, order_limit
                    ),
                    params![workspace, ev, limit],
                )?;
                (rows, total)
            }
            (None, Some(since)) => {
                let total: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM audit_events
                         WHERE workspace = ?1 AND at > ?2",
                        params![workspace, since],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let rows = Self::audit_select(
                    &conn,
                    &format!("{} AND at > ?2{} LIMIT ?3", select_from, order_limit),
                    params![workspace, since, limit],
                )?;
                (rows, total)
            }
            (Some(ev), Some(since)) => {
                let total: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM audit_events
                         WHERE workspace = ?1 AND evidence_id = ?2 AND at > ?3",
                        params![workspace, ev, since],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let rows = Self::audit_select(
                    &conn,
                    &format!(
                        "{} AND evidence_id = ?2 AND at > ?3{} LIMIT ?4",
                        select_from, order_limit
                    ),
                    params![workspace, ev, since, limit],
                )?;
                (rows, total)
            }
        };
        Ok((rows, total as usize))
    }

    /// Run one audit-events select and map every row.
    fn audit_select<P: rusqlite::Params>(
        conn: &Connection,
        sql: &str,
        params: P,
    ) -> Result<Vec<AuditEvent>, String> {
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| format!("audit select failed: {}", e))?;
        let rows = stmt
            .query_map(params, map_audit_row)
            .map_err(|e| format!("audit query failed: {}", e))?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row.map_err(|e| format!("audit row failed: {}", e))?);
        }
        Ok(events)
    }

    // -----------------------------------------------------------------------
    // Retention (Tugas 3 P1: per-program retention — NIST SP 800-92
    // disposition + GDPR Art. 5 storage limitation)
    // -----------------------------------------------------------------------

    /// Create or update the retention policy of ONE program in ONE
    /// workspace (retention is per program, never one global number).
    /// Dates are only set by close/sweep — updating the policy never
    /// rewrites history.
    pub fn retention_policy_put(
        &self,
        workspace: &str,
        program: &str,
        retention_days: i64,
        backup_days: i64,
    ) -> Result<RetentionPolicy, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let now = now_secs() as i64;
        let nonce = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!(
            "ret_{}",
            &Self::sha256_hex(format!("{}|{}|{}", workspace, program, nonce).as_bytes())[..12]
        );
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        tx.execute(
            "INSERT INTO retention_policies
                 (id, workspace, program, retention_days, backup_days,
                  closed_at, expires_at, backup_expires_at, purged_at,
                  created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL, NULL, ?6, ?6)
             ON CONFLICT(workspace, program) DO UPDATE SET
                 retention_days = excluded.retention_days,
                 backup_days   = excluded.backup_days,
                 updated_at    = excluded.updated_at",
            params![id, workspace, program, retention_days, backup_days, now],
        )
        .map_err(|e| format!("retention upsert failed: {}", e))?;
        let policy = tx
            .query_row(
                "SELECT id, workspace, program, retention_days, backup_days,
                        closed_at, expires_at, backup_expires_at, purged_at,
                        created_at, updated_at
                 FROM retention_policies WHERE workspace = ?1 AND program = ?2",
                params![workspace, program],
                map_retention_row,
            )
            .map_err(|e| format!("retention select failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("retention commit failed: {}", e))?;
        Ok(policy)
    }

    /// One policy by workspace + program, or None.
    pub fn retention_policy_get(&self, workspace: &str, program: &str) -> Option<RetentionPolicy> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, program, retention_days, backup_days,
                    closed_at, expires_at, backup_expires_at, purged_at,
                    created_at, updated_at
             FROM retention_policies WHERE workspace = ?1 AND program = ?2",
            params![workspace, program],
            map_retention_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// All policies of one workspace (created_at ASC).
    pub fn retention_policy_list(&self, workspace: &str) -> Result<Vec<RetentionPolicy>, String> {
        let Ok(conn) = self.conn.lock() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace, program, retention_days, backup_days,
                        closed_at, expires_at, backup_expires_at, purged_at,
                        created_at, updated_at
                 FROM retention_policies WHERE workspace = ?1
                 ORDER BY created_at ASC, id ASC",
            )
            .map_err(|e| format!("retention list prepare failed: {}", e))?;
        let rows = stmt
            .query_map(params![workspace], map_retention_row)
            .map_err(|e| format!("retention list query failed: {}", e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("retention list row failed: {}", e))?);
        }
        Ok(out)
    }

    /// Close the case of one program: stamps closed_at and derives
    /// expires_at = closed_at + retention_days and backup_expires_at =
    /// expires_at + backup_days (the date by which backups must be
    /// dropped). Only valid once (a closed case stays closed). Returns
    /// the updated policy. None = no such policy in this workspace.
    pub fn retention_close(
        &self,
        workspace: &str,
        program: &str,
    ) -> Result<RetentionCloseOutcome, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let now = now_secs() as i64;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let days: Option<(i64, i64)> = tx
            .query_row(
                "SELECT retention_days, backup_days
                 FROM retention_policies
                 WHERE workspace = ?1 AND program = ?2",
                params![workspace, program],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("retention select failed: {}", e))?;
        let Some((retention_days, backup_days)) = days else {
            return Ok(RetentionCloseOutcome::NotFound);
        };
        let expires_at = now + retention_days * 86_400;
        let backup_expires_at = expires_at + backup_days * 86_400;
        let updated = tx
            .execute(
                "UPDATE retention_policies
                 SET closed_at = ?3, expires_at = ?4, backup_expires_at = ?5,
                     updated_at = ?3
                 WHERE workspace = ?1 AND program = ?2 AND closed_at IS NULL",
                params![workspace, program, now, expires_at, backup_expires_at],
            )
            .map_err(|e| format!("retention close failed: {}", e))?;
        if updated == 0 {
            // The row exists (selected above) but is already closed.
            return Ok(RetentionCloseOutcome::AlreadyClosed);
        }
        let policy = tx
            .query_row(
                "SELECT id, workspace, program, retention_days, backup_days,
                        closed_at, expires_at, backup_expires_at, purged_at,
                        created_at, updated_at
                 FROM retention_policies WHERE workspace = ?1 AND program = ?2",
                params![workspace, program],
                map_retention_row,
            )
            .map_err(|e| format!("retention select failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("retention commit failed: {}", e))?;
        Ok(RetentionCloseOutcome::Closed(policy))
    }

    /// Retention sweep (manual, like every other maintenance action in
    /// this gateway — no scheduler): for every CLOSED, EXPIRED, not yet
    /// purged policy of this workspace, delete its program-tagged
    /// evidence plus the derivatives (FTS rows follow via the evidence_ad
    /// trigger; fetch_cache rows of the same URLs go too). Evidence
    /// still cited by a finding in the same workspace is KEPT and
    /// counted (same rule as manual DELETE — findings are never
    /// silently broken); the sweep retries it next time. Each purge is
    /// recorded as a retention_purge audit event per evidence id, and
    /// purged_at stamps the policy ONLY when no evidence was skipped
    /// (a skipped policy is retried, B4, gateway-test 2026-11-30).
    /// Returns one record per swept policy (policies not yet expired
    /// are not swept at all).
    pub fn retention_sweep(
        &self,
        workspace: &str,
        agent: &str,
    ) -> Result<Vec<RetentionPurge>, String> {
        let _watch_evidence = self.watch_evidence_lock();
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let now = now_secs() as i64;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let mut programs: Vec<String> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT program FROM retention_policies
                     WHERE workspace = ?1 AND closed_at IS NOT NULL
                       AND expires_at IS NOT NULL AND expires_at <= ?2
                       AND purged_at IS NULL",
                )
                .map_err(|e| format!("retention sweep prepare failed: {}", e))?;
            let rows = stmt
                .query_map(params![workspace, now], |r| r.get::<_, String>(0))
                .map_err(|e| format!("retention sweep query failed: {}", e))?;
            for row in rows {
                programs.push(row.map_err(|e| format!("retention sweep row failed: {}", e))?);
            }
        }
        let mut purges = Vec::with_capacity(programs.len());
        for program in &programs {
            let mut ids: Vec<(String, String)> = Vec::new(); // (id, url)
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, url FROM evidence
                         WHERE workspace = ?1 AND program = ?2",
                    )
                    .map_err(|e| format!("retention evidence prepare failed: {}", e))?;
                let rows = stmt
                    .query_map(params![workspace, program], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })
                    .map_err(|e| format!("retention evidence query failed: {}", e))?;
                for row in rows {
                    ids.push(row.map_err(|e| format!("retention evidence row failed: {}", e))?);
                }
            }
            let mut purged = 0usize;
            let mut skipped = 0usize;
            let mut cache_deleted = 0usize;
            for (ev_id, url) in &ids {
                // Same reference rule as manual DELETE: while a finding
                // in this workspace still cites the evidence, keep it.
                let mut refs = 0usize;
                {
                    let mut stmt = tx
                        .prepare(
                            "SELECT evidence_ids FROM findings
                             WHERE workspace = ?1 AND evidence_ids IS NOT NULL",
                        )
                        .map_err(|e| format!("finding refs prepare failed: {}", e))?;
                    let rows = stmt
                        .query_map(params![workspace], |r| r.get::<_, String>(0))
                        .map_err(|e| format!("finding refs query failed: {}", e))?;
                    for row in rows {
                        let json = row.map_err(|e| format!("finding refs row failed: {}", e))?;
                        let cites = serde_json::from_str::<Vec<String>>(&json)
                            .map(|found| found.iter().any(|e| e == ev_id))
                            .unwrap_or(false);
                        if cites {
                            refs += 1;
                        }
                    }
                }
                if refs > 0 {
                    skipped += 1;
                    continue;
                }
                tx.execute(
                    "DELETE FROM evidence WHERE id = ?1 AND workspace = ?2",
                    params![ev_id, workspace],
                )
                .map_err(|e| format!("retention evidence delete failed: {}", e))?;
                // Watch changes and stored profiles cite the capture too:
                // drop the change links and null the profile citations in
                // the same transaction, so nothing points at a purged row.
                tx.execute(
                    "UPDATE watch_items
                        SET evidence_id = NULL, purged = 1
                      WHERE evidence_id = ?1",
                    params![ev_id],
                )
                .map_err(|e| format!("retention watch item purge marker failed: {}", e))?;
                clear_evidence_citation_in_tx(
                    &tx,
                    workspace,
                    ev_id,
                    "retention profile citation update",
                )?;
                // Derivative in the cache layer: the same URL's cached
                // fetch is a copy of the purged evidence content.
                let deleted = tx
                    .execute("DELETE FROM fetch_cache WHERE url = ?1", params![url])
                    .map_err(|e| format!("retention cache delete failed: {}", e))?;
                cache_deleted += deleted;
                // Audit: who purged which evidence when (no content).
                let nonce = std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let audit_id = format!(
                    "ae_{}",
                    &Self::sha256_hex(
                        format!(
                            "{}|{}|retention_purge|{}|{}",
                            workspace, ev_id, agent, nonce
                        )
                        .as_bytes()
                    )[..12]
                );
                tx.execute(
                    "INSERT INTO audit_events (id, workspace, evidence_id, action, agent, at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        audit_id,
                        workspace,
                        ev_id,
                        AUDIT_ACTION_RETENTION_PURGE,
                        agent,
                        now
                    ],
                )
                .map_err(|e| format!("retention audit insert failed: {}", e))?;
                purged += 1;
            }
            // B4, gateway-test 2026-11-30: stamp purged_at ONLY when
            // nothing was skipped — evidence held back by a finding
            // reference must be RETRIED by the next sweep (the promise
            // in this type's own doc), so a policy with skipped
            // evidence stays eligible until its references are gone.
            if skipped == 0 {
                tx.execute(
                    "UPDATE retention_policies SET purged_at = ?3, updated_at = ?3
                     WHERE workspace = ?1 AND program = ?2",
                    params![workspace, program, now],
                )
                .map_err(|e| format!("retention purge stamp failed: {}", e))?;
            }
            purges.push(RetentionPurge {
                program: program.clone(),
                purged_evidence: purged,
                skipped_referenced: skipped,
                cache_deleted,
                purged_at: now,
            });
        }
        tx.commit()
            .map_err(|e| format!("retention sweep commit failed: {}", e))?;
        Ok(purges)
    }

    // -----------------------------------------------------------------------
    // Monitors (Fable phase 1: manual checks only)
    // -----------------------------------------------------------------------

    /// Register a monitored URL for `workspace`. Fails when the workspace
    /// already has MONITOR_CAP_PER_WORKSPACE monitors.
    pub fn monitor_add(
        &self,
        workspace: &str,
        url: &str,
        label: Option<&str>,
        check_interval_s: Option<i64>,
        ignore_pattern: Option<&str>,
    ) -> Result<Monitor, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let count: i64 = tx
            .query_row(
                "SELECT count(*) FROM monitors WHERE workspace = ?1",
                params![workspace],
                |r| r.get(0),
            )
            .map_err(|e| format!("monitor count failed: {}", e))?;
        if count >= MONITOR_CAP_PER_WORKSPACE {
            return Err(format!(
                "monitor cap reached (max {} per workspace)",
                MONITOR_CAP_PER_WORKSPACE
            ));
        }
        let now = now_secs() as i64;
        let nonce = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!(
            "mon_{}",
            &Self::sha256_hex(format!("{}|{}|{}", workspace, url, nonce).as_bytes())[..12]
        );
        tx.execute(
            "INSERT INTO monitors
                 (id, workspace, url, label, last_hash, last_checked_at,
                  last_changed, created_at, check_interval_s, ignore_pattern)
             VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, ?5, ?6, ?7)",
            params![
                id,
                workspace,
                url,
                label,
                now,
                check_interval_s,
                ignore_pattern
            ],
        )
        .map_err(|e| format!("monitor insert failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("monitor commit failed: {}", e))?;
        Ok(Monitor {
            id,
            workspace: workspace.to_string(),
            url: url.to_string(),
            label: label.map(|s| s.to_string()),
            last_hash: None,
            last_checked_at: None,
            last_changed: None,
            created_at: now,
            check_interval_s,
            ignore_pattern: ignore_pattern.map(|s| s.to_string()),
            last_evidence_id: None,
        })
    }

    /// All monitors for one workspace (created_at ASC).
    pub fn monitor_list(&self, workspace: &str) -> Vec<Monitor> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, workspace, url, label, last_hash, last_checked_at,
                    last_changed, created_at, check_interval_s,
                    ignore_pattern, last_evidence_id
             FROM monitors WHERE workspace = ?1 ORDER BY created_at, id",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![workspace], |r| {
            Ok(Monitor {
                id: r.get(0)?,
                workspace: r.get(1)?,
                url: r.get(2)?,
                label: r.get(3)?,
                last_hash: r.get(4)?,
                last_checked_at: r.get(5)?,
                last_changed: r.get::<_, Option<i64>>(6)?.map(|v| v != 0),
                created_at: r.get(7)?,
                check_interval_s: r.get(8)?,
                ignore_pattern: r.get(9)?,
                last_evidence_id: r.get(10)?,
            })
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    /// One monitor, scoped to `workspace`.
    pub fn monitor_get(&self, workspace: &str, id: &str) -> Option<Monitor> {
        self.monitor_list(workspace)
            .into_iter()
            .find(|m| m.id == id)
    }

    /// Record the result of a successful manual check: the new content
    /// hash, the check time, whether the content changed, and the
    /// evidence id of this check's capture (the "old" side of the next
    /// check's diff).
    pub fn monitor_record_check(
        &self,
        id: &str,
        new_hash: &str,
        checked_at: i64,
        changed: bool,
        new_evidence_id: Option<&str>,
    ) {
        let Ok(conn) = self.conn.lock() else { return };
        let _ = conn.execute(
            "UPDATE monitors SET last_hash = ?1, last_checked_at = ?2, last_changed = ?3,
                 last_evidence_id = COALESCE(?4, last_evidence_id)
             WHERE id = ?5",
            params![new_hash, checked_at, changed as i64, new_evidence_id, id],
        );
    }

    /// Delete one monitor (scoped to its workspace). True when a row was
    /// removed.
    pub fn monitor_delete(&self, workspace: &str, id: &str) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.execute(
            "DELETE FROM monitors WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    // -----------------------------------------------------------------------
    // Triage (Fable phase 2: scopes, advisories, findings, KEV cache)
    // -----------------------------------------------------------------------

    /// Scope id: `scp_` + first 12 hex of SHA-256(workspace:url) — the
    /// same program URL in the same workspace maps to the SAME snapshot
    /// row (refreshed in place on re-fetch).
    pub fn scope_id(workspace: &str, url: &str) -> String {
        format!(
            "scp_{}",
            &Self::sha256_hex(format!("{}:{}", workspace, url).as_bytes())[..12]
        )
    }

    /// Insert or refresh a program scope snapshot (upsert on id). The
    /// parsed fields stay NULL when the page did not clearly present
    /// them — nothing is ever guessed; raw_markdown keeps the page
    /// exactly as fetched.
    // The wide signature is intentional: one parameter per scope
    /// snapshot column keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn scope_put(
        &self,
        workspace: &str,
        program_name: Option<&str>,
        url: &str,
        scope_in: Option<&str>,
        scope_out: Option<&str>,
        restrictions: Option<&str>,
        raw_markdown: &str,
        content_hash: &str,
        permission_label: &str,
    ) -> Result<Scope, String> {
        let id = Self::scope_id(workspace, url);
        let fetched_at = now_secs() as i64;
        let Ok(conn) = self.conn.lock() else {
            return Err("db lock poisoned".to_string());
        };
        conn.execute(
            "INSERT INTO program_scopes
                 (id, workspace, program_name, url, fetched_at, scope_in,
                  scope_out, restrictions, raw_markdown, content_hash,
                  permission_label)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                 program_name    = excluded.program_name,
                 fetched_at      = excluded.fetched_at,
                 scope_in        = excluded.scope_in,
                 scope_out       = excluded.scope_out,
                 restrictions   = excluded.restrictions,
                 raw_markdown    = excluded.raw_markdown,
                 content_hash    = excluded.content_hash,
                 permission_label = excluded.permission_label",
            params![
                id,
                workspace,
                program_name,
                url,
                fetched_at,
                scope_in,
                scope_out,
                restrictions,
                raw_markdown,
                content_hash,
                permission_label
            ],
        )
        .map_err(|e| format!("scope insert failed: {}", e))?;
        Ok(Scope {
            id,
            workspace: workspace.to_string(),
            program_name: program_name.map(|s| s.to_string()),
            url: url.to_string(),
            fetched_at,
            scope_in: scope_in.map(|s| s.to_string()),
            scope_out: scope_out.map(|s| s.to_string()),
            restrictions: restrictions.map(|s| s.to_string()),
            raw_markdown: raw_markdown.to_string(),
            content_hash: content_hash.to_string(),
            permission_label: permission_label.to_string(),
        })
    }

    /// All scope snapshots for one workspace (fetched_at DESC).
    pub fn scope_list(&self, workspace: &str) -> Vec<Scope> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, workspace, program_name, url, fetched_at, scope_in,
                    scope_out, restrictions, raw_markdown, content_hash,
                    permission_label
             FROM program_scopes WHERE workspace = ?1
             ORDER BY fetched_at DESC, id",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![workspace], map_scope_row)
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// One scope snapshot, scoped to its workspace.
    pub fn scope_get(&self, workspace: &str, id: &str) -> Option<Scope> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, program_name, url, fetched_at, scope_in,
                    scope_out, restrictions, raw_markdown, content_hash,
                    permission_label
             FROM program_scopes WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            map_scope_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Delete one scope snapshot (workspace-scoped). True when removed.
    pub fn scope_delete(&self, workspace: &str, id: &str) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.execute(
            "DELETE FROM program_scopes WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    // -----------------------------------------------------------------------
    // Disclosure cases (Tugas 4 / P1: CVD tracking per laporan)
    // -----------------------------------------------------------------------

    /// Disclosure case id: `dsc_` + first 12 hex of SHA-256 of the
    /// case identity + a nonce (two identical reports tracked as two
    /// submissions stay distinct).
    pub fn disclosure_case_id(workspace: &str, channel: &str, report_ref: &str) -> String {
        let nonce = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(
            "dsc_{}",
            &Self::sha256_hex(
                format!("{}|{}|{}|{}", workspace, channel, report_ref, nonce).as_bytes()
            )[..12]
        )
    }

    /// Insert a new disclosure case (status starts at "draf siap").
    // The wide signature is intentional: one parameter per
    /// disclosure-case field keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn disclosure_case_add(
        &self,
        workspace: &str,
        channel: &str,
        program: Option<&str>,
        title: Option<&str>,
        report_ref: Option<&str>,
        report_id: Option<&str>,
        version: &str,
    ) -> Result<DisclosureCase, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let now = now_secs() as i64;
        let id = Self::disclosure_case_id(workspace, channel, report_ref.unwrap_or(""));
        conn.execute(
            "INSERT INTO disclosure_cases
                 (id, workspace, channel, program, title, report_ref,
                  report_id, status, version, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                id,
                workspace,
                channel,
                program,
                title,
                report_ref,
                report_id,
                crate::triage::DISCLOSURE_STATUS_DRAFT_READY,
                version,
                now
            ],
        )
        .map_err(|e| format!("disclosure case insert failed: {}", e))?;
        Ok(DisclosureCase {
            id,
            workspace: workspace.to_string(),
            channel: channel.to_string(),
            program: program.map(|s| s.to_string()),
            title: title.map(|s| s.to_string()),
            report_ref: report_ref.map(|s| s.to_string()),
            report_id: report_id.map(|s| s.to_string()),
            status: crate::triage::DISCLOSURE_STATUS_DRAFT_READY.to_string(),
            version: version.to_string(),
            consented_version: None,
            consented_by: None,
            consented_at: None,
            closed_automatically: false,
            policy_permits: None,
            policy_note: None,
            policy_checked_at: None,
            submitted_at: None,
            created_at: now,
            updated_at: now,
        })
    }

    /// One disclosure case, scoped to `workspace`.
    pub fn disclosure_case_get(&self, workspace: &str, id: &str) -> Option<DisclosureCase> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            &format!(
                "SELECT {} FROM disclosure_cases WHERE id = ?1 AND workspace = ?2",
                DISCLOSURE_COLS
            ),
            params![id, workspace],
            map_disclosure_row,
        )
        .ok()
    }

    /// All disclosure cases for one workspace (created_at ASC),
    /// optionally filtered by status and/or channel.
    pub fn disclosure_case_list(
        &self,
        workspace: &str,
        status: Option<&str>,
        channel: Option<&str>,
    ) -> Vec<DisclosureCase> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(&format!(
            "SELECT {} FROM disclosure_cases
             WHERE workspace = ?1 AND (?2 IS NULL OR status = ?2)
               AND (?3 IS NULL OR channel = ?3)
             ORDER BY created_at, id",
            DISCLOSURE_COLS
        )) else {
            return Vec::new();
        };
        stmt.query_map(params![workspace, status, channel], map_disclosure_row)
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// Persist the mutable fields of one disclosure case (the id,
    /// workspace and created_at never change). True when a row in
    /// this workspace was updated.
    pub fn disclosure_case_update(&self, case: &DisclosureCase) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.execute(
            "UPDATE disclosure_cases SET
                 program = ?1, title = ?2, report_ref = ?3, report_id = ?4,
                 status = ?5, version = ?6, consented_version = ?7,
                 consented_by = ?8, consented_at = ?9,
                 closed_automatically = ?10, policy_permits = ?11,
                 policy_note = ?12, policy_checked_at = ?13,
                 submitted_at = ?14, updated_at = ?15
             WHERE id = ?16 AND workspace = ?17",
            params![
                case.program,
                case.title,
                case.report_ref,
                case.report_id,
                case.status,
                case.version,
                case.consented_version,
                case.consented_by,
                case.consented_at,
                case.closed_automatically as i64,
                case.policy_permits.map(|v| v as i64),
                case.policy_note,
                case.policy_checked_at,
                case.submitted_at,
                case.updated_at,
                case.id,
                case.workspace,
            ],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    // ------------------------------------------------------------------
    // Policy versions + authorization reviews (P0 policy-versions)
    // ------------------------------------------------------------------

    /// Policy version row id: `polv_` + 12 hex of
    /// SHA-256(workspace:program_name) — ONE row per program per
    /// workspace, upserted on every capture (the row always mirrors the
    /// LATEST captured version; the transition verdict lives in
    /// `status`, computed by the caller against the row it replaces).
    pub fn policy_version_id(workspace: &str, program_name: &str) -> String {
        format!(
            "polv_{}",
            &Self::sha256_hex(format!("{}:{}", workspace, program_name).as_bytes())[..12]
        )
    }

    /// Authorization review row id: `rev_` + 12 hex of
    /// SHA-256(workspace:program:reason) — the stable id of the FIRST
    /// review row of a (program, reason). Later occurrences (after a
    /// human resolved that row) open NEW rows with fresh ids: one
    /// review row per capture, resolved rows are never overwritten
    /// (B6, gateway-test 2026-11-30).
    pub fn authorization_review_id(workspace: &str, program_name: &str, reason: &str) -> String {
        format!(
            "rev_{}",
            &Self::sha256_hex(format!("{}:{}:{}", workspace, program_name, reason).as_bytes())
                [..12]
        )
    }

    /// Upsert the latest policy version for one program. `status` is the
    /// capture-time verdict computed by the caller (current / changed /
    /// truncated / ambiguous); `complete` is None for captures whose
    /// truncation flag is unknown (legacy, never claimed complete).
    #[allow(clippy::too_many_arguments)]
    pub fn policy_version_put(
        &self,
        workspace: &str,
        program_name: &str,
        source_url: &str,
        fetched_at: i64,
        rule_version: &str,
        content_hash: &str,
        complete: Option<bool>,
        status: &str,
        raw_markdown: &str,
        rule_text: Option<&str>,
    ) -> Result<PolicyVersion, String> {
        let id = Self::policy_version_id(workspace, program_name);
        let created_at = now_secs() as i64;
        let Ok(conn) = self.conn.lock() else {
            return Err("db lock poisoned".to_string());
        };
        // B5, gateway-test 2026-11-30: a re-capture WITHOUT the `rule`
        // field keeps the rule recorded earlier — refreshing a policy
        // must never erase the verbatim rule text.
        let previous_rule_text: Option<Option<String>> = conn
            .query_row(
                "SELECT rule_text FROM policy_versions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("policy version select failed: {}", e))?;
        let rule_text = rule_text
            .map(|s| s.to_string())
            .or(previous_rule_text.flatten());
        conn.execute(
            "INSERT INTO policy_versions
                 (id, workspace, program_name, source_url, fetched_at,
                  rule_version, content_hash, complete, status,
                  raw_markdown, rule_text, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                 source_url   = excluded.source_url,
                 fetched_at   = excluded.fetched_at,
                 rule_version = excluded.rule_version,
                 content_hash = excluded.content_hash,
                 complete     = excluded.complete,
                 status       = excluded.status,
                 raw_markdown = excluded.raw_markdown,
                 rule_text    = excluded.rule_text,
                 created_at   = excluded.created_at",
            params![
                id,
                workspace,
                program_name,
                source_url,
                fetched_at,
                rule_version,
                content_hash,
                complete,
                status,
                raw_markdown,
                rule_text.as_deref(),
                created_at
            ],
        )
        .map_err(|e| format!("policy version insert failed: {}", e))?;
        Ok(PolicyVersion {
            id,
            workspace: workspace.to_string(),
            program_name: program_name.to_string(),
            source_url: source_url.to_string(),
            fetched_at,
            rule_version: rule_version.to_string(),
            content_hash: content_hash.to_string(),
            complete,
            status: status.to_string(),
            raw_markdown: raw_markdown.to_string(),
            rule_text,
            created_at,
        })
    }

    /// All policy versions for one workspace (fetched_at DESC).
    pub fn policy_version_list(&self, workspace: &str) -> Vec<PolicyVersion> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, workspace, program_name, source_url, fetched_at,
                    rule_version, content_hash, complete, status,
                    raw_markdown, rule_text, created_at
             FROM policy_versions WHERE workspace = ?1
             ORDER BY fetched_at DESC, id",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![workspace], map_policy_version_row)
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// One policy version (workspace-scoped).
    pub fn policy_version_get(&self, workspace: &str, id: &str) -> Option<PolicyVersion> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, program_name, source_url, fetched_at,
                    rule_version, content_hash, complete, status,
                    raw_markdown, rule_text, created_at
             FROM policy_versions WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            map_policy_version_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Record one authorization review occurrence for (program,
    /// reason). ONE ROW PER CAPTURE (B6, gateway-test 2026-11-30):
    /// the existing PENDING row for the same (program, reason) is
    /// reused (updated in place, so routine re-captures do not pile
    /// up duplicates), but a row a human already RESOLVED is NEVER
    /// overwritten — a new occurrence opens a NEW pending row, so the
    /// human resolution trail (resolved_at + resolved_note) survives
    /// routine re-captures and the export gate is held by the new row.
    pub fn authorization_review_put(
        &self,
        workspace: &str,
        program_name: &str,
        policy_version_id: &str,
        reason: &str,
        source_url: &str,
    ) -> Result<AuthorizationReview, String> {
        let base_id = Self::authorization_review_id(workspace, program_name, reason);
        let created_at = now_secs() as i64;
        let Ok(conn) = self.conn.lock() else {
            return Err("db lock poisoned".to_string());
        };
        // Reuse the existing PENDING row for the same (program,
        // reason): its created_at is kept, only the capture it points
        // at is refreshed.
        let pending: Option<(String, i64)> = conn
            .query_row(
                "SELECT id, created_at FROM authorization_reviews
                 WHERE workspace = ?1 AND program_name = ?2 AND reason = ?3
                   AND status = 'pending'
                 ORDER BY created_at DESC, id LIMIT 1",
                params![workspace, program_name, reason],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("authorization review select failed: {}", e))?;
        if let Some((id, row_created_at)) = pending {
            conn.execute(
                "UPDATE authorization_reviews
                 SET policy_version_id = ?2, source_url = ?3
                 WHERE id = ?1 AND workspace = ?4",
                params![id, policy_version_id, source_url, workspace],
            )
            .map_err(|e| format!("authorization review update failed: {}", e))?;
            return Ok(AuthorizationReview {
                id,
                workspace: workspace.to_string(),
                program_name: program_name.to_string(),
                policy_version_id: policy_version_id.to_string(),
                reason: reason.to_string(),
                source_url: source_url.to_string(),
                status: "pending".to_string(),
                required_action: REVIEW_REQUIRED_ACTION.to_string(),
                created_at: row_created_at,
                resolved_at: None,
                resolved_note: None,
            });
        }
        // No pending row: open a NEW one. The stable base id belongs
        // to the FIRST row of a (program, reason); later occurrences
        // (after a resolve) get a fresh id so the resolved row is kept.
        let base_taken: bool = conn
            .query_row(
                "SELECT 1 FROM authorization_reviews WHERE id = ?1",
                params![base_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| format!("authorization review select failed: {}", e))?
            .unwrap_or(false);
        let id = if base_taken {
            let nonce = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!(
                "rev_{}",
                &Self::sha256_hex(
                    format!("{}:{}:{}:{}", workspace, program_name, reason, nonce).as_bytes()
                )[..12]
            )
        } else {
            base_id
        };
        conn.execute(
            "INSERT INTO authorization_reviews
                 (id, workspace, program_name, policy_version_id, reason,
                  source_url, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
            params![
                id,
                workspace,
                program_name,
                policy_version_id,
                reason,
                source_url,
                created_at
            ],
        )
        .map_err(|e| format!("authorization review insert failed: {}", e))?;
        Ok(AuthorizationReview {
            id,
            workspace: workspace.to_string(),
            program_name: program_name.to_string(),
            policy_version_id: policy_version_id.to_string(),
            reason: reason.to_string(),
            source_url: source_url.to_string(),
            status: "pending".to_string(),
            required_action: REVIEW_REQUIRED_ACTION.to_string(),
            created_at,
            resolved_at: None,
            resolved_note: None,
        })
    }

    /// Reviews for one workspace (created_at DESC), optionally filtered
    /// by status ("pending" | "resolved").
    pub fn authorization_review_list(
        &self,
        workspace: &str,
        status: Option<&str>,
    ) -> Vec<AuthorizationReview> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, workspace, program_name, policy_version_id, reason,
                    source_url, status, created_at, resolved_at, resolved_note
             FROM authorization_reviews
             WHERE workspace = ?1 AND (?2 IS NULL OR status = ?2)
             ORDER BY created_at DESC, id",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![workspace, status], map_authorization_review_row)
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// One authorization review (workspace-scoped).
    pub fn authorization_review_get(
        &self,
        workspace: &str,
        id: &str,
    ) -> Option<AuthorizationReview> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, program_name, policy_version_id, reason,
                    source_url, status, created_at, resolved_at, resolved_note
             FROM authorization_reviews WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            map_authorization_review_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Mark one review resolved by a human (workspace-scoped). Only a
    /// PENDING row can be resolved: resolving an already-resolved row
    /// is refused (the first resolution is the audit record, B1,
    /// gateway-test 2026-11-30). Returns the updated row.
    pub fn authorization_review_resolve(
        &self,
        workspace: &str,
        id: &str,
        note: Option<&str>,
    ) -> Result<AuthorizationReview, AuthorizationReviewResolveError> {
        // Scoped lock: the connection must be RELEASED before the
        // re-read below locks it again (std Mutex is not reentrant).
        let updated = {
            let Ok(conn) = self.conn.lock() else {
                return Err(AuthorizationReviewResolveError::NotFound);
            };
            let resolved_at = now_secs() as i64;
            conn.execute(
                "UPDATE authorization_reviews
                 SET status = 'resolved', resolved_at = ?3, resolved_note = ?4
                 WHERE id = ?1 AND workspace = ?2 AND status = 'pending'",
                params![id, workspace, resolved_at, note],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
        };
        if !updated {
            return match self.authorization_review_get(workspace, id) {
                Some(row) => Err(AuthorizationReviewResolveError::AlreadyResolved(Box::new(
                    row,
                ))),
                None => Err(AuthorizationReviewResolveError::NotFound),
            };
        }
        self.authorization_review_get(workspace, id)
            .ok_or(AuthorizationReviewResolveError::NotFound)
    }

    /// How many PENDING reviews one workspace has — the export gate
    /// (report/draft refuses while any is pending).
    pub fn authorization_review_pending_count(&self, workspace: &str) -> usize {
        let Ok(conn) = self.conn.lock() else { return 0 };
        conn.query_row(
            "SELECT count(*) FROM authorization_reviews
             WHERE workspace = ?1 AND status = 'pending'",
            params![workspace],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n.max(0) as usize)
        .unwrap_or(0)
    }

    /// Advisory row id: `adv_` + 12 hex of SHA-256(workspace:advisory:pkg).
    pub fn advisory_row_id(workspace: &str, advisory_id: &str, package: &str) -> String {
        format!(
            "adv_{}",
            &Self::sha256_hex(format!("{}:{}:{}", workspace, advisory_id, package).as_bytes())
                [..12]
        )
    }

    /// Insert or refresh one advisory row (upsert on id; the natural key
    /// is workspace + advisory_id + package). `aliases` is the JSON array
    /// of EVERY alias of the advisory (canonical id + raw OSV ids +
    /// CVE/GHSA aliases) — used for alias dedup and KEV matching.
    /// `cvss` is the CVSS vector from the OSV detail endpoint (None
    /// when the advisory has no CVSS severity entry).
    #[allow(clippy::too_many_arguments)]
    pub fn advisory_put(
        &self,
        workspace: &str,
        advisory_id: &str,
        cve_id: Option<&str>,
        ecosystem: Option<&str>,
        package: &str,
        version_range: Option<&str>,
        severity: Option<&str>,
        cvss: Option<&str>,
        summary: Option<&str>,
        aliases: Option<&str>,
        source: &str,
        published_at: Option<&str>,
    ) -> Result<String, String> {
        let id = Self::advisory_row_id(workspace, advisory_id, package);
        let fetched_at = now_secs() as i64;
        let Ok(conn) = self.conn.lock() else {
            return Err("db lock poisoned".to_string());
        };
        conn.execute(
            "INSERT INTO advisories
                 (id, workspace, advisory_id, cve_id, ecosystem, package,
                  version_range, severity, cvss, summary, aliases, source,
                  published_at, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                 cve_id       = excluded.cve_id,
                 ecosystem    = excluded.ecosystem,
                 version_range = excluded.version_range,
                 severity     = excluded.severity,
                 cvss         = excluded.cvss,
                 summary      = excluded.summary,
                 aliases      = excluded.aliases,
                 source       = excluded.source,
                 published_at = excluded.published_at,
                 fetched_at   = excluded.fetched_at",
            params![
                id,
                workspace,
                advisory_id,
                cve_id,
                ecosystem,
                package,
                version_range,
                severity,
                cvss,
                summary,
                aliases,
                source,
                published_at,
                fetched_at
            ],
        )
        .map_err(|e| format!("advisory insert failed: {}", e))?;
        Ok(id)
    }

    /// Finding id: `fnd_` + 12 hex of SHA-256(workspace:advisory_row:pkg).
    pub fn finding_id(workspace: &str, advisory_row_id: &str, package: &str) -> String {
        format!(
            "fnd_{}",
            &Self::sha256_hex(format!("{}:{}:{}", workspace, advisory_row_id, package).as_bytes())
                [..12]
        )
    }

    /// Insert a finding or refresh the existing one. The existing STATUS
    /// (and evidence_ids) is never reset by a re-scan — a verified
    /// finding stays verified. Returns (id, current status).
    ///
    /// P1 DEDUP / RECONCILIATION: when this workspace already holds
    /// OTHER findings for the same package + installed_version whose
    /// advisory shares this one's canonical id (same cve_id, same
    /// advisory_id, or overlapping aliases — the same alias identity
    /// `finding_verify` propagates through), they are merged into ONE
    /// canonical row instead of adding another duplicate. The row whose
    /// advisory is keyed on the canonical id (CVE first) survives; when
    /// none is, it is created and the legacy rows are migrated into it
    /// (see `reconcile_members`). Verified status wins and legacy
    /// evidence stays attached — reconciliation never downgrades.
    pub fn finding_put(
        &self,
        workspace: &str,
        advisory_row_id: &str,
        package: &str,
        installed_version: &str,
    ) -> Result<(String, String), String> {
        let id = Self::finding_id(workspace, advisory_row_id, package);
        let now = now_secs() as i64;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        // Alias identity of the advisory being put (None when the
        // advisory row is missing — no reconciliation is possible and
        // the plain upsert below keeps the legacy behavior).
        let seed_row: Option<(Option<String>, String, Option<String>)> = tx
            .query_row(
                "SELECT cve_id, advisory_id, aliases FROM advisories WHERE id = ?1",
                params![advisory_row_id],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("advisory select failed: {}", e))?;
        let seed: Option<(Option<String>, String, Vec<String>)> =
            seed_row.map(|(cve, osv, aliases)| {
                (
                    cve,
                    osv,
                    aliases
                        .as_deref()
                        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                        .unwrap_or_default(),
                )
            });
        if let Some((cve, osv, aliases)) = seed {
            // Findings in the same (workspace, package, version) bucket
            // whose advisory is alias-connected to this one.
            let members = Self::tx_bucket_members(&tx, workspace, package, installed_version)?;
            let mut seed_ids: Vec<String> = Vec::with_capacity(aliases.len() + 2);
            if let Some(c) = &cve {
                seed_ids.push(c.clone());
            }
            seed_ids.push(osv.clone());
            for a in &aliases {
                if !seed_ids.contains(a) {
                    seed_ids.push(a.clone());
                }
            }
            let group: Vec<ReconcileMember> = members
                .into_iter()
                .filter(|m| m.alias_set().iter().any(|a| seed_ids.contains(a)))
                .collect();
            let has_others = group.iter().any(|m| m.finding_id != id);
            if has_others {
                let canonical =
                    crate::triage::canonical_advisory_id(cve.as_deref(), &aliases, &osv);
                let (fid, status, _) = Self::reconcile_members(
                    &tx,
                    workspace,
                    package,
                    installed_version,
                    &canonical,
                    &group,
                )?;
                tx.commit()
                    .map_err(|e| format!("finding commit failed: {}", e))?;
                return Ok((fid, status));
            }
        }
        // Plain upsert: no duplicates for this advisory in the bucket.
        let (status, upserted_id) = Self::tx_finding_upsert(
            &tx,
            workspace,
            advisory_row_id,
            package,
            installed_version,
            id,
            now,
        )?;
        tx.commit()
            .map_err(|e| format!("finding commit failed: {}", e))?;
        Ok((upserted_id, status))
    }

    /// The pre-reconciliation upsert: insert the finding row keyed on
    /// `advisory_row_id` or refresh it (status + evidence NEVER reset,
    /// installed_version/updated_at refreshed). Shared by `finding_put`
    /// (no-duplicate path) and the test-only legacy seeder.
    fn tx_finding_upsert(
        tx: &Transaction,
        workspace: &str,
        advisory_row_id: &str,
        package: &str,
        installed_version: &str,
        id: String,
        now: i64,
    ) -> Result<(String, String), String> {
        let existing: Option<String> = tx
            .query_row(
                "SELECT status FROM findings WHERE id = ?1 AND workspace = ?2",
                params![id, workspace],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("finding select failed: {}", e))?;
        let status = existing
            .clone()
            .unwrap_or_else(|| crate::triage::STATUS_ADVISORY.to_string());
        if existing.is_some() {
            tx.execute(
                "UPDATE findings SET installed_version = ?1, updated_at = ?2
                 WHERE id = ?3 AND workspace = ?4",
                params![installed_version, now, id, workspace],
            )
            .map_err(|e| format!("finding update failed: {}", e))?;
        } else {
            tx.execute(
                "INSERT INTO findings
                     (id, workspace, advisory_id, package, installed_version,
                      status, evidence_ids, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?7)",
                params![
                    id,
                    workspace,
                    advisory_row_id,
                    package,
                    installed_version,
                    status,
                    now
                ],
            )
            .map_err(|e| format!("finding insert failed: {}", e))?;
        }
        Ok((status, id))
    }

    /// Test-only: the PRE-reconciliation finding upsert (no dedup, no
    /// merge) — used to seed LEGACY databases that reproduce rows
    /// written before the canonical-id reconciliation existed, so
    /// regression tests can then run the scan/migration over them.
    #[cfg(test)]
    pub fn finding_put_legacy(
        &self,
        workspace: &str,
        advisory_row_id: &str,
        package: &str,
        installed_version: &str,
    ) -> Result<(String, String), String> {
        let id = Self::finding_id(workspace, advisory_row_id, package);
        let now = now_secs() as i64;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let (status, upserted_id) = Self::tx_finding_upsert(
            &tx,
            workspace,
            advisory_row_id,
            package,
            installed_version,
            id,
            now,
        )?;
        tx.commit()
            .map_err(|e| format!("finding commit failed: {}", e))?;
        Ok((upserted_id, status))
    }

    /// All finding rows of one (workspace, package, installed_version)
    /// bucket that have an advisory row, oldest first.
    fn tx_bucket_members(
        tx: &Transaction,
        workspace: &str,
        package: &str,
        installed_version: &str,
    ) -> Result<Vec<ReconcileMember>, String> {
        let mut stmt = tx
            .prepare(
                "SELECT f.id, f.advisory_id, f.status, f.evidence_ids, f.created_at,
                        a.advisory_id, a.cve_id, a.aliases
                 FROM findings f JOIN advisories a ON f.advisory_id = a.id
                 WHERE f.workspace = ?1 AND f.package = ?2 AND f.installed_version = ?3
                 ORDER BY f.created_at, f.id",
            )
            .map_err(|e| format!("finding bucket prepare failed: {}", e))?;
        let rows = stmt
            .query_map(params![workspace, package, installed_version], |r| {
                let evidence_json: Option<String> = r.get(3)?;
                let aliases_json: Option<String> = r.get(7)?;
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    evidence_json,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    aliases_json,
                ))
            })
            .map_err(|e| format!("finding bucket query failed: {}", e))?;
        let mut members = Vec::new();
        for row in rows {
            let (
                finding_id,
                advisory_row_id,
                status,
                evidence_json,
                created_at,
                osv_advisory_id,
                cve_id,
                aliases_json,
            ) = row.map_err(|e| format!("finding bucket row failed: {}", e))?;
            members.push(ReconcileMember {
                finding_id,
                advisory_row_id,
                osv_advisory_id,
                status,
                evidence_ids: evidence_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                    .unwrap_or_default(),
                created_at,
                cve_id,
                aliases: aliases_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                    .unwrap_or_default(),
            });
        }
        Ok(members)
    }

    /// Merge status across reconciled rows: VERIFIED always wins (a
    /// reconciliation never downgrades it). A status outside the known
    /// set (e.g. a manual "ditolak") cannot be decided automatically —
    /// the strongest status is kept and the row is flagged for human
    /// review via the conflict marker in merged_from. Returns
    /// (final status, conflict).
    fn merged_status(statuses: &[String]) -> (String, bool) {
        let verified = statuses.iter().any(|s| s == crate::triage::STATUS_VERIFIED);
        let odd = statuses
            .iter()
            .find(|s| {
                s.as_str() != crate::triage::STATUS_ADVISORY
                    && s.as_str() != crate::triage::STATUS_VERIFIED
            })
            .cloned();
        match (verified, odd) {
            (true, Some(_)) => (crate::triage::STATUS_VERIFIED.to_string(), true),
            (true, None) => (crate::triage::STATUS_VERIFIED.to_string(), false),
            (false, Some(o)) => (o, false),
            (false, None) => (crate::triage::STATUS_ADVISORY.to_string(), false),
        }
    }

    /// Merge the alias-connected `members` of one (workspace, package,
    /// installed_version) bucket into a single CANONICAL row keyed on
    /// `canonical` (the CVE-first canonical advisory id). The member
    /// whose advisory is keyed on the canonical id survives; when none
    /// is, the canonical advisory row is created (copied from a member)
    /// and a new canonical finding row seeded, then the legacy rows are
    /// migrated into it. Absorbed rows are recorded in the survivor's
    /// merged_from JSON BEFORE deletion, so their ids, advisory ids,
    /// statuses and evidence stay referenceable (`finding_resolve`).
    /// Evidence is unioned (never dropped), the OLDEST created_at is
    /// kept, and a VERIFIED row never downgrades. Returns (canonical
    /// finding id, status after the merge, rows merged away).
    fn reconcile_members(
        tx: &Transaction,
        workspace: &str,
        package: &str,
        installed_version: &str,
        canonical: &str,
        members: &[ReconcileMember],
    ) -> Result<(String, String, usize), String> {
        let canon_adv_row = Self::advisory_row_id(workspace, canonical, package);
        let canonical_fid = Self::finding_id(workspace, &canon_adv_row, package);
        let now = now_secs() as i64;
        let (survivor, dups): (Option<&ReconcileMember>, Vec<&ReconcileMember>) = (
            members.iter().find(|m| m.advisory_row_id == canon_adv_row),
            members
                .iter()
                .filter(|m| m.advisory_row_id != canon_adv_row)
                .collect(),
        );
        let seed_row = survivor
            .map(|s| s.advisory_row_id.as_str())
            .unwrap_or_else(|| members[0].advisory_row_id.as_str());
        // Ensure the canonical advisory row exists (copy from a member
        // when the surviving row is keyed on a legacy alias id).
        tx.execute(
            "INSERT OR IGNORE INTO advisories
                 (id, workspace, advisory_id, cve_id, ecosystem, package,
                  version_range, severity, cvss, summary, aliases, source,
                  published_at, fetched_at)
             SELECT ?2, workspace, ?3, cve_id, ecosystem, package,
                    version_range, severity, cvss, summary, aliases, source,
                    published_at, fetched_at
             FROM advisories WHERE id = ?1",
            params![seed_row, canon_adv_row, canonical],
        )
        .map_err(|e| format!("advisory canonical insert failed: {}", e))?;
        // Current values of the canonical finding row (None when it
        // does not exist yet).
        let cur: Option<(String, Option<String>, i64, Option<String>)> = tx
            .query_row(
                "SELECT status, evidence_ids, created_at, merged_from
                 FROM findings WHERE id = ?1 AND workspace = ?2",
                params![canonical_fid, workspace],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("finding select failed: {}", e))?;
        let (mut statuses, mut evidence, mut created_at, merged_json) = match cur {
            Some((status, evidence_json, created, merged)) => {
                let ev = evidence_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                    .unwrap_or_default();
                (vec![status], ev, created, merged)
            }
            None => (Vec::new(), Vec::new(), now, None),
        };
        // Seed the canonical finding row when missing; the merged
        // UPDATE below fills in status/evidence/created_at/merged_from.
        tx.execute(
            "INSERT OR IGNORE INTO findings
                 (id, workspace, advisory_id, package, installed_version,
                  status, evidence_ids, created_at, updated_at, merged_from)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?7, NULL)",
            params![
                canonical_fid,
                workspace,
                canon_adv_row,
                package,
                installed_version,
                crate::triage::STATUS_ADVISORY,
                now
            ],
        )
        .map_err(|e| format!("finding insert failed: {}", e))?;
        // Absorb every duplicate: record it first, then delete it.
        let mut merged_val: serde_json::Value = merged_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| serde_json::json!({"conflict": false, "merged": []}));
        let mut absorbed = 0usize;
        for dup in &dups {
            statuses.push(dup.status.clone());
            for ev in &dup.evidence_ids {
                if !evidence.contains(ev) {
                    evidence.push(ev.clone());
                }
            }
            if dup.created_at < created_at {
                created_at = dup.created_at;
            }
            if let Some(arr) = merged_val.get_mut("merged").and_then(|m| m.as_array_mut()) {
                arr.push(serde_json::json!({
                    "finding_id": dup.finding_id,
                    "advisory_row_id": dup.advisory_row_id,
                    "advisory_id": dup.osv_advisory_id,
                    "status": dup.status,
                    "evidence_ids": dup.evidence_ids,
                    "created_at": dup.created_at,
                }));
            }
            tx.execute(
                "DELETE FROM findings WHERE id = ?1 AND workspace = ?2",
                params![dup.finding_id, workspace],
            )
            .map_err(|e| format!("finding merge delete failed: {}", e))?;
            absorbed += 1;
        }
        let (final_status, conflict_new) = Self::merged_status(&statuses);
        let prev_conflict = merged_val
            .get("conflict")
            .and_then(|c| c.as_bool())
            .unwrap_or(false);
        merged_val["conflict"] = serde_json::Value::Bool(prev_conflict || conflict_new);
        let evidence_sql: Option<String> = if evidence.is_empty() {
            None
        } else {
            serde_json::to_string(&evidence).ok()
        };
        tx.execute(
            "UPDATE findings SET installed_version = ?1, status = ?2, evidence_ids = ?3,
                    created_at = ?4, merged_from = ?5, updated_at = ?6
             WHERE id = ?7 AND workspace = ?8",
            params![
                installed_version,
                final_status,
                evidence_sql,
                created_at,
                merged_val.to_string(),
                now,
                canonical_fid,
                workspace
            ],
        )
        .map_err(|e| format!("finding merge update failed: {}", e))?;
        Ok((canonical_fid, final_status, absorbed))
    }

    /// Alias-connected components of one bucket: rows whose advisories
    /// share ANY identifier (cve, raw id, alias) belong to the same
    /// advisory and must reconcile onto one canonical row.
    fn alias_components(members: &[ReconcileMember]) -> Vec<Vec<ReconcileMember>> {
        let n = members.len();
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(parent: &mut Vec<usize>, i: usize) -> usize {
            if parent[i] != i {
                let root = find(parent, parent[i]);
                parent[i] = root;
            }
            parent[i]
        }
        let sets: Vec<Vec<String>> = members.iter().map(|m| m.alias_set()).collect();
        for i in 0..n {
            for j in (i + 1)..n {
                if sets[i].iter().any(|a| sets[j].contains(a)) {
                    let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                    if ri != rj {
                        parent[ri] = rj;
                    }
                }
            }
        }
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|i| find(&mut parent, *i));
        let mut comps: Vec<Vec<ReconcileMember>> = Vec::new();
        let mut idx = 0;
        while idx < n {
            let root = find(&mut parent, idx);
            let mut comp: Vec<ReconcileMember> = Vec::new();
            while idx < n && find(&mut parent, idx) == root {
                comp.push(members[idx].clone());
                idx += 1;
            }
            comps.push(comp);
        }
        comps
    }

    /// P1 DEDUP (legacy migration): merge duplicate findings that
    /// predate the canonical-id grouping — rows in the same workspace
    /// for the same package + installed_version whose advisories share
    /// a canonical id (same cve, same raw id, or overlapping aliases).
    /// Runs once at startup; idempotent (a second pass finds nothing
    /// left to merge). Evidence is unioned (never dropped), the oldest
    /// created_at is kept, verified status wins, and every absorbed row
    /// is recorded in the survivor's merged_from JSON before deletion.
    /// Returns the number of rows merged away.
    pub fn reconcile_duplicate_findings(&self) -> Result<usize, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("cannot begin tx: {}", e))?;
        let buckets: Vec<(String, String, String)> = {
            let mut stmt = tx
                .prepare("SELECT DISTINCT workspace, package, installed_version FROM findings")
                .map_err(|e| format!("finding buckets prepare failed: {}", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| format!("finding buckets query failed: {}", e))?;
            rows.filter_map(|r| r.ok()).collect()
        };
        let mut merged = 0usize;
        for (workspace, package, version) in buckets {
            let members = Self::tx_bucket_members(&tx, &workspace, &package, &version)?;
            for comp in Self::alias_components(&members) {
                if comp.len() < 2 {
                    continue;
                }
                // Canonical id over the whole component (CVE first,
                // then GHSA, else the oldest row's raw OSV id).
                let mut cve: Option<String> = None;
                let mut aliases: Vec<String> = Vec::new();
                let raw = comp[0].osv_advisory_id.clone();
                for m in &comp {
                    if cve.is_none() {
                        cve = m.cve_id.clone();
                    }
                    for a in m.alias_set() {
                        if !aliases.contains(&a) {
                            aliases.push(a);
                        }
                    }
                }
                let canonical =
                    crate::triage::canonical_advisory_id(cve.as_deref(), &aliases, &raw);
                let (_, _, absorbed) = Self::reconcile_members(
                    &tx, &workspace, &package, &version, &canonical, &comp,
                )?;
                merged += absorbed;
            }
        }
        tx.commit()
            .map_err(|e| format!("reconcile commit failed: {}", e))?;
        Ok(merged)
    }

    /// One finding row (raw), workspace-scoped.
    pub fn finding_get(&self, workspace: &str, id: &str) -> Option<Finding> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT id, workspace, advisory_id, package, installed_version,
                    status, evidence_ids, created_at, updated_at, merged_from
             FROM findings WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            map_finding_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Resolve a finding id to its canonical row: a direct hit, or —
    /// for a LEGACY id absorbed by the P1 dedup reconciliation — the
    /// canonical row that merged it (recorded in merged_from). Merged
    /// ids stay referenceable after the physical row is gone.
    pub fn finding_resolve(&self, workspace: &str, id: &str) -> Option<Finding> {
        if let Some(f) = self.finding_get(workspace, id) {
            return Some(f);
        }
        let canonical_id = {
            let Ok(conn) = self.conn.lock() else {
                return None;
            };
            let pattern = format!("%\"{}\"%", id);
            conn.query_row(
                "SELECT id FROM findings
                 WHERE workspace = ?1 AND merged_from LIKE ?2
                 ORDER BY created_at, id LIMIT 1",
                params![workspace, pattern],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
        };
        canonical_id.and_then(|cid| self.finding_get(workspace, &cid))
    }

    /// Mark a finding "temuan terverifikasi" and store the validated
    /// evidence_ids (JSON array). Fails when the finding does not exist
    /// in the workspace.
    ///
    /// ALIAS PROPAGATION (Fable QA bug 3): every OTHER finding in the
    /// same workspace whose advisory shares this one's canonical id
    /// (same cve_id, same advisory_id, or an overlapping aliases entry)
    /// flips to verified too — verifying one alias of an advisory must
    /// not leave its other aliases (GHSA + RUSTSEC + CVE ...) listed as
    /// unverified duplicates. Only the status moves; evidence_ids of the
    /// other findings are left untouched.
    pub fn finding_verify(
        &self,
        workspace: &str,
        id: &str,
        evidence_ids: &[String],
    ) -> Result<Finding, String> {
        // Legacy merged ids resolve to their canonical row (P1 dedup):
        // the verify lands on the surviving row.
        let id = match self.finding_resolve(workspace, id) {
            Some(f) => f.id,
            None => return Err(format!("finding {} not found", id)),
        };
        let evidence_json = serde_json::to_string(evidence_ids)
            .map_err(|e| format!("evidence encode failed: {}", e))?;
        let now = now_secs() as i64;
        let conn = self
            .conn
            .lock()
            .map_err(|_| "db lock poisoned".to_string())?;
        let updated = conn
            .execute(
                "UPDATE findings SET status = ?1, evidence_ids = ?2, updated_at = ?3
                 WHERE id = ?4 AND workspace = ?5",
                params![
                    crate::triage::STATUS_VERIFIED,
                    evidence_json,
                    now,
                    id,
                    workspace
                ],
            )
            .map_err(|e| format!("finding verify failed: {}", e))?;
        if updated == 0 {
            return Err(format!("finding {} not found", id));
        }
        // Alias propagation: resolve the target's advisory canonical id
        // (cve_id when known, else the advisory id), then verify every
        // other finding in this workspace on the same canonical
        // advisory. Findings without a matching advisory row are
        // skipped (nothing to propagate).
        let advisory_row: Option<String> = conn
            .query_row(
                "SELECT advisory_id FROM findings WHERE id = ?1 AND workspace = ?2",
                params![id, workspace],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("finding select failed: {}", e))?;
        if let Some(advisory_row) = advisory_row {
            let canonical: Option<String> = conn
                .query_row(
                    "SELECT COALESCE(cve_id, advisory_id) FROM advisories WHERE id = ?1",
                    params![advisory_row],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("advisory canonical select failed: {}", e))?;
            if let Some(canonical) = canonical {
                let alias_pattern = format!("%\"{}\"%", canonical);
                conn.execute(
                    "UPDATE findings SET status = ?1, updated_at = ?2
                     WHERE workspace = ?3 AND id IN (
                         SELECT f.id FROM findings f
                         JOIN advisories a ON f.advisory_id = a.id
                         WHERE f.workspace = ?3
                           AND (a.cve_id = ?4 OR a.advisory_id = ?4
                                OR a.aliases LIKE ?5))",
                    params![
                        crate::triage::STATUS_VERIFIED,
                        now,
                        workspace,
                        canonical,
                        alias_pattern
                    ],
                )
                .map_err(|e| format!("finding alias verify failed: {}", e))?;
            }
        }
        drop(conn);
        self.finding_get(workspace, &id)
            .ok_or_else(|| format!("finding {} not found", id))
    }

    /// Findings joined with their advisory row, newest first, optionally
    /// filtered by status.
    pub fn finding_list(
        &self,
        workspace: &str,
        status: Option<&str>,
    ) -> Result<Vec<FindingJoined>, String> {
        let Ok(conn) = self.conn.lock() else {
            return Ok(Vec::new());
        };
        let (clause, has_status): (&str, bool) = match status {
            Some(_) => (" AND f.status = ?2", true),
            None => ("", false),
        };
        let sql = format!(
            "SELECT f.id, f.workspace, f.package, f.installed_version,
                    f.status, f.evidence_ids, f.created_at, f.updated_at,
                    a.advisory_id, a.cve_id, a.ecosystem, a.severity,
                    a.cvss, a.summary, a.source, a.aliases
             FROM findings f JOIN advisories a ON f.advisory_id = a.id
             WHERE f.workspace = ?1{}
             ORDER BY f.created_at DESC, f.id",
            clause
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Err("finding list prepare failed".to_string());
        };
        let map = |r: &rusqlite::Row| -> rusqlite::Result<FindingJoined> {
            let evidence_json: Option<String> = r.get(5)?;
            let evidence_ids = evidence_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                .unwrap_or_default();
            let aliases_json: Option<String> = r.get(15)?;
            let aliases = aliases_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                .unwrap_or_default();
            Ok(FindingJoined {
                id: r.get(0)?,
                workspace: r.get(1)?,
                package: r.get(2)?,
                installed_version: r.get(3)?,
                status: r.get(4)?,
                evidence_ids,
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
                advisory_id: r.get(8)?,
                cve_id: r.get(9)?,
                ecosystem: r.get(10)?,
                severity: r.get(11)?,
                cvss: r.get(12)?,
                summary: r.get(13)?,
                source: r.get(14)?,
                aliases,
            })
        };
        let rows = if has_status {
            stmt.query_map(params![workspace, status], map)
        } else {
            stmt.query_map(params![workspace], map)
        }
        .map_err(|e| format!("finding list failed: {}", e))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    /// The cached KEV feed (fetched_at + the JSON CVE list), when cached.
    pub fn kev_cache_get(&self) -> Option<(i64, String)> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT fetched_at, cves FROM kev_cache WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Store / refresh the KEV cache (single row).
    pub fn kev_cache_put(&self, cves_json: &str) {
        let Ok(conn) = self.conn.lock() else { return };
        let _ = conn.execute(
            "INSERT INTO kev_cache (id, fetched_at, cves) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
                 fetched_at = excluded.fetched_at,
                 cves = excluded.cves",
            params![now_secs() as i64, cves_json],
        );
    }

    /// The cached OSV vuln DETAIL response (fetched_at + the raw JSON),
    /// when cached. Detail responses are keyed by the OSV vuln id.
    pub fn osv_detail_get(&self, osv_id: &str) -> Option<(i64, String)> {
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT fetched_at, detail FROM osv_details WHERE osv_id = ?1",
            params![osv_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten()
    }

    /// Store / refresh one cached OSV vuln detail response.
    pub fn osv_detail_put(&self, osv_id: &str, detail_json: &str) {
        let Ok(conn) = self.conn.lock() else { return };
        let _ = conn.execute(
            "INSERT INTO osv_details (osv_id, detail, fetched_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(osv_id) DO UPDATE SET
                 detail = excluded.detail,
                 fetched_at = excluded.fetched_at",
            params![osv_id, detail_json, now_secs() as i64],
        );
    }
}

// ---------------------------------------------------------------------------
// Triage row types (Fable phase 2)
// ---------------------------------------------------------------------------

/// One program scope snapshot. Fields that could not be parsed from the
/// page stay None — raw_markdown always keeps the page as fetched.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Scope {
    pub id: String,
    pub workspace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_name: Option<String>,
    pub url: String,
    pub fetched_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restrictions: Option<String>,
    pub raw_markdown: String,
    pub content_hash: String,
    pub permission_label: String,
}

/// One program rule-version snapshot (P0 policy-versions): the official
/// source URL, when it was fetched, which rule version the copy is, and
/// whether the copy is COMPLETE. `complete` is None when the capture
/// predates the truncation flag (unknown, never claimed complete).
/// `status` is the capture-time verdict: "current" | "changed" | "truncated"
/// | "ambiguous" — anything other than "current" opened a human review.
/// `rule_text` is a rule recorded VERBATIM (data, never a code exception).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PolicyVersion {
    pub id: String,
    pub workspace: String,
    pub program_name: String,
    pub source_url: String,
    pub fetched_at: i64,
    pub rule_version: String,
    pub content_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub complete: Option<bool>,
    pub status: String,
    pub raw_markdown: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_text: Option<String>,
    pub created_at: i64,
}

/// One human authorization review (P0 policy-versions): opened when a
/// program's captured policy was truncated, changed, or ambiguous. The
/// human must read the ORIGINAL source (`source_url`) — the gateway never
/// summarizes the missing parts. `status`: "pending" until a human
/// resolves it via the resolve endpoint.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuthorizationReview {
    pub id: String,
    pub workspace: String,
    pub program_name: String,
    pub policy_version_id: String,
    /// "truncated" | "changed" | "ambiguous".
    pub reason: String,
    pub source_url: String,
    pub status: String,
    /// Fixed guidance — always "perlu baca sumber asli": read the
    /// official document, never infer the missing parts.
    pub required_action: String,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_note: Option<String>,
}

/// Why a resolve did not happen (B1, gateway-test 2026-11-30):
/// a DOUBLE resolve is refused so the FIRST human resolution
/// (note + timestamp) is kept as the audit record.
#[derive(Debug, Clone)]
pub enum AuthorizationReviewResolveError {
    /// The id does not exist in this workspace.
    NotFound,
    /// A human already resolved this row; the row as resolved is
    /// carried along (the caller turns it into a 409). Boxed to keep
    /// the error enum small.
    AlreadyResolved(Box<AuthorizationReview>),
}

/// One finding row (status + evidence_ids; advisory info comes via a
/// join, see FindingJoined).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub id: String,
    pub workspace: String,
    pub advisory_id: String,
    pub package: String,
    pub installed_version: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_ids: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// JSON record of the legacy rows absorbed into this one by the
    /// P1 dedup reconciliation (finding ids, advisory ids, statuses,
    /// evidence, created_at) — None for rows that never merged. Kept so
    /// old ids stay referenceable (`finding_resolve`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_from: Option<String>,
}

/// A finding joined with its advisory row — the shape used by the
/// findings list, verify and report-draft endpoints.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FindingJoined {
    pub id: String,
    pub workspace: String,
    pub package: String,
    pub installed_version: String,
    pub status: String,
    pub evidence_ids: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The OSV advisory id (e.g. GHSA-...), not the internal row id.
    pub advisory_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// The CVSS vector from the OSV detail endpoint (e.g.
    /// "CVSS:3.1/AV:N/...") — None for legacy rows stored before the
    /// cvss column existed or advisories without a CVSS entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Every alias of the advisory (canonical id + raw OSV ids + CVE /
    /// GHSA aliases) — empty for legacy rows stored before the aliases
    /// column existed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

fn map_audit_row(r: &rusqlite::Row) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        id: r.get(0)?,
        workspace: r.get(1)?,
        evidence_id: r.get(2)?,
        action: r.get(3)?,
        agent: r.get(4)?,
        at: r.get(5)?,
    })
}

fn map_retention_row(r: &rusqlite::Row) -> rusqlite::Result<RetentionPolicy> {
    Ok(RetentionPolicy {
        id: r.get(0)?,
        workspace: r.get(1)?,
        program: r.get(2)?,
        retention_days: r.get(3)?,
        backup_days: r.get(4)?,
        closed_at: r.get(5)?,
        expires_at: r.get(6)?,
        backup_expires_at: r.get(7)?,
        purged_at: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}
/// One disclosure case: the tracking record of a bug bounty report on
/// its way through coordinated vulnerability disclosure (Tugas 4 / P1).
/// The gateway TRACKS the state; the decision to submit privately or
/// publish stays with a human. `closed_automatically` is sticky — once
/// a platform auto-closed the case it is NEVER publishable.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DisclosureCase {
    pub id: String,
    pub workspace: String,
    /// Official channel: "onedoc", "doctolib" or "github" (GitHub on
    /// HackerOne).
    pub channel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Internal reference (e.g. a report draft id) — not the platform id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_ref: Option<String>,
    /// The report id on the official channel, recorded at submission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
    /// "draf siap" | "dikirim privat" | "ditanggapi" | "boleh dipublikasikan".
    pub status: String,
    /// The exact report version consent must match ("persetujuan untuk
    /// versi yang tepat"): changing the version invalidates an earlier
    /// consent until a new one is recorded.
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consented_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consented_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consented_at: Option<i64>,
    /// Sticky: a case closed automatically by the platform is never
    /// publishable (hard rule, enforced by the export gate).
    pub closed_automatically: bool,
    /// Result of checking the PROGRAM policy (GitHub on HackerOne):
    /// true only when the program policy explicitly permits disclosure.
    /// None = not checked yet. Never a generic deadline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_permits: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_checked_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submitted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn map_disclosure_row(r: &rusqlite::Row) -> rusqlite::Result<DisclosureCase> {
    Ok(DisclosureCase {
        id: r.get(0)?,
        workspace: r.get(1)?,
        channel: r.get(2)?,
        program: r.get(3)?,
        title: r.get(4)?,
        report_ref: r.get(5)?,
        report_id: r.get(6)?,
        status: r.get(7)?,
        version: r.get(8)?,
        consented_version: r.get(9)?,
        consented_by: r.get(10)?,
        consented_at: r.get(11)?,
        closed_automatically: r.get::<_, i64>(12)? != 0,
        policy_permits: r.get::<_, Option<i64>>(13)?.map(|v| v != 0),
        policy_note: r.get(14)?,
        policy_checked_at: r.get(15)?,
        submitted_at: r.get(16)?,
        created_at: r.get(17)?,
        updated_at: r.get(18)?,
    })
}

const DISCLOSURE_COLS: &str = "id, workspace, channel, program, title, report_ref,
     report_id, status, version, consented_version, consented_by,
     consented_at, closed_automatically, policy_permits, policy_note,
     policy_checked_at, submitted_at, created_at, updated_at";

fn map_evidence_row(r: &rusqlite::Row) -> rusqlite::Result<Evidence> {
    Ok(Evidence {
        id: r.get(0)?,
        workspace: r.get(1)?,
        url: r.get(2)?,
        final_url: r.get(3)?,
        title: r.get(4)?,
        snippet: r.get(5)?,
        content_hash: r.get(6)?,
        fetched_at: r.get(7)?,
        published_at: r.get(8)?,
        source: r.get(9)?,
        markdown: r.get(10)?,
        truncated: r.get::<_, Option<i64>>(11)?.map(|v| v != 0),
        served_at: r.get(12)?,
        program: r.get(13)?,
        visibility: r
            .get::<_, Option<String>>(14)?
            .unwrap_or_else(|| EVIDENCE_VISIBILITY_PRIVATE.to_string()),
        entity: r.get(15)?,
    })
}

fn map_scope_row(r: &rusqlite::Row) -> rusqlite::Result<Scope> {
    Ok(Scope {
        id: r.get(0)?,
        workspace: r.get(1)?,
        program_name: r.get(2)?,
        url: r.get(3)?,
        fetched_at: r.get(4)?,
        scope_in: r.get(5)?,
        scope_out: r.get(6)?,
        restrictions: r.get(7)?,
        raw_markdown: r.get(8)?,
        content_hash: r.get(9)?,
        permission_label: r.get(10)?,
    })
}

fn map_policy_version_row(r: &rusqlite::Row) -> rusqlite::Result<PolicyVersion> {
    Ok(PolicyVersion {
        id: r.get(0)?,
        workspace: r.get(1)?,
        program_name: r.get(2)?,
        source_url: r.get(3)?,
        fetched_at: r.get(4)?,
        rule_version: r.get(5)?,
        content_hash: r.get(6)?,
        complete: r.get::<_, Option<i64>>(7)?.map(|v| v != 0),
        status: r.get(8)?,
        raw_markdown: r.get(9)?,
        rule_text: r.get(10)?,
        created_at: r.get(11)?,
    })
}

fn map_authorization_review_row(r: &rusqlite::Row) -> rusqlite::Result<AuthorizationReview> {
    Ok(AuthorizationReview {
        id: r.get(0)?,
        workspace: r.get(1)?,
        program_name: r.get(2)?,
        policy_version_id: r.get(3)?,
        reason: r.get(4)?,
        source_url: r.get(5)?,
        status: r.get(6)?,
        required_action: REVIEW_REQUIRED_ACTION.to_string(),
        created_at: r.get(7)?,
        resolved_at: r.get(8)?,
        resolved_note: r.get(9)?,
    })
}

fn map_finding_row(r: &rusqlite::Row) -> rusqlite::Result<Finding> {
    Ok(Finding {
        id: r.get(0)?,
        workspace: r.get(1)?,
        advisory_id: r.get(2)?,
        package: r.get(3)?,
        installed_version: r.get(4)?,
        status: r.get(5)?,
        evidence_ids: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
        merged_from: r.get(9)?,
    })
}

// ---------------------------------------------------------------------------
// Shared intel (Item 6): team-visible evidence reads, exact-URL lookup, word
// search with filters, and entity aliases / rollup / merge.
// ---------------------------------------------------------------------------

/// One evidence row returned by the shared-intel endpoints. Unlike
/// `EvidenceSummary` it names the OWNER workspace and the sharing state,
/// which is what makes a team hit citable (and auditable) rather than
/// anonymous.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IntelHit {
    pub id: String,
    pub workspace: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub fetched_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub visibility: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    /// Relevance score, higher is better (FTS5 -bm25, or a match count on
    /// the LIKE fallback). Present only on search results, so the plain
    /// list keeps its old shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Snippet with the matched words wrapped in <em>…</em>. Present only
    /// on search results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highlight: Option<String>,
}

/// Entity rollup counts that the evidence query cannot produce on its own.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EntityCounts {
    /// Monitors whose label equals the entity or whose URL contains it.
    /// Monitors are NOT shared, so this counts the caller's workspace only.
    pub monitors: i64,
    /// Findings of the caller's workspace that cite evidence tagged with
    /// the entity (findings key on advisories, not entities).
    pub findings: i64,
}

const INTEL_COLUMNS: &str = "SELECT e.id, e.workspace, e.url, e.title, e.snippet, e.fetched_at, \
     e.published_at, e.source, e.visibility, e.entity FROM evidence e";

/// SQL expression yielding the lowercased host of a URL column: the
/// authority up to the first '/', '?' or '#', userinfo stripped, port
/// stripped. Comparing this with the requested host keeps
/// "https://acme.example:8080/x" and "https://acme.example?q=1" in while
/// keeping "https://acme.example:pw@evil.example/x" out.
fn url_host_sql(col: &str) -> String {
    let auth = format!("substr({c}, instr({c}, '://') + 3)", c = col);
    let no_scheme = format!(
        "CASE WHEN instr({c}, '://') = 0 THEN '' ELSE {a} END",
        c = col,
        a = auth
    );
    let end = format!(
        "min(coalesce(nullif(instr({a}, '/'), 0), 2147483647), \
             coalesce(nullif(instr({a}, '?'), 0), 2147483647), \
             coalesce(nullif(instr({a}, '#'), 0), 2147483647))",
        a = no_scheme
    );
    let authority = format!(
        "CASE WHEN {e} = 2147483647 THEN {a} ELSE substr({a}, 1, {e} - 1) END",
        e = end,
        a = no_scheme
    );
    let hostport = format!(
        "CASE WHEN instr({a}, '@') > 0 THEN substr({a}, instr({a}, '@') + 1) ELSE {a} END",
        a = authority
    );
    let host = format!(
        "CASE WHEN instr({h}, ':') > 0 THEN substr({h}, 1, instr({h}, ':') - 1) ELSE {h} END",
        h = hostport
    );
    format!("lower({})", host)
}

fn intel_scope_sql(scope: &str) -> &'static str {
    match scope {
        EVIDENCE_SCOPE_OWN => " AND e.workspace = ?",
        EVIDENCE_SCOPE_TEAM => " AND e.visibility = 'team' AND e.workspace <> ?",
        _ => " AND (e.workspace = ? OR e.visibility = 'team')",
    }
}

fn map_intel_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IntelHit> {
    Ok(IntelHit {
        id: r.get(0)?,
        workspace: r.get(1)?,
        url: r.get(2)?,
        title: r.get(3)?,
        snippet: r.get(4)?,
        fetched_at: r.get(5)?,
        published_at: r.get(6)?,
        source: r.get(7)?,
        visibility: r
            .get::<_, Option<String>>(8)?
            .unwrap_or_else(|| EVIDENCE_VISIBILITY_PRIVATE.to_string()),
        entity: r.get(9)?,
        score: None,
        highlight: None,
    })
}

/// Run one intel page: total count for the filter plus at most `limit`
/// rows, newest first. `join` carries the FTS join when one is used; all
/// placeholders are positional and come from `vals` in SQL text order.
fn intel_page(
    conn: &Connection,
    join: &str,
    where_sql: &str,
    vals: Vec<Value>,
    limit: u32,
) -> Result<(Vec<IntelHit>, usize), String> {
    let total: i64 = conn
        .query_row(
            &format!("SELECT count(*) FROM evidence e{}{}", join, where_sql),
            params_from_iter(vals.iter().cloned()),
            |r| r.get(0),
        )
        .map_err(|e| format!("intel count failed: {}", e))?;
    let mut vals = vals;
    vals.push(Value::Integer(limit as i64));
    let mut stmt = conn
        .prepare(&format!(
            "{}{}{} ORDER BY e.fetched_at DESC, e.id DESC LIMIT ?",
            INTEL_COLUMNS, join, where_sql
        ))
        .map_err(|e| format!("intel prepare failed: {}", e))?;
    let rows = stmt
        .query_map(params_from_iter(vals), map_intel_row)
        .map_err(|e| format!("intel query failed: {}", e))?
        .filter_map(|r| r.ok())
        .collect();
    Ok((rows, total as usize))
}

fn intel_filters(
    scope: &str,
    agent: &str,
    since: Option<i64>,
    entity: Option<&str>,
    source: Option<&str>,
    host: Option<&str>,
    url: Option<&str>,
) -> (String, Vec<Value>) {
    let mut sql = String::from(" WHERE 1=1");
    sql.push_str(intel_scope_sql(scope));
    let mut vals = vec![Value::Text(agent.to_string())];
    if let Some(since) = since {
        sql.push_str(" AND e.fetched_at > ?");
        vals.push(Value::Integer(since));
    }
    if let Some(entity) = entity {
        sql.push_str(" AND lower(e.entity) = lower(?)");
        vals.push(Value::Text(entity.to_string()));
    }
    if let Some(source) = source {
        sql.push_str(" AND e.source = ?");
        vals.push(Value::Text(source.to_string()));
    }
    if let Some(host) = host.map(str::trim).filter(|h| !h.is_empty()) {
        // Compare the parsed authority host, not a pattern: a LIKE shape
        // such as ':%' also accepts userinfo ("host:pw@evil.example"), which
        // belongs to a different host. No subdomain wildcard either.
        sql.push_str(&format!(" AND {} = lower(?)", url_host_sql("e.url")));
        vals.push(Value::Text(host.to_string()));
    }
    if let Some(url) = url.map(str::trim).filter(|u| !u.is_empty()) {
        // URL filter is a case-insensitive substring, which covers both
        // "this page" (exact url=) and "this section" (path fragment).
        // instr() compares literally: a URL containing '%' or '_' must not
        // behave like a LIKE pattern.
        sql.push_str(" AND instr(lower(e.url), lower(?)) > 0");
        vals.push(Value::Text(url.to_string()));
    }
    (sql, vals)
}

/// Split a search query into at most eight whitespace-delimited terms.
/// Every term must match (AND), which is what "word search" means here:
/// a bare phrase match made `acme pricing complaint` find nothing unless
/// the exact phrase existed.
fn intel_terms(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .take(8)
        .map(|t| t.to_string())
        .collect()
}

/// Number of documents actually present in the FTS index. `evidence_fts` is
/// an external-content table (`content='evidence'`), so a plain SELECT reads
/// the content table and answers "populated" even when the index was never
/// filled. The shadow table `evidence_fts_docsize` holds one row per INDEXED
/// document, which is the count that decides whether MATCH can find anything.
fn fts_indexed_docs(conn: &Connection) -> Option<i64> {
    conn.query_row("SELECT count(*) FROM evidence_fts_docsize", [], |r| {
        r.get(0)
    })
    .ok()
}

fn fts_index_populated(conn: &Connection) -> bool {
    match fts_indexed_docs(conn) {
        Some(n) if n > 0 => true,
        Some(_) => false,
        // No shadow table (unusual build): assume the index is fine rather
        // than rebuilding on every search.
        None => true,
    }
}

/// Fill the index for rows written before it existed (or before an insert
/// failed): without this, every search of a legacy database misses.
fn rebuild_fts_if_empty(conn: &Connection) -> Result<(), String> {
    if fts_index_populated(conn) {
        return Ok(());
    }
    let content: i64 = conn
        .query_row("SELECT count(*) FROM evidence", [], |r| r.get(0))
        .map_err(|e| format!("fts content count failed: {}", e))?;
    if content == 0 {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO evidence_fts(evidence_fts) VALUES('rebuild')",
        [],
    )
    .map_err(|e| format!("fts rebuild failed: {}", e))?;
    Ok(())
}

/// Row-local relevance for a word search: how many token runs each column
/// matched, weighted title 10x, snippet 5x, body 1x.
///
/// The marks come from `highlight()`, which runs the match against one row
/// using the index's own tokenizer — so `rate_limit` counts a title reading
/// "rate limit", and no literal substring is compared. Unlike `bm25()`, which
/// aggregates document count and frequency across the whole index, nothing
/// here looks at other rows, so a caller cannot infer from a score or an
/// ordering whether a row it cannot read contains the term.
fn intel_hit_score_sql() -> String {
    let mut sql = String::from("0");
    for (col, weight) in [(0u8, 10), (1u8, 5), (2u8, 1)] {
        let marked = format!(
            "coalesce(highlight(evidence_fts, {}, char(1), char(2)), '')",
            col
        );
        sql.push_str(&format!(
            " + (length({m}) - length(replace({m}, char(1), ''))) * {w}",
            m = marked,
            w = weight
        ));
    }
    sql
}

/// `%` and `_` are LIKE wildcards, and `\` is the escape character; a caller
/// searching for `rate_limit` must not also match `rateXlimit`.
fn escape_like(term: &str) -> String {
    let mut out = String::with_capacity(term.len());
    for c in term.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The ANDed LIKE predicate for a word search, plus the values it binds. Every
/// term is escaped and matched literally (`ESCAPE '\'`), so `_` and `%` in a
/// query only ever match themselves.
fn intel_like_where(terms: &[String]) -> (String, Vec<Value>) {
    let mut sql = String::new();
    let mut vals: Vec<Value> = Vec::new();
    for term in terms {
        sql.push_str(
            " AND (lower(coalesce(e.title,'')) LIKE ? ESCAPE '\\' \
               OR lower(coalesce(e.snippet,'')) LIKE ? ESCAPE '\\' \
               OR lower(coalesce(e.markdown,'')) LIKE ? ESCAPE '\\')",
        );
        let needle = format!("%{}%", escape_like(&term.to_lowercase()));
        for _ in 0..3 {
            vals.push(Value::Text(needle.clone()));
        }
    }
    (sql, vals)
}

/// Escape HTML metacharacters so stored page text can never inject markup
/// into a response that a client renders.
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Highlight helper for the LIKE fallback: the first occurrence of every
/// term wrapped in <em>…</em>, text HTML-escaped first.
fn highlight_terms(text: &str, terms: &[String]) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let escaped = escape_html(text);
    let hay = escaped.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for term in terms {
        let needle = term.to_ascii_lowercase();
        if needle.is_empty() {
            continue;
        }
        if let Some(pos) = hay.find(&needle) {
            let end = pos + needle.len();
            if spans.iter().all(|(s, e)| end <= *s || pos >= *e) {
                spans.push((pos, end));
            }
        }
    }
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(escaped.len() + spans.len() * 9);
    let mut last = 0;
    for (s, e) in spans {
        out.push_str(&escaped[last..s]);
        out.push_str("<em>");
        out.push_str(&escaped[s..e]);
        out.push_str("</em>");
        last = e;
    }
    out.push_str(&escaped[last..]);
    Some(out)
}

/// The filter set shared by every intel read: the read scope plus the
/// optional `since` cut and the entity/source/host/url narrowing. Grouped
/// into one value so a new filter is added in one place and neither store
/// read becomes a wall of positional arguments.
#[derive(Debug, Clone)]
pub struct IntelFilter<'a> {
    /// "own", "team" or "all".
    pub scope: &'a str,
    pub since: Option<i64>,
    pub entity: Option<&'a str>,
    pub source: Option<&'a str>,
    /// Exact host, no subdomain wildcard.
    pub host: Option<&'a str>,
    /// Case-insensitive URL/path substring.
    pub url: Option<&'a str>,
}

impl<'a> IntelFilter<'a> {
    pub fn new(scope: &'a str) -> Self {
        Self {
            scope,
            since: None,
            entity: None,
            source: None,
            host: None,
            url: None,
        }
    }

    fn where_sql(&self, agent: &str) -> (String, Vec<Value>) {
        intel_filters(
            self.scope,
            agent,
            self.since,
            self.entity,
            self.source,
            self.host,
            self.url,
        )
    }
}

/// Resolve `name` to its canonical entity over one open connection.
fn resolve_alias(conn: &Connection, workspace: &str, name: &str) -> String {
    conn.query_row(
        "SELECT canonical FROM entity_aliases WHERE workspace = ?1 AND alias = ?2",
        params![workspace, name],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_else(|| name.to_string())
}

/// Canonical entity name for a raw tag, resolved on the caller's
/// transaction so the read and the write it feeds cannot be separated by a
/// concurrent `entity_merge`. A blank tag clears the tag (`None`).
fn canonical_in_tx(tx: &Connection, workspace: &str, raw: &str) -> Option<String> {
    let raw = raw.trim().to_lowercase();
    if raw.is_empty() {
        return None;
    }
    Some(resolve_alias(tx, workspace, &raw))
}

impl Store {
    /// Change how one evidence row is shared. Scoped to the owner, so a
    /// teammate can never re-share (or un-share) someone else's row;
    /// `None` means the id is unknown or not owned by this workspace.
    /// Requests go through `evidence_set_intel_meta`; this single-field
    /// form is kept for the store tests.
    #[cfg(test)]
    pub fn evidence_set_visibility(
        &self,
        workspace: &str,
        id: &str,
        visibility: &str,
    ) -> Result<Option<String>, String> {
        if visibility != EVIDENCE_VISIBILITY_PRIVATE && visibility != EVIDENCE_VISIBILITY_TEAM {
            return Err(format!(
                "visibility must be \"{}\" or \"{}\"",
                EVIDENCE_VISIBILITY_PRIVATE, EVIDENCE_VISIBILITY_TEAM
            ));
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let n = conn
            .execute(
                "UPDATE evidence SET visibility = ?3 WHERE id = ?1 AND workspace = ?2",
                params![id, workspace, visibility],
            )
            .map_err(|e| format!("visibility update failed: {}", e))?;
        Ok(if n == 0 {
            None
        } else {
            Some(visibility.to_string())
        })
    }

    /// Tag one owned evidence row with an entity (None clears the tag).
    /// Returns false when the id is unknown or owned by another workspace.
    #[cfg(test)]
    pub fn evidence_set_entity(
        &self,
        workspace: &str,
        id: &str,
        entity: Option<&str>,
    ) -> Result<bool, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let n = conn
            .execute(
                "UPDATE evidence SET entity = ?3 WHERE id = ?1 AND workspace = ?2",
                params![id, workspace, entity],
            )
            .map_err(|e| format!("entity update failed: {}", e))?;
        Ok(n > 0)
    }

    /// Apply the intel metadata of one owned row in a single transaction:
    /// the share level and/or the entity tag land together or not at all,
    /// so a reader never sees one without the other. Returns false when
    /// the id is unknown or owned by another workspace.
    ///
    /// The create and patch endpoints no longer call this: both now write
    /// the intel fields in the same transaction as the row they belong to,
    /// which also removes the window where a row is already shared with
    /// its pre-sanitised text. Kept for the unit tests.
    #[cfg(test)]
    pub fn evidence_set_intel_meta(
        &self,
        workspace: &str,
        id: &str,
        share: Option<&str>,
        entity: Option<Option<&str>>,
    ) -> Result<bool, String> {
        if share.is_none() && entity.is_none() {
            return Ok(true);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("intel meta begin failed: {}", e))?;
        if let Some(visibility) = share {
            let n = tx
                .execute(
                    "UPDATE evidence SET visibility = ?3 WHERE id = ?1 AND workspace = ?2",
                    params![id, workspace, visibility],
                )
                .map_err(|e| format!("visibility update failed: {}", e))?;
            if n == 0 {
                return Ok(false);
            }
        }
        if let Some(entity) = entity {
            let n = tx
                .execute(
                    "UPDATE evidence SET entity = ?3 WHERE id = ?1 AND workspace = ?2",
                    params![id, workspace, entity],
                )
                .map_err(|e| format!("entity update failed: {}", e))?;
            if n == 0 {
                return Ok(false);
            }
        }
        tx.commit()
            .map_err(|e| format!("intel meta commit failed: {}", e))?;
        Ok(true)
    }

    /// Patch one owned row in a SINGLE transaction: base metadata
    /// (title/snippet/program), the share level and the entity tag land
    /// together or not at all. The intel fields must not commit first: a
    /// reader of a row that is being shared as `team` would otherwise see
    /// the pre-sanitised text while the row is already shared. Returns
    /// false when the id is unknown or owned by another workspace, with
    /// nothing written.
    // The wide signature mirrors `evidence_put`: one parameter per field
    // keeps the SQL mapping explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn evidence_patch_intel(
        &self,
        workspace: &str,
        id: &str,
        title: Option<&str>,
        snippet: Option<&str>,
        program: Option<&str>,
        share: Option<&str>,
        entity: Option<Option<&str>>,
    ) -> Result<bool, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("evidence patch begin failed: {}", e))?;
        // Ownership is checked before any write so a foreign id is a
        // clean miss, never a partial intel update.
        let owned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM evidence WHERE id = ?1 AND workspace = ?2",
                params![id, workspace],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("evidence patch lookup failed: {}", e))?;
        if owned.is_none() {
            return Ok(false);
        }
        if let Some(visibility) = share {
            tx.execute(
                "UPDATE evidence SET visibility = ?3 WHERE id = ?1 AND workspace = ?2",
                params![id, workspace, visibility],
            )
            .map_err(|e| format!("visibility update failed: {}", e))?;
        }
        if let Some(entity) = entity {
            // Resolve the alias inside the transaction: a concurrent merge
            // cannot commit between resolving and writing, so the row is
            // tagged with the canonical name the merge produced.
            let resolved = entity.and_then(|raw| canonical_in_tx(&tx, workspace, raw));
            tx.execute(
                "UPDATE evidence SET entity = ?3 WHERE id = ?1 AND workspace = ?2",
                params![id, workspace, resolved],
            )
            .map_err(|e| format!("entity update failed: {}", e))?;
        }
        if title.is_some() || snippet.is_some() || program.is_some() {
            tx.execute(
                "UPDATE evidence SET
                     title   = COALESCE(?1, title),
                     snippet = COALESCE(?2, snippet),
                     program = CASE WHEN ?3 IS NULL THEN program
                                    WHEN ?3 = ''  THEN NULL
                                    ELSE ?3 END
                 WHERE id = ?4 AND workspace = ?5",
                params![title, snippet, program, id, workspace],
            )
            .map_err(|e| format!("evidence meta update failed: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("evidence patch commit failed: {}", e))?;
        Ok(true)
    }

    /// Evidence list under a read scope ("own", "team", "all") with the
    /// optional entity/source filters. `team` means rows OTHER agents
    /// shared; `all` is the caller's own rows plus every shared row.
    pub fn evidence_list_visible(
        &self,
        agent: &str,
        filter: &IntelFilter<'_>,
        limit: u32,
    ) -> Result<(Vec<IntelHit>, usize), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let (where_sql, vals) = filter.where_sql(agent);
        intel_page(&conn, "", &where_sql, vals, limit)
    }

    /// Word search, ranked by relevance instead of recency (Item 6 #2).
    /// Terms are ANDed; FTS5 is tried first with a row-local score (title
    /// weighted 10x, snippet 5x, body 1x) and each hit carries a
    /// `<em>`-wrapped snippet. A LIKE scan keeps the endpoint answering on a
    /// DB without the FTS index, scoring by term hits instead. Returns
    /// (rows, total, engine) with engine "fts" or "like".
    pub fn evidence_search_ranked(
        &self,
        agent: &str,
        filter: &IntelFilter<'_>,
        query: &str,
        limit: u32,
    ) -> Result<(Vec<IntelHit>, usize, &'static str), String> {
        let terms = intel_terms(query);
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        // A database whose evidence rows predate the FTS index answers every
        // MATCH with nothing; build the index once so the ranked path works.
        rebuild_fts_if_empty(&conn)?;
        let (base_sql, base_vals) = filter.where_sql(agent);
        if terms.is_empty() {
            let (rows, total) = intel_page(&conn, "", &base_sql, base_vals, limit)?;
            return Ok((rows, total, "like"));
        }

        // FTS5: each term quoted (embedded quotes doubled) and ANDed.
        let expr = terms
            .iter()
            .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" AND ");
        let join = " JOIN evidence_fts f ON e.rowid = f.rowid";
        let mut fts_vals = base_vals.clone();
        fts_vals.push(Value::Text(expr.clone()));

        // bm25() reads corpus-wide statistics (document count and document
        // frequency), so its score — and the order built on it — shifts when
        // a row the caller cannot read happens to contain the term, which
        // leaks whether other workspaces hold it. Score every hit from its
        // own columns instead; the MATCH still decides which rows qualify.
        let score_sql = intel_hit_score_sql();

        // snippet() marks the matched range with U+0001 / U+0002 instead of
        // literal tags, so escape_html() can run over the whole string
        // (stored text is untrusted) before the markers become <em>.
        let mut fts_hits: Option<(Vec<IntelHit>, i64)> = None;
        if let Ok(mut stmt) = conn.prepare(&format!(
            "SELECT e.id, e.workspace, e.url, e.title, e.snippet, e.fetched_at,
                    e.published_at, e.source, e.visibility, e.entity,
                    ({}) AS rank,
                    snippet(evidence_fts, 1, char(1), char(2), '…', 16) AS hl
             FROM evidence e{}{} AND evidence_fts MATCH ?
             ORDER BY rank DESC, e.fetched_at DESC, e.id DESC LIMIT ?",
            score_sql, join, base_sql
        )) {
            // Order follows the SQL text: the scope/filter values, then MATCH,
            // then the limit.
            let mut args = fts_vals.clone();
            args.push(Value::Integer(limit as i64));
            if let Ok(rows) = stmt
                .query_map(params_from_iter(args), |r| {
                    Ok(IntelHit {
                        id: r.get(0)?,
                        workspace: r.get(1)?,
                        url: r.get(2)?,
                        title: r.get(3)?,
                        snippet: r.get(4)?,
                        fetched_at: r.get(5)?,
                        published_at: r.get(6)?,
                        source: r.get(7)?,
                        visibility: r
                            .get::<_, Option<String>>(8)?
                            .unwrap_or_else(|| EVIDENCE_VISIBILITY_PRIVATE.to_string()),
                        entity: r.get(9)?,
                        score: r
                            .get::<_, Option<f64>>(10)?
                            .map(|s| (s * 1000.0).round() / 1000.0),
                        highlight: r.get::<_, Option<String>>(11)?.map(|s| {
                            escape_html(&s)
                                .replace('\u{1}', "<em>")
                                .replace('\u{2}', "</em>")
                        }),
                    })
                })
                .and_then(|rows| rows.collect())
            {
                let total: i64 = conn
                    .query_row(
                        &format!(
                            "SELECT count(*) FROM evidence e{}{} AND evidence_fts MATCH ?",
                            join, base_sql
                        ),
                        params_from_iter(fts_vals),
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                fts_hits = Some((rows, total));
            }
        }
        if let Some((mut rows, total)) = fts_hits {
            // A present-but-empty index (DB created before the index was
            // ever filled) answers "no match" for every query: that state
            // must fall through to LIKE instead of returning an empty page.
            if !rows.is_empty() || total > 0 || fts_index_populated(&conn) {
                rows.truncate(limit as usize);
                return Ok((rows, total as usize, "fts"));
            }
        }

        // LIKE fallback: same terms, case-insensitive substring AND.
        let (like_pred, like_term_vals) = intel_like_where(&terms);
        let like_sql = format!("{}{}", base_sql, like_pred);
        let mut like_vals = base_vals;
        like_vals.extend(like_term_vals);
        let total: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM evidence e{}", like_sql),
                params_from_iter(like_vals.iter().cloned()),
                |r| r.get(0),
            )
            .unwrap_or(0);
        // Rank a bounded window (limit * 10, max 500) before cutting.
        let window = (limit.saturating_mul(10)).min(500);
        let mut window_vals = like_vals;
        window_vals.push(Value::Integer(window as i64));
        let mut stmt = conn
            .prepare(&format!(
                "{} {} ORDER BY e.fetched_at DESC LIMIT ?",
                INTEL_COLUMNS, like_sql
            ))
            .map_err(|e| format!("intel search prepare failed: {}", e))?;
        let mut rows: Vec<IntelHit> = stmt
            .query_map(params_from_iter(window_vals), map_intel_row)
            .map_err(|e| format!("intel search failed: {}", e))?
            .filter_map(|r| r.ok())
            .collect();
        for row in rows.iter_mut() {
            let hay = format!(
                "{} {}",
                row.title.as_deref().unwrap_or(""),
                row.snippet.as_deref().unwrap_or("")
            )
            .to_lowercase();
            let score = terms
                .iter()
                .filter(|t| hay.contains(&t.to_lowercase()))
                .count();
            row.score = Some(score as f64);
            row.highlight = highlight_terms(
                row.snippet
                    .as_deref()
                    .or(row.title.as_deref())
                    .unwrap_or(""),
                &terms,
            );
        }
        rows.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.fetched_at.cmp(&a.fetched_at))
        });
        rows.truncate(limit as usize);
        Ok((rows, total as usize, "like"))
    }

    /// Every stored version of one page (Item 6 #4). Unlike
    /// `evidence_by_urls` this does NOT dedupe by content: two captures of
    /// the same URL with different content are two versions, and the
    /// point of the endpoint is to see all of them. Newest first.
    pub fn evidence_versions_by_url(
        &self,
        agent: &str,
        scope: &str,
        url: &str,
        limit: u32,
    ) -> Result<Vec<IntelHit>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut sql = String::from(
            "SELECT e.id, e.workspace, e.url, e.title, e.snippet, e.fetched_at,
                    e.published_at, e.source, e.visibility, e.entity
             FROM evidence e WHERE 1=1",
        );
        sql.push_str(intel_scope_sql(scope));
        sql.push_str(" AND (lower(e.url) = ? OR lower(coalesce(e.final_url,'')) = ?)");
        let mut args = vec![Value::Text(agent.to_string())];
        let needle = url.trim().to_lowercase();
        args.push(Value::Text(needle.clone()));
        args.push(Value::Text(needle));
        args.push(Value::Integer(limit as i64));
        let mut stmt = conn
            .prepare(&format!(
                "{} ORDER BY e.fetched_at DESC, e.id DESC LIMIT ?",
                sql
            ))
            .map_err(|e| format!("versions prepare failed: {}", e))?;
        let rows = stmt
            .query_map(params_from_iter(args), map_intel_row)
            .map_err(|e| format!("versions query failed: {}", e))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// Single-URL variant of `evidence_by_urls`, returning the newest
    /// visible evidence id for that URL. Used to make degraded answers
    /// citable without re-saving evidence.
    pub fn evidence_by_url_single(&self, agent: &str, url: &str) -> Result<Option<String>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        conn.query_row(
            "SELECT id FROM evidence e
             WHERE (lower(e.url) = ?2 OR lower(coalesce(e.final_url,'')) = ?2)
               AND (e.workspace = ?1 OR e.visibility = 'team')
             ORDER BY e.fetched_at DESC, e.id DESC LIMIT 1",
            params![agent, url.trim().to_lowercase()],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("evidence url lookup failed: {}", e))
    }

    /// Resolve an entity name through the workspace's alias map. An
    /// unknown name resolves to itself (lowercased, trimmed), so callers
    /// can tag evidence with whatever they were given.
    pub fn entity_resolve(&self, workspace: &str, name: &str) -> String {
        let fallback = name.trim().to_lowercase();
        let Ok(conn) = self.conn.lock() else {
            return fallback;
        };
        resolve_alias(&conn, workspace, &fallback)
    }

    /// Merge one entity into another inside a workspace: re-tags evidence,
    /// repoints aliases, and records `from` as an alias of `into`.
    /// Returns (evidence rows re-tagged, alias rows repointed).
    pub fn entity_merge(
        &self,
        workspace: &str,
        from: &str,
        into: &str,
    ) -> Result<(usize, usize), String> {
        let from = from.trim().to_lowercase();
        let into = into.trim().to_lowercase();
        if from == into {
            return Err("from and into must differ".to_string());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("entity merge begin failed: {}", e))?;
        // `into` may itself be an alias; rows and aliases must point at the
        // canonical name or the rollup for that name never sees them.
        let into = resolve_alias(&tx, workspace, &into);
        if into == from {
            return Err("merge would make the entity an alias of itself".to_string());
        }
        let moved = tx
            .execute(
                "UPDATE evidence SET entity = ?3
                 WHERE workspace = ?1 AND lower(entity) = ?2",
                params![workspace, &from, &into],
            )
            .map_err(|e| format!("entity merge evidence failed: {}", e))?;
        let aliases = tx
            .execute(
                "UPDATE entity_aliases SET canonical = ?3
                 WHERE workspace = ?1 AND (canonical = ?2 OR alias = ?2)",
                params![workspace, &from, &into],
            )
            .map_err(|e| format!("entity merge aliases failed: {}", e))?;
        tx.execute(
            "INSERT INTO entity_aliases (workspace, alias, canonical, added_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(workspace, alias) DO UPDATE SET canonical = excluded.canonical",
            params![workspace, &from, &into, now_secs() as i64],
        )
        .map_err(|e| format!("entity merge alias insert failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("entity merge commit failed: {}", e))?;
        Ok((moved, aliases))
    }

    /// Count the caller's monitors and findings that belong to `entity`
    /// (findings through the evidence they cite).
    pub fn entity_counts(&self, agent: &str, entity: &str) -> Result<EntityCounts, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let entity = entity.trim().to_lowercase();
        let monitors: i64 = conn
            .query_row(
                "SELECT count(*) FROM monitors
                 WHERE workspace = ?1
                   AND (lower(coalesce(label,'')) = ?2
                        OR lower(url) LIKE '%' || ?2 || '%')",
                params![agent, entity],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let findings: i64 = conn
            .query_row(
                "SELECT count(*) FROM findings f
                 WHERE f.workspace = ?1
                   AND EXISTS (
                       SELECT 1 FROM evidence e
                       WHERE lower(e.entity) = ?2 AND instr(f.evidence_ids, e.id) > 0
                   )",
                params![agent, entity],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok(EntityCounts { monitors, findings })
    }
}

// ---------------------------------------------------------------------------
// Competitor profiles + rival watches (compare/track lane)
// ---------------------------------------------------------------------------

/// Per-agent cap on watches. Matches the provider's per-organization
/// monitor room while leaving headroom for the other lanes.
pub const WATCH_CAP_PER_WORKSPACE: usize = 100;

/// One stored competitor profile: the extracted fields of one URL, all
/// citing the evidence capture of that URL.
#[derive(Debug, Clone)]
pub struct ProfileRow {
    pub id: String,
    pub url: String,
    pub profile_kind: String,
    pub fields_json: String,
    pub evidence_id: Option<String>,
    pub status: String,
}

/// One local watch, mapped 1:1 to a provider monitor id.
#[derive(Debug, Clone)]
pub struct WatchRow {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub logical_key: String,
    pub name: Option<String>,
    pub watch_for: Option<String>,
    pub sensitivity: Option<String>,
    pub interval: String,
    pub min_importance: i64,
    pub monitor_id: String,
    pub status: String,
    pub created_at: i64,
}

/// A provider monitor create whose outcome is not known to be final.
/// The row is written before the provider call so a timeout or crash can
/// be reconciled instead of retried blindly.
pub enum WatchCreateReservation {
    ExistingWatch(WatchRow),
    DeletingWatch,
    Pending(WatchPendingCreate, bool),
}

#[derive(Debug, Clone)]
pub struct WatchPausePending {
    pub monitor_id: String,
    pub workspace: String,
    pub watch_id: String,
}

#[derive(Debug, Clone)]
pub struct WatchPendingCreate {
    pub idempotency_key: String,
    pub logical_key: String,
    pub body_json: String,
    pub spec_json: String,
}

fn watch_pending_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchPendingCreate> {
    Ok(WatchPendingCreate {
        idempotency_key: row.get("idempotency_key")?,
        logical_key: row.get("logical_key")?,
        body_json: row.get("body_json")?,
        spec_json: row.get("spec_json")?,
    })
}

fn profile_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProfileRow> {
    Ok(ProfileRow {
        id: row.get("id")?,
        url: row.get("url")?,
        profile_kind: row.get("profile_kind")?,
        fields_json: row.get("fields_json")?,
        evidence_id: row.get("evidence_id")?,
        status: row.get("status")?,
    })
}

fn watch_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchRow> {
    Ok(WatchRow {
        id: row.get("id")?,
        kind: row.get("kind")?,
        target: row.get("target")?,
        logical_key: row.get("logical_key")?,
        name: row.get("name")?,
        watch_for: row.get("watch_for")?,
        sensitivity: row.get("sensitivity")?,
        interval: row.get("interval")?,
        min_importance: row.get("min_importance")?,
        monitor_id: row.get("monitor_id")?,
        status: row.get("status")?,
        created_at: row.get("created_at")?,
    })
}

/// Clear every per-field evidence citation in a serialized profile, for
/// the case where the capture behind it no longer exists.
fn clear_evidence_citation_in_tx(
    tx: &Transaction<'_>,
    workspace: &str,
    evidence_id: &str,
    error_label: &str,
) -> Result<(), String> {
    let rows: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT id, fields_json FROM profiles WHERE workspace = ?1 AND evidence_id = ?2",
            )
            .map_err(|e| format!("{} prepare failed: {}", error_label, e))?;
        let rows = stmt
            .query_map(params![workspace, evidence_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| format!("{} query failed: {}", error_label, e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{} row failed: {}", error_label, e))?
    };
    for (profile_id, fields_json) in rows {
        let mut value = serde_json::from_str::<serde_json::Value>(&fields_json)
            .unwrap_or_else(|_| serde_json::json!([]));
        if let Some(fields) = value.as_array_mut() {
            for field in fields.iter_mut() {
                if let Some(obj) = field.as_object_mut() {
                    if obj.get("evidence_id").and_then(|v| v.as_str()) == Some(evidence_id) {
                        obj.insert("evidence_id".to_string(), serde_json::Value::Null);
                    }
                }
            }
        }
        tx.execute(
            "UPDATE profiles SET evidence_id = NULL, fields_json = ?2 WHERE id = ?1",
            params![profile_id, value.to_string()],
        )
        .map_err(|e| format!("{} update failed: {}", error_label, e))?;
    }
    Ok(())
}

fn strip_evidence_ids(fields_json: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(fields_json) else {
        return fields_json.to_string();
    };
    if let Some(list) = value.as_array_mut() {
        for field in list.iter_mut() {
            if let Some(obj) = field.as_object_mut() {
                obj.insert("evidence_id".to_string(), serde_json::Value::Null);
            }
        }
    }
    value.to_string()
}

fn new_row_id(prefix: &str, workspace: &str, seed: &str) -> String {
    let nonce = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}_{}",
        prefix,
        &Store::sha256_hex(format!("{}|{}|{}", workspace, seed, nonce).as_bytes())[..12]
    )
}

impl Store {
    /// Store one extracted competitor profile. Returns the stored row.
    #[allow(clippy::too_many_arguments)]
    pub fn profile_put(
        &self,
        workspace: &str,
        url: &str,
        profile_kind: &str,
        schema_json: &str,
        fields_json: &str,
        evidence_id: Option<&str>,
        status: &str,
    ) -> Result<ProfileRow, String> {
        let id = new_row_id("prof", workspace, url);
        let created_at = now_secs() as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        // The capture can be purged between saving it and storing the row;
        // a citation to a row that no longer exists is worse than none, so
        // the check and the insert share one transaction.
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("profile tx failed: {}", e))?;
        let mut effective_status = status.to_string();
        let evidence_id = match evidence_id {
            Some(ev) => {
                let exists: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM evidence WHERE id = ?1 AND workspace = ?2",
                        params![ev, workspace],
                        |r| r.get(0),
                    )
                    .map_err(|e| format!("profile evidence check failed: {}", e))?;
                if exists > 0 {
                    Some(ev.to_string())
                } else {
                    // The capture the status was decided from is gone, so an
                    // `ok` row would be uncited: store and report it failed
                    // instead, with a retryable error the caller can surface.
                    effective_status = "failed".to_string();
                    None
                }
            }
            None => None,
        };
        let fields_json = match evidence_id.as_deref() {
            Some(_) => fields_json.to_string(),
            // No stored capture: the field citations in fields_json would
            // dangle too, so they are cleared with the column.
            None => strip_evidence_ids(fields_json),
        };
        tx.execute(
            "INSERT INTO profiles
                 (id, workspace, url, profile_kind, schema_json, fields_json,
                  evidence_id, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                workspace,
                url,
                profile_kind,
                schema_json,
                fields_json,
                evidence_id,
                effective_status,
                created_at
            ],
        )
        .map_err(|e| format!("profile insert failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("profile commit failed: {}", e))?;
        Ok(ProfileRow {
            id,
            url: url.to_string(),
            profile_kind: profile_kind.to_string(),
            fields_json,
            evidence_id,
            status: effective_status,
        })
    }

    /// One profile, scoped to its workspace (another agent's profile is
    /// indistinguishable from a missing one).
    #[cfg(test)]
    pub fn profile_get(&self, workspace: &str, id: &str) -> Option<ProfileRow> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT * FROM profiles WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            profile_from_row,
        )
        .ok()
    }

    /// Register a watch. Fails when the per-workspace cap is reached.
    /// Production creates use `watch_put_if_pending` so a stale provider
    /// result cannot be written after its delete completed.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn watch_put(
        &self,
        workspace: &str,
        kind: &str,
        target: &str,
        logical_key: &str,
        name: Option<&str>,
        watch_for: Option<&str>,
        sensitivity: Option<&str>,
        interval: &str,
        min_importance: i64,
        monitor_id: &str,
        status: &str,
    ) -> Result<WatchRow, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM watches WHERE workspace = ?1",
                params![workspace],
                |r| r.get(0),
            )
            .map_err(|e| format!("watch count failed: {}", e))?;
        if count as usize >= WATCH_CAP_PER_WORKSPACE {
            return Err(format!(
                "watch cap reached (max {} per workspace)",
                WATCH_CAP_PER_WORKSPACE
            ));
        }
        let id = new_row_id("watch", workspace, target);
        let created_at = now_secs() as i64;
        conn.execute(
            "INSERT INTO watches
                 (id, workspace, kind, target, logical_key, name, watch_for, sensitivity,
                  interval, min_importance, monitor_id, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                id,
                workspace,
                kind,
                target,
                logical_key,
                name,
                watch_for,
                sensitivity,
                interval,
                min_importance,
                monitor_id,
                status,
                created_at
            ],
        )
        .map_err(|e| format!("watch insert failed: {}", e))?;
        Ok(WatchRow {
            id,
            kind: kind.to_string(),
            target: target.to_string(),
            logical_key: logical_key.to_string(),
            name: name.map(|s| s.to_string()),
            watch_for: watch_for.map(|s| s.to_string()),
            sensitivity: sensitivity.map(|s| s.to_string()),
            interval: interval.to_string(),
            min_importance,
            monitor_id: monitor_id.to_string(),
            status: status.to_string(),
            created_at,
        })
    }

    /// Register a watch only while its create operation is still pending,
    /// and clear that operation in the same transaction. This closes the
    /// race where a delete finishes while a retry is paused upstream and the
    /// retry later writes a row for the monitor that was just deleted.
    #[allow(clippy::too_many_arguments)]
    pub fn watch_put_if_pending(
        &self,
        workspace: &str,
        kind: &str,
        target: &str,
        logical_key: &str,
        name: Option<&str>,
        watch_for: Option<&str>,
        sensitivity: Option<&str>,
        interval: &str,
        min_importance: i64,
        monitor_id: &str,
        status: &str,
        idempotency_key: &str,
    ) -> Result<WatchRow, String> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("watch pending write tx failed: {}", e))?;
        let pending_exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM watch_pending_creates WHERE workspace = ?1 AND logical_key = ?2 AND idempotency_key = ?3)",
                params![workspace, logical_key, idempotency_key],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("watch pending write lookup failed: {}", e))?
            != 0;
        if !pending_exists {
            return Err("watch create operation is no longer pending".to_string());
        }
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM watches WHERE workspace = ?1",
                params![workspace],
                |r| r.get(0),
            )
            .map_err(|e| format!("watch count failed: {}", e))?;
        if count as usize >= WATCH_CAP_PER_WORKSPACE {
            return Err(format!(
                "watch cap reached (max {} per workspace)",
                WATCH_CAP_PER_WORKSPACE
            ));
        }
        let id = new_row_id("watch", workspace, target);
        let created_at = now_secs() as i64;
        tx.execute(
            "INSERT INTO watches
                 (id, workspace, kind, target, logical_key, name, watch_for, sensitivity,
                  interval, min_importance, monitor_id, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                id,
                workspace,
                kind,
                target,
                logical_key,
                name,
                watch_for,
                sensitivity,
                interval,
                min_importance,
                monitor_id,
                status,
                created_at
            ],
        )
        .map_err(|e| format!("watch insert failed: {}", e))?;
        tx.execute(
            "DELETE FROM watch_pending_creates WHERE workspace = ?1 AND logical_key = ?2 AND idempotency_key = ?3",
            params![workspace, logical_key, idempotency_key],
        )
        .map_err(|e| format!("watch pending write cleanup failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("watch pending write commit failed: {}", e))?;
        Ok(WatchRow {
            id,
            kind: kind.to_string(),
            target: target.to_string(),
            logical_key: logical_key.to_string(),
            name: name.map(|s| s.to_string()),
            watch_for: watch_for.map(|s| s.to_string()),
            sensitivity: sensitivity.map(|s| s.to_string()),
            interval: interval.to_string(),
            min_importance,
            monitor_id: monitor_id.to_string(),
            status: status.to_string(),
            created_at,
        })
    }

    /// Mark a migration-paused watch unless a delete owns its transition.
    /// Keeping the pause job queued for a deleting row lets a failed delete
    /// be followed by the pause instead of restoring a stale active state.
    pub fn watch_pause_mark_active(&self, workspace: &str, id: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE watches SET status = 'paused' WHERE workspace = ?1 AND id = ?2 AND status <> 'deleting'",
                params![workspace, id],
            )
            .map_err(|e| format!("watch pause status failed: {}", e))?;
        Ok(changed > 0)
    }

    /// Newest watches of one workspace.
    pub fn watch_list(&self, workspace: &str) -> Vec<WatchRow> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = match conn.prepare(
            "SELECT * FROM watches WHERE workspace = ?1
             ORDER BY created_at DESC, id DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows: Vec<WatchRow> = match stmt.query_map(params![workspace], watch_from_row) {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => Vec::new(),
        };
        rows
    }

    pub fn watch_get(&self, workspace: &str, id: &str) -> Option<WatchRow> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT * FROM watches WHERE id = ?1 AND workspace = ?2",
            params![id, workspace],
            watch_from_row,
        )
        .ok()
    }

    /// Load requested profiles in one read transaction, preserving request
    /// order. This keeps every compared column on one database snapshot even
    /// when two extractions cite the same capture.
    pub fn profiles_get_many(&self, workspace: &str, ids: &[String]) -> Vec<Option<ProfileRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return ids.iter().map(|_| None).collect();
        };
        ids.iter()
            .map(|id| {
                tx.query_row(
                    "SELECT * FROM profiles WHERE id = ?1 AND workspace = ?2",
                    params![id, workspace],
                    profile_from_row,
                )
                .optional()
                .ok()
                .flatten()
            })
            .collect()
    }

    /// Convert a failed pending create into an orphan-cleanup job atomically.
    /// Retries can no longer adopt the monitor while its provider delete is
    /// still in flight.
    pub fn watch_pending_orphan(
        &self,
        workspace: &str,
        idempotency_key: &str,
        monitor_id: &str,
    ) -> Result<bool, String> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("watch pending orphan tx failed: {}", e))?;
        let owned: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM watches WHERE workspace = ?1 AND monitor_id = ?2",
                params![workspace, monitor_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("watch orphan owner lookup failed: {}", e))?;
        let _pending_removed = tx
            .execute(
                "DELETE FROM watch_pending_creates WHERE workspace = ?1 AND idempotency_key = ?2",
                params![workspace, idempotency_key],
            )
            .map_err(|e| format!("watch pending orphan cleanup failed: {}", e))?;
        let claimed = owned == 0;
        if claimed {
            tx.execute(
                "INSERT OR REPLACE INTO watch_orphans (monitor_id, workspace, created_at) VALUES (?1, ?2, ?3)",
                params![monitor_id, workspace, now_secs() as i64],
            )
            .map_err(|e| format!("watch pending orphan insert failed: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("watch pending orphan commit failed: {}", e))?;
        Ok(claimed)
    }

    /// Write the provider-reported status back to a watch row, so the
    /// stored row and the create response agree.
    pub fn watch_status_set(&self, workspace: &str, id: &str, status: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE watches SET status = ?1 WHERE id = ?2 AND workspace = ?3",
            params![status, id, workspace],
        )
        .map_err(|e| format!("watch status update failed: {}", e))?;
        Ok(())
    }

    /// Atomically claim a watch for deletion and return the status it had
    /// inside the same write transaction. This prevents a concurrent pause
    /// completion from being captured as the pre-delete state after it
    /// actually finished before the delete claim.
    pub fn watch_mark_deleting(&self, workspace: &str, id: &str) -> Result<Option<String>, String> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("watch delete claim tx failed: {}", e))?;
        let prior: Option<String> = tx
            .query_row(
                "SELECT status FROM watches WHERE workspace = ?1 AND id = ?2",
                params![workspace, id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("watch delete claim lookup failed: {}", e))?;
        if let Some(status) = prior.clone() {
            tx.execute(
                "UPDATE watches SET status = 'deleting' WHERE workspace = ?1 AND id = ?2",
                params![workspace, id],
            )
            .map_err(|e| format!("watch delete claim failed: {}", e))?;
            tx.commit()
                .map_err(|e| format!("watch delete claim commit failed: {}", e))?;
            Ok(Some(status))
        } else {
            Ok(None)
        }
    }

    /// Mark a missing legacy monitor disabled unless a delete owns the row.
    pub fn watch_pause_mark_disabled(&self, workspace: &str, id: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE watches SET status = 'disabled' WHERE workspace = ?1 AND id = ?2 AND status <> 'deleting'",
                params![workspace, id],
            )
            .map_err(|e| format!("watch pause disabled status failed: {}", e))?;
        Ok(changed > 0)
    }

    /// Queue a provider monitor whose delete failed, so the next create
    /// retries it instead of leaving an orphan nobody can list.
    pub fn watch_orphan_put(&self, workspace: &str, monitor_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO watch_orphans (monitor_id, workspace, created_at)
             VALUES (?1, ?2, ?3)",
            params![monitor_id, workspace, now_secs() as i64],
        )
        .map_err(|e| format!("watch orphan insert failed: {}", e))?;
        Ok(())
    }

    /// Forget a monitor id once its provider delete succeeded.
    pub fn watch_orphan_drop(&self, monitor_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM watch_orphans WHERE monitor_id = ?1",
            params![monitor_id],
        )
        .map_err(|e| format!("watch orphan delete failed: {}", e))?;
        Ok(())
    }

    pub fn watch_pause_pending_list(&self) -> Vec<WatchPausePending> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT monitor_id, workspace, watch_id FROM watch_pause_pending ORDER BY created_at",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok(WatchPausePending {
                monitor_id: r.get(0)?,
                workspace: r.get(1)?,
                watch_id: r.get(2)?,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    #[cfg(test)]
    pub fn watch_pause_pending_put(
        &self,
        workspace: &str,
        watch_id: &str,
        monitor_id: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO watch_pause_pending (monitor_id, workspace, watch_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![monitor_id, workspace, watch_id, now_secs() as i64],
        )
        .map_err(|e| format!("watch pause pending insert failed: {}", e))?;
        Ok(())
    }

    pub fn watch_pause_pending_drop(&self, monitor_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM watch_pause_pending WHERE monitor_id = ?1",
            params![monitor_id],
        )
        .map_err(|e| format!("watch pause pending delete failed: {}", e))?;
        Ok(())
    }

    /// Monitor ids still waiting for a provider delete.
    pub fn watch_orphan_list(&self, workspace: &str) -> Vec<String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT monitor_id FROM watch_orphans WHERE workspace = ?1 ORDER BY created_at",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![workspace], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    /// Record a monitor create before it is sent upstream, return the
    /// pending row already reserved for the same logical watch, or return
    /// the completed watch. The database transaction spans the completed-row
    /// check and reservation insert, so a retry that was paused while another
    /// create finished cannot allocate a second provider operation key.
    pub fn watch_pending_get_or_put(
        &self,
        workspace: &str,
        logical_key: &str,
        idempotency_key: &str,
        body_json: &str,
        spec_json: &str,
    ) -> Result<WatchCreateReservation, String> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("watch pending tx failed: {}", e))?;
        if let Some(existing_watch) = tx
            .query_row(
                "SELECT * FROM watches WHERE workspace = ?1 AND logical_key = ?2 LIMIT 1",
                params![workspace, logical_key],
                watch_from_row,
            )
            .optional()
            .map_err(|e| format!("watch logical lookup failed: {}", e))?
        {
            tx.commit()
                .map_err(|e| format!("watch pending commit failed: {}", e))?;
            if existing_watch.status == "deleting" {
                return Ok(WatchCreateReservation::DeletingWatch);
            }
            return Ok(WatchCreateReservation::ExistingWatch(existing_watch));
        }
        if let Some(existing) = tx
            .query_row(
                "SELECT * FROM watch_pending_creates WHERE workspace = ?1 AND logical_key = ?2",
                params![workspace, logical_key],
                watch_pending_from_row,
            )
            .optional()
            .map_err(|e| format!("watch pending lookup failed: {}", e))?
        {
            tx.commit()
                .map_err(|e| format!("watch pending commit failed: {}", e))?;
            return Ok(WatchCreateReservation::Pending(existing, false));
        }
        tx.execute(
            "INSERT INTO watch_pending_creates
                 (idempotency_key, workspace, logical_key, body_json, spec_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                idempotency_key,
                workspace,
                logical_key,
                body_json,
                spec_json,
                now_secs() as i64
            ],
        )
        .map_err(|e| format!("watch pending insert failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("watch pending commit failed: {}", e))?;
        Ok(WatchCreateReservation::Pending(
            WatchPendingCreate {
                idempotency_key: idempotency_key.to_string(),
                logical_key: logical_key.to_string(),
                body_json: body_json.to_string(),
                spec_json: spec_json.to_string(),
            },
            true,
        ))
    }

    pub fn watch_pending_list(&self, workspace: &str) -> Vec<WatchPendingCreate> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT * FROM watch_pending_creates WHERE workspace = ?1 ORDER BY created_at",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![workspace], watch_pending_from_row) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    pub fn watch_pending_drop_logical(
        &self,
        workspace: &str,
        logical_key: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM watch_pending_creates WHERE workspace = ?1 AND logical_key = ?2",
            params![workspace, logical_key],
        )
        .map_err(|e| format!("watch pending logical delete failed: {}", e))?;
        Ok(())
    }

    pub fn watch_pending_drop(&self, key: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM watch_pending_creates WHERE idempotency_key = ?1",
            params![key],
        )
        .map_err(|e| format!("watch pending delete failed: {}", e))?;
        Ok(())
    }

    /// The local watch using one provider monitor id, scoped to a workspace.
    pub fn watch_by_monitor(&self, workspace: &str, monitor_id: &str) -> Option<WatchRow> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT * FROM watches WHERE monitor_id = ?1 AND workspace = ?2",
            params![monitor_id, workspace],
            watch_from_row,
        )
        .ok()
    }

    pub fn watch_by_logical(&self, workspace: &str, logical_key: &str) -> Option<WatchRow> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT * FROM watches WHERE workspace = ?1 AND logical_key = ?2 LIMIT 1",
            params![workspace, logical_key],
            watch_from_row,
        )
        .ok()
    }

    /// Delete one watch and its saved-item index. Returns false when the
    /// row did not exist in this workspace.
    pub fn watch_delete(&self, workspace: &str, id: &str) -> Result<bool, String> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| format!("watch delete transaction failed: {}", e))?;
        let removed = tx
            .execute(
                "DELETE FROM watches WHERE id = ?1 AND workspace = ?2",
                params![id, workspace],
            )
            .map_err(|e| format!("watch delete failed: {}", e))?;
        if removed > 0 {
            tx.execute("DELETE FROM watch_items WHERE watch_id = ?1", params![id])
                .map_err(|e| format!("watch items delete failed: {}", e))?;
            tx.execute(
                "DELETE FROM watch_pause_pending WHERE watch_id = ?1",
                params![id],
            )
            .map_err(|e| format!("watch pause pending delete failed: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("watch delete commit failed: {}", e))?;
        Ok(removed > 0)
    }

    /// Save state for one provider change: `Some(id)` = cited capture,
    /// `Some(None)` = the capture was purged (report, never recreate),
    /// `None` = this change was never saved.
    pub fn watch_item_get(&self, watch_id: &str, item_key: &str) -> Option<Option<String>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT evidence_id FROM watch_items WHERE watch_id = ?1 AND item_key = ?2",
            params![watch_id, item_key],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
    }

    /// Link one change to its capture and return the citation that really
    /// exists afterwards: `Some(id)` when linked, `None` when the watch or
    /// the capture disappeared while the poll was running.
    #[cfg(test)]
    pub fn watch_item_put(
        &self,
        workspace: &str,
        watch_id: &str,
        item_key: &str,
        evidence_id: &str,
    ) -> Result<Option<String>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("watch item tx failed: {}", e))?;
        // The watch and the capture can both go away between the provider
        // call and this write, so both are checked in the same
        // transaction: no row is stored for a deleted watch, and a change
        // is stored with no citation rather than one to a gone row.
        let watch_exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM watches WHERE id = ?1 AND workspace = ?2",
                params![watch_id, workspace],
                |r| r.get(0),
            )
            .map_err(|e| format!("watch item watch check failed: {}", e))?;
        if watch_exists == 0 {
            return Ok(None);
        }
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM evidence WHERE id = ?1 AND workspace = ?2",
                params![evidence_id, workspace],
                |r| r.get(0),
            )
            .map_err(|e| format!("watch item evidence check failed: {}", e))?;
        let citation = if exists > 0 {
            Some(evidence_id.to_string())
        } else {
            None
        };
        tx.execute(
            "INSERT INTO watch_items (watch_id, item_key, evidence_id, purged, saved_at)
             VALUES (?1, ?2, ?3, 0, ?4)
             ON CONFLICT(watch_id, item_key) DO UPDATE SET
                 evidence_id = excluded.evidence_id,
                 purged = 0,
                 saved_at = excluded.saved_at",
            params![watch_id, item_key, citation, now_secs() as i64],
        )
        .map_err(|e| format!("watch item insert failed: {}", e))?;
        tx.commit()
            .map_err(|e| format!("watch item commit failed: {}", e))?;
        Ok(citation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Credit accounting (revised #2): usage is recorded and reported per
    /// cycle, and NEVER blocks — usage past the reference caps is still
    /// recorded fine.
    #[test]
    fn firecrawl_credit_usage_reports_current_cycle() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-test-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        store.record_firecrawl_credit("fable", "2026-11").unwrap();
        store.record_firecrawl_credit("fable", "2026-11").unwrap();
        store.record_firecrawl_credit("vibe", "2026-11").unwrap();
        // Metrics-only (revised #2): usage BEYOND the reference caps is
        // still recorded — no rejection, ever.
        for _ in 0..(FIRECRAWL_AGENT_CAP + 10) {
            store.record_firecrawl_credit("hunter", "2026-11").unwrap();
        }

        let usage = store.firecrawl_credit_usage("2026-11");
        assert_eq!(
            usage,
            vec![
                ("fable".to_string(), 2),
                ("hunter".to_string(), FIRECRAWL_AGENT_CAP + 10),
                ("vibe".to_string(), 1),
            ]
        );

        // max_age bound on cache reads: a fresh entry is served within
        // the 24h TTL but never with max_age 0 (nothing is "younger"
        // than zero seconds).
        let h = Store::url_hash("https://example.com/a");
        store.cache_put(
            &h,
            "https://example.com/a",
            None,
            None,
            "md",
            "search-public",
            false,
        );
        assert!(store.cache_get(&h, CACHE_TTL_SECS).is_some());
        assert!(store.cache_get(&h, 0).is_none());
        // A different cycle has no usage.
        assert!(store.firecrawl_credit_usage("2026-12").is_empty());
        let _ = std::fs::remove_file(&path);
    }

    /// AIsa usage ledger (owner's key rule: caps ON): the daily lookup
    /// reservation is atomic and ENFORCED — the (cap+1)-th lookup of the
    /// day is refused with nothing written; a refund gives the lookup
    /// back; settled costs accumulate per day and reset on rollover.
    #[test]
    fn aisa_usage_reserve_enforces_cap_and_tracks_cost() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-aisa-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let day = "2026-11-30";
        let cap = 2;
        // First two lookups of the day are allowed and counted.
        assert_eq!(
            store.aisa_reserve_lookup("fable", day, cap).unwrap(),
            Some(1)
        );
        assert_eq!(
            store.aisa_reserve_lookup("fable", day, cap).unwrap(),
            Some(2)
        );
        // The cap is reached: refused, nothing written.
        assert_eq!(store.aisa_reserve_lookup("fable", day, cap).unwrap(), None);
        assert_eq!(store.aisa_usage_day("fable", day), (2, 0));
        // Another agent has their own cap window.
        assert_eq!(
            store.aisa_reserve_lookup("vibe", day, cap).unwrap(),
            Some(1)
        );

        // A failed call refunds the reservation, so the agent gets one
        // more lookup before the cap.
        store.aisa_refund_lookup("fable", day).unwrap();
        assert_eq!(store.aisa_usage_day("fable", day), (1, 0));
        assert_eq!(
            store.aisa_reserve_lookup("fable", day, cap).unwrap(),
            Some(2)
        );

        // Settled cost accumulates in micro-USD.
        store.aisa_add_cost("fable", day, 16_000).unwrap();
        store.aisa_add_cost("fable", day, 5_000).unwrap();
        assert_eq!(store.aisa_usage_day("fable", day), (2, 21_000));

        // Day rollover: the counter AND the cost ledger reset together
        // (one row per agent — the new day replaces the old).
        let day2 = "2026-12-01";
        assert_eq!(
            store.aisa_reserve_lookup("fable", day2, cap).unwrap(),
            Some(1)
        );
        assert_eq!(store.aisa_usage_day("fable", day2), (1, 0));
        // A refund for the OLD day must not touch the new day's counter.
        store.aisa_refund_lookup("fable", day).unwrap();
        assert_eq!(store.aisa_usage_day("fable", day2), (1, 0));
        // A refund for the current day does give the lookup back.
        store.aisa_refund_lookup("fable", day2).unwrap();
        assert_eq!(store.aisa_usage_day("fable", day2), (0, 0));

        // Per-agent listing for the metrics endpoint (fable's row moved
        // to the new day; only vibe remains on the old one).
        let usage = store.aisa_usage(day);
        assert_eq!(usage, vec![("vibe".to_string(), 1, 0)]);
        let _ = std::fs::remove_file(&path);
    }

    /// Evidence dedup (Fable phase 1): the same content in the same
    /// workspace returns the SAME id (never a duplicate row); the same
    /// content in a different workspace is a separate row/id.
    #[test]
    fn evidence_dedup_same_content_returns_same_id() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-evdedup-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let id1 = store
            .evidence_put(
                "vibe",
                "md-content",
                "https://a",
                None,
                Some("t"),
                None,
                None,
                "search",
                "md-content",
                None, // truncated: not under test here
            )
            .unwrap();
        let id2 = store
            .evidence_put(
                "vibe",
                "md-content",
                "https://a",
                None,
                None,
                None,
                None,
                "firecrawl",
                "md-content",
                None, // truncated: not under test here
            )
            .unwrap();
        assert_eq!(id1, id2, "same content+workspace dedups to one evidence");
        assert!(id1.starts_with("ev_"));
        assert_eq!(id1.len(), 3 + 12, "ev_ + 12 hex");

        // Different workspace: its own row with its own id.
        let id3 = store
            .evidence_put(
                "fable",
                "md-content",
                "https://a",
                None,
                Some("t"),
                None,
                None,
                "search",
                "md-content",
                None, // truncated: not under test here
            )
            .unwrap();
        assert_ne!(id1, id3);
        assert_eq!(store.evidence_list("vibe", 10, None).unwrap().1, 1);
        assert_eq!(store.evidence_list("fable", 10, None).unwrap().1, 1);

        // Full record: content_hash is the SHA-256 of the hashed content.
        let ev = store.evidence_get(&id1).unwrap();
        assert_eq!(ev.workspace, "vibe");
        assert_eq!(ev.markdown, "md-content");
        assert_eq!(ev.content_hash, Store::sha256_hex(b"md-content"));
        // The second put refreshed the source (firecrawl overwrite).
        assert_eq!(ev.source.as_deref(), Some("firecrawl"));
        assert!(store.evidence_get("ev_nope").is_none());
        // Scoped read: same row visible to its owner, invisible to
        // another workspace (indistinguishable from unknown id).
        assert!(store.evidence_get_scoped("vibe", &id1).is_some());
        assert!(store.evidence_get_scoped("fable", &id1).is_none());
        assert!(store.evidence_get_scoped("vibe", "ev_nope").is_none());

        let _ = std::fs::remove_file(&path);
    }

    /// P0 #2 (b): the capture's provenance (truncated flag + final URL)
    /// is stored WITH the evidence row; a refresh with an unknown flag
    /// keeps the stored value, a refresh with a known flag updates it.
    #[test]
    fn evidence_stores_provenance_truncated_and_final_url() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-prov-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        // Insert with a truncated capture + a final URL after redirects.
        let id = store
            .evidence_put(
                "vibe",
                "md-prov",
                "https://a",
                Some("https://final/a"),
                None,
                None,
                None,
                "search",
                "md-prov",
                Some(true),
            )
            .unwrap();
        let ev = store.evidence_get(&id).unwrap();
        assert_eq!(ev.truncated, Some(true), "flag stored on insert");
        assert_eq!(ev.final_url.as_deref(), Some("https://final/a"));

        // Same content refreshed with truncated=None (unknown, e.g. a
        // cache hit without a flag): the STORED flag survives.
        store
            .evidence_put(
                "vibe",
                "md-prov",
                "https://a",
                Some("https://final/a"),
                Some("t"),
                None,
                None,
                "search",
                "md-prov",
                None,
            )
            .unwrap();
        let ev = store.evidence_get(&id).unwrap();
        assert_eq!(
            ev.truncated,
            Some(true),
            "unknown flag keeps the stored value"
        );
        assert_eq!(ev.title.as_deref(), Some("t"), "title still refreshed");

        // A later COMPLETE capture of the same content updates the flag.
        store
            .evidence_put(
                "vibe",
                "md-prov",
                "https://a",
                Some("https://final/a"),
                Some("t"),
                None,
                None,
                "search",
                "md-prov",
                Some(false),
            )
            .unwrap();
        let ev = store.evidence_get(&id).unwrap();
        assert_eq!(
            ev.truncated,
            Some(false),
            "known flag overwrites the stored value"
        );

        // P1 cache fix: a fresh row inserted with None (unknown, e.g. a
        // light save where nothing was captured) reads as UNKNOWN, not
        // false — the flag is never guessed.
        let id2 = store
            .evidence_put(
                "vibe",
                "md-prov-2",
                "https://b",
                None,
                None,
                None,
                None,
                "manual",
                "md-prov-2",
                None,
            )
            .unwrap();
        assert_eq!(store.evidence_get(&id2).unwrap().truncated, None);

        // The cache carries the same provenance: final_url + truncated
        // survive a put/get round-trip.
        let h = Store::url_hash("https://a");
        store.cache_put(
            &h,
            "https://a",
            Some("https://final/a"),
            None,
            "md",
            "search-public",
            true,
        );
        let hit = store.cache_get(&h, 60).unwrap();
        assert_eq!(hit.truncated, Some(true));
        assert_eq!(hit.final_url.as_deref(), Some("https://final/a"));

        let _ = std::fs::remove_file(&path);
    }

    /// P1 cache fetched_at fix: a cache hit (preserving variant) NEVER
    /// advances the evidence row's fetched_at — it keeps the ORIGINAL
    /// capture time — while served_at moves to "now" on every save.
    /// A real fetch (evidence_put) still stamps fetched_at = now.
    #[test]
    fn evidence_refresh_preserves_original_fetch_time_on_cache_hit() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-preserve-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        // The original capture happened well before "now" — old enough
        // that any accidental now-stamping would be plainly visible.
        let origin = now_secs() as i64 - 5000;

        // Cache hit on a workspace with NO evidence row yet (e.g. the
        // evidence was deleted): the row is created from the cache
        // entry's ORIGINAL fetch time, not "now".
        let id = store
            .evidence_put_preserving_fetch_time(
                "vibe",
                "md-time",
                "https://a",
                None,
                None,
                None,
                None,
                "search",
                "md-time",
                Some(true),
                origin,
            )
            .unwrap();
        let ev = store.evidence_get(&id).unwrap();
        assert_eq!(
            ev.fetched_at, origin,
            "new row starts from the original fetch time"
        );
        assert!(
            ev.served_at.unwrap_or(0) > origin,
            "served_at is the serve time"
        );
        assert!(ev.served_at.unwrap_or(0) >= now_secs() as i64 - 5);

        // A second cache hit (dedup refresh): fetched_at STAYS at the
        // original time, served_at moves on.
        let served_before = ev.served_at.unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let id2 = store
            .evidence_put_preserving_fetch_time(
                "vibe",
                "md-time",
                "https://a",
                None,
                None,
                None,
                None,
                "search",
                "md-time",
                Some(true),
                origin,
            )
            .unwrap();
        assert_eq!(id2, id, "dedup: same content, same id");
        let ev2 = store.evidence_get(&id).unwrap();
        assert_eq!(
            ev2.fetched_at, origin,
            "cache hit does NOT advance fetched_at"
        );
        assert!(
            ev2.served_at.unwrap_or(0) > served_before,
            "served_at advances on every hit"
        );

        // A REAL fetch of the same content legitimately refreshes
        // fetched_at (the content was actually pulled from upstream).
        let id3 = store
            .evidence_put(
                "vibe",
                "md-time",
                "https://a",
                None,
                None,
                None,
                None,
                "search",
                "md-time",
                Some(true),
            )
            .unwrap();
        assert_eq!(id3, id);
        let ev3 = store.evidence_get(&id).unwrap();
        assert!(
            ev3.fetched_at > origin,
            "a genuine upstream fetch updates fetched_at"
        );

        // Legacy cache rows (pre-flag schema): the unknown truncated
        // flag and the original fetched_at both surface as-is from
        // cache_get — never guessed to "false", never re-stamped.
        let url = "https://legacy.example/x";
        store.cache_put_legacy_for_test(url, "legacy-md", origin);
        let hit = store
            .cache_get(&Store::url_hash(url), CACHE_TTL_SECS)
            .unwrap();
        assert_eq!(hit.truncated, None, "legacy cache flag stays unknown");
        assert_eq!(hit.fetched_at, origin, "legacy cache time preserved");

        let _ = std::fs::remove_file(&path);
    }

    /// FTS5 search over title+snippet+markdown, ALWAYS workspace-scoped,
    /// and MATCH-syntax-safe for arbitrary user queries.
    #[test]
    fn evidence_fts_search_scoped_to_workspace() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-evfts-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        store
            .evidence_put(
                "vibe",
                "rust ownership rules",
                "https://a",
                None,
                Some("Rust ownership"),
                Some("all about rust"),
                None,
                "search",
                "rust ownership rules",
                None, // truncated: not under test here
            )
            .unwrap();
        store
            .evidence_put(
                "fable",
                "rust ownership rules",
                "https://b",
                None,
                Some("Rust ownership"),
                Some("all about rust"),
                None,
                "search",
                "rust ownership rules",
                None, // truncated: not under test here
            )
            .unwrap();
        store
            .evidence_put(
                "vibe",
                "a python tutorial body",
                "https://c",
                None,
                Some("Python guide"),
                Some("snakes"),
                None,
                "manual",
                "a python tutorial body",
                None, // truncated: not under test here
            )
            .unwrap();

        // Phrase match on title+markdown, scoped per workspace.
        let (rs, total) = store.evidence_search("vibe", "rust ownership", 10).unwrap();
        assert_eq!(total, 1);
        assert_eq!(rs[0].url, "https://a");
        let (rs, total) = store
            .evidence_search("fable", "rust ownership", 10)
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rs[0].url, "https://b");
        // Match on markdown only.
        let (rs, total) = store
            .evidence_search("vibe", "python tutorial", 10)
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rs[0].url, "https://c");
        // No hit.
        assert_eq!(store.evidence_search("vibe", "haskell", 10).unwrap().1, 0);
        // Hostile query (quotes, parens, operators) never breaks MATCH.
        let (rs, total) = store
            .evidence_search("vibe", "rust (\"ownership\") OR NEAR", 10)
            .unwrap();
        assert_eq!(total, 0);
        assert!(rs.is_empty());
        // Limit is honored.
        store
            .evidence_put(
                "vibe",
                "rust ownership rules 2",
                "https://d",
                None,
                Some("Rust ownership again"),
                None,
                None,
                "manual",
                "rust ownership rules 2",
                None, // truncated: not under test here
            )
            .unwrap();
        let (_, total) = store.evidence_search("vibe", "rust ownership", 10).unwrap();
        assert_eq!(total, 2);
        let (rs, total) = store.evidence_search("vibe", "rust ownership", 1).unwrap();
        assert_eq!(total, 2);
        assert_eq!(rs.len(), 1);

        let _ = std::fs::remove_file(&path);
    }

    /// Evidence list: fetched_at DESC (newest first), limit, since filter.
    #[test]
    fn evidence_list_order_since_limit() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-evlist-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let id_old = store
            .evidence_put(
                "vibe",
                "old content",
                "https://old",
                None,
                None,
                None,
                None,
                "manual",
                "old content",
                None, // truncated: not under test here
            )
            .unwrap();
        let old_fetched_at = store.evidence_get(&id_old).unwrap().fetched_at;
        // Ensure a later fetched_at (the clock is second-granular).
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let id_new = store
            .evidence_put(
                "vibe",
                "new content",
                "https://new",
                None,
                None,
                None,
                None,
                "manual",
                "new content",
                None, // truncated: not under test here
            )
            .unwrap();
        let new_fetched_at = store.evidence_get(&id_new).unwrap().fetched_at;
        assert!(new_fetched_at > old_fetched_at);

        // Newest first.
        let (items, total) = store.evidence_list("vibe", 10, None).unwrap();
        assert_eq!(total, 2);
        assert_eq!(items[0].id, id_new);
        assert_eq!(items[1].id, id_old);
        // Limit.
        let (items, total) = store.evidence_list("vibe", 1, None).unwrap();
        assert_eq!(total, 2);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, id_new);
        // since: only rows fetched AFTER it.
        let (items, total) = store
            .evidence_list("vibe", 10, Some(old_fetched_at))
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(items[0].id, id_new);
        // Other workspaces see nothing.
        assert_eq!(store.evidence_list("fable", 10, None).unwrap().1, 0);

        let _ = std::fs::remove_file(&path);
    }

    /// Monitor cap: max 20 per workspace, other workspaces unaffected.
    #[test]
    fn monitor_cap_twenty_per_workspace() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-moncap-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        for i in 0..MONITOR_CAP_PER_WORKSPACE {
            store
                .monitor_add(
                    "vibe",
                    &format!("https://example.com/{}", i),
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        let err = store
            .monitor_add("vibe", "https://example.com/over", None, None, None)
            .unwrap_err();
        assert!(err.contains("cap"), "{}", err);
        // A different workspace has its own cap.
        store
            .monitor_add("fable", "https://example.com/other", None, None, None)
            .unwrap();
        assert_eq!(
            store.monitor_list("vibe").len(),
            MONITOR_CAP_PER_WORKSPACE as usize
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Monitor check records: last_hash/last_checked_at/last_changed move
    /// on record_check; get/delete are workspace-scoped.
    #[test]
    fn monitor_check_record_and_scoped_delete() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-monrec-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let m = store
            .monitor_add(
                "vibe",
                "https://example.com/docs",
                Some("docs"),
                Some(300),
                Some("noise"),
            )
            .unwrap();
        assert!(m.id.starts_with("mon_"));
        assert_eq!(m.last_hash, None);
        assert_eq!(m.last_changed, None);

        store.monitor_record_check(&m.id, "hash-one", 1000, true, Some("ev_old"));
        let got = store.monitor_get("vibe", &m.id).unwrap();
        assert_eq!(got.last_hash.as_deref(), Some("hash-one"));
        assert_eq!(got.last_checked_at, Some(1000));
        assert_eq!(got.last_changed, Some(true));
        assert_eq!(got.check_interval_s, Some(300));
        // P2 #5: pattern + last capture id persist with the check record.
        assert_eq!(got.ignore_pattern.as_deref(), Some("noise"));
        assert_eq!(got.last_evidence_id.as_deref(), Some("ev_old"));

        // Workspace scoping: another agent's workspace cannot see or
        // delete this monitor.
        assert!(store.monitor_get("fable", &m.id).is_none());
        assert!(!store.monitor_delete("fable", &m.id));
        assert!(store.monitor_get("vibe", &m.id).is_some());
        assert!(store.monitor_delete("vibe", &m.id));
        assert!(store.monitor_get("vibe", &m.id).is_none());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn disclosure_case_roundtrip_update_and_scoping() {
        let dir = std::env::temp_dir().join(format!("rgw-store-dcv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("dcv.db");
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let c = store
            .disclosure_case_add(
                "vibe",
                "github",
                Some("GitHub Security Bug Bounty"),
                Some("XSS tagihan"),
                Some("rpt_1"),
                None,
                "v1",
            )
            .unwrap();
        assert!(c.id.starts_with("dsc_"));
        assert_eq!(c.status, crate::triage::DISCLOSURE_STATUS_DRAFT_READY);
        assert_eq!(c.version, "v1");
        assert!(!c.closed_automatically);

        // Update: submission data + sticky auto-close flag roundtrip.
        let mut c2 = c.clone();
        c2.report_id = Some("H1-42".into());
        c2.status = crate::triage::DISCLOSURE_STATUS_SENT_PRIVATE.into();
        c2.submitted_at = Some(1_700_000_000);
        c2.closed_automatically = true;
        c2.policy_permits = Some(false);
        assert!(store.disclosure_case_update(&c2));
        let back = store.disclosure_case_get("vibe", &c.id).unwrap();
        assert_eq!(back.report_id.as_deref(), Some("H1-42"));
        assert_eq!(back.status, crate::triage::DISCLOSURE_STATUS_SENT_PRIVATE);
        assert_eq!(back.submitted_at, Some(1_700_000_000));
        assert!(back.closed_automatically);
        assert_eq!(back.policy_permits, Some(false));
        // Immutable identity fields never change.
        assert_eq!(back.created_at, c.created_at);
        assert_eq!(back.channel, "github");

        // List filters.
        assert_eq!(store.disclosure_case_list("vibe", None, None).len(), 1);
        assert_eq!(
            store
                .disclosure_case_list(
                    "vibe",
                    Some(crate::triage::DISCLOSURE_STATUS_DRAFT_READY),
                    None
                )
                .len(),
            0
        );
        assert_eq!(
            store
                .disclosure_case_list(
                    "vibe",
                    Some(crate::triage::DISCLOSURE_STATUS_SENT_PRIVATE),
                    Some("github")
                )
                .len(),
            1
        );

        // Workspace scoping: another agent's workspace sees nothing.
        assert!(store.disclosure_case_get("fable", &c.id).is_none());
        assert!(!store.disclosure_case_update(&{
            let mut other = c2.clone();
            other.workspace = "fable".into();
            other
        }));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B4 (regression, gateway-test 2026-11-30): a sweep that SKIPS
    /// evidence (still referenced by a finding) must NOT stamp
    /// purged_at — the policy stays eligible and the next sweep
    /// retries it, as the schema comment promises. Once the finding
    /// reference is gone, the retry purges the evidence.
    #[test]
    fn retention_sweep_retries_skipped_referenced_evidence() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-sweep-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let ev = store
            .evidence_put(
                "tester",
                "sweep body",
                "https://sweep.example/x",
                None,
                Some("sweep"),
                None,
                None,
                "manual",
                "sweep body",
                Some(false),
            )
            .unwrap();
        assert!(store
            .evidence_update_meta("tester", &ev, None, None, Some("prog-sweep"))
            .unwrap());
        let (finding, _status) = store
            .finding_put("tester", "advrow-sweep", "pkg-sweep", "1.0")
            .unwrap();
        store
            .finding_verify("tester", &finding, std::slice::from_ref(&ev))
            .unwrap();
        store
            .retention_policy_put("tester", "prog-sweep", 0, 7)
            .unwrap();
        store.retention_close("tester", "prog-sweep").unwrap();

        // First sweep: the evidence is held (still referenced), so the
        // policy must NOT be stamped — it stays eligible for retry.
        let purged = store.retention_sweep("tester", "tester").unwrap();
        assert_eq!(purged.len(), 1);
        assert_eq!(purged[0].purged_evidence, 0);
        assert_eq!(purged[0].skipped_referenced, 1);
        assert!(
            store
                .retention_policy_get("tester", "prog-sweep")
                .unwrap()
                .purged_at
                .is_none(),
            "a skipped policy must be retried (purged_at not stamped)"
        );

        // Release the finding reference: the retry now purges it.
        store.finding_verify("tester", &finding, &[]).unwrap();
        let purged = store.retention_sweep("tester", "tester").unwrap();
        assert_eq!(purged.len(), 1, "the skipped policy is selected again");
        assert_eq!(purged[0].purged_evidence, 1);
        assert!(
            store
                .retention_policy_get("tester", "prog-sweep")
                .unwrap()
                .purged_at
                .is_some(),
            "fully swept policies are stamped once"
        );
        assert!(
            store.evidence_get_scoped("tester", &ev).is_none(),
            "purged on the retry"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Round 6: a profile whose capture was purged between extraction and
    /// insert must be stored as `failed` with no citation (and no dangling
    /// field citations), not as an `ok` row pointing at a missing row.
    #[test]
    fn profile_put_downgrades_a_purged_capture() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-profile-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let ev = store
            .evidence_put(
                "tester",
                "profile body",
                "https://rival.example/p",
                None,
                Some("rival"),
                None,
                None,
                "extract",
                "profile body",
                Some(false),
            )
            .unwrap();
        let fields = serde_json::json!([{ "key": "pricing", "value": "free", "evidence_id": ev }])
            .to_string();

        // The live capture is kept as the citation.
        let kept = store
            .profile_put(
                "tester",
                "https://rival.example/p",
                "company",
                "{}",
                &fields,
                Some(&ev),
                "ok",
            )
            .unwrap();
        assert_eq!(kept.status, "ok");
        assert_eq!(kept.evidence_id.as_deref(), Some(ev.as_str()));

        store.evidence_delete("tester", &ev).unwrap();

        let gone = store
            .profile_put(
                "tester",
                "https://rival.example/q",
                "company",
                "{}",
                &fields,
                Some(&ev),
                "ok",
            )
            .unwrap();
        assert_eq!(gone.status, "failed", "a purged capture cannot be cited");
        assert!(gone.evidence_id.is_none());
        assert!(
            !gone.fields_json.contains(&ev),
            "field citations are cleared with the column: {}",
            gone.fields_json
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Upgrading a database that already has duplicate logical watches keeps
    /// every row visible, queues the losing monitors for pausing, and leaves
    /// the unique index enforceable. Deleting the original does not promote a
    /// paused history row, so an identical create can start a fresh monitor.
    #[test]
    fn open_migrates_duplicate_logical_watches() {
        let path =
            std::env::temp_dir().join(format!("rgw-store-watch-dup-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(path.to_str().unwrap()).unwrap();
            conn.execute_batch(
                "CREATE TABLE watches (
                    id TEXT PRIMARY KEY, workspace TEXT NOT NULL, kind TEXT NOT NULL,
                    target TEXT NOT NULL, logical_key TEXT NOT NULL DEFAULT '',
                    name TEXT, watch_for TEXT, sensitivity TEXT, interval TEXT NOT NULL,
                    min_importance INTEGER NOT NULL, monitor_id TEXT NOT NULL,
                    status TEXT NOT NULL, created_at INTEGER NOT NULL
                 );",
            )
            .unwrap();
            for (id, monitor, created) in [("watch-old", "mon-old", 1), ("watch-dup", "mon-dup", 2)]
            {
                conn.execute(
                    "INSERT INTO watches VALUES (?1,'tester','page','https://x.example','dup-key',NULL,NULL,NULL,'6h',3,?2,'active',?3)",
                    params![id, monitor, created],
                )
                .unwrap();
            }
        }
        let store = Store::open(path.to_str().unwrap()).unwrap();
        let rows = store.watch_list("tester");
        assert_eq!(rows.len(), 2);
        let old = rows.iter().find(|r| r.id == "watch-old").unwrap();
        let dup = rows.iter().find(|r| r.id == "watch-dup").unwrap();
        assert_eq!(old.logical_key, "dup-key");
        assert_eq!(dup.logical_key, "dup-key-legacy-watch-dup");
        assert!(store.watch_orphan_list("tester").is_empty());
        let pauses = store.watch_pause_pending_list();
        assert_eq!(pauses.len(), 1);
        assert_eq!(pauses[0].monitor_id, "mon-dup");
        assert_eq!(pauses[0].watch_id, "watch-dup");
        assert!(store
            .watch_put(
                "tester",
                "page",
                "https://x.example",
                "dup-key",
                None,
                None,
                None,
                "6h",
                3,
                "mon-conflict",
                "active",
            )
            .is_err());
        assert!(store.watch_delete("tester", "watch-old").unwrap());
        let dup = store.watch_get("tester", "watch-dup").unwrap();
        assert_eq!(dup.logical_key, "dup-key-legacy-watch-dup");
        assert_eq!(store.watch_pause_pending_list().len(), 1);
        assert!(store
            .watch_put(
                "tester",
                "page",
                "https://x.example",
                "dup-key",
                None,
                None,
                None,
                "6h",
                3,
                "mon-third",
                "active",
            )
            .is_ok());
        let _ = std::fs::remove_file(&path);
    }

    /// A database interrupted after rekeying but before queueing is repaired
    /// on the next open: the legacy row is queued again unless it is already
    /// paused or disabled upstream.
    #[test]
    fn open_recovers_legacy_rows_missing_pause_jobs() {
        let path = std::env::temp_dir().join(format!(
            "rgw-store-watch-legacy-recover-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(path.to_str().unwrap()).unwrap();
            conn.execute_batch(
                "CREATE TABLE watches (
                    id TEXT PRIMARY KEY, workspace TEXT NOT NULL, kind TEXT NOT NULL,
                    target TEXT NOT NULL, logical_key TEXT NOT NULL DEFAULT '',
                    name TEXT, watch_for TEXT, sensitivity TEXT, interval TEXT NOT NULL,
                    min_importance INTEGER NOT NULL, monitor_id TEXT NOT NULL,
                    status TEXT NOT NULL, created_at INTEGER NOT NULL
                 );",
            )
            .unwrap();
            for (id, key, monitor, status) in [
                ("watch-old", "dup-key", "mon-old", "active"),
                ("watch-dup", "dup-key-legacy-watch-dup", "mon-dup", "active"),
                (
                    "watch-done",
                    "dup-key-legacy-watch-done",
                    "mon-done",
                    "paused",
                ),
            ] {
                conn.execute(
                    "INSERT INTO watches VALUES (?1,'tester','page','https://x.example',?2,NULL,NULL,NULL,'6h',3,?3,?4,1)",
                    params![id, key, monitor, status],
                )
                .unwrap();
            }
        }
        let store = Store::open(path.to_str().unwrap()).unwrap();
        let pauses = store.watch_pause_pending_list();
        assert_eq!(pauses.len(), 1);
        assert_eq!(pauses[0].monitor_id, "mon-dup");
        assert_eq!(pauses[0].watch_id, "watch-dup");
        let _ = std::fs::remove_file(&path);
    }

    /// If the pause insert cannot be written, the migration transaction rolls
    /// back the rekeying too. The next startup can therefore retry the whole
    /// migration instead of seeing a unique key with no queued pause.
    #[test]
    fn failed_pause_migration_rolls_back_watch_rekeying() {
        let path = std::env::temp_dir().join(format!(
            "rgw-store-watch-dup-rollback-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(path.to_str().unwrap()).unwrap();
            conn.execute_batch(
                "CREATE TABLE watches (
                    id TEXT PRIMARY KEY, workspace TEXT NOT NULL, kind TEXT NOT NULL,
                    target TEXT NOT NULL, logical_key TEXT NOT NULL DEFAULT '',
                    name TEXT, watch_for TEXT, sensitivity TEXT, interval TEXT NOT NULL,
                    min_importance INTEGER NOT NULL, monitor_id TEXT NOT NULL,
                    status TEXT NOT NULL, created_at INTEGER NOT NULL
                 );
                 CREATE TABLE watch_pause_pending (monitor_id TEXT PRIMARY KEY);",
            )
            .unwrap();
            for (id, monitor, created) in [("watch-old", "mon-old", 1), ("watch-dup", "mon-dup", 2)]
            {
                conn.execute(
                    "INSERT INTO watches VALUES (?1,'tester','page','https://x.example','dup-key',NULL,NULL,NULL,'6h',3,?2,'active',?3)",
                    params![id, monitor, created],
                )
                .unwrap();
            }
        }
        assert!(Store::open(path.to_str().unwrap()).is_err());
        let conn = Connection::open(path.to_str().unwrap()).unwrap();
        let keys: Vec<String> = conn
            .prepare("SELECT logical_key FROM watches ORDER BY created_at")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(keys, vec!["dup-key".to_string(), "dup-key".to_string()]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn watch_put_if_pending_rejects_stale_operations() {
        let store = Store::open(":memory:").unwrap();
        let reserved = store
            .watch_pending_get_or_put("tester", "logical", "op-1", "{}", "{}")
            .unwrap();
        assert!(matches!(reserved, WatchCreateReservation::Pending(_, true)));
        let row = store
            .watch_put_if_pending(
                "tester",
                "page",
                "https://x.example",
                "logical",
                None,
                None,
                None,
                "6h",
                3,
                "mon-1",
                "active",
                "op-1",
            )
            .unwrap();
        assert_eq!(row.monitor_id, "mon-1");
        assert!(store.watch_pending_list("tester").is_empty());
        let err = store
            .watch_put_if_pending(
                "tester",
                "page",
                "https://x.example",
                "logical",
                None,
                None,
                None,
                "6h",
                3,
                "mon-deleted",
                "active",
                "op-1",
            )
            .unwrap_err();
        assert!(err.contains("no longer pending"));
    }

    #[test]
    fn pending_orphan_is_claimed_only_for_unowned_pending_monitors() {
        let store = Store::open(":memory:").unwrap();
        assert!(matches!(
            store
                .watch_pending_get_or_put("tester", "logical", "op-claim", "{}", "{}")
                .unwrap(),
            WatchCreateReservation::Pending(_, true)
        ));
        assert!(store
            .watch_pending_orphan("tester", "op-claim", "mon-orphan")
            .unwrap());
        assert_eq!(store.watch_orphan_list("tester"), vec!["mon-orphan"]);
        let err = store
            .watch_put_if_pending(
                "tester",
                "page",
                "https://orphan.example",
                "logical",
                None,
                None,
                None,
                "6h",
                3,
                "mon-orphan",
                "active",
                "op-claim",
            )
            .unwrap_err();
        assert!(err.contains("no longer pending"));

        assert!(matches!(
            store
                .watch_pending_get_or_put("tester", "logical-owned", "op-owned", "{}", "{}")
                .unwrap(),
            WatchCreateReservation::Pending(_, true)
        ));
        store
            .watch_put_if_pending(
                "tester",
                "page",
                "https://x.example",
                "logical-owned",
                None,
                None,
                None,
                "6h",
                3,
                "mon-owned",
                "active",
                "op-owned",
            )
            .unwrap();
        assert!(!store
            .watch_pending_orphan("tester", "op-owned", "mon-owned")
            .unwrap());
        assert!(!store
            .watch_orphan_list("tester")
            .iter()
            .any(|id| id == "mon-owned"));
    }

    #[test]
    fn pause_mark_does_not_overwrite_deleting() {
        let store = Store::open(":memory:").unwrap();
        let row = store
            .watch_put(
                "tester",
                "page",
                "https://x.example",
                "logical-pause",
                None,
                None,
                None,
                "6h",
                3,
                "mon-pause",
                "active",
            )
            .unwrap();
        store
            .watch_status_set("tester", &row.id, "deleting")
            .unwrap();
        assert!(!store.watch_pause_mark_active("tester", &row.id).unwrap());
        assert_eq!(
            store.watch_get("tester", &row.id).unwrap().status,
            "deleting"
        );
        store.watch_status_set("tester", &row.id, "active").unwrap();
        assert!(store.watch_pause_mark_active("tester", &row.id).unwrap());
        assert_eq!(store.watch_get("tester", &row.id).unwrap().status, "paused");
        assert_eq!(
            store.watch_mark_deleting("tester", &row.id).unwrap(),
            Some("paused".to_string())
        );
        assert!(!store.watch_pause_mark_disabled("tester", &row.id).unwrap());
        assert_eq!(
            store.watch_get("tester", &row.id).unwrap().status,
            "deleting"
        );
    }

    /// A retry that reaches reservation after the first create has already
    /// A retry that reaches reservation after the first create has already
    /// persisted and cleared its pending row must reuse the completed watch,
    /// never reserve a second provider operation.
    #[test]
    fn watch_reservation_returns_completed_logical_watch() {
        let store = Store::open(":memory:").unwrap();
        let row = store
            .watch_put(
                "tester",
                "page",
                "https://rival.example/pricing",
                "logical-race",
                Some("pricing"),
                None,
                None,
                "6h",
                3,
                "mon_race",
                "active",
            )
            .unwrap();
        let reservation = store
            .watch_pending_get_or_put("tester", "logical-race", "op-new", "{}", "{}")
            .unwrap();
        match reservation {
            WatchCreateReservation::ExistingWatch(existing) => assert_eq!(existing.id, row.id),
            WatchCreateReservation::Pending(_, _) | WatchCreateReservation::DeletingWatch => {
                panic!("duplicate operation reserved")
            }
        }
    }

    /// Deleting a capture clears only citation properties. A custom extracted
    /// Deleting a capture clears only citation properties. A custom extracted
    /// value that itself contains the same evidence-id text is data, not a
    /// citation, and must survive byte-for-byte.
    #[test]
    fn evidence_delete_edits_profile_citations_structurally() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-profile-cite-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();
        let ev = store
            .evidence_put(
                "tester",
                "capture hash",
                "https://rival.example/",
                None,
                None,
                None,
                None,
                "extract",
                "capture",
                None,
            )
            .unwrap();
        let fields = serde_json::json!([{
            "name": "note",
            "value": {"evidence_id": ev},
            "empty": false,
            "evidence_id": ev,
        }])
        .to_string();
        let profile = store
            .profile_put(
                "tester",
                "https://rival.example/",
                "custom",
                "{}",
                &fields,
                Some(&ev),
                "ok",
            )
            .unwrap();
        store.evidence_delete("tester", &ev).unwrap();
        let stored = store.profile_get("tester", &profile.id).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&stored.fields_json).unwrap();
        assert!(parsed[0]["evidence_id"].is_null());
        assert_eq!(parsed[0]["value"]["evidence_id"], serde_json::json!(ev));
    }

    /// The atomic watch-evidence write refuses rows for a deleted watch and
    /// never recreates a capture once the item carries a purge marker.
    #[test]
    fn evidence_put_watch_item_rechecks_watch_and_purge_state() {
        let store = Store::open(":memory:").unwrap();
        let watch = store
            .watch_put(
                "tester",
                "page",
                "https://rival.example/changes",
                "logical-watch-evidence",
                None,
                None,
                None,
                "6h",
                3,
                "mon-watch-evidence",
                "active",
            )
            .unwrap();

        let first = store
            .evidence_put_watch_item(
                "tester",
                "first capture",
                "https://rival.example/changes",
                None,
                None,
                "watch",
                "first capture",
                &watch.id,
                "v1",
            )
            .unwrap()
            .expect("first capture is stored");
        assert_eq!(
            store.watch_item_get(&watch.id, "v1"),
            Some(Some(first.clone()))
        );

        store.evidence_delete("tester", &first).unwrap();
        let recreated = store
            .evidence_put_watch_item(
                "tester",
                "replacement capture",
                "https://rival.example/changes",
                None,
                None,
                "watch",
                "replacement capture",
                &watch.id,
                "v1",
            )
            .unwrap();
        assert_eq!(recreated, None, "a purge marker must not be resurrected");
        let replacement_hash = Store::sha256_hex("replacement capture".as_bytes());
        let replacement_id = Store::evidence_id("tester", &replacement_hash);
        assert!(store.evidence_get(&replacement_id).is_none());

        store.watch_delete("tester", &watch.id).unwrap();
        let orphan = store
            .evidence_put_watch_item(
                "tester",
                "orphan capture",
                "https://rival.example/changes",
                None,
                None,
                "watch",
                "orphan capture",
                &watch.id,
                "v2",
            )
            .unwrap();
        assert_eq!(orphan, None, "a deleted watch accepts no new evidence");
        assert!(
            store.watch_item_get(&watch.id, "v2").is_none(),
            "a write resumed after the delete must not recreate the watch-item row"
        );
        let orphan_hash = Store::sha256_hex("orphan capture".as_bytes());
        let orphan_id = Store::evidence_id("tester", &orphan_hash);
        assert!(store.evidence_get(&orphan_id).is_none());
    }

    /// Round 6: the watch mapping reports what really exists — no row for a
    /// Round 6: the watch mapping reports what really exists — no row for a
    /// watch deleted mid-poll, and a purge marker instead of a stale id.
    #[test]
    fn watch_item_put_reports_what_survives_the_poll() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rgw-store-watch-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(path.to_str().unwrap()).unwrap();

        let ev = store
            .evidence_put(
                "tester",
                "change body",
                "https://rival.example/changes",
                None,
                None,
                Some("changes"),
                None,
                "watch",
                "change body",
                Some(false),
            )
            .unwrap();
        let watch = store
            .watch_put(
                "tester",
                "url",
                "https://rival.example/changes",
                "logical-test",
                None,
                None,
                None,
                "24h",
                0,
                "mon_test",
                "active",
            )
            .unwrap();
        assert_eq!(
            store
                .watch_item_put("tester", &watch.id, "v1", &ev)
                .unwrap(),
            Some(ev.clone())
        );
        assert_eq!(
            store.watch_item_get(&watch.id, "v1"),
            Some(Some(ev.clone()))
        );

        // Retention purges the capture: the change is remembered, uncited.
        store.evidence_delete("tester", &ev).unwrap();
        assert_eq!(
            store.watch_item_get(&watch.id, "v1"),
            Some(None),
            "a purged change is reported, never recreated"
        );

        // A change arriving after the purge is stored without a citation.
        assert_eq!(
            store
                .watch_item_put("tester", &watch.id, "v2", &ev)
                .unwrap(),
            None
        );
        assert_eq!(store.watch_item_get(&watch.id, "v2"), Some(None));

        // A watch deleted mid-poll takes no rows with it.
        store.watch_delete("tester", &watch.id).unwrap();
        assert_eq!(
            store
                .watch_item_put("tester", &watch.id, "v3", &ev)
                .unwrap(),
            None
        );
        assert!(store.watch_item_get(&watch.id, "v3").is_none());
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod intel_tests {
    use super::*;

    /// A database written before the FTS index existed (or whose index was
    /// never filled) must rebuild once, not answer every query with an
    /// empty page: the ranked engine reports `fts` and finds the rows.
    #[test]
    fn search_rebuilds_an_unpopulated_fts_index() {
        let store = store("ftslegacy");
        save(
            &store,
            "alpha",
            "https://acme.example/x",
            "Policy page",
            "pricing policy written before the index",
        );
        // Simulate the legacy database: empty the index behind the store's
        // back, keeping the content row.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO evidence_fts(evidence_fts) VALUES('delete-all')",
                [],
            )
            .unwrap();
        }
        let (rows, total, engine) = store
            .evidence_search_ranked("alpha", &intel_scope(EVIDENCE_SCOPE_ALL), "pricing", 5)
            .unwrap();
        assert_eq!(engine, "fts", "the rebuilt index serves the ranked path");
        assert_eq!(total, 1);
        assert_eq!(rows[0].url, "https://acme.example/x");
    }

    fn store(tag: &str) -> Store {
        let path =
            std::env::temp_dir().join(format!("rgw-intel-test-{}-{}.db", std::process::id(), tag));
        let _ = std::fs::remove_file(&path);
        Store::open(path.to_str().unwrap()).unwrap()
    }

    fn save(store: &Store, ws: &str, url: &str, title: &str, body: &str) -> String {
        store
            .evidence_put(
                ws,
                title,
                url,
                None,
                Some(title),
                Some(body),
                None,
                "manual",
                body,
                None,
            )
            .expect("evidence saved")
    }

    /// An intel filter with one read scope cut and nothing else.
    fn intel_scope(scope: &str) -> IntelFilter<'_> {
        IntelFilter::new(scope)
    }

    /// A database created before Item 6 has neither the visibility nor the
    /// entity column; opening it must migrate instead of failing on an index
    /// over a column that does not exist yet.
    #[test]
    fn opening_a_pre_item6_database_migrates() {
        let path =
            std::env::temp_dir().join(format!("rgw-intel-test-{}-preitem6.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE evidence (
                     id            TEXT PRIMARY KEY,
                     workspace     TEXT NOT NULL DEFAULT 'default',
                     url           TEXT NOT NULL,
                     final_url     TEXT,
                     title         TEXT,
                     snippet       TEXT,
                     content_hash  TEXT NOT NULL,
                     fetched_at    INTEGER NOT NULL,
                     published_at  TEXT,
                     source        TEXT,
                     markdown      TEXT NOT NULL DEFAULT '',
                     UNIQUE(content_hash, workspace)
                 );
                 INSERT INTO evidence (id, workspace, url, content_hash, fetched_at, markdown)
                 VALUES ('ev_legacy', 'alpha', 'https://old.example/x', 'legacyhash', 1, 'old row');",
            )
            .unwrap();
        }
        let store =
            Store::open(path.to_str().unwrap()).expect("a pre-Item-6 database must migrate");
        let row = store.evidence_get("ev_legacy").expect("legacy row kept");
        assert_eq!(row.visibility, "private", "legacy rows default to private");
        assert!(row.entity.is_none());
        // The migrated database must be writable through the new paths.
        let id = save(&store, "alpha", "https://old.example/y", "New", "new row");
        assert!(store
            .evidence_set_intel_meta("alpha", &id, Some("team"), Some(Some("old.example")))
            .unwrap());
        let _ = std::fs::remove_file(&path);
    }

    /// The share level and the entity tag of one row change together, and
    /// only for the workspace that owns the row.
    #[test]
    fn intel_meta_update_is_atomic_and_owner_scoped() {
        let store = store("intel-meta");
        let id = save(&store, "alpha", "https://acme.example/m", "M", "body m");
        assert!(
            !store
                .evidence_set_intel_meta("beta", &id, Some("team"), Some(Some("acme.example")))
                .unwrap(),
            "another workspace cannot edit the row"
        );
        let row = store.evidence_get(&id).unwrap();
        assert_eq!(
            row.visibility, "private",
            "the refused call changed nothing"
        );
        assert!(row.entity.is_none());
        assert!(store
            .evidence_set_intel_meta("alpha", &id, Some("team"), Some(Some("acme.example")))
            .unwrap());
        let row = store.evidence_get(&id).unwrap();
        assert_eq!(row.visibility, "team");
        assert_eq!(row.entity.as_deref(), Some("acme.example"));
    }

    /// Text, share level and entity must land in one transaction: a
    /// teammate never sees sanitised-in-place text on a row that was still
    /// private mid-write, and a refused (foreign) patch writes nothing.
    #[test]
    fn patch_intel_applies_text_share_and_entity_together() {
        let store = store("patch-intel");
        let id = save(
            &store,
            "alpha",
            "https://acme.example/p",
            "P",
            "raw intake notes",
        );
        assert!(
            !store
                .evidence_patch_intel(
                    "beta",
                    &id,
                    Some("sanitised title"),
                    Some("sanitised snippet"),
                    None,
                    Some("team"),
                    Some(Some("acme.example")),
                )
                .unwrap(),
            "another workspace cannot patch the row"
        );
        let row = store.evidence_get(&id).unwrap();
        assert_eq!(row.visibility, "private", "the refused patch wrote nothing");
        assert_eq!(row.snippet.as_deref(), Some("raw intake notes"));
        assert!(row.entity.is_none());

        assert!(store
            .evidence_patch_intel(
                "alpha",
                &id,
                Some("sanitised title"),
                Some("sanitised snippet"),
                None,
                Some("team"),
                Some(Some("acme.example")),
            )
            .unwrap());
        let row = store.evidence_get(&id).unwrap();
        assert_eq!(row.visibility, "team");
        assert_eq!(row.title.as_deref(), Some("sanitised title"));
        assert_eq!(row.snippet.as_deref(), Some("sanitised snippet"));
        assert_eq!(row.entity.as_deref(), Some("acme.example"));
    }

    /// A failure in a later statement of the same patch rolls back the
    /// share level too, so a row is never left shared after a failed PATCH.
    #[test]
    fn patch_intel_rolls_back_every_field_on_failure() {
        let store = store("patch-intel-rollback");
        let id = save(
            &store,
            "alpha",
            "https://acme.example/r",
            "R",
            "raw intake notes",
        );
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER patch_intel_boom BEFORE UPDATE OF title ON evidence
                 WHEN new.title = 'boom'
                 BEGIN SELECT RAISE(ABORT, 'boom'); END;",
            )
            .unwrap();

        let err = store
            .evidence_patch_intel(
                "alpha",
                &id,
                Some("boom"),
                Some("sanitised snippet"),
                None,
                Some("team"),
                Some(Some("acme.example")),
            )
            .unwrap_err();
        assert!(err.contains("evidence meta update failed"), "got: {}", err);

        let row = store.evidence_get(&id).unwrap();
        assert_eq!(row.visibility, "private", "the share level rolled back");
        assert_eq!(row.snippet.as_deref(), Some("raw intake notes"));
        assert!(row.entity.is_none(), "the entity rolled back");
    }

    /// A save that dedups onto an existing team-shared row narrows the
    /// visibility in the same transaction as the replacement text: a
    /// teammate never reads the new text while the row is still shared.
    #[test]
    fn put_with_intel_writes_text_and_visibility_together() {
        let store = store("put-intel");
        let body = "shared body";
        let id = store
            .evidence_put_with_intel(
                "alpha",
                body,
                "https://acme.example/s",
                None,
                Some("Old title"),
                Some("old snippet"),
                None,
                "manual",
                body,
                None,
                Some("team"),
                None,
            )
            .unwrap();
        assert_eq!(store.evidence_get(&id).unwrap().visibility, "team");

        let again = store
            .evidence_put_with_intel(
                "alpha",
                body,
                "https://acme.example/s",
                None,
                Some("New title"),
                Some("sanitised snippet"),
                None,
                "manual",
                body,
                None,
                Some("private"),
                Some("acme.example"),
            )
            .unwrap();
        assert_eq!(again, id, "same content hash dedups onto the same row");
        let row = store.evidence_get(&id).unwrap();
        assert_eq!(row.visibility, "private", "narrowed in the same write");
        assert_eq!(row.title.as_deref(), Some("New title"));
        assert_eq!(row.snippet.as_deref(), Some("sanitised snippet"));
        assert_eq!(row.entity.as_deref(), Some("acme.example"));
    }

    /// A failing refresh leaves the row exactly as it was: still shared at
    /// the level it had, with its old text.
    #[test]
    fn put_with_intel_rolls_back_the_whole_refresh_on_failure() {
        let store = store("put-intel-rollback");
        let body = "shared body";
        let id = store
            .evidence_put_with_intel(
                "alpha",
                body,
                "https://acme.example/t",
                None,
                Some("Old title"),
                Some("old snippet"),
                None,
                "manual",
                body,
                None,
                Some("team"),
                None,
            )
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER put_intel_boom BEFORE UPDATE OF title ON evidence
                 WHEN new.title = 'boom'
                 BEGIN SELECT RAISE(ABORT, 'boom'); END;",
            )
            .unwrap();

        let err = store
            .evidence_put_with_intel(
                "alpha",
                body,
                "https://acme.example/t",
                None,
                Some("boom"),
                Some("sanitised snippet"),
                None,
                "manual",
                body,
                None,
                Some("private"),
                Some("acme.example"),
            )
            .unwrap_err();
        assert!(err.contains("evidence update failed"), "got: {}", err);

        let row = store.evidence_get(&id).unwrap();
        assert_eq!(row.visibility, "team", "the share level rolled back");
        assert_eq!(row.title.as_deref(), Some("Old title"));
        assert_eq!(row.snippet.as_deref(), Some("old snippet"));
        assert!(row.entity.is_none(), "the entity rolled back");
    }

    /// Merging into an alias must land on the canonical name, and a merge
    /// that would make an entity its own alias is refused.
    #[test]
    fn entity_merge_targets_the_canonical_name() {
        let store = store("merge-canon");
        let a = save(&store, "alpha", "https://acme.example/a", "A", "body a");
        store.evidence_set_entity("alpha", &a, Some("b")).unwrap();
        let b = save(&store, "alpha", "https://acme.example/b", "B", "body b");
        store.evidence_set_entity("alpha", &b, Some("z")).unwrap();

        store.entity_merge("alpha", "b", "acme.example").unwrap();
        store.entity_merge("alpha", "z", "b").unwrap();
        assert_eq!(store.entity_resolve("alpha", "b"), "acme.example");
        assert_eq!(
            store.entity_resolve("alpha", "z"),
            "acme.example",
            "merging into an alias must follow it to the canonical name"
        );
        let (_, total) = store
            .evidence_list_visible(
                "alpha",
                &IntelFilter {
                    entity: Some("acme.example"),
                    ..intel_scope(EVIDENCE_SCOPE_ALL)
                },
                10,
            )
            .unwrap();
        assert_eq!(total, 2, "both rows roll up under the canonical name");

        let err = store
            .entity_merge("alpha", "acme.example", "z")
            .unwrap_err();
        assert!(err.contains("alias of itself"), "got: {}", err);
    }

    /// Privacy guarantee 1: evidence saved by one agent is invisible to
    /// another under every read path (get, list, search) until shared.
    #[test]
    fn private_evidence_is_invisible_to_other_agents() {
        let store = store("private");
        let id = save(
            &store,
            "alpha",
            "https://acme.example/pricing",
            "Acme pricing",
            "acme pricing page",
        );

        assert!(store.evidence_get_visible("beta", &id).is_none());
        assert!(store.evidence_get_visible("alpha", &id).is_some());
        let (rows, total) = store
            .evidence_list_visible("beta", &intel_scope(EVIDENCE_SCOPE_ALL), 10)
            .unwrap();
        assert_eq!(total, 0, "another agent's private row is not listed");
        assert!(rows.is_empty());
        let (hits, _, _) = store
            .evidence_search_ranked("beta", &intel_scope(EVIDENCE_SCOPE_ALL), "acme pricing", 10)
            .unwrap();
        assert!(
            hits.is_empty(),
            "another agent's private row is not searchable"
        );
    }

    /// Privacy guarantee 2: sharing is a read widening only. The owning
    /// workspace keeps write control, so a reader cannot re-share,
    /// re-tag or un-share someone else's row.
    #[test]
    fn team_share_is_readable_but_never_writable_by_others() {
        let store = store("shared");
        let id = save(
            &store,
            "alpha",
            "https://acme.example/docs",
            "Acme docs",
            "shared intel body",
        );
        assert_eq!(
            store
                .evidence_set_visibility("alpha", &id, EVIDENCE_VISIBILITY_TEAM)
                .unwrap()
                .as_deref(),
            Some(EVIDENCE_VISIBILITY_TEAM)
        );

        // The reader sees it, named as the OWNER's row.
        let seen = store
            .evidence_get_visible("beta", &id)
            .expect("shared row readable");
        assert_eq!(seen.workspace, "alpha");
        assert_eq!(seen.visibility, EVIDENCE_VISIBILITY_TEAM);

        // …but every write is scoped to the owner and silently absent.
        assert!(store
            .evidence_set_visibility("beta", &id, EVIDENCE_VISIBILITY_PRIVATE)
            .unwrap()
            .is_none());
        assert!(!store
            .evidence_set_entity("beta", &id, Some("acme"))
            .unwrap());
        assert_eq!(
            store.evidence_get_visible("alpha", &id).unwrap().visibility,
            EVIDENCE_VISIBILITY_TEAM,
            "the reader's attempt to un-share changed nothing"
        );
    }

    /// Scope semantics: own excludes shared rows, team is other agents'
    /// shared rows only, all is both.
    #[test]
    fn scopes_split_own_and_team_rows() {
        let store = store("scopes");
        save(
            &store,
            "alpha",
            "https://a.example/1",
            "alpha one",
            "alpha body",
        );
        let shared = save(
            &store,
            "alpha",
            "https://a.example/2",
            "alpha two",
            "alpha body two",
        );
        store
            .evidence_set_visibility("alpha", &shared, EVIDENCE_VISIBILITY_TEAM)
            .unwrap();

        let count = |scope: &str| {
            store
                .evidence_list_visible("alpha", &intel_scope(scope), 10)
                .unwrap()
                .1
        };
        assert_eq!(count(EVIDENCE_SCOPE_OWN), 2);
        assert_eq!(count(EVIDENCE_SCOPE_TEAM), 0, "own rows are not team rows");
        assert_eq!(count(EVIDENCE_SCOPE_ALL), 2);
        let beta_all = store
            .evidence_list_visible("beta", &intel_scope(EVIDENCE_SCOPE_ALL), 10)
            .unwrap()
            .1;
        assert_eq!(beta_all, 1, "only the shared row crosses workspaces");
        let beta_own = store
            .evidence_list_visible("beta", &intel_scope(EVIDENCE_SCOPE_OWN), 10)
            .unwrap()
            .1;
        assert_eq!(beta_own, 0);
    }

    /// Version listing: every capture of one URL comes back, newest
    /// first, without content dedupe.
    #[test]
    fn url_lookup_returns_every_version() {
        let store = store("versions");
        let url = "https://acme.example/pricing";
        let a = save(&store, "alpha", url, "Pricing v1", "old price");
        let b = save(&store, "alpha", url, "Pricing v2", "new price");
        assert_ne!(a, b);
        let versions = store
            .evidence_versions_by_url("alpha", EVIDENCE_SCOPE_ALL, url, 10)
            .unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions[0].fetched_at >= versions[1].fetched_at);

        // A trailing-slash variant is a different URL, not a version.
        let other = store
            .evidence_versions_by_url(
                "alpha",
                EVIDENCE_SCOPE_ALL,
                "https://acme.example/pricing/",
                10,
            )
            .unwrap();
        assert!(other.is_empty());
    }

    /// Word search: AND across terms, title-weighted ranking, filter
    /// support and a highlight on every hit.
    #[test]
    fn word_search_ands_terms_and_ranks_title_hits_first() {
        let store = store("search");
        save(
            &store,
            "alpha",
            "https://acme.example/a",
            "Acme pricing complaint thread",
            "pricing changed twice",
        );
        save(
            &store,
            "alpha",
            "https://acme.example/b",
            "Unrelated post",
            "a pricing note mentions complaint only in the body",
        );
        save(
            &store,
            "alpha",
            "https://acme.example/c",
            "Pricing only",
            "no second term here",
        );

        let (hits, total, engine) = store
            .evidence_search_ranked(
                "alpha",
                &intel_scope(EVIDENCE_SCOPE_ALL),
                "acme complaint",
                10,
            )
            .unwrap();
        assert_eq!(engine, "fts");
        assert_eq!(total, 1, "\"pricing\" does not match, so /c is out");
        assert_eq!(hits[0].url, "https://acme.example/a");
        assert!(hits[0].score.is_some(), "a ranked hit carries a score");

        // Host filter narrows to that exact host.
        let (host_hits, _, _) = store
            .evidence_search_ranked(
                "alpha",
                &IntelFilter {
                    host: Some("other.example"),
                    ..intel_scope(EVIDENCE_SCOPE_ALL)
                },
                "pricing",
                10,
            )
            .unwrap();
        assert!(host_hits.is_empty());
    }

    /// Host filter covers every shape an authority can take in a stored URL
    /// (bare, '/', '?', '#', ':port') without letting a subdomain or a
    /// lookalike host in, and the url filter compares literally instead of
    /// treating '%' / '_' in a URL as LIKE wildcards.
    #[test]
    fn host_filter_matches_every_authority_shape() {
        let store = store("hostshapes");
        for (i, url) in [
            "https://acme.example",
            "https://acme.example/",
            "https://acme.example?utm=1",
            "https://acme.example#top",
            "https://acme.example:8443/x",
            "https://blog.acme.example/x",
            "https://acme.example.evil/x",
            "https://acme.example/sale-100%off",
        ]
        .iter()
        .enumerate()
        {
            save(
                &store,
                "alpha",
                url,
                &format!("Policy page {}", i),
                &format!("pricing policy {} {}", i, url),
            );
        }

        let hits = |filter: IntelFilter<'_>| {
            let (rows, _, _) = store
                .evidence_search_ranked("alpha", &filter, "policy", 20)
                .unwrap();
            let mut urls: Vec<String> = rows.into_iter().map(|r| r.url).collect();
            urls.sort();
            urls
        };

        let mine = hits(IntelFilter {
            host: Some("acme.example"),
            ..intel_scope(EVIDENCE_SCOPE_ALL)
        });
        assert_eq!(
            mine,
            vec![
                "https://acme.example".to_string(),
                "https://acme.example#top".to_string(),
                "https://acme.example/".to_string(),
                "https://acme.example/sale-100%off".to_string(),
                "https://acme.example:8443/x".to_string(),
                "https://acme.example?utm=1".to_string(),
            ],
            "exact host only: no subdomain, no lookalike suffix"
        );

        let literal = hits(IntelFilter {
            url: Some("%off"),
            ..intel_scope(EVIDENCE_SCOPE_ALL)
        });
        assert_eq!(
            literal,
            vec!["https://acme.example/sale-100%off".to_string()]
        );
    }

    /// Host filter compares the parsed authority: a URL that hides another
    /// host in the userinfo ("acme.example:pw@evil.example") is not a match
    /// for acme.example, while a port suffix is.
    #[test]
    fn host_filter_rejects_userinfo_and_accepts_ports() {
        let store = store("hostauth");
        for (i, url) in [
            "https://acme.example/x",
            "https://acme.example:8080/x",
            "https://acme.example:pw@evil.example/x",
            "https://evil.example/x",
        ]
        .iter()
        .enumerate()
        {
            // Distinct titles: the content hash (first argument) dedupes
            // identical saves into one row.
            save(
                &store,
                "alpha",
                url,
                &format!("Policy {}", i),
                "pricing policy body",
            );
        }
        let filter = IntelFilter {
            host: Some("acme.example"),
            ..intel_scope(EVIDENCE_SCOPE_ALL)
        };
        let (rows, _, _) = store
            .evidence_search_ranked("alpha", &filter, "policy", 20)
            .unwrap();
        let mut urls: Vec<String> = rows.into_iter().map(|r| r.url).collect();
        urls.sort();
        assert_eq!(
            urls,
            vec![
                "https://acme.example/x".to_string(),
                "https://acme.example:8080/x".to_string(),
            ],
            "userinfo smuggling and a foreign host stay out"
        );
    }

    /// Stored page text is untrusted: the highlight may add <em> around the
    /// matched words, but any markup the page itself contained is escaped.
    /// The highlighted column is `snippet` (FTS column 1), which is why the
    /// markup sits in the body here.
    #[test]
    fn search_highlight_escapes_stored_markup() {
        let store = store("highlight");
        save(
            &store,
            "alpha",
            "https://acme.example/x",
            "Policy page",
            "<script>alert('pricing')</script> pricing note",
        );
        let (rows, _, engine) = store
            .evidence_search_ranked("alpha", &intel_scope(EVIDENCE_SCOPE_ALL), "pricing", 5)
            .unwrap();
        assert_eq!(engine, "fts");
        let hl = rows[0]
            .highlight
            .clone()
            .expect("a hit carries a highlight");
        assert!(
            !hl.contains("<script>"),
            "stored markup must be escaped: {}",
            hl
        );
        assert!(
            hl.contains("&lt;script&gt;"),
            "escaped markup stays: {}",
            hl
        );
        assert!(hl.contains("<em>"), "the match is still marked: {}", hl);
    }

    /// A hit's score must depend only on its own row: an unreadable row in
    /// another workspace that contains the same term must not change the
    /// score or the order a caller sees.
    #[test]
    fn search_scores_ignore_rows_outside_the_workspace() {
        let store = store("scopeeq");
        save(
            &store,
            "alpha",
            "https://acme.example/policy",
            "Policy page",
            "pricing policy",
        );
        let before = store
            .evidence_search_ranked("alpha", &intel_scope(EVIDENCE_SCOPE_ALL), "pricing", 5)
            .unwrap();
        assert_eq!(before.2, "fts");
        assert_eq!(before.1, 1);
        let score_before = before.0[0].score;

        // Another workspace with many rows full of the same term: with a
        // corpus-wide score (bm25) every one of these shifts alpha's number.
        for i in 0..20 {
            save(
                &store,
                "beta",
                &format!("https://other.example/{}", i),
                &format!("Beta note {}", i),
                &format!("pricing {}", "pricing ".repeat(30)),
            );
        }

        let after = store
            .evidence_search_ranked("alpha", &intel_scope(EVIDENCE_SCOPE_ALL), "pricing", 5)
            .unwrap();
        assert_eq!(after.1, 1, "beta's rows stay invisible to alpha");
        assert_eq!(
            after.0[0].score, score_before,
            "a score must not move because another workspace holds the term"
        );
    }

    /// `_` is a LIKE wildcard: a search for `rate_limit` must not match
    /// `rateXlimit`. The scan only runs when the FTS index cannot answer, so
    /// the predicate itself is exercised against the same table.
    #[test]
    fn search_treats_like_wildcards_literally() {
        let store = store("wildcard");
        save(
            &store,
            "alpha",
            "https://acme.example/limits",
            "Limits page",
            "the rateXlimit ceiling",
        );
        save(
            &store,
            "alpha",
            "https://acme.example/real",
            "Real page",
            "the rate_limit ceiling",
        );

        let (pred, vals) = intel_like_where(&["rate_limi".to_string()]);
        let conn = store.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT e.url FROM evidence e WHERE 1=1 {} ORDER BY e.url",
                pred
            ))
            .unwrap();
        let urls: Vec<String> = stmt
            .query_map(params_from_iter(vals), |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            urls,
            vec!["https://acme.example/real"],
            "an escaped `_` matches only itself, not the rateXlimit row"
        );
        drop(stmt);

        assert_eq!(escape_like("50%_off\\"), "50\\%\\_off\\\\");
    }

    /// The score follows the index tokenizer and the documented weights: a
    /// title reading "rate limit" outranks a body-only hit, even though the
    /// body holds the query string verbatim.
    #[test]
    fn search_weights_a_tokenized_title_hit_above_a_body_hit() {
        let store = store("weighted");
        save(
            &store,
            "alpha",
            "https://acme.example/body",
            "unrelated note",
            "the rate_limit cap is 100",
        );
        save(
            &store,
            "alpha",
            "https://acme.example/title",
            "rate limit policy",
            "see the cap",
        );
        let (rows, total, engine) = store
            .evidence_search_ranked("alpha", &intel_scope(EVIDENCE_SCOPE_ALL), "rate_limit", 5)
            .unwrap();
        assert_eq!(engine, "fts");
        assert_eq!(total, 2);
        assert_eq!(
            rows[0].url, "https://acme.example/title",
            "a title hit keeps its 10x weight"
        );
        assert!(rows[0].score > rows[1].score, "weighted order holds");
    }

    /// A database without the FTS table still answers, through the escaped
    /// LIKE scan — and there `%`, `_` and `\` match only themselves.
    #[test]
    fn search_falls_back_to_like_when_the_index_is_missing() {
        let store = store("noindex");
        save(
            &store,
            "alpha",
            "https://acme.example/limits",
            "Limits page",
            "the rateXlimit ceiling, 50% headroom",
        );
        save(
            &store,
            "alpha",
            "https://acme.example/real",
            "Real page",
            "the rate_limit ceiling, 50% headroom",
        );
        save(
            &store,
            "alpha",
            "https://acme.example/path",
            "Path page",
            "a windows path c:\\temp\\out and 500 units",
        );
        // No index at all: MATCH cannot run, so the LIKE scan answers.
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch("DROP TABLE evidence_fts")
            .unwrap();

        let search = |q: &str| -> (Vec<String>, &'static str) {
            let (rows, _, engine) = store
                .evidence_search_ranked("alpha", &intel_scope(EVIDENCE_SCOPE_ALL), q, 5)
                .unwrap();
            (rows.into_iter().map(|r| r.url).collect(), engine)
        };

        let (underscore, engine) = search("rate_limit");
        assert_eq!(engine, "like", "the fallback scan answers");
        assert_eq!(
            underscore,
            vec!["https://acme.example/real"],
            "an escaped `_` matches only itself"
        );

        let (percent, _) = search("50%");
        assert_eq!(percent.len(), 2, "`%` matches itself, not every page");

        let (backslash, _) = search("c:\\temp");
        assert_eq!(backslash, vec!["https://acme.example/path"]);

        let (ordinary, _) = search("ceiling");
        assert_eq!(ordinary.len(), 2, "an ordinary term still matches");
    }

    /// Entity merge: one transaction re-tags evidence, repoints aliases
    /// and records the alias, and the rollup then resolves both names.
    #[test]
    fn entity_merge_retags_and_resolves_aliases() {
        let store = store("entity");
        let id = save(&store, "alpha", "https://acme.example/x", "Acme", "body");
        store
            .evidence_set_entity("alpha", &id, Some("acme inc"))
            .unwrap();
        store.entity_merge("alpha", "acme inc", "acme.com").unwrap();

        assert_eq!(
            store.evidence_get_visible("alpha", &id).map(|e| e.entity),
            Some(Some("acme.com".to_string()))
        );
        assert_eq!(store.entity_resolve("alpha", "ACME Inc"), "acme.com");
        assert_eq!(store.entity_resolve("alpha", "acme.com"), "acme.com");
        let (rows, total) = store
            .evidence_list_visible(
                "alpha",
                &IntelFilter {
                    entity: Some("acme.com"),
                    ..intel_scope(EVIDENCE_SCOPE_ALL)
                },
                10,
            )
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].id, id);
    }

    /// Highlight helper escapes markup so stored page text cannot inject
    /// HTML into a client that renders the snippet.
    #[test]
    fn highlight_escapes_and_wraps_terms() {
        let terms = vec!["acme".to_string(), "price".to_string()];
        let out = highlight_terms("<script>acme price</script>", &terms).expect("highlight");
        assert!(out.contains("<em>acme</em>"));
        assert!(out.contains("<em>price</em>"));
        assert!(!out.contains("<script>"), "raw markup is escaped: {}", out);
        assert!(out.contains("&lt;script&gt;"));
    }
}
