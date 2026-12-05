//! Triase bug bounty (Fable phase 2) — program scopes, advisory lookup
//! (OSV + CISA KEV), findings, and report drafting.
//!
//! PRINSIP (brief): tool ini pusat EVIDENCE + TRIASE, BUKAN scanner.
//! - Scope snapshot difetch LEWAT JALUR FETCH YANG ADA (core::fetch:
//!   cache + singleflight + caps + auto-save evidence). Field yang tidak
//!   berhasil diparse dibiarkan kosong — raw_markdown disimpan apa adanya.
//! - Advisory lookup READ-ONLY dari data yang user upload (Cargo.lock /
//!   SBOM). Satu-satunya outbound baru: OSV API publik (querybatch, tanpa
//!   key) + CISA KEV feed (cache di SQLite, refresh maksimal 1x/jam).
//! - TIDAK ADA akses network aktif ke target: tidak ada scan, enum, atau
//!   port check. Endpoint di sini tidak pernah dipanggil dari
//!   search/fetch, jadi jalur utama tidak bisa melambat karenanya.
//! - status default SELALU "advisori cocok" (paket+versi cocok advisory).
//!   "temuan terverifikasi" HANYA lewat advisory_verify dengan evidence
//!   yang tervalidasi. KEV=true BUKAN bukti aset spesifik rentan.

use crate::core::{CoreError, Deps, FetchRequest};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
/// OSV vuln DETAIL endpoint base: GET {base}{id} — querybatch only
/// returns id + modified, so aliases / summary / severity must come
/// from here (verified against the live API).
pub const OSV_VULN_URL_BASE: &str = "https://api.osv.dev/v1/vulns/";
/// Max unique vuln ids whose DETAIL is fetched per scan. A rate-limit
/// bound: beyond it the extra vulns are still reported as findings but
/// without detail metadata (a warning is added to the scan response).
pub const OSV_DETAIL_MAX_VULNS: usize = 50;
/// OSV detail cache TTL: a cached detail response is reused without a
/// refetch for 7 days, so a re-scan does not hammer OSV.
pub const OSV_DETAIL_TTL_SECS: i64 = 7 * 24 * 3600;
pub const CISA_KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// KEV cache refresh bound: at most once per hour, never per scan.
pub const KEV_REFRESH_SECS: i64 = 3600;
/// Max packages per advisory scan (brief: performance limit).
pub const SCAN_MAX_PACKAGES: usize = 100;
/// Max bytes for the advisory/scan request body (Cargo.lock / SBOM can
/// far exceed the default 64 KiB used elsewhere).
pub const SCAN_MAX_BODY: usize = 2 * 1024 * 1024;

pub const STATUS_ADVISORY: &str = "advisori cocok";
pub const STATUS_VERIFIED: &str = "temuan terverifikasi";
pub const LABEL_CLEAR: &str = "jelas";
pub const LABEL_MANUAL: &str = "cek manual";
pub const TEMPLATE_DEFAULT: &str = "default";
/// Placeholder shown in report drafts when advisory metadata (CVE /
/// severity / ringkasan / ecosystem) is not available — explicit, never
/// a misleading bare "-".
pub const META_UNAVAILABLE: &str = "metadata tidak tersedia";

/// Fixed disclaimer on every advisory scan response.
pub const KEV_NOTE: &str = "kev=true hanya berarti CVE tercantum di CISA KEV (eksploitasi publik diketahui); BUKAN bukti aset spesifik rentan. Status \"temuan terverifikasi\" hanya diberikan lewat endpoint verify dengan evidence yang tervalidasi.";

// ---------------------------------------------------------------------------
// Packages (from uploaded data only — never from scanning anything)
// ---------------------------------------------------------------------------

/// One package parsed from an uploaded Cargo.lock / SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pkg {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
}

/// Parse the CONTENT of a Cargo.lock (text): every [[package]] block's
/// name + version, ecosystem fixed to "crates.io". Duplicates are
/// collapsed. Invalid blocks are skipped.
pub fn parse_cargo_lock(text: &str) -> Vec<Pkg> {
    let mut pkgs: Vec<Pkg> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("[[package]]") {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                if seen.insert((n.clone(), v.clone())) {
                    pkgs.push(Pkg {
                        name: n,
                        version: v,
                        ecosystem: "crates.io".into(),
                    });
                }
            }
            in_package = true;
        } else if t.starts_with('[') {
            // Any other table ends the current block (e.g. [metadata]).
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                if seen.insert((n.clone(), v.clone())) {
                    pkgs.push(Pkg {
                        name: n,
                        version: v,
                        ecosystem: "crates.io".into(),
                    });
                }
            }
            in_package = false;
        } else if in_package {
            // key = "value" lines only; the dependencies array holds bare
            // strings and never matches this shape.
            if let Some((k, v)) = t.split_once('=') {
                let k = k.trim();
                let v = v.trim().trim_matches('"');
                if k == "name" && !v.is_empty() {
                    name = Some(v.to_string());
                } else if k == "version" && !v.is_empty() {
                    version = Some(v.to_string());
                }
            }
        }
    }
    if let (Some(n), Some(v)) = (name.take(), version.take()) {
        if seen.insert((n.clone(), v.clone())) {
            pkgs.push(Pkg {
                name: n,
                version: v,
                ecosystem: "crates.io".into(),
            });
        }
    }
    pkgs
}

/// Ecosystem from a purl type (the `pkg:<type>/...` prefix): common purl
/// types mapped onto the OSV ecosystem vocabulary.
fn purl_type_ecosystem(ty: &str) -> Option<&'static str> {
    let ty = ty.to_ascii_lowercase();
    Some(match ty.as_str() {
        "cargo" => "crates.io",
        "npm" => "npm",
        "pypi" => "PyPI",
        "maven" => "Maven",
        "golang" | "go" => "Go",
        "nuget" => "NuGet",
        "gem" => "RubyGems",
        "composer" => "Packagist",
        "hex" => "Hex",
        "pub" => "Pub",
        "deb" => "Debian",
        _ => return None,
    })
}

/// A package that could not be turned into a valid OSV query (missing
/// name/version, or an ecosystem no query can be built for). Reported
/// explicitly in the scan response — never silently dropped, so a
/// "clean" scan result can no longer hide unparsed packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnscannablePkg {
    /// Best-effort identifier: the raw name, the purl, or "(tanpa nama)".
    pub name: String,
    pub reason: String,
}

/// Minimal percent-decoding for purl segments (%40 -> @, %3A -> :, ...).
/// Invalid escape sequences are kept verbatim.
fn purl_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let hex = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0xff,
        }
    };
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let (h, l) = (hex(bytes[i + 1]), hex(bytes[i + 2]));
            if h != 0xff && l != 0xff {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The full package coordinates parsed from a purl. Maven packages are
/// `group:artifact` (namespace + name) — what OSV queries need; Go and
/// npm join the path segments with `/` (scoped npm, Go modules); every
/// other ecosystem uses the bare name from the path. The `@version`
/// part (before any qualifiers/fragment) is returned separately.
struct PurlCoords {
    ecosystem: &'static str,
    name: String,
    version: Option<String>,
}

fn purl_coords(purl: &str) -> Option<PurlCoords> {
    let t = purl.strip_prefix("pkg:")?;
    // Qualifiers (?) and subpath (#) never carry the name or version.
    let t = t.split('?').next()?.split('#').next()?;
    let (path, version) = match t.rsplit_once('@') {
        Some((p, v)) if !v.is_empty() => (p, Some(purl_decode(v))),
        _ => (t, None),
    };
    let mut segs = path.split('/');
    let ty = segs.next()?;
    let ecosystem = purl_type_ecosystem(ty)?;
    let rest: Vec<&str> = segs.filter(|s| !s.is_empty()).collect();
    if rest.is_empty() {
        return None;
    }
    let name = match ecosystem {
        // Maven coordinates: `group:artifact`.
        "Maven" => match rest.len() {
            1 => purl_decode(rest[0]),
            _ => format!("{}:{}", purl_decode(rest[0]), purl_decode(rest[1])),
        },
        // Go modules and scoped npm keep the full path
        // (e.g. github.com/gorilla/mux, @babel/core).
        "Go" | "npm" => rest
            .iter()
            .map(|s| purl_decode(s))
            .collect::<Vec<_>>()
            .join("/"),
        // Other ecosystems: the bare name.
        _ => purl_decode(rest[rest.len() - 1]),
    };
    Some(PurlCoords {
        ecosystem,
        name,
        version,
    })
}

/// Parse a minimal SBOM (JSON): either {"packages":[...]} (SPDX-like) or
/// {"components":[...]} (CycloneDX-like); each item is {name, version |
/// versionInfo, group?, ecosystem? | purl?}.
///
/// The package name sent to OSV must be the FULL coordinate: for Maven
/// `group:name` (from the `group` field or the purl namespace), and the
/// purl is preferred over a bare `name` whenever it carries a fuller
/// coordinate. Items that cannot be turned into a valid query (no
/// name/version, unknown purl ecosystem) are returned as UN SCANNABLE
/// entries — never silently dropped — so an empty result can no longer
/// look "clean" while packages were skipped.
pub fn parse_sbom(v: &Value) -> Result<(Vec<Pkg>, Vec<UnscannablePkg>), String> {
    let items = v
        .get("packages")
        .and_then(|p| p.as_array())
        .or_else(|| v.get("components").and_then(|c| c.as_array()))
        .ok_or_else(|| {
            "sbom must be JSON with a \"packages\" or \"components\" array".to_string()
        })?;
    let mut pkgs: Vec<Pkg> = Vec::new();
    let mut unscannable: Vec<UnscannablePkg> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut seen_unscannable: HashSet<(String, String)> = HashSet::new();
    for item in items {
        let raw_name = item
            .get("name")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty());
        let group = item
            .get("group")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty());
        let purl = item
            .get("purl")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            // SPDX keeps purls in externalRefs[].locator.
            .or_else(|| {
                item.get("externalRefs")
                    .and_then(|r| r.as_array())
                    .and_then(|arr| {
                        arr.iter()
                            .filter_map(|r| r.get("locator").and_then(|l| l.as_str()))
                            .find(|l| l.starts_with("pkg:"))
                    })
            });
        let coords = purl.and_then(purl_coords);
        let version = item
            .get("version")
            .and_then(|x| x.as_str())
            .or_else(|| item.get("versionInfo").and_then(|x| x.as_str()))
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            // The purl @version is a valid fallback when no explicit
            // version field was present.
            .or_else(|| coords.as_ref().and_then(|c| c.version.clone()));
        // Ecosystem: the explicit field first, then the purl type. A purl
        // with an UNKNOWN type and no explicit ecosystem cannot be
        // queried -> unscannable below. No purl at all keeps the
        // crates.io default (this gateway's primary ecosystem).
        let ecosystem = item
            .get("ecosystem")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| coords.as_ref().map(|c| c.ecosystem.to_string()));
        if ecosystem.is_none() {
            if let Some(purl) = purl {
                let unknown_ty = purl
                    .strip_prefix("pkg:")
                    .and_then(|t| t.split('/').next())
                    .unwrap_or("");
                let reason = format!("ekosistem tidak dikenal dari purl: {}", unknown_ty);
                let name = raw_name.unwrap_or(purl).to_string();
                if seen_unscannable.insert((name.clone(), reason.clone())) {
                    unscannable.push(UnscannablePkg { name, reason });
                }
                continue;
            }
        }
        // Fable QA v2 bug 2: a bare `group` field (no purl, no explicit
        // ecosystem) means Maven — the SBOM convention that carries a
        // group coordinate. Without this the ecosystem fell to the
        // crates.io default, the name stayed bare, and OSV was queried
        // for a nonexistent crates.io package (0 findings).
        let ecosystem = ecosystem.or_else(|| group.map(|_| "Maven".to_string()));
        // Full coordinate: the purl name wins (it carries the
        // namespace); without a purl, Maven needs `group:name`.
        let name = coords
            .as_ref()
            .map(|c| c.name.clone())
            .or_else(|| {
                raw_name.map(|n| match group {
                    Some(g) if ecosystem.as_deref() == Some("Maven") => format!("{}:{}", g, n),
                    _ => n.to_string(),
                })
            })
            .or_else(|| purl.map(|p| p.to_string()));
        let (Some(name), Some(version)) = (name, version) else {
            let display = raw_name.or(purl).unwrap_or("(tanpa nama)").to_string();
            let reason = if raw_name.is_none() && purl.is_none() {
                "tidak ada nama paket".to_string()
            } else if raw_name.is_none() {
                "purl tidak valid: tidak ada nama paket".to_string()
            } else {
                "tidak ada versi".to_string()
            };
            if seen_unscannable.insert((display.clone(), reason.clone())) {
                unscannable.push(UnscannablePkg {
                    name: display,
                    reason,
                });
            }
            continue;
        };
        let ecosystem = ecosystem.unwrap_or_else(|| "crates.io".to_string());
        if seen.insert((name.clone(), version.clone())) {
            pkgs.push(Pkg {
                name,
                version,
                ecosystem,
            });
        }
    }
    Ok((pkgs, unscannable))
}

// ---------------------------------------------------------------------------
// Scope parsing (no guessing: parsed fields only, else empty)
// ---------------------------------------------------------------------------

/// The result of the conservative scope-page parse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeParsed {
    pub permission_label: String,
    pub scope_in: Option<String>,
    pub scope_out: Option<String>,
    pub restrictions: Option<String>,
}

/// A heading-like line: markdown ATX, a fully bolded short line, or a
/// short line ending with ':'.
fn is_heading(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with('#') {
        return true;
    }
    if t.starts_with("**") && t.ends_with("**") && t.len() <= 82 {
        return true;
    }
    t.ends_with(':') && t.chars().count() <= 80
}

/// Classify a heading line for scope section extraction.
/// Returns "out", "in", "rules", or None.
fn classify_heading(line: &str) -> Option<&'static str> {
    let l = line.to_ascii_lowercase();
    if l.contains("out of scope") || l.contains("out-of-scope") {
        return Some("out");
    }
    if l.contains("restriction")
        || l.contains("permission")
        || l.contains("rule")
        || l.contains("guideline")
    {
        return Some("rules");
    }
    if l.contains("scope") || l.contains("allowed") {
        return Some("in");
    }
    None
}

/// Parse a fetched program page conservatively:
/// - permission_label: "jelas" when the page mentions any of the
///   keywords scope / permission / allowed (case-insensitive), else
///   "cek manual".
/// - Sections following a heading mentioning "in scope" (scope_in),
///   "out of scope" (scope_out), or restrictions/rules/permissions
///   (restrictions) are captured verbatim until the next heading.
///
/// Nothing is guessed: unrecognized pages keep every field empty.
pub fn parse_scope_markdown(md: &str) -> ScopeParsed {
    let lower = md.to_ascii_lowercase();
    let clear =
        lower.contains("scope") || lower.contains("permission") || lower.contains("allowed");
    let mut parsed = ScopeParsed {
        permission_label: if clear {
            LABEL_CLEAR.into()
        } else {
            LABEL_MANUAL.into()
        },
        ..Default::default()
    };
    let mut current: Option<&'static str> = None;
    let mut buf: Vec<&str> = Vec::new();
    let flush = |kind: Option<&'static str>, buf: &mut Vec<&str>, parsed: &mut ScopeParsed| {
        if let Some(kind) = kind {
            let text = buf
                .iter()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            if !text.is_empty() {
                match kind {
                    "in" => parsed.scope_in = Some(text),
                    "out" => parsed.scope_out = Some(text),
                    "rules" => parsed.restrictions = Some(text),
                    _ => {}
                }
            }
        }
        buf.clear();
    };
    for line in md.lines() {
        if is_heading(line) {
            flush(current.take(), &mut buf, &mut parsed);
            if current.is_none() {
                // Only start collecting under a RECOGNIZED heading; other
                // headings simply end the previous section.
                if let Some(kind) = classify_heading(line) {
                    current = Some(kind);
                }
            }
        } else if current.is_some() {
            buf.push(line);
        }
    }
    flush(current.take(), &mut buf, &mut parsed);
    parsed
}

// ---------------------------------------------------------------------------
// OSV + KEV upstream clients (read-only, no key, never toward a target)
// ---------------------------------------------------------------------------

/// Override the OSV/KEV endpoints via the environment (empty/unset =
/// the public defaults). Used by scratch instances to exercise the
/// feed-FAILED path (unknown status) without touching production
/// upstreams; never required in normal operation.
fn env_url(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub struct OsvClient {
    http: reqwest::Client,
    querybatch_url: String,
    vuln_url_base: String,
}

impl OsvClient {
    pub fn new() -> Self {
        OsvClient {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
            querybatch_url: env_url("GATEWAY_OSV_QUERYBATCH_URL", OSV_QUERYBATCH_URL),
            vuln_url_base: env_url("GATEWAY_OSV_VULN_URL_BASE", OSV_VULN_URL_BASE),
        }
    }

    /// OSV querybatch: one POST for up to SCAN_MAX_PACKAGES packages.
    /// Returns the raw parsed response; errors are transport-level.
    pub async fn querybatch(&self, pkgs: &[Pkg]) -> Result<Value, String> {
        let queries: Vec<Value> = pkgs
            .iter()
            .map(|p| {
                json!({
                    "package": { "name": p.name, "ecosystem": p.ecosystem },
                    "version": p.version,
                })
            })
            .collect();
        let resp = self
            .http
            .post(&self.querybatch_url)
            .json(&json!({ "queries": queries }))
            .send()
            .await
            .map_err(|e| format!("osv request failed: {}", e))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("osv querybatch returned status {}", status));
        }
        resp.json::<Value>()
            .await
            .map_err(|e| format!("osv response unparsable: {}", e))
    }

    /// OSV vuln DETAIL: GET /v1/vulns/{id}. This is the ONLY place the
    /// aliases / summary / severity of an advisory exist — querybatch
    /// returns just id + modified (verified live). Called at most
    /// OSV_DETAIL_MAX_VULNS times per scan, sequentially, and cached
    /// per vuln id in the DB (see fetch_osv_details).
    pub async fn vuln_detail(&self, osv_id: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(format!("{}{}", self.vuln_url_base, osv_id))
            .send()
            .await
            .map_err(|e| format!("osv detail request failed: {}", e))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!(
                "osv detail returned status {} for {}",
                status, osv_id
            ));
        }
        resp.json::<Value>()
            .await
            .map_err(|e| format!("osv detail unparsable: {}", e))
    }
}

pub struct KevClient {
    http: reqwest::Client,
    feed_url: String,
}

impl KevClient {
    pub fn new() -> Self {
        KevClient {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
            feed_url: env_url("GATEWAY_KEV_FEED_URL", CISA_KEV_FEED_URL),
        }
    }

    /// The public CISA KEV feed: all known exploited CVE ids plus the
    /// feed's own version (top-level `catalogVersion`, e.g. "2026.11.27"
    /// — recorded live). The LIVE feed shape is {"title":...,
    /// "catalogVersion":..., "count":N, "vulnerabilities":[{"cveID":
    /// "CVE-...", ...}]} — `cisaExploitAdd` is a PER-ITEM date field, so
    /// parsing it as the entry array yields an empty set and every scan
    /// becomes kev:false (verified live).
    pub async fn fetch(&self) -> Result<KevFeed, String> {
        let resp = self
            .http
            .get(&self.feed_url)
            .send()
            .await
            .map_err(|e| format!("kev request failed: {}", e))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("kev feed returned status {}", status));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("kev feed unparsable: {}", e))?;
        parse_kev_feed(&body)
    }
}

/// The parsed CISA KEV feed: the CVE id list plus the feed's catalog
/// version (when the feed publishes one) so scan responses can state
/// WHICH KEV edition produced their kev flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevFeed {
    pub cves: Vec<String>,
    pub version: Option<String>,
}

/// The KEV cache envelope: {"catalogVersion": "...", "cves": [...]}.
/// Older caches stored a bare JSON array of CVE ids — parse_kev_cached
/// reads both shapes, so no migration is needed.
fn kev_cache_envelope(cves: &[String], version: Option<&str>) -> String {
    serde_json::to_string(&json!({
        "catalogVersion": version,
        "cves": cves,
    }))
    .unwrap_or_else(|_| "[]".to_string())
}

/// Parse the CISA KEV feed JSON into the CVE id list + catalog version.
/// The live feed carries the entries under top-level `vulnerabilities`
/// (each item with a `cveID`) and its edition under `catalogVersion`.
/// A body without usable entries is an ERROR, never an empty list — a
/// silently-empty KEV set makes every scan kev:false.
pub fn parse_kev_feed(body: &Value) -> Result<KevFeed, String> {
    let cves = body
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("cveID")
                        .and_then(|c| c.as_str())
                        .map(|s| s.to_string())
                })
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    if cves.is_empty() {
        return Err("kev feed has no vulnerabilities entries".to_string());
    }
    let version = body
        .get("catalogVersion")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Ok(KevFeed { cves, version })
}

/// Whether a KEV cache entry fetched at `fetched_at` is still usable
/// without a refresh (max 1 refresh per hour).
pub fn kev_cache_fresh(fetched_at: i64, now: i64) -> bool {
    now.saturating_sub(fetched_at) < KEV_REFRESH_SECS
}

/// Parse the cached KEV JSON into a set. Accepts BOTH cache shapes:
/// the current envelope {"catalogVersion":..., "cves":[...]} and the
/// legacy bare array of CVE ids written before the version was kept.
pub fn parse_kev(cves_json: &str) -> HashSet<String> {
    parse_kev_cached(cves_json).0
}

/// Parse the cached KEV JSON into (set, catalog version). A corrupted
/// cache degrades to an empty set — never a failure.
pub fn parse_kev_cached(cves_json: &str) -> (HashSet<String>, Option<String>) {
    let Ok(v) = serde_json::from_str::<Value>(cves_json) else {
        return (HashSet::new(), None);
    };
    match &v {
        Value::Array(arr) => (
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_string())
                .collect(),
            None,
        ),
        Value::Object(_) => {
            let set = v
                .get("cves")
                .and_then(|c| c.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            let version = v
                .get("catalogVersion")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            (set, version)
        }
        _ => (HashSet::new(), None),
    }
}

/// The KEV CVE set for READS (list/draft): cache only, never a fetch.
fn kev_set_cached(deps: &Deps<'_>) -> HashSet<String> {
    deps.store
        .kev_cache_get()
        .map(|(_, j)| parse_kev(&j))
        .unwrap_or_default()
}

/// The KEV feed STATE for a scan response (P1 #3 (b)): which edition
/// produced the kev flags and when it was last successfully fetched —
/// or an explicit "unknown" when the feed has never been fetched.
#[derive(Debug, Clone, Serialize)]
pub struct KevFeedState {
    /// "ok" (fresh cache or successful refresh), "stale" (refresh
    /// failed, an older cache is still used), "unknown" (no usable
    /// feed data at all — kev flags carry no information).
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<i64>,
    /// The feed's catalogVersion (e.g. "2026.11.27"), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// CVEs in the set used for this scan.
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl KevFeedState {
    fn ok(fetched_at: i64, version: Option<String>, count: usize) -> Self {
        KevFeedState {
            status: "ok".into(),
            fetched_at: Some(fetched_at),
            version,
            count,
            error: None,
        }
    }
}

/// The KEV set for SCAN plus its feed state: fresh cache when
/// available, else at most one refresh per hour; on failure degrade
/// to the stale cache (or an empty set) with a warning — KEV never
/// blocks a scan, but the response always STATES which of the three
/// happened (ok / stale / unknown).
async fn kev_state_for_scan(
    deps: &Deps<'_>,
    kev: &KevClient,
) -> (HashSet<String>, KevFeedState, Option<String>) {
    let now = now_i64();
    if let Some((fetched_at, cves_json)) = deps.store.kev_cache_get() {
        if kev_cache_fresh(fetched_at, now) {
            let (set, version) = parse_kev_cached(&cves_json);
            let count = set.len();
            return (set, KevFeedState::ok(fetched_at, version, count), None);
        }
    }
    match kev.fetch().await {
        Ok(feed) => {
            let set: HashSet<String> = feed.cves.iter().cloned().collect();
            let count = set.len();
            deps.store
                .kev_cache_put(&kev_cache_envelope(&feed.cves, feed.version.as_deref()));
            let state = KevFeedState::ok(now, feed.version, count);
            (set, state, None)
        }
        Err(e) => kev_degraded(e, deps.store.kev_cache_get()),
    }
}

/// The KEV degradation path after a FAILED refresh, split out so the
/// unknown/stale semantics are unit-testable without a network: a
/// stale cache is used with status "stale" + the legacy warning, no
/// cache at all means status "unknown" — kev:false then carries NO
/// information and the response must say so.
fn kev_degraded(
    err: String,
    cache: Option<(i64, String)>,
) -> (HashSet<String>, KevFeedState, Option<String>) {
    tracing::warn!(event = "kev_refresh_failed", "kev");
    match cache {
        Some((fetched_at, cves_json)) => {
            let (set, version) = parse_kev_cached(&cves_json);
            let count = set.len();
            (
                set,
                KevFeedState {
                    status: "stale".into(),
                    fetched_at: Some(fetched_at),
                    version,
                    count,
                    error: Some(err),
                },
                Some("kev refresh failed, pakai cache lama".to_string()),
            )
        }
        None => (
            HashSet::new(),
            KevFeedState {
                status: "unknown".into(),
                fetched_at: None,
                version: None,
                count: 0,
                error: Some(err.clone()),
            },
            Some(format!("kev feed tidak tersedia: {}", err)),
        ),
    }
}

fn now_i64() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// OSV response handling (pure — unit-tested with mock data)
// ---------------------------------------------------------------------------

/// One OSV advisory matched for one package. `aliases` holds EVERY OSV
/// alias INCLUDING the raw OSV id itself — KEV and dedup logic must
/// consider all of them, never just `cve_id`.
///
/// LIVE API REALITY (Fable QA v2): the querybatch response carries only
/// `id` + `modified` — every other field here is empty right after the
/// batch query and is filled in from the DETAIL endpoint
/// (GET /v1/vulns/{id}) via parse_osv_detail + enrich_hits_with_details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvVulnHit {
    pub osv_id: String,
    pub cve_id: Option<String>,
    pub aliases: Vec<String>,
    pub summary: String,
    /// Severity label (e.g. "HIGH") — database_specific.severity from the
    /// detail response, falling back to the CVSS vector when no label
    /// exists.
    pub severity: String,
    /// The raw CVSS vector (e.g. "CVSS:3.1/AV:N/...") from the detail
    /// response's severity[] array — empty when absent.
    pub cvss: String,
    pub published_at: Option<String>,
}

/// Canonical advisory id (Fable QA bug 3): the FIRST CVE alias when one
/// exists, else the first GHSA, else the raw OSV id. Aliases of the SAME
/// advisory (e.g. GHSA-m5pq-gvj9-9vr8 + RUSTSEC-2022-0013, both aliasing
/// CVE-2022-24713) collapse onto ONE canonical id so a package is never
/// reported as two separate findings.
pub fn canonical_advisory_id(cve_id: Option<&str>, aliases: &[String], raw_id: &str) -> String {
    let mut candidates: Vec<&str> = Vec::with_capacity(aliases.len() + 2);
    if let Some(c) = cve_id {
        candidates.push(c);
    }
    candidates.extend(aliases.iter().map(|s| s.as_str()));
    candidates.push(raw_id);
    for c in &candidates {
        if c.starts_with("CVE-") {
            return (*c).to_string();
        }
    }
    for c in &candidates {
        if c.starts_with("GHSA-") {
            return (*c).to_string();
        }
    }
    raw_id.to_string()
}

impl OsvVulnHit {
    pub fn canonical_id(&self) -> String {
        canonical_advisory_id(self.cve_id.as_deref(), &self.aliases, &self.osv_id)
    }
}

/// Alias fields of one OSV vuln object (works for BOTH querybatch and
/// detail responses): the raw id FIRST, then every OSV alias, deduped,
/// order kept — plus the first CVE alias.
fn osv_alias_fields(v: &Value, id: &str) -> (Vec<String>, Option<String>) {
    let osv_aliases: Vec<String> = v
        .get("aliases")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    let cve_id = osv_aliases.iter().find(|s| s.starts_with("CVE-")).cloned();
    let mut aliases = vec![id.to_string()];
    for a in &osv_aliases {
        if !aliases.contains(a) {
            aliases.push(a.clone());
        }
    }
    (aliases, cve_id)
}

/// Severity fields of one OSV vuln object: the
/// database_specific.severity LABEL (e.g. "HIGH"), falling back to the
/// CVSS vector when the object has no label, plus the raw CVSS vector
/// from the severity[] array (empty when absent).
fn osv_severity_fields(v: &Value) -> (String, String) {
    let cvss = v
        .get("severity")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .and_then(|x| x.get("score"))
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    let severity = v
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| cvss.clone());
    (severity, cvss)
}

/// Parse ONE OSV vuln DETAIL response (GET /v1/vulns/{id} — the only
/// place aliases / summary / severity exist) into a hit. Returns None
/// when the object has no usable id. Pure: no network.
pub fn parse_osv_detail(detail: &Value) -> Option<OsvVulnHit> {
    let id = detail.get("id").and_then(|x| x.as_str())?;
    let (aliases, cve_id) = osv_alias_fields(detail, id);
    let (severity, cvss) = osv_severity_fields(detail);
    Some(OsvVulnHit {
        osv_id: id.to_string(),
        cve_id,
        aliases,
        summary: detail
            .get("summary")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string(),
        severity,
        cvss,
        published_at: detail
            .get("published")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
    })
}

/// Extract the advisories matched per package from an OSV querybatch
/// response. `pkgs` must be the same list (same order) used in the
/// request. Pure: no network. NOTE: the LIVE querybatch response only
/// carries id + modified per vuln — the metadata fields parsed here are
/// empty in production and must be filled from the DETAIL endpoint (see
/// parse_osv_detail + enrich_hits_with_details); they are still parsed
/// when present so offline/mock responses keep working.
pub fn osv_hits(pkgs: &[Pkg], resp: &Value) -> Result<Vec<(Pkg, Vec<OsvVulnHit>)>, String> {
    let results = resp
        .get("results")
        .and_then(|r| r.as_array())
        .ok_or_else(|| "osv response missing \"results\" array".to_string())?;
    if results.len() != pkgs.len() {
        return Err(format!(
            "osv response has {} results for {} queries",
            results.len(),
            pkgs.len()
        ));
    }
    let mut out = Vec::new();
    for (pkg, result) in pkgs.iter().zip(results) {
        let vulns = result
            .get("vulns")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut hits = Vec::new();
        for v in vulns {
            let Some(id) = v.get("id").and_then(|x| x.as_str()) else {
                continue;
            };
            let (aliases, cve_id) = osv_alias_fields(&v, id);
            let summary = v
                .get("summary")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            let (severity, cvss) = osv_severity_fields(&v);
            let published_at = v
                .get("published")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            hits.push(OsvVulnHit {
                osv_id: id.to_string(),
                cve_id,
                aliases,
                summary,
                severity,
                cvss,
                published_at,
            });
        }
        if !hits.is_empty() {
            out.push((pkg.clone(), hits));
        }
    }
    Ok(out)
}

/// One grouped finding (per CVE/advisory) with the list of affected
/// packages — duplicates merged: one advisory hitting many packages
/// appears ONCE with the full package list.
#[derive(Debug, Clone, Serialize)]
pub struct ScanTemuan {
    pub advisory_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// The raw CVSS vector from the OSV detail response, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Every alias of the advisory (canonical id + raw OSV ids) — one
    /// entry per canonical advisory, never one per alias.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub source: String,
    pub kev: bool,
    pub status: String,
    pub packages: Vec<ScanPkg>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanPkg {
    pub finding_id: String,
    pub package: String,
    pub installed_version: String,
    pub status: String,
}

/// Merge a later alias hit of the SAME advisory into the group's
/// representative: union the aliases, fill any metadata the earlier
/// hit was missing.
fn merge_alias_hit(merged: &mut OsvVulnHit, other: &OsvVulnHit) {
    for a in &other.aliases {
        if !merged.aliases.contains(a) {
            merged.aliases.push(a.clone());
        }
    }
    if merged.cve_id.is_none() {
        merged.cve_id = other.cve_id.clone();
    }
    if merged.summary.is_empty() {
        merged.summary = other.summary.clone();
    }
    if merged.severity.is_empty() {
        merged.severity = other.severity.clone();
    }
    if merged.cvss.is_empty() {
        merged.cvss = other.cvss.clone();
    }
    if merged.published_at.is_none() {
        merged.published_at = other.published_at.clone();
    }
}

/// Group the OSV hits per CANONICAL advisory (dedup across packages AND
/// across aliases — GHSA + RUSTSEC aliasing the same CVE is ONE
/// advisory), with the full merged alias list per advisory. Pure: no
/// network, no store.
pub fn group_hits(hits: &[(Pkg, Vec<OsvVulnHit>)]) -> Vec<(OsvVulnHit, Vec<Pkg>)> {
    let mut order: Vec<String> = Vec::new();
    let mut by_advisory: HashMap<String, (OsvVulnHit, Vec<Pkg>)> = HashMap::new();
    for (pkg, vulns) in hits {
        for vuln in vulns {
            let key = vuln.canonical_id();
            match by_advisory.get_mut(&key) {
                Some((merged, pkgs)) => {
                    merge_alias_hit(merged, vuln);
                    if !pkgs.iter().any(|p| p == pkg) {
                        pkgs.push(pkg.clone());
                    }
                }
                None => {
                    order.push(key.clone());
                    by_advisory.insert(key, (vuln.clone(), vec![pkg.clone()]));
                }
            }
        }
    }
    order
        .into_iter()
        .map(|id| by_advisory.remove(&id).expect("grouped above"))
        .collect()
}

/// KEV flag per advisory: ANY of its CVE aliases (not just the first)
/// is in the KEV set. A hit without any CVE alias is never KEV.
fn vuln_is_kev(vuln: &OsvVulnHit, kev: &HashSet<String>) -> bool {
    vuln.cve_id
        .as_deref()
        .map(|c| kev.contains(c))
        .unwrap_or(false)
        || vuln
            .aliases
            .iter()
            .any(|a| a.starts_with("CVE-") && kev.contains(a))
}

/// Whether a cached OSV detail fetched at `fetched_at` is still usable
/// without a refetch (TTL OSV_DETAIL_TTL_SECS).
pub fn osv_detail_cache_fresh(fetched_at: i64, now: i64) -> bool {
    now.saturating_sub(fetched_at) < OSV_DETAIL_TTL_SECS
}

/// The unique vuln ids across all hits, in first-appearance order.
pub fn unique_vuln_ids(hits: &[(Pkg, Vec<OsvVulnHit>)]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for (_, vulns) in hits {
        for v in vulns {
            if !ids.contains(&v.osv_id) {
                ids.push(v.osv_id.clone());
            }
        }
    }
    ids
}

/// The parsed detail per vuln id after a fetch round: the map of every
/// successfully fetched/parsed detail, plus an optional warning (detail
/// fetch failures never fail the scan — those hits just keep the
/// id-only querybatch data).
#[derive(Debug, Default)]
pub struct OsvDetailBatch {
    pub details: HashMap<String, OsvVulnHit>,
    pub warning: Option<String>,
}

/// Fetch the OSV DETAIL of the given vuln ids (already deduped) into the
/// per-vuln DB cache, then parse every cached/fresh detail. Bounds:
/// at most OSV_DETAIL_MAX_VULNS ids are fetched, SEQUENTIALLY (small,
/// polite request rate against the public OSV API), and a cached detail
/// within OSV_DETAIL_TTL_SECS is reused without any network call.
pub async fn fetch_osv_details(deps: &Deps<'_>, osv: &OsvClient, ids: &[String]) -> OsvDetailBatch {
    let mut batch = OsvDetailBatch::default();
    if ids.is_empty() {
        return batch;
    }
    if ids.len() > OSV_DETAIL_MAX_VULNS {
        batch.warning = Some(format!(
            "detail OSV hanya diambil untuk {} dari {} vuln (batas per scan)",
            OSV_DETAIL_MAX_VULNS,
            ids.len()
        ));
    }
    let now = now_i64();
    let capped: &[String] = &ids[..ids.len().min(OSV_DETAIL_MAX_VULNS)];
    let mut failures = 0usize;
    for id in capped {
        // Cache first: a fresh cached detail means NO network call.
        let cached = deps
            .store
            .osv_detail_get(id)
            .filter(|(fetched_at, _)| osv_detail_cache_fresh(*fetched_at, now));
        let detail_json = match cached {
            Some((_, json)) => json,
            None => match osv.vuln_detail(id).await {
                Ok(v) => {
                    let raw = v.to_string();
                    deps.store.osv_detail_put(id, &raw);
                    raw
                }
                Err(e) => {
                    failures += 1;
                    tracing::warn!(event = "osv_detail_failed", osv_id = %id, error = %e, "osv");
                    continue;
                }
            },
        };
        let parsed = serde_json::from_str::<Value>(&detail_json)
            .ok()
            .and_then(|v| parse_osv_detail(&v));
        match parsed {
            Some(hit) => {
                batch.details.insert(id.clone(), hit);
            }
            None => {
                failures += 1;
                tracing::warn!(event = "osv_detail_unparsable", osv_id = %id, "osv");
            }
        }
    }
    if failures > 0 {
        let warning = format!(
            "detail OSV gagal untuk {} dari {} vuln — metadata (alias/KEV/severity) mungkin tidak lengkap",
            failures,
            capped.len()
        );
        batch.warning = Some(match batch.warning {
            Some(existing) => format!("{}; {}", existing, warning),
            _ => warning,
        });
    }
    batch
}

/// Enrich the id-only querybatch hits with the fetched DETAIL hits:
/// whenever a detail exists for a hit's osv_id, the detail REPLACES the
/// skeleton (aliases + summary + severity + cvss come from the detail
/// endpoint — querybatch never carries them live). Hits without a
/// detail keep the id-only data so the scan still reports them. This is
/// what makes alias-based KEV matching and alias dedup work against the
/// live OSV API. Pure: no network, no store.
pub fn enrich_hits_with_details(
    hits: Vec<(Pkg, Vec<OsvVulnHit>)>,
    details: &HashMap<String, OsvVulnHit>,
) -> Vec<(Pkg, Vec<OsvVulnHit>)> {
    hits.into_iter()
        .map(|(pkg, vulns)| {
            let vulns = vulns
                .into_iter()
                .map(|hit| match details.get(&hit.osv_id) {
                    Some(detail) => {
                        let mut merged = detail.clone();
                        merge_alias_hit(&mut merged, &hit);
                        merged
                    }
                    None => hit,
                })
                .collect::<Vec<_>>();
            (pkg, vulns)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ScopeCreateRequest {
    pub program_name: String,
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdvisoryScanRequest {
    #[serde(default)]
    pub cargo_lock: Option<String>,
    /// SBOM: a JSON object, or a JSON string containing one.
    #[serde(default)]
    pub sbom: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyRequest {
    pub finding_id: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportDraftRequest {
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeListOutcome {
    pub workspace: String,
    pub total: usize,
    pub scopes: Vec<crate::store::Scope>,
}

/// The OSV feed STATE for a scan response (P1 #3 (b)): when the
/// querybatch succeeded, and how many vuln details were available for
/// it — or an explicit "unknown" when the feed could not be queried, in
/// which case the packages are NOT clean, they were never checked.
#[derive(Debug, Clone, Serialize)]
pub struct OsvFeedState {
    /// "ok" (querybatch answered) | "unknown" (transport/parse failure
    /// — findings from OSV are unknown, never "clean").
    pub status: String,
    /// When this scan's querybatch succeeded (unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queried_at: Option<i64>,
    /// Vuln details available for this scan's hits (fresh + cached).
    pub detail_available: usize,
    /// Vuln ids whose detail could NOT be provided (fetch/parse
    /// failure or the per-scan cap) — metadata may be incomplete for
    /// those advisories (see detail_warning).
    pub detail_missing: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl OsvFeedState {
    fn ok(queried_at: i64, detail_available: usize, detail_missing: usize) -> Self {
        OsvFeedState {
            status: "ok".into(),
            queried_at: Some(queried_at),
            detail_available,
            detail_missing,
            error: None,
        }
    }

    fn unknown(error: String) -> Self {
        OsvFeedState {
            status: "unknown".into(),
            queried_at: None,
            detail_available: 0,
            detail_missing: 0,
            error: Some(error),
        }
    }
}

/// The upstream feed states carried in every scan response (P1 #3 (b)).
#[derive(Debug, Clone, Serialize)]
pub struct ScanFeeds {
    pub osv: OsvFeedState,
    pub kev: KevFeedState,
}

/// One package from the uploaded data, with what actually happened to
/// it (P1 #3 (a)): the caller can tell "scanned and clean" apart from
/// "never checked". Additive to the legacy counts/temuan/unscannable
/// fields, which stay unchanged for old clients.
#[derive(Debug, Clone, Serialize)]
pub struct PkgScanEntry {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// "scanned" (queried, 0 or more findings) | "unsupported"
    /// (unknown ecosystem, no query possible) | "unscannable" (no
    /// name/version to query) | "failed" (OSV feed failure — the
    /// package was NOT checked; its vulnerability state is unknown).
    pub status: String,
    /// Canonical advisories matched for this package; null when the
    /// package was not successfully queried.
    pub temuan_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Classify an unscannable parse failure for the per-package list:
/// an unknown ecosystem means "unsupported" (the data parsed fine,
/// OSV just cannot query that ecosystem); anything else (missing
/// name/version, invalid purl) is "unscannable".
fn unscannable_kind(u: &UnscannablePkg) -> &'static str {
    if u.reason.starts_with("ekosistem tidak dikenal") {
        "unsupported"
    } else {
        "unscannable"
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanOutcome {
    pub workspace: String,
    /// Only the packages that were actually queried to OSV (unscannable
    /// entries are reported separately below).
    pub packages_scanned: usize,
    pub temuan: Vec<ScanTemuan>,
    /// Packages that could not be queried (missing name/version, unknown
    /// ecosystem) — reported explicitly, never silently dropped.
    pub unscannable: Vec<UnscannablePkg>,
    pub kev_warning: Option<String>,
    /// Detail-fetch warning (bounded/failed detail fetches): findings are
    /// still reported, but alias-based KEV/dedup/metadata may be
    /// incomplete for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail_warning: Option<String>,
    /// EVERY package from the upload with its per-package outcome (P1
    /// #3 (a)): scanned/unsupported/unscannable/failed + temuan count —
    /// a clean package is visible here, not just the vulnerable ones.
    pub package_scan: Vec<PkgScanEntry>,
    /// Upstream feed states (P1 #3 (b)): when OSV/KEV were last
    /// successfully queried, the KEV catalog version, and an explicit
    /// "unknown" when a feed failed — never a silent "no findings".
    pub feeds: ScanFeeds,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingView {
    #[serde(flatten)]
    pub joined: crate::store::FindingJoined,
    pub kev: bool,
    /// Every alias of the advisory (canonical id first, then the raw
    /// OSV ids) — one entry per canonical advisory, never one per alias.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingsListOutcome {
    pub workspace: String,
    pub total: usize,
    pub findings: Vec<FindingView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportDraftOutcome {
    pub draft_markdown: String,
    pub finding_ids: Vec<String>,
    pub evidence_ids: Vec<String>,
    pub belum_diketahui: Vec<String>,
    /// Per-evidence citation records (P0 #2 (d)): the provenance of every
    /// evidence the draft cites — id, url (requested + final), provider,
    /// fetch time, content hash, and the capture's completeness flag.
    pub citations: Vec<Citation>,
}

/// One cited evidence's provenance, exported with the report draft so
/// the sitasi is auditable without a second round-trip.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Citation {
    pub evidence_id: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub fetched_at: i64,
    pub content_hash: String,
    /// None = legacy capture stored before the flag existed: unknown
    /// until a forced fetch verifies it — never claimed "false" (P1
    /// cache fix).
    pub truncated: Option<bool>,
}

/// The workspace a triage request operates on: ALWAYS the
/// authenticated agent's own workspace. The legacy `?workspace=`
/// query parameter is accepted for API compatibility but IGNORED
/// (D1, gateway-test 2026-11-30): list endpoints must not let one
/// agent read another workspace's data; the detail endpoints were
/// already strictly agent-scoped.
fn resolve_workspace(deps: &Deps<'_>, _requested: Option<&str>) -> String {
    deps.agent.to_string()
}

fn store_error(message: String) -> CoreError {
    CoreError::upstream(format!("triage store failure: {}", message))
}

// ---------------------------------------------------------------------------
// Scope snapshot
// ---------------------------------------------------------------------------

/// POST /v1/research/scope — fetch the program page THROUGH THE EXISTING
/// FETCH PIPELINE (cache + singleflight + caps + evidence auto-save),
/// parse the scope conservatively, store the snapshot, return it with
/// its permission_label.
pub async fn scope_snapshot(
    deps: &Deps<'_>,
    req: &ScopeCreateRequest,
) -> Result<crate::store::Scope, CoreError> {
    let program_name = req.program_name.trim();
    if program_name.is_empty() {
        return Err(CoreError::BadInput(
            "program_name is required (non-empty string)".into(),
        ));
    }
    // The existing fetch pipeline validates the URL, applies SSRF checks,
    // caps, singleflight, the cache, and auto-saves the evidence.
    let outcome = crate::core::fetch(
        deps,
        &FetchRequest {
            url: req.url.trim().to_string(),
            max_age_s: None,
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        },
    )
    .await?;
    let parsed = parse_scope_markdown(&outcome.markdown);
    let content_hash = Store::sha256_hex(outcome.markdown.as_bytes());
    deps.store
        .scope_put(
            deps.agent,
            Some(program_name),
            &outcome.url,
            parsed.scope_in.as_deref(),
            parsed.scope_out.as_deref(),
            parsed.restrictions.as_deref(),
            &outcome.markdown,
            &content_hash,
            &parsed.permission_label,
        )
        .map_err(store_error)
}

/// GET /v1/research/scope — snapshots for a workspace (fetched_at DESC).
pub fn scope_list(deps: &Deps<'_>, workspace: Option<&str>) -> Result<ScopeListOutcome, CoreError> {
    let workspace = resolve_workspace(deps, workspace);
    let scopes = deps.store.scope_list(&workspace);
    Ok(ScopeListOutcome {
        total: scopes.len(),
        workspace,
        scopes,
    })
}

/// GET /v1/research/scope/{id} — one snapshot (workspace-scoped).
pub fn scope_get(deps: &Deps<'_>, id: &str) -> Result<crate::store::Scope, CoreError> {
    deps.store
        .scope_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("scope {} not found", id)))
}

/// DELETE /v1/research/scope/{id}.
pub fn scope_delete(deps: &Deps<'_>, id: &str) -> Result<(), CoreError> {
    if deps.store.scope_delete(deps.agent, id) {
        Ok(())
    } else {
        Err(CoreError::NotFound(format!("scope {} not found", id)))
    }
}

// ---------------------------------------------------------------------------
// Policy versions + authorization reviews (P0 policy-versions)
//
// Per program the gateway keeps the LATEST captured version of the
// program rules: the official source URL, the fetch time, the rule
// version, and whether the copy is COMPLETE. A capture that is
// truncated, ambiguous, or whose content CHANGED opens a PENDING human
// authorization review — the export (report/draft) is refused until a
// human resolves it. Reviews always say "perlu baca sumber asli": the
// human reads the original document; the gateway never summarizes or
// infers the missing parts.
// ---------------------------------------------------------------------------

/// Capture-time verdict stored on the policy version row.
pub const POLICY_STATUS_CURRENT: &str = "current";
pub const POLICY_STATUS_CHANGED: &str = "changed";
pub const POLICY_STATUS_TRUNCATED: &str = "truncated";
pub const POLICY_STATUS_AMBIGUOUS: &str = "ambiguous";

/// Review reasons — one review row per (program, reason).
pub const REVIEW_REASON_TRUNCATED: &str = "truncated";
pub const REVIEW_REASON_CHANGED: &str = "changed";
pub const REVIEW_REASON_AMBIGUOUS: &str = "ambiguous";

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyVersionCreateRequest {
    pub program_name: String,
    /// The OFFICIAL source of the program rules (read by a human when a
    /// review is pending, e.g. the YesWeHack program page or GitHub's
    /// safe-harbor policy).
    pub source_url: String,
    /// Optional caller-supplied label for the rule version (e.g. a
    /// revision date from the page). Defaults to the content hash
    /// prefix, so every distinct capture is a distinct version.
    #[serde(default)]
    pub rule_version: Option<String>,
    /// A rule recorded VERBATIM with the program — DATA, never a code
    /// exception. Example (GitHub safe harbor): SIERA's internal
    /// authorization does NOT extend to third-party services.
    #[serde(default)]
    pub rule: Option<String>,
    /// Caller flag: the captured policy text is ambiguous and needs a
    /// human to read the original source before cases are exported.
    #[serde(default)]
    pub ambiguous: Option<bool>,
    #[serde(default)]
    pub max_age_s: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyVersionOutcome {
    pub policy_version: crate::store::PolicyVersion,
    /// True when this capture opened (or re-opened) a human review —
    /// the related cases must be reviewed BEFORE export.
    pub review_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review: Option<crate::store::AuthorizationReview>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyVersionListOutcome {
    pub workspace: String,
    pub total: usize,
    /// PENDING reviews in this workspace — nonzero blocks the export.
    pub pending_reviews: usize,
    pub policy_versions: Vec<crate::store::PolicyVersion>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthorizationReviewListOutcome {
    pub workspace: String,
    pub total: usize,
    pub pending: usize,
    pub reviews: Vec<crate::store::AuthorizationReview>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizationReviewResolveRequest {
    /// Optional human note recorded with the resolution (e.g. what the
    /// original source actually says).
    #[serde(default)]
    pub note: Option<String>,
}

/// POST /v1/research/policy-versions — fetch the program's official
/// rules page THROUGH THE EXISTING FETCH PIPELINE (cache, singleflight,
/// caps, evidence auto-save) and record the latest rule version. A
/// capture that is truncated, ambiguous, or changed opens a PENDING
/// human review; the response tells the human to read the original
/// source.
pub async fn policy_version_capture(
    deps: &Deps<'_>,
    req: &PolicyVersionCreateRequest,
) -> Result<PolicyVersionOutcome, CoreError> {
    let program_name = req.program_name.trim();
    if program_name.is_empty() {
        return Err(CoreError::BadInput(
            "program_name is required (non-empty string)".into(),
        ));
    }
    if req.source_url.trim().is_empty() {
        return Err(CoreError::BadInput(
            "source_url is required (non-empty string)".into(),
        ));
    }
    // The existing fetch pipeline validates the URL, applies SSRF
    // checks, caps, singleflight, the cache, and auto-saves evidence.
    let outcome = crate::core::fetch(
        deps,
        &FetchRequest {
            url: req.source_url.trim().to_string(),
            max_age_s: req.max_age_s,
            links: None,
            raw: false,
            offset: 0,
            max_chars: None,
        },
    )
    .await?;
    let content_hash = Store::sha256_hex(outcome.markdown.as_bytes());
    let rule_version = req
        .rule_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| content_hash[..12].to_string());
    // Completeness of the copy: truncated -> NOT complete; unknown
    // (legacy capture, None) -> stored as null, never claimed complete.
    let complete = outcome.truncated.map(|t| !t);
    let ambiguous = req.ambiguous.unwrap_or(false);
    let previous = deps.store.policy_version_get(
        deps.agent,
        &Store::policy_version_id(deps.agent, program_name),
    );
    // Verdict, most severe first: a truncated/ambiguous copy outranks a
    // content change; only a capture that DIFFERS from the stored
    // version counts as "changed" (the first capture is "current").
    let (status, reason) = if outcome.truncated == Some(true) {
        (POLICY_STATUS_TRUNCATED, Some(REVIEW_REASON_TRUNCATED))
    } else if ambiguous {
        (POLICY_STATUS_AMBIGUOUS, Some(REVIEW_REASON_AMBIGUOUS))
    } else if previous
        .as_ref()
        .map(|p| p.content_hash != content_hash)
        .unwrap_or(false)
    {
        (POLICY_STATUS_CHANGED, Some(REVIEW_REASON_CHANGED))
    } else {
        (POLICY_STATUS_CURRENT, None)
    };
    let version = deps
        .store
        .policy_version_put(
            deps.agent,
            program_name,
            &outcome.url,
            outcome.fetched_at,
            &rule_version,
            &content_hash,
            complete,
            status,
            &outcome.markdown,
            req.rule.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        )
        .map_err(store_error)?;
    let review = match reason {
        Some(r) => Some(
            deps.store
                .authorization_review_put(deps.agent, program_name, &version.id, r, &outcome.url)
                .map_err(store_error)?,
        ),
        None => None,
    };
    Ok(PolicyVersionOutcome {
        policy_version: version,
        review_required: review.is_some(),
        review,
    })
}

/// GET /v1/research/policy-versions?workspace= — latest rule version
/// per program (fetched_at DESC) + the workspace's pending review count.
pub fn policy_version_list(
    deps: &Deps<'_>,
    workspace: Option<&str>,
) -> Result<PolicyVersionListOutcome, CoreError> {
    let workspace = resolve_workspace(deps, workspace);
    let policy_versions = deps.store.policy_version_list(&workspace);
    let pending_reviews = deps.store.authorization_review_pending_count(&workspace);
    Ok(PolicyVersionListOutcome {
        total: policy_versions.len(),
        workspace,
        pending_reviews,
        policy_versions,
    })
}

/// GET /v1/research/policy-versions/{id} — one rule version
/// (workspace-scoped).
pub fn policy_version_get(
    deps: &Deps<'_>,
    id: &str,
) -> Result<crate::store::PolicyVersion, CoreError> {
    deps.store
        .policy_version_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("policy version {} not found", id)))
}

/// GET /v1/research/authorization-reviews?workspace=&status= — human
/// reviews, newest first. Each carries required_action "perlu baca
/// sumber asli" (read the original document; the missing parts are
/// never summarized here).
pub fn authorization_review_list(
    deps: &Deps<'_>,
    workspace: Option<&str>,
    status: Option<&str>,
) -> Result<AuthorizationReviewListOutcome, CoreError> {
    if let Some(s) = status {
        if s != "pending" && s != "resolved" {
            return Err(CoreError::BadInput(
                "status must be \"pending\" or \"resolved\"".into(),
            ));
        }
    }
    let workspace = resolve_workspace(deps, workspace);
    let reviews = deps.store.authorization_review_list(&workspace, status);
    let pending = deps.store.authorization_review_pending_count(&workspace);
    Ok(AuthorizationReviewListOutcome {
        total: reviews.len(),
        workspace,
        pending,
        reviews,
    })
}

/// GET /v1/research/authorization-reviews/{id} — one review
/// (workspace-scoped).
pub fn authorization_review_get(
    deps: &Deps<'_>,
    id: &str,
) -> Result<crate::store::AuthorizationReview, CoreError> {
    deps.store
        .authorization_review_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("authorization review {} not found", id)))
}

/// POST /v1/research/authorization-reviews/{id}/resolve — a HUMAN marks
/// the review resolved (they read the original source). This is what
/// re-enables the export for the workspace. A review that is ALREADY
/// resolved is refused (409): the FIRST human resolution (note +
/// timestamp) is the audit record and is never overwritten (B1,
/// gateway-test 2026-11-30).
pub fn authorization_review_resolve(
    deps: &Deps<'_>,
    id: &str,
    req: &AuthorizationReviewResolveRequest,
) -> Result<crate::store::AuthorizationReview, CoreError> {
    let note = req.note.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match deps
        .store
        .authorization_review_resolve(deps.agent, id, note)
    {
        Ok(review) => Ok(review),
        Err(crate::store::AuthorizationReviewResolveError::NotFound) => Err(CoreError::NotFound(
            format!("authorization review {} not found", id),
        )),
        Err(crate::store::AuthorizationReviewResolveError::AlreadyResolved(row)) => {
            Err(CoreError::Conflict(format!(
                "tinjauan otorisasi {} sudah resolved (oleh manusia pada unix \
                 time {}) — resolusi pertama (catatan + waktu) dijaga dan tidak \
                 bisa ditimpa",
                id,
                row.resolved_at.unwrap_or_default()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// Advisory scan (OSV + KEV, read-only, from uploaded data only)
// ---------------------------------------------------------------------------

/// Extract the package list from the scan request (Cargo.lock text OR a
/// SBOM; exactly one of the two). Returns the SCANNABLE packages plus
/// the UN SCANNABLE ones (missing name/version or an unknown ecosystem)
/// so the scan response can report them instead of looking clean.
pub fn scan_packages(
    req: &AdvisoryScanRequest,
) -> Result<(Vec<Pkg>, Vec<UnscannablePkg>), CoreError> {
    let (pkgs, unscannable): (Vec<Pkg>, Vec<UnscannablePkg>) = match (&req.cargo_lock, &req.sbom) {
        (None, None) => {
            return Err(CoreError::BadInput(
                "provide either cargo_lock (Cargo.lock text) or sbom (JSON)".into(),
            ))
        }
        (Some(_), Some(_)) => {
            return Err(CoreError::BadInput(
                "provide only one of cargo_lock or sbom, not both".into(),
            ))
        }
        (Some(lock), None) => (parse_cargo_lock(lock), Vec::new()),
        (None, Some(sbom)) => {
            let sbom_value = match sbom {
                Value::String(s) => serde_json::from_str::<Value>(s).map_err(|e| {
                    CoreError::BadInput(format!("sbom string is not valid JSON: {}", e))
                })?,
                other => other.clone(),
            };
            parse_sbom(&sbom_value).map_err(CoreError::BadInput)?
        }
    };
    if pkgs.is_empty() && unscannable.is_empty() {
        return Err(CoreError::BadInput(
            "no packages found in the uploaded data".into(),
        ));
    }
    if pkgs.len() > SCAN_MAX_PACKAGES {
        return Err(CoreError::BadInput(format!(
            "too many packages: {} (max {} per scan)",
            pkgs.len(),
            SCAN_MAX_PACKAGES
        )));
    }
    Ok((pkgs, unscannable))
}

/// POST /v1/research/advisory/scan — parse the uploaded Cargo.lock/SBOM,
/// query OSV (public, read-only, one batch), match CISA KEV (cached,
/// max 1 refresh/hour), persist advisories + findings, and return the
/// temuan GROUPED per advisory (duplicates merged).
///
/// A FAILED OSV query no longer surfaces as a 502 that silently looks
/// like "no findings": the scan responds with every package marked
/// "failed" + feeds.osv.status "unknown" (P1 #3 (b)) — the caller can
/// never mistake a feed failure for a clean scan.
pub async fn advisory_scan(
    deps: &Deps<'_>,
    osv: &OsvClient,
    kev: &KevClient,
    req: &AdvisoryScanRequest,
) -> Result<ScanOutcome, CoreError> {
    let (pkgs, unscannable) = scan_packages(req)?;
    let (kev_set, kev_state, kev_warning) = kev_state_for_scan(deps, kev).await;
    // Nothing to query: skip the OSV call entirely; the unscannable
    // entries are still reported in the response.
    let osv_query = if pkgs.is_empty() {
        Ok(serde_json::json!({ "results": [] }))
    } else {
        osv.querybatch(&pkgs).await
    };
    scan_pipeline(
        deps,
        osv,
        &pkgs,
        osv_query,
        kev_set,
        kev_state,
        kev_warning,
        unscannable,
    )
    .await
}

/// The scan pipeline over the OSV querybatch RESULT — the boundary
/// where the live transport is swapped for a recorded fixture or a
/// simulated failure in tests. `osv_query` Err (transport failure) or
/// an unparsable response both degrade to feeds.osv.status "unknown"
/// with every scannable package marked "failed" — never "clean".
// The wide signature is intentional: the pipeline takes every feed
// input explicitly so tests can inject each one.
#[allow(clippy::too_many_arguments)]
pub async fn scan_pipeline(
    deps: &Deps<'_>,
    osv: &OsvClient,
    pkgs: &[Pkg],
    osv_query: Result<Value, String>,
    kev_set: HashSet<String>,
    kev_state: KevFeedState,
    kev_warning: Option<String>,
    unscannable: Vec<UnscannablePkg>,
) -> Result<ScanOutcome, CoreError> {
    let now = now_i64();
    let (hits, osv_state, detail_warning) = match osv_query {
        Ok(resp) => match osv_hits(pkgs, &resp) {
            Ok(hits) => {
                // LIVE REALITY (Fable QA v2): querybatch only returns
                // vuln IDS — fetch the DETAIL of every unique vuln
                // (bounded, sequential, DB cached) for the aliases /
                // summary / severity, then enrich the id-only hits.
                let ids = unique_vuln_ids(&hits);
                let batch = fetch_osv_details(deps, osv, &ids).await;
                let capped = ids.len().min(OSV_DETAIL_MAX_VULNS);
                let available = batch.details.len();
                let missing = capped.saturating_sub(available);
                (
                    enrich_hits_with_details(hits, &batch.details),
                    OsvFeedState::ok(now, available, missing),
                    batch.warning,
                )
            }
            Err(e) => (Vec::new(), OsvFeedState::unknown(e), None),
        },
        Err(e) => (Vec::new(), OsvFeedState::unknown(e), None),
    };
    scan_from_hits(
        deps,
        pkgs,
        hits,
        &kev_set,
        kev_warning,
        detail_warning,
        unscannable,
        ScanFeeds {
            osv: osv_state,
            kev: kev_state,
        },
    )
}

/// The store-and-group half of a scan over ALREADY-PARSED hits,
/// separated so the detail-enrichment path stays pure and testable.
/// Also builds the per-package scan list (P1 #3 (a)) and carries the
/// feed states (P1 #3 (b)) into the response.
// The wide signature is intentional: historical pipeline boundary kept
// stable for tests and call sites.
#[allow(clippy::too_many_arguments)]
pub fn scan_from_hits(
    deps: &Deps<'_>,
    pkgs: &[Pkg],
    hits: Vec<(Pkg, Vec<OsvVulnHit>)>,
    kev_set: &HashSet<String>,
    kev_warning: Option<String>,
    detail_warning: Option<String>,
    unscannable: Vec<UnscannablePkg>,
    feeds: ScanFeeds,
) -> Result<ScanOutcome, CoreError> {
    let groups = group_hits(&hits);
    let workspace = deps.agent;
    // Per-package temuan counts (P1 #3 (a)): how many canonical
    // advisories matched each scanned package.
    let mut temuan_count: HashMap<&Pkg, usize> = HashMap::new();
    if feeds.osv.status == "ok" {
        for (_, pkgs_hit) in &groups {
            for pkg in pkgs_hit {
                *temuan_count.entry(pkg).or_insert(0) += 1;
            }
        }
    }
    let mut temuan = Vec::new();
    for (vuln, pkgs_hit) in &groups {
        let kev = vuln_is_kev(vuln, kev_set);
        // One CANONICAL advisory per group: the stored advisory_id is
        // the canonical id (CVE first, else GHSA, else the raw OSV id),
        // and the full alias list is kept so GHSA + RUSTSEC + CVE rows
        // never become two findings for the same package.
        let canonical = vuln.canonical_id();
        let aliases_json = serde_json::to_string(&vuln.aliases).ok();
        let mut packages = Vec::new();
        let mut all_verified = true;
        for pkg in pkgs_hit {
            let adv_row_id = deps
                .store
                .advisory_put(
                    workspace,
                    &canonical,
                    vuln.cve_id.as_deref(),
                    Some(&pkg.ecosystem),
                    &pkg.name,
                    None, // version_range: querybatch matched the exact installed version
                    if vuln.severity.is_empty() {
                        None
                    } else {
                        Some(&vuln.severity)
                    },
                    if vuln.cvss.is_empty() {
                        None
                    } else {
                        Some(&vuln.cvss)
                    },
                    if vuln.summary.is_empty() {
                        None
                    } else {
                        Some(&vuln.summary)
                    },
                    aliases_json.as_deref(),
                    "osv",
                    vuln.published_at.as_deref(),
                )
                .map_err(store_error)?;
            let (finding_id, status) = deps
                .store
                .finding_put(workspace, &adv_row_id, &pkg.name, &pkg.version)
                .map_err(store_error)?;
            if status != STATUS_VERIFIED {
                all_verified = false;
            }
            packages.push(ScanPkg {
                finding_id,
                package: pkg.name.clone(),
                installed_version: pkg.version.clone(),
                status,
            });
        }
        temuan.push(ScanTemuan {
            advisory_id: canonical,
            cve_id: vuln.cve_id.clone(),
            severity: if vuln.severity.is_empty() {
                None
            } else {
                Some(vuln.severity.clone())
            },
            cvss: if vuln.cvss.is_empty() {
                None
            } else {
                Some(vuln.cvss.clone())
            },
            summary: if vuln.summary.is_empty() {
                None
            } else {
                Some(vuln.summary.clone())
            },
            aliases: vuln.aliases.clone(),
            source: "osv".into(),
            kev,
            status: if all_verified {
                STATUS_VERIFIED.into()
            } else {
                STATUS_ADVISORY.into()
            },
            packages,
        });
    }
    // The per-package list (P1 #3 (a)): every SCANNABLE package with its
    // outcome — clean packages are visible here, and a feed failure
    // marks them "failed" (never checked), never "clean".
    let osv_failed = feeds.osv.status != "ok";
    let mut package_scan: Vec<PkgScanEntry> = Vec::with_capacity(pkgs.len() + unscannable.len());
    for pkg in pkgs {
        package_scan.push(PkgScanEntry {
            name: pkg.name.clone(),
            version: Some(pkg.version.clone()),
            ecosystem: Some(pkg.ecosystem.clone()),
            status: if osv_failed {
                "failed".into()
            } else {
                "scanned".into()
            },
            temuan_count: if osv_failed {
                None
            } else {
                Some(temuan_count.get(pkg).copied().unwrap_or(0))
            },
            reason: feeds.osv.error.clone(),
        });
    }
    // The parse failures, classified: unsupported ecosystem vs
    // unscannable (no name/version). They keep their legacy spot in
    // `unscannable` above; here they carry the per-package status too.
    for u in &unscannable {
        package_scan.push(PkgScanEntry {
            name: u.name.clone(),
            version: None,
            ecosystem: None,
            status: unscannable_kind(u).into(),
            temuan_count: None,
            reason: Some(u.reason.clone()),
        });
    }
    Ok(ScanOutcome {
        workspace: workspace.to_string(),
        packages_scanned: pkgs.len(),
        temuan,
        unscannable,
        kev_warning,
        detail_warning,
        package_scan,
        feeds,
        note: KEV_NOTE.into(),
    })
}

/// The store-and-group half of a scan from a RAW querybatch response —
/// the pre-detail-fetch shape, kept so unit tests can run the whole
/// pipeline against a MOCK (or real-fixture) response without any
/// network. Production flows through the detail enrichment in
/// advisory_scan instead.
#[cfg(test)]
pub fn scan_from_osv_response(
    deps: &Deps<'_>,
    pkgs: &[Pkg],
    resp: &Value,
    kev_set: &HashSet<String>,
    kev_warning: Option<String>,
    unscannable: Vec<UnscannablePkg>,
    feeds: ScanFeeds,
) -> Result<ScanOutcome, CoreError> {
    let hits = osv_hits(pkgs, resp).map_err(CoreError::upstream)?;
    scan_from_hits(
        deps,
        pkgs,
        hits,
        kev_set,
        kev_warning,
        None,
        unscannable,
        feeds,
    )
}

// ---------------------------------------------------------------------------
// Verify + findings list
// ---------------------------------------------------------------------------

/// POST /v1/research/advisory/verify — mark a finding "temuan terverifikasi"
/// ONLY with evidence that exists (unknown evidence id -> 400).
pub fn advisory_verify(deps: &Deps<'_>, req: &VerifyRequest) -> Result<FindingView, CoreError> {
    if req.evidence_ids.is_empty() {
        return Err(CoreError::BadInput(
            "evidence_ids is required (at least one evidence id)".into(),
        ));
    }
    let finding_id = req.finding_id.trim();
    if finding_id.is_empty() {
        return Err(CoreError::BadInput(
            "finding_id is required (non-empty string)".into(),
        ));
    }
    // Legacy merged ids resolve to their canonical row (P1 dedup): a
    // verify through an absorbed alias id lands on the survivor.
    let resolved = deps
        .store
        .finding_resolve(deps.agent, finding_id)
        .ok_or_else(|| CoreError::NotFound(format!("finding {} not found", finding_id)))?;
    for ev_id in &req.evidence_ids {
        let ev_id = ev_id.trim();
        match deps.store.evidence_get(ev_id) {
            Some(e) if e.workspace == deps.agent => {}
            _ => {
                return Err(CoreError::BadInput(format!(
                    "evidence id tidak dikenal: {}",
                    ev_id
                )))
            }
        }
    }
    deps.store
        .finding_verify(deps.agent, &resolved.id, &req.evidence_ids)
        .map_err(store_error)?;
    finding_view(deps, &resolved.id)
        .ok_or_else(|| CoreError::NotFound(format!("finding {} not found", finding_id)))
}

/// KEV flag for a STORED finding row: true when ANY of its CVE aliases
/// (stored cve_id or any CVE in the alias list) is in the KEV set —
/// the same all-alias matching the scan side uses.
fn row_is_kev(joined: &crate::store::FindingJoined, kev: &HashSet<String>) -> bool {
    joined
        .cve_id
        .as_deref()
        .map(|c| kev.contains(c))
        .unwrap_or(false)
        || joined
            .aliases
            .iter()
            .any(|a| a.starts_with("CVE-") && kev.contains(a))
}

/// Canonical id of a STORED advisory row (cve_id first, else a CVE
/// alias, else a GHSA alias, else the advisory id).
fn row_canonical_id(joined: &crate::store::FindingJoined) -> String {
    canonical_advisory_id(
        joined.cve_id.as_deref(),
        &joined.aliases,
        &joined.advisory_id,
    )
}

/// Display aliases for a stored row: the canonical id first, then every
/// stored alias plus the advisory id (legacy rows stored before the
/// aliases column have none), deduped.
fn row_view_aliases(joined: &crate::store::FindingJoined) -> Vec<String> {
    let mut out = vec![row_canonical_id(joined)];
    for a in joined
        .aliases
        .iter()
        .chain(std::iter::once(&joined.advisory_id))
    {
        if !out.contains(a) {
            out.push(a.clone());
        }
    }
    out
}

/// One finding joined with its advisory + the KEV flag (cache-only).
/// LEGACY merged ids (absorbed by the P1 dedup reconciliation) resolve
/// to their canonical row.
pub fn finding_view(deps: &Deps<'_>, id: &str) -> Option<FindingView> {
    let id = deps.store.finding_resolve(deps.agent, id)?.id;
    let kev = kev_set_cached(deps);
    let joined = deps
        .store
        .finding_list(deps.agent, None)
        .ok()?
        .into_iter()
        .find(|f| f.id == id)?;
    let flag = row_is_kev(&joined, &kev);
    let aliases = row_view_aliases(&joined);
    Some(FindingView {
        joined,
        kev: flag,
        aliases,
    })
}

/// GET /v1/research/advisory/findings?workspace=&status= — findings
/// with their advisory info, optionally filtered by status. ONE entry
/// per canonical advisory per package/version: legacy rows created
/// before the alias dedup (one per raw OSV id) are merged, with their
/// alias lists unioned.
pub fn findings_list(
    deps: &Deps<'_>,
    workspace: Option<&str>,
    status: Option<&str>,
) -> Result<FindingsListOutcome, CoreError> {
    let workspace = resolve_workspace(deps, workspace);
    match status {
        None | Some(STATUS_ADVISORY) | Some(STATUS_VERIFIED) => {}
        Some(other) => {
            return Err(CoreError::BadInput(format!(
                "status must be \"{}\" or \"{}\" (got {})",
                STATUS_ADVISORY, STATUS_VERIFIED, other
            )))
        }
    }
    let rows = deps
        .store
        .finding_list(&workspace, status)
        .map_err(store_error)?;
    let kev = kev_set_cached(deps);
    // Group per (canonical advisory, package, version): rows that are
    // aliases of the same advisory collapse into ONE entry.
    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, (crate::store::FindingJoined, Vec<String>, bool)> =
        HashMap::new();
    for joined in rows {
        let canonical = row_canonical_id(&joined);
        let key = format!(
            "{}\u{1}{}\u{1}{}",
            canonical, joined.package, joined.installed_version
        );
        let view_aliases = row_view_aliases(&joined);
        let is_kev = row_is_kev(&joined, &kev);
        match grouped.get_mut(&key) {
            Some((rep, aliases, kev_flag)) => {
                // Merge: prefer a VERIFIED representative, union the
                // alias lists, keep the KEV flag if any alias matches.
                if rep.status != STATUS_VERIFIED && joined.status == STATUS_VERIFIED {
                    *rep = joined;
                }
                for a in view_aliases {
                    if !aliases.contains(&a) {
                        aliases.push(a);
                    }
                }
                *kev_flag = *kev_flag || is_kev;
            }
            None => {
                order.push(key.clone());
                grouped.insert(key, (joined, view_aliases, is_kev));
            }
        }
    }
    let findings = order
        .into_iter()
        .map(|key| {
            let (joined, aliases, kev) = grouped.remove(&key).expect("grouped above");
            FindingView {
                joined,
                kev,
                aliases,
            }
        })
        .collect::<Vec<_>>();
    Ok(FindingsListOutcome {
        total: findings.len(),
        workspace,
        findings,
    })
}

// ---------------------------------------------------------------------------
// Report draft (from stored evidence only — never sent anywhere)
// ---------------------------------------------------------------------------

/// POST /v1/research/report/draft — build a markdown draft from the
/// selected findings + their linked evidence. A finding WITHOUT evidence
/// is written up as "belum ada evidence" — nothing is invented. ONE
/// entry per canonical advisory (alias ids in the request merge), and
/// missing advisory metadata is stated explicitly as
/// "metadata tidak tersedia" — never a misleading "-". Read-only.
pub fn report_draft(
    deps: &Deps<'_>,
    req: &ReportDraftRequest,
) -> Result<ReportDraftOutcome, CoreError> {
    match req.template.as_deref().map(str::trim) {
        None | Some("") | Some(TEMPLATE_DEFAULT) => {}
        Some(other) => {
            return Err(CoreError::BadInput(format!(
                "template \"{}\" tidak dikenal (hanya \"{}\")",
                other, TEMPLATE_DEFAULT
            )))
        }
    }
    if req.finding_ids.is_empty() {
        return Err(CoreError::BadInput(
            "finding_ids is required (at least one finding id)".into(),
        ));
    }
    // P0 policy-versions export gate: while any authorization review is
    // PENDING in this workspace the draft (the export) is REFUSED — a
    // human must read the program's original policy source first and
    // resolve the review (/v1/research/authorization-reviews). The
    // gateway never summarizes the missing parts itself.
    let pending_reviews = deps.store.authorization_review_pending_count(deps.agent);
    if pending_reviews > 0 {
        return Err(CoreError::Conflict(format!(
            "{} tinjauan otorisasi masih pending — kasus terkait harus ditinjau manusia dulu (perlu baca sumber asli; selesaikan lewat /v1/research/authorization-reviews)",
            pending_reviews
        )));
    }
    let title = req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Laporan Triase Bug Bounty");

    let mut evidence_ids: Vec<String> = Vec::new();
    let mut evidence_lines: Vec<String> = Vec::new();
    let mut belum_diketahui: Vec<String> = Vec::new();
    let mut temuan_lines: Vec<String> = Vec::new();
    let mut citations: Vec<Citation> = Vec::new();
    // ONE entry per canonical advisory per package/version: alias ids of
    // the same advisory in the request are written up ONCE (Fable QA
    // bug 3/4).
    let mut covered: HashSet<(String, String, String)> = HashSet::new();
    let mut entry_no = 0usize;

    for fid in req.finding_ids.iter() {
        let f = finding_view(deps, fid.trim())
            .ok_or_else(|| CoreError::NotFound(format!("finding {} not found", fid)))?;
        let canonical = row_canonical_id(&f.joined);
        let key = (
            canonical,
            f.joined.package.clone(),
            f.joined.installed_version.clone(),
        );
        if !covered.insert(key) {
            continue; // an alias of an advisory already written up above
        }
        entry_no += 1;
        // CVE from the canonical alias chain (cve_id, else a CVE alias).
        let cve = f
            .joined
            .cve_id
            .clone()
            .or_else(|| f.aliases.iter().find(|&a| a.starts_with("CVE-")).cloned())
            .unwrap_or_else(|| META_UNAVAILABLE.into());
        // The KEV flag from finding_view already matches ALL CVE aliases.
        let kev_flag = f.kev;
        // Severity: the stored LABEL, else the CVSS vector, else the
        // explicit unavailable placeholder (never a misleading "-").
        let severity = f
            .joined
            .severity
            .clone()
            .or_else(|| f.joined.cvss.clone())
            .unwrap_or_else(|| META_UNAVAILABLE.into());
        // The raw CVSS vector gets its own line whenever it was stored
        // (Fable QA v2 bug 4: detail severity = label + vector).
        let cvss_line = match &f.joined.cvss {
            Some(v) if !v.is_empty() => format!("- CVSS: {}\n", v),
            _ => String::new(),
        };
        // The heading shows the canonical id; the CVE is repeated after
        // it only when it is a SEPARATE id (no "CVE-x — CVE-x").
        let heading = if cve == f.joined.advisory_id || cve == META_UNAVAILABLE {
            f.joined.advisory_id.clone()
        } else {
            format!("{} — {}", f.joined.advisory_id, cve)
        };
        temuan_lines.push(format!(
            "### {}. {}\n- Paket: `{}` versi `{}` ({})\n- CVE: {}\n- Severity: {}\n{}- KEV: {}\n- Status: {}\n- Ringkasan: {}\n",
            entry_no,
            heading,
            f.joined.package,
            f.joined.installed_version,
            f.joined
                .ecosystem
                .clone()
                .unwrap_or_else(|| META_UNAVAILABLE.into()),
            cve,
            severity,
            cvss_line,
            if kev_flag { "ya" } else { "tidak" },
            f.joined.status,
            f.joined
                .summary
                .clone()
                .unwrap_or_else(|| META_UNAVAILABLE.into()),
        ));
        if f.joined.status != STATUS_VERIFIED {
            belum_diketahui.push(format!(
                "paket {} versi {} ({}): status masih \"{}\" — belum terverifikasi di aset spesifik",
                f.joined.package, f.joined.installed_version, f.joined.advisory_id, STATUS_ADVISORY
            ));
        }
        if kev_flag {
            belum_diketahui.push(format!(
                "KEV {} ({}): eksploitasi publik diketahui, tapi aset spesifik yang rentan belum dipetakan",
                cve, f.joined.advisory_id
            ));
        }
        if f.joined.evidence_ids.is_empty() {
            evidence_lines.push(format!(
                "- finding {} ({}): belum ada evidence",
                f.joined.id, f.joined.advisory_id
            ));
            belum_diketahui.push(format!(
                "finding {} ({}): belum ada evidence",
                f.joined.id, f.joined.advisory_id
            ));
        } else {
            for ev_id in &f.joined.evidence_ids {
                match deps.store.evidence_get(ev_id) {
                    Some(ev) => {
                        if !evidence_ids.contains(ev_id) {
                            evidence_ids.push(ev_id.clone());
                            // The evidence content is exported into the
                            // report draft — record the audit event
                            // (who/which version/when, never the content).
                            deps.store
                                .audit_event_put(
                                    deps.agent,
                                    &ev.id,
                                    crate::store::AUDIT_ACTION_EXPORT,
                                    deps.agent,
                                )
                                .map_err(|e| {
                                    CoreError::upstream(format!("audit store failure: {}", e))
                                })?;
                            // Export the citation's provenance with the
                            // draft (P0 #2 (d)): final URL, provider,
                            // fetch time, hash, completeness flag.
                            citations.push(Citation {
                                evidence_id: ev.id.clone(),
                                url: ev.url.clone(),
                                final_url: ev.final_url.clone(),
                                provider: ev.source.clone(),
                                fetched_at: ev.fetched_at,
                                content_hash: ev.content_hash.clone(),
                                truncated: ev.truncated,
                            });
                        }
                        let final_line = match &ev.final_url {
                            Some(f) if f != &ev.url => format!(" — final: {}", f),
                            _ => String::new(),
                        };
                        evidence_lines.push(format!(
                            "- {} — {}{} — provider {} — fetched_at {} — hash {} — {}",
                            ev.id,
                            ev.url,
                            final_line,
                            ev.source.clone().unwrap_or_else(|| "-".into()),
                            ev.fetched_at,
                            &ev.content_hash[..12.min(ev.content_hash.len())],
                            match ev.truncated {
                                Some(true) => "capture dipotong",
                                Some(false) => "capture lengkap",
                                None => "status kelengkapan capture tidak diketahui",
                            }
                        ));
                    }
                    None => {
                        evidence_lines.push(format!(
                            "- {} (dikutip finding {}): evidence tidak ditemukan — mungkin sudah dihapus",
                            ev_id, f.joined.id
                        ));
                        belum_diketahui.push(format!(
                            "evidence {} (finding {}): tidak ditemukan lagi di evidence store",
                            ev_id, f.joined.id
                        ));
                    }
                }
            }
        }
    }

    let mut md = String::new();
    md.push_str(&format!("# {}\n\n", title));
    md.push_str("> Draf dibuat otomatis dari evidence tersimpan (read-only); tidak dikirim ke mana pun.\n\n");
    md.push_str("## Ringkasan Temuan\n\n");
    md.push_str(&temuan_lines.join("\n"));
    md.push_str("\n## Evidence yang Dikutip\n\n");
    md.push_str(&evidence_lines.join("\n"));
    md.push_str("\n\n## Belum Diketahui\n\n");
    if belum_diketahui.is_empty() {
        md.push_str("- (tidak ada)\n");
    } else {
        md.push_str(
            &belum_diketahui
                .iter()
                .map(|s| format!("- {}", s))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        md.push('\n');
    }

    Ok(ReportDraftOutcome {
        draft_markdown: md,
        finding_ids: req.finding_ids.clone(),
        evidence_ids,
        belum_diketahui,
        citations,
    })
}

// ---------------------------------------------------------------------------
// Disclosure cases (Tugas 4 / P1) — pelacakan CVD per laporan.
//
// PRINSIP: endpoint ini MELACAK, tidak memutuskan. Pengiriman privat dan
// publikasi tetap keputusan manusia; gateway hanya menyimpan kanal resmi,
// ID laporan, status, dan persetujuan per versi — lalu menghitung gerbang
// ekspor publik dari aturan program. Kasus yang ditutup otomatis oleh
// platform TIDAK PERNAH boleh diumumkan (aturan keras, sticky).
// ---------------------------------------------------------------------------

/// Draf laporan siap dikirim (status awal setiap kasus).
pub const DISCLOSURE_STATUS_DRAFT_READY: &str = "draf siap";
/// Laporan sudah dikirim privat ke kanal resmi (ID laporan wajib ada).
pub const DISCLOSURE_STATUS_SENT_PRIVATE: &str = "dikirim privat";
/// Pihak program sudah menanggapi laporan privat.
pub const DISCLOSURE_STATUS_RESPONDED: &str = "ditanggapi";
/// Semua syarat publikasi terpenuhi DAN gerbang ekspor terbuka. Ini
/// status pelacakan — bukan perintah publikasi.
pub const DISCLOSURE_STATUS_PUBLISHABLE: &str = "boleh dipublikasikan";

/// Kanal resmi yang dipakai program bug bounty yang diteliti Fable.
/// OneDoc dan Doctolib melarang publikasi laporan; GitHub di HackerOne
/// mengikuti kebijakan program (dicek per kasus, bukan tenggat generik).
pub const DISCLOSURE_CHANNEL_ONEDOC: &str = "onedoc";
pub const DISCLOSURE_CHANNEL_DOCTOLIB: &str = "doctolib";
pub const DISCLOSURE_CHANNEL_GITHUB: &str = "github";

fn disclosure_channels() -> [&'static str; 3] {
    [
        DISCLOSURE_CHANNEL_ONEDOC,
        DISCLOSURE_CHANNEL_DOCTOLIB,
        DISCLOSURE_CHANNEL_GITHUB,
    ]
}

fn disclosure_statuses() -> [&'static str; 4] {
    [
        DISCLOSURE_STATUS_DRAFT_READY,
        DISCLOSURE_STATUS_SENT_PRIVATE,
        DISCLOSURE_STATUS_RESPONDED,
        DISCLOSURE_STATUS_PUBLISHABLE,
    ]
}

fn valid_disclosure_channel(c: &str) -> bool {
    matches!(
        c,
        DISCLOSURE_CHANNEL_ONEDOC | DISCLOSURE_CHANNEL_DOCTOLIB | DISCLOSURE_CHANNEL_GITHUB
    )
}

fn valid_disclosure_status(s: &str) -> bool {
    matches!(
        s,
        DISCLOSURE_STATUS_DRAFT_READY
            | DISCLOSURE_STATUS_SENT_PRIVATE
            | DISCLOSURE_STATUS_RESPONDED
            | DISCLOSURE_STATUS_PUBLISHABLE
    )
}

/// POST /v1/research/disclosure-cases — buka kasus pelacakan baru.
#[derive(Debug, Clone, Deserialize)]
pub struct DisclosureCreateRequest {
    /// Kanal resmi: "onedoc", "doctolib", "github".
    pub channel: String,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    /// Referensi internal (mis. id draf laporan) — bukan id platform.
    #[serde(default)]
    pub report_ref: Option<String>,
    /// ID laporan di kanal resmi, kalau sudah diketahui saat pembuatan.
    #[serde(default)]
    pub report_id: Option<String>,
    /// Versi laporan saat ini — persetujuan nanti harus menyebut versi
    /// yang sama persis ("persetujuan untuk versi yang tepat").
    pub version: String,
}

/// Persetujuan publikasi: dicatat untuk SATU versi laporan. Mengubah
/// `version` kasus tidak menghapus persetujuan lama, tapi gerbang ekspor
/// menolak sampai ada persetujuan baru untuk versi yang berlaku.
#[derive(Debug, Clone, Deserialize)]
pub struct DisclosureConsentInput {
    /// Siapa yang menyetujui (manusia — bukan nama agen).
    pub by: String,
    /// Versi laporan yang disetujui.
    pub version: String,
}

/// Hasil pemeriksaan kebijakan PROGRAM (GitHub di HackerOne): apakah
/// kebijakan program mengizinkan disclosure. Ini bukan tenggat generik.
#[derive(Debug, Clone, Deserialize)]
pub struct DisclosurePolicyInput {
    pub permits: bool,
    #[serde(default)]
    pub note: Option<String>,
}

/// PATCH /v1/research/disclosure-cases/{id} — perbarui pelacakan. Semua
/// field opsional; minimal satu harus ada. Transisi status divalidasi
/// (hanya maju satu langkah), dan status "boleh dipublikasikan" hanya
/// boleh dicapai dengan ID laporan + persetujuan untuk versi berlaku,
/// dan TIDAK PERNAH untuk kasus yang ditutup otomatis.
#[derive(Debug, Clone, Deserialize)]
pub struct DisclosurePatchRequest {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub report_id: Option<String>,
    /// Versi laporan baru (membatalkan kecocokan persetujuan lama).
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub consent: Option<DisclosureConsentInput>,
    /// true = platform menutup kasus secara otomatis. STICKY: sekali
    /// true tidak bisa dikembalikan lewat API ini.
    #[serde(default)]
    pub closed_automatically: Option<bool>,
    #[serde(default)]
    pub policy: Option<DisclosurePolicyInput>,
}

/// Gerbang ekspor publik: daftar alasan pemblokiran (kosong = boleh).
#[derive(Debug, Clone, Serialize)]
pub struct DisclosureExportGate {
    pub exportable: bool,
    pub blockers: Vec<String>,
}

/// Kasus disclosure + gerbang ekspor publik yang dihitung dari aturan
/// program — bentuk respons GET/POST/PATCH dan pemeriksaan ekspor.
#[derive(Debug, Clone, Serialize)]
pub struct DisclosureCaseView {
    pub id: String,
    pub workspace: String,
    pub channel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
    pub status: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consented_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consented_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consented_at: Option<i64>,
    pub closed_automatically: bool,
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
    /// Gerbang ekspor publik — dihitung dari aturan program + data
    /// kasus; kosong blockers berarti ekspor boleh (keputusan tetap
    /// milik manusia).
    pub export: DisclosureExportGate,
}

impl DisclosureCaseView {
    fn of(case: crate::store::DisclosureCase) -> DisclosureCaseView {
        let export = export_gate(&case);
        DisclosureCaseView {
            id: case.id,
            workspace: case.workspace,
            channel: case.channel,
            program: case.program,
            title: case.title,
            report_ref: case.report_ref,
            report_id: case.report_id,
            status: case.status,
            version: case.version,
            consented_version: case.consented_version,
            consented_by: case.consented_by,
            consented_at: case.consented_at,
            closed_automatically: case.closed_automatically,
            policy_permits: case.policy_permits,
            policy_note: case.policy_note,
            policy_checked_at: case.policy_checked_at,
            submitted_at: case.submitted_at,
            created_at: case.created_at,
            updated_at: case.updated_at,
            export,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DisclosureListOutcome {
    pub workspace: String,
    pub total: usize,
    pub cases: Vec<DisclosureCaseView>,
}

/// Gerbang ekspor publik: kumpulan alasan pemblokiran, dievaluasi dari
/// aturan program (bukan tenggat). Aturan keras: kasus yang ditutup
/// otomatis TIDAK PERNAH exportable, apa pun statusnya.
fn export_gate(case: &crate::store::DisclosureCase) -> DisclosureExportGate {
    let mut blockers: Vec<String> = Vec::new();
    if case.closed_automatically {
        blockers.push("kasus ditutup otomatis oleh platform — tidak boleh diumumkan".into());
    }
    match case.channel.as_str() {
        DISCLOSURE_CHANNEL_ONEDOC => {
            blockers.push("program OneDoc: publikasi laporan dilarang oleh aturan program".into())
        }
        DISCLOSURE_CHANNEL_DOCTOLIB => {
            blockers.push("program Doctolib: publikasi laporan dilarang oleh aturan program".into())
        }
        DISCLOSURE_CHANNEL_GITHUB => {
            if case.policy_permits != Some(true) {
                blockers.push(
                    "kebijakan program GitHub belum dicek / belum mengizinkan publikasi \
                     (periksa kebijakan program, bukan tenggat generik)"
                        .into(),
                );
            }
        }
        _ => blockers.push(format!("kanal \"{}\" tidak dikenal", case.channel)),
    }
    if case.status != DISCLOSURE_STATUS_PUBLISHABLE {
        blockers.push(format!(
            "status masih \"{}\" — belum \"{}\"",
            case.status, DISCLOSURE_STATUS_PUBLISHABLE
        ));
    }
    let report_id = case.report_id.as_deref().map(str::trim).unwrap_or("");
    if report_id.is_empty() {
        blockers.push("ID laporan di kanal resmi belum dicatat".into());
    }
    match (&case.consented_by, &case.consented_version) {
        (None, _) => blockers.push("persetujuan publikasi belum dicatat".into()),
        (Some(_), Some(v)) if v == &case.version => {}
        (Some(_), Some(v)) => blockers.push(format!(
            "persetujuan untuk versi lain (\"{}\" bukan \"{}\")",
            v, case.version
        )),
        (Some(_), None) => blockers.push("persetujuan tanpa versi — tidak bisa dicocokkan".into()),
    }
    DisclosureExportGate {
        exportable: blockers.is_empty(),
        blockers,
    }
}

/// POST /v1/research/disclosure-cases — buka kasus pelacakan. Status
/// awal SELALU "draf siap"; pengiriman privat dicatat terpisah lewat
/// PATCH (keputusan manusia, bukan efek samping pembuatan).
pub fn disclosure_case_create(
    deps: &Deps<'_>,
    req: &DisclosureCreateRequest,
) -> Result<DisclosureCaseView, CoreError> {
    let channel = req.channel.trim();
    if !valid_disclosure_channel(channel) {
        return Err(CoreError::BadInput(format!(
            "channel harus salah satu dari: {} (dapat \"{}\")",
            disclosure_channels().join(", "),
            channel
        )));
    }
    let version = req.version.trim();
    if version.is_empty() {
        return Err(CoreError::BadInput(
            "version wajib diisi — persetujuan nanti harus menyebut versi yang sama".into(),
        ));
    }
    let case = deps
        .store
        .disclosure_case_add(
            deps.agent,
            channel,
            req.program
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            req.title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            req.report_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            req.report_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            version,
        )
        .map_err(|e| CoreError::upstream(format!("disclosure store failure: {}", e)))?;
    Ok(DisclosureCaseView::of(case))
}

/// GET /v1/research/disclosure-cases/{id} — workspace-scoped.
pub fn disclosure_case_get(deps: &Deps<'_>, id: &str) -> Result<DisclosureCaseView, CoreError> {
    let case = deps
        .store
        .disclosure_case_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("disclosure case {} not found", id)))?;
    Ok(DisclosureCaseView::of(case))
}

/// GET /v1/research/disclosure-cases — daftar kasus workspace, filter
/// status / channel opsional (nilai tidak dikenal ditolak 400 supaya
/// filter salah ketik tidak diam-diam mengembalikan semua).
pub fn disclosure_case_list(
    deps: &Deps<'_>,
    _workspace: Option<&str>,
    status: Option<&str>,
    channel: Option<&str>,
) -> Result<DisclosureListOutcome, CoreError> {
    if let Some(s) = status {
        if !valid_disclosure_status(s) {
            return Err(CoreError::BadInput(format!(
                "status harus salah satu dari: {} (dapat \"{}\")",
                disclosure_statuses().join(", "),
                s
            )));
        }
    }
    if let Some(c) = channel {
        if !valid_disclosure_channel(c) {
            return Err(CoreError::BadInput(format!(
                "channel harus salah satu dari: {} (dapat \"{}\")",
                disclosure_channels().join(", "),
                c
            )));
        }
    }
    // D1, gateway-test 2026-11-30: the list is ALWAYS the calling
    // agent's own workspace — ?workspace= is accepted but ignored.
    let ws = deps.agent;
    let cases = deps
        .store
        .disclosure_case_list(ws, status, channel)
        .into_iter()
        .map(DisclosureCaseView::of)
        .collect::<Vec<_>>();
    Ok(DisclosureListOutcome {
        workspace: ws.to_string(),
        total: cases.len(),
        cases,
    })
}

/// PATCH /v1/research/disclosure-cases/{id}. Transisi status hanya
/// maju satu langkah:
/// draf siap -> dikirim privat -> ditanggapi -> boleh dipublikasikan.
/// - "dikirim privat" butuh ID laporan di kanal resmi.
/// - "boleh dipublikasikan" butuh ID laporan + persetujuan untuk versi
///   yang berlaku, dan DITOLAK KERAS (409) bila kasus pernah ditutup
///   otomatis.
/// - closed_automatically sticky: sekali true tidak bisa di-unset.
pub fn disclosure_case_patch(
    deps: &Deps<'_>,
    id: &str,
    req: &DisclosurePatchRequest,
) -> Result<DisclosureCaseView, CoreError> {
    if req.status.is_none()
        && req.program.is_none()
        && req.title.is_none()
        && req.report_id.is_none()
        && req.version.is_none()
        && req.consent.is_none()
        && req.closed_automatically.is_none()
        && req.policy.is_none()
    {
        return Err(CoreError::BadInput(
            "body harus memuat minimal satu field".into(),
        ));
    }
    let mut case = deps
        .store
        .disclosure_case_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("disclosure case {} not found", id)))?;

    // closed_automatically: sticky, dan tidak bisa dikembalikan.
    match req.closed_automatically {
        Some(true) => case.closed_automatically = true,
        Some(false) if case.closed_automatically => {
            return Err(CoreError::Conflict(
                "kasus yang ditutup otomatis tidak bisa dibuka kembali lewat API ini \
                 — dan tidak pernah boleh diumumkan"
                    .into(),
            ));
        }
        Some(false) => {}
        None => {}
    }

    if let Some(p) = &req.policy {
        case.policy_permits = Some(p.permits);
        case.policy_note = p
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        case.policy_checked_at = Some(now_i64());
    }
    if let Some(c) = &req.consent {
        let by = c.by.trim();
        let version = c.version.trim();
        if by.is_empty() || version.is_empty() {
            return Err(CoreError::BadInput(
                "consent wajib memuat by dan version (tidak boleh kosong)".into(),
            ));
        }
        case.consented_by = Some(by.to_string());
        case.consented_version = Some(version.to_string());
        case.consented_at = Some(now_i64());
    }
    if let Some(v) = &req.version {
        let v = v.trim();
        if v.is_empty() {
            return Err(CoreError::BadInput("version tidak boleh kosong".into()));
        }
        case.version = v.to_string();
    }
    if let Some(r) = &req.report_id {
        let r = r.trim();
        case.report_id = if r.is_empty() {
            None
        } else {
            Some(r.to_string())
        };
    }
    if let Some(t) = &req.title {
        let t = t.trim();
        case.title = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if let Some(p) = &req.program {
        let p = p.trim();
        case.program = if p.is_empty() {
            None
        } else {
            Some(p.to_string())
        };
    }

    if let Some(next) = &req.status {
        let next = next.trim();
        if !valid_disclosure_status(next) {
            return Err(CoreError::BadInput(format!(
                "status harus salah satu dari: {} (dapat \"{}\")",
                disclosure_statuses().join(", "),
                next
            )));
        }
        if next == case.status {
            return Err(CoreError::Conflict(format!(
                "status kasus sudah \"{}\"",
                case.status
            )));
        }
        let allowed = match case.status.as_str() {
            DISCLOSURE_STATUS_DRAFT_READY => DISCLOSURE_STATUS_SENT_PRIVATE,
            DISCLOSURE_STATUS_SENT_PRIVATE => DISCLOSURE_STATUS_RESPONDED,
            DISCLOSURE_STATUS_RESPONDED => DISCLOSURE_STATUS_PUBLISHABLE,
            _ => "",
        };
        if next != allowed {
            return Err(CoreError::BadInput(format!(
                "transisi status tidak valid: \"{}\" -> \"{}\" \
                 (urutan: {} -> {} -> {} -> {})",
                case.status,
                next,
                DISCLOSURE_STATUS_DRAFT_READY,
                DISCLOSURE_STATUS_SENT_PRIVATE,
                DISCLOSURE_STATUS_RESPONDED,
                DISCLOSURE_STATUS_PUBLISHABLE
            )));
        }
        if next == DISCLOSURE_STATUS_SENT_PRIVATE {
            if case
                .report_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(CoreError::BadInput(
                    "report_id kanal resmi wajib dicatat sebelum menandai dikirim privat".into(),
                ));
            }
            case.submitted_at = Some(now_i64());
        }
        if next == DISCLOSURE_STATUS_PUBLISHABLE {
            if case.closed_automatically {
                return Err(CoreError::Conflict(
                    "kasus ditutup otomatis oleh platform — tidak boleh dipublikasikan \
                     (aturan keras, status ini ditolak)"
                        .into(),
                ));
            }
            if case
                .report_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(CoreError::BadInput(
                    "report_id kanal resmi wajib dicatat sebelum menandai boleh dipublikasikan"
                        .into(),
                ));
            }
            let consent_ok = matches!(&case.consented_by, Some(by) if !by.trim().is_empty())
                && case.consented_version.as_deref() == Some(case.version.as_str());
            if !consent_ok {
                return Err(CoreError::BadInput(
                    "persetujuan untuk versi yang berlaku belum dicatat \
                     (consent.version harus sama dengan version kasus)"
                        .into(),
                ));
            }
        }
        case.status = next.to_string();
    }

    case.updated_at = now_i64();
    if !deps.store.disclosure_case_update(&case) {
        return Err(CoreError::NotFound(format!(
            "disclosure case {} not found",
            id
        )));
    }
    Ok(DisclosureCaseView::of(case))
}

/// POST /v1/research/disclosure-cases/{id}/export — gerbang ekspor
/// publik. 200 hanya bila TIDAK ada blocker; kalau ada (termasuk kasus
/// yang ditutup otomatis, program yang melarang publikasi, persetujuan
/// versi salah) jawab 409 dengan daftar blocker. Endpoint ini tidak
/// pernah mempublikasikan apa pun — publikasi tetap keputusan manusia.
pub fn disclosure_case_export(deps: &Deps<'_>, id: &str) -> Result<DisclosureCaseView, CoreError> {
    let case = deps
        .store
        .disclosure_case_get(deps.agent, id)
        .ok_or_else(|| CoreError::NotFound(format!("disclosure case {} not found", id)))?;
    let gate = export_gate(&case);
    if !gate.exportable {
        return Err(CoreError::Conflict(format!(
            "ekspor publik diblokir: {}",
            gate.blockers.join("; ")
        )));
    }
    Ok(DisclosureCaseView::of(case))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Deps, FetchFlight};
    use crate::metrics::Metrics;
    use crate::store::Store;
    use crate::upstream::{FirecrawlClient, SearchProviderClient};

    /// Same shape as core::tests::TestHarness: unconfigured providers +
    /// a temp DB, so NOTHING here touches the network (the fetch used by
    /// scope_snapshot serves from the cache).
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
                std::env::temp_dir().join(format!("rgw-triage-{}-{}.db", tag, std::process::id()));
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

    /// Feed states for tests that run the store-and-group half with a
    /// successful OSV query (the fixtures/answers are supplied
    /// directly, so "ok" is the truthful state).
    fn feeds_ok() -> ScanFeeds {
        ScanFeeds {
            osv: OsvFeedState::ok(1_000, 0, 0),
            kev: KevFeedState {
                status: "unknown".into(),
                fetched_at: None,
                version: None,
                count: 0,
                error: None,
            },
        }
    }

    // ---------------------------------------------------------------------
    // Scope: label "jelas" vs "cek manual" + snapshot roundtrip
    // ---------------------------------------------------------------------

    #[test]
    fn scope_label_jelas_vs_cek_manual() {
        // Clear scope page: headings + bullets -> "jelas", fields parsed.
        let clear = "# HackerOne Program\n\n## In Scope\n- *.example.com\n- api.example.com\n\n## Out of Scope\n- blog.example.com\n\n### Rules\n- No automated scanning";
        let p = parse_scope_markdown(clear);
        assert_eq!(p.permission_label, LABEL_CLEAR);
        assert_eq!(
            p.scope_in.as_deref(),
            Some("- *.example.com\n- api.example.com"),
            "section captured verbatim"
        );
        assert_eq!(p.scope_out.as_deref(), Some("- blog.example.com"));
        assert_eq!(p.restrictions.as_deref(), Some("- No automated scanning"));

        // Keywords present but no section headings: "jelas", fields empty
        // (nothing is guessed).
        let inline = "This program's scope covers our web app. Allowed: manual testing only.";
        let p = parse_scope_markdown(inline);
        assert_eq!(p.permission_label, LABEL_CLEAR);
        assert_eq!(p.scope_in, None);
        assert_eq!(p.scope_out, None);
        assert_eq!(p.restrictions, None);

        // No scope keyword at all -> "cek manual", everything empty.
        let opaque =
            "# Acme Corp\n\nWelcome to our bug bounty program page. Submit reports via email.";
        let p = parse_scope_markdown(opaque);
        assert_eq!(p.permission_label, LABEL_MANUAL);
        assert_eq!(p.scope_in, None);
        assert_eq!(p.scope_out, None);
        assert_eq!(p.restrictions, None);
    }

    /// Snapshot through the real fetch pipeline (cache hit: no network),
    /// stored as-is with the label; list/get/delete workspace-scoped.
    #[tokio::test]
    async fn scope_snapshot_via_fetch_and_roundtrip() {
        let h = TestHarness::new("scope");
        let url = "https://hackerone.com/example";
        let hash = Store::url_hash(url);
        h.store.cache_put(
            &hash,
            url,
            None,
            Some("Example Program"),
            "# Example Program\n\n## Scope\n- *.example.com\n\n## Out of Scope\n- blog.example.com",
            "search-public",
            false,
        );

        let req = ScopeCreateRequest {
            program_name: "Example".into(),
            url: url.into(),
        };
        let deps = h.deps();
        let scope = scope_snapshot(&deps, &req).await.unwrap();
        assert!(scope.id.starts_with("scp_"));
        assert_eq!(scope.id.len(), "scp_".len() + 12);
        assert_eq!(scope.permission_label, LABEL_CLEAR);
        assert_eq!(scope.scope_in.as_deref(), Some("- *.example.com"));
        assert_eq!(scope.scope_out.as_deref(), Some("- blog.example.com"));
        // The fetch auto-saved the evidence (phase 1 behavior intact).
        assert_eq!(h.store.evidence_list("tester", 10, None).unwrap().1, 1);

        // Empty program_name -> 400-shaped BadInput.
        let bad = ScopeCreateRequest {
            program_name: "  ".into(),
            url: url.into(),
        };
        let deps = h.deps();
        match scope_snapshot(&deps, &bad).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("program_name"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }

        // List + get + delete, workspace-scoped.
        let deps = h.deps();
        let listed = scope_list(&deps, None).unwrap();
        assert_eq!(listed.total, 1);
        assert_eq!(listed.scopes[0].id, scope.id);
        assert_eq!(scope_get(&deps, &scope.id).unwrap().url, url);
        // Another workspace cannot see or delete it.
        assert!(h.store.scope_get("fable", &scope.id).is_none());
        assert!(!h.store.scope_delete("fable", &scope.id));
        assert!(scope_delete(&deps, &scope.id).is_ok());
        assert!(h.store.scope_get("tester", &scope.id).is_none());
    }

    // -----------------------------------------------------------------
    // Policy versions + authorization reviews (P0 policy-versions)
    // -----------------------------------------------------------------

    fn policy_req(program: &str, url: &str) -> PolicyVersionCreateRequest {
        PolicyVersionCreateRequest {
            program_name: program.into(),
            source_url: url.into(),
            rule_version: None,
            rule: None,
            ambiguous: None,
            max_age_s: None,
        }
    }

    fn resolve_req(note: Option<&str>) -> AuthorizationReviewResolveRequest {
        AuthorizationReviewResolveRequest {
            note: note.map(|s| s.to_string()),
        }
    }

    /// P0 ACCEPTANCE TEST (wajib): a TRUNCATED policy copy MUST open a
    /// PENDING human review — the case Fable actually saw with the
    /// Doctolib program page through the gateway. The review tells the
    /// human to read the original source; the export (report/draft) is
    /// refused until a human resolves it.
    #[tokio::test]
    async fn policy_version_truncated_opens_pending_human_review_and_blocks_export() {
        let h = TestHarness::new("polv-trunc");
        let url = "https://yeswehack.com/programs/doctolib-public-bug-bounty-program";
        // The copy as the gateway captured it: cut at the capture cap.
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            Some("Doctolib Public Bug Bounty"),
            "# Doctolib policy\n\n## Rules\n- ...",
            "search-public",
            true,
        );

        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("doctolib", url))
            .await
            .unwrap();
        assert!(out.policy_version.id.starts_with("polv_"));
        assert_eq!(out.policy_version.status, POLICY_STATUS_TRUNCATED);
        assert_eq!(out.policy_version.complete, Some(false));
        assert_eq!(out.policy_version.source_url, url);
        assert!(
            out.review_required,
            "truncated policy MUST require human review"
        );
        let review = out.review.expect("truncated capture opens a review");
        assert!(review.id.starts_with("rev_"));
        assert_eq!(review.reason, REVIEW_REASON_TRUNCATED);
        assert_eq!(review.status, "pending");
        assert_eq!(review.source_url, url);
        assert_eq!(review.policy_version_id, out.policy_version.id);
        assert!(
            review.required_action.contains("perlu baca sumber asli"),
            "the review must tell the human to read the original source"
        );

        // The review is listed as pending for the workspace.
        let deps = h.deps();
        let listed = authorization_review_list(&deps, None, None).unwrap();
        assert_eq!(listed.pending, 1);
        assert_eq!(listed.total, 1);
        assert_eq!(listed.reviews[0].id, review.id);
        assert_eq!(
            authorization_review_get(&deps, &review.id).unwrap().status,
            "pending"
        );

        // The export is REFUSED while the review is pending.
        let deps = h.deps();
        match report_draft(
            &deps,
            &ReportDraftRequest {
                finding_ids: vec!["f_x".into()],
                title: None,
                template: None,
            },
        ) {
            Err(CoreError::Conflict(m)) => {
                assert!(m.contains("tinjauan otorisasi"), "{}", m)
            }
            other => panic!("expected Conflict, got {:?}", other.map(|_| ())),
        }

        // A human resolves it (they read the original source) -> the
        // gate lifts: the draft now fails on the unknown finding id
        // (404), NOT on the review conflict.
        let deps = h.deps();
        let resolved = authorization_review_resolve(
            &deps,
            &review.id,
            &resolve_req(Some("sumber asli sudah dibaca")),
        )
        .unwrap();
        assert_eq!(resolved.status, "resolved");
        assert_eq!(
            resolved.resolved_note.as_deref(),
            Some("sumber asli sudah dibaca")
        );
        assert!(resolved.resolved_at.is_some());

        let deps = h.deps();
        let still_pending = authorization_review_list(&deps, None, Some("pending")).unwrap();
        assert_eq!(
            still_pending.pending, 0,
            "no pending review left after resolve"
        );
        let resolved_list = authorization_review_list(&deps, None, Some("resolved")).unwrap();
        assert_eq!(resolved_list.total, 1);
        match report_draft(
            &deps,
            &ReportDraftRequest {
                finding_ids: vec!["f_x".into()],
                title: None,
                template: None,
            },
        ) {
            Err(CoreError::NotFound(m)) => assert!(m.contains("f_x"), "{}", m),
            other => {
                panic!(
                    "expected NotFound after the gate lifted, got {:?}",
                    other.map(|_| ())
                )
            }
        }
    }

    /// A COMPLETE copy is "current" (no review); a CHANGED page opens a
    /// "changed" review; resolving it and re-capturing the SAME content
    /// stays quiet, but the NEXT change opens a NEW pending review row
    /// (one row per capture — the resolved row keeps its human
    /// resolution and is never overwritten).
    #[tokio::test]
    async fn policy_version_change_opens_review_and_reopens_after_resolve() {
        let h = TestHarness::new("polv-change");
        let url = "https://example.com/acme-policy";

        // v1: complete copy -> current, no review.
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Acme policy v1",
            "search-public",
            false,
        );
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        assert_eq!(out.policy_version.status, POLICY_STATUS_CURRENT);
        assert_eq!(out.policy_version.complete, Some(true));
        assert!(!out.review_required);
        assert!(out.review.is_none());

        // Same content again -> still current, still no review.
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        assert_eq!(out.policy_version.status, POLICY_STATUS_CURRENT);
        assert!(out.review.is_none());

        // v2: the page CHANGED -> "changed" review, pending.
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Acme policy v2 (revised rules)",
            "search-public",
            false,
        );
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        assert_eq!(out.policy_version.status, POLICY_STATUS_CHANGED);
        let review = out.review.expect("changed policy opens a review");
        assert_eq!(review.reason, REVIEW_REASON_CHANGED);

        // Human resolves; re-capturing the SAME v2 content stays quiet
        // (already reviewed by a human).
        let deps = h.deps();
        authorization_review_resolve(&deps, &review.id, &resolve_req(None)).unwrap();
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        assert_eq!(out.policy_version.status, POLICY_STATUS_CURRENT);
        assert!(out.review.is_none());

        // v3: changes AGAIN -> a NEW pending review row opens (one row
        // per capture); the row the human resolved KEEPS its resolution.
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Acme policy v3 (rules rewritten)",
            "search-public",
            false,
        );
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        assert_eq!(out.policy_version.status, POLICY_STATUS_CHANGED);
        let reopened = out.review.expect("next change opens a NEW review row");
        assert_ne!(reopened.id, review.id, "one review row per capture");
        assert_eq!(reopened.status, "pending");
        assert!(reopened.resolved_at.is_none());
        assert!(reopened.resolved_note.is_none());
        let deps = h.deps();
        let old = authorization_review_get(&deps, &review.id).unwrap();
        assert_eq!(old.status, "resolved", "the old resolution is kept");
        assert!(old.resolved_at.is_some());
    }

    /// The caller can flag an AMBIGUOUS policy text -> pending review
    /// with reason "ambiguous" (the human reads the original source).
    #[tokio::test]
    async fn policy_version_ambiguous_flag_opens_review() {
        let h = TestHarness::new("polv-ambig");
        let url = "https://example.com/ambiguous-policy";
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Policy\n\nScope tergantung konteks.",
            "search-public",
            false,
        );
        let mut req = policy_req("acme", url);
        req.ambiguous = Some(true);
        let deps = h.deps();
        let out = policy_version_capture(&deps, &req).await.unwrap();
        assert_eq!(out.policy_version.status, POLICY_STATUS_AMBIGUOUS);
        let review = out.review.expect("ambiguous flag opens a review");
        assert_eq!(review.reason, REVIEW_REASON_AMBIGUOUS);
        assert_eq!(review.status, "pending");
    }

    /// A rule is recorded VERBATIM as data (never a code exception) —
    /// the GitHub safe-harbor case: SIERA's internal authorization does
    /// NOT extend to third-party services. Recording the rule itself
    /// does not open a review (the copy is complete and unchanged).
    #[tokio::test]
    async fn policy_version_rule_recorded_verbatim_as_data() {
        let h = TestHarness::new("polv-rule");
        let url = "https://docs.github.com/en/site-policy/security-policies/github-bug-bounty-program-legal-safe-harbor";
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# GitHub Bug Bounty Program Legal Safe Harbor\n\n...full text...",
            "search-public",
            false,
        );
        let mut req = policy_req("github-bug-bounty", url);
        req.rule = Some(
            "Persetujuan internal SIERA TIDAK memperluas izin ke layanan pihak ketiga.".into(),
        );
        let deps = h.deps();
        let out = policy_version_capture(&deps, &req).await.unwrap();
        assert_eq!(
            out.policy_version.rule_text.as_deref(),
            Some("Persetujuan internal SIERA TIDAK memperluas izin ke layanan pihak ketiga."),
            "rule stored VERBATIM"
        );
        assert_eq!(out.policy_version.status, POLICY_STATUS_CURRENT);
        assert!(
            out.review.is_none(),
            "the rule is data, not a review trigger"
        );

        // Roundtrip through list + get, workspace-scoped.
        let deps = h.deps();
        let listed = policy_version_list(&deps, None).unwrap();
        assert_eq!(listed.total, 1);
        assert_eq!(listed.pending_reviews, 0);
        assert_eq!(listed.policy_versions[0].id, out.policy_version.id);
        assert_eq!(
            policy_version_get(&deps, &out.policy_version.id)
                .unwrap()
                .rule_text
                .as_deref(),
            Some("Persetujuan internal SIERA TIDAK memperluas izin ke layanan pihak ketiga.")
        );
        // Another workspace cannot see it.
        assert!(h
            .store
            .policy_version_get("fable", &out.policy_version.id)
            .is_none());
    }

    /// Unknown completeness (legacy capture, truncated NULL) is stored
    /// as complete=null — never claimed complete, and per the spec it
    /// does not by itself open a review. The entry is seeded FRESH (a
    /// stale one would miss the cache and hit the live upstream).
    #[tokio::test]
    async fn policy_version_unknown_completeness_is_never_claimed_complete() {
        let h = TestHarness::new("polv-unknown");
        let url = "https://example.com/legacy-policy";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        h.store
            .cache_put_legacy_for_test(url, "# Legacy policy", now - 10);
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("legacy", url))
            .await
            .unwrap();
        assert_eq!(out.policy_version.complete, None, "unknown stays null");
        assert_eq!(out.policy_version.status, POLICY_STATUS_CURRENT);
        assert!(out.review.is_none());
    }

    /// Validation: empty program_name / source_url -> BadInput; the
    /// review list rejects an unknown status filter; unknown ids ->
    /// NotFound; another workspace cannot resolve our review.
    #[tokio::test]
    async fn policy_version_and_review_validation_and_workspace_isolation() {
        let h = TestHarness::new("polv-valid");
        let url = "https://example.com/p";
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# P",
            "search-public",
            true,
        );
        let deps = h.deps();
        match policy_version_capture(&deps, &policy_req("  ", url)).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("program_name"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }
        let no_url = policy_req("acme", "  ");
        let deps = h.deps();
        match policy_version_capture(&deps, &no_url).await {
            Err(CoreError::BadInput(m)) => assert!(m.contains("source_url"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }

        // Truncated capture -> pending review in OUR workspace only.
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        let review = out.review.unwrap();

        let deps = h.deps();
        match authorization_review_list(&deps, None, Some("bogus")) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("pending"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }
        let deps = h.deps();
        match authorization_review_get(&deps, "rev_doesnotexist") {
            Err(CoreError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {:?}", other.map(|_| ())),
        }
        // Another workspace sees nothing and cannot resolve our review.
        let h2 = TestHarness::new("polv-valid2");
        let deps2 = h2.deps();
        assert_eq!(
            authorization_review_list(&deps2, None, None).unwrap().total,
            0
        );
        match authorization_review_resolve(&deps2, &review.id, &resolve_req(None)) {
            Err(CoreError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {:?}", other.map(|_| ())),
        }
        // Ours still resolves fine.
        let deps = h.deps();
        assert_eq!(
            authorization_review_resolve(&deps, &review.id, &resolve_req(None))
                .unwrap()
                .status,
            "resolved"
        );
    }

    // ------ regression: gateway-test bugs 2026-11-30 (vibe QA) -------

    /// B5: a re-capture WITHOUT the `rule` field keeps the rule_text
    /// recorded earlier — a routine policy refresh must not erase the
    /// verbatim rule (the GitHub safe-harbor case).
    #[tokio::test]
    async fn policy_version_recapture_without_rule_keeps_rule_text() {
        let h = TestHarness::new("polv-rule-keep");
        let url = "https://example.com/keep-rule";
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Acme policy",
            "search-public",
            false,
        );
        let rule =
            "Safe harbor GitHub: persetujuan internal tidak memperluas izin ke pihak ketiga.";
        let mut req = policy_req("acme", url);
        req.rule = Some(rule.into());
        let deps = h.deps();
        let out = policy_version_capture(&deps, &req).await.unwrap();
        assert_eq!(out.policy_version.rule_text.as_deref(), Some(rule));

        // Routine refresh of the same program WITHOUT the rule field.
        let deps = h.deps();
        let out2 = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        assert_eq!(out2.policy_version.status, POLICY_STATUS_CURRENT);
        assert_eq!(
            out2.policy_version.rule_text.as_deref(),
            Some(rule),
            "re-capture without `rule` keeps the recorded rule"
        );
        let deps = h.deps();
        assert_eq!(
            policy_version_get(&deps, &out2.policy_version.id)
                .unwrap()
                .rule_text
                .as_deref(),
            Some(rule),
            "the stored row keeps the rule too"
        );
    }

    /// B6: a re-capture of a still-truncated program opens a NEW
    /// pending review row; the row a human already RESOLVED keeps its
    /// resolution (resolved_at + note). The human decision trail
    /// survives routine re-captures.
    #[tokio::test]
    async fn policy_version_recapture_keeps_resolved_review_and_opens_new_row() {
        let h = TestHarness::new("polv-recapture");
        let url = "https://example.com/truncated-policy";
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Truncated policy",
            "search-public",
            true,
        );
        let deps = h.deps();
        let out1 = policy_version_capture(&deps, &policy_req("doctolib", url))
            .await
            .unwrap();
        let first = out1.review.expect("truncated capture opens a review");

        // A human resolves it with a note.
        let deps = h.deps();
        let resolved = authorization_review_resolve(
            &deps,
            &first.id,
            &resolve_req(Some("sumber asli dibaca manusia QA")),
        )
        .unwrap();
        assert_eq!(resolved.status, "resolved");

        // Re-capture (the copy is still truncated): a NEW pending row
        // opens; the resolved row is NOT reset.
        let deps = h.deps();
        let out2 = policy_version_capture(&deps, &policy_req("doctolib", url))
            .await
            .unwrap();
        let second = out2.review.expect("re-capture opens a NEW review row");
        assert_ne!(second.id, first.id, "one review row per capture");
        assert_eq!(second.status, "pending");
        let deps = h.deps();
        let old = authorization_review_get(&deps, &first.id).unwrap();
        assert_eq!(
            old.status, "resolved",
            "the resolved row is never overwritten"
        );
        assert_eq!(
            old.resolved_note.as_deref(),
            Some("sumber asli dibaca manusia QA"),
            "the human note survives"
        );
        assert!(
            old.resolved_at.is_some(),
            "the resolution timestamp survives"
        );
        // The new pending row is the one holding the export gate.
        let deps = h.deps();
        let pending = authorization_review_list(&deps, None, Some("pending")).unwrap();
        assert_eq!(pending.pending, 1);
        assert!(pending.reviews.iter().any(|r| r.id == second.id));
        let resolved_list = authorization_review_list(&deps, None, Some("resolved")).unwrap();
        assert_eq!(resolved_list.total, 1);
    }

    /// B1: a DOUBLE resolve is rejected (409 Conflict) — the FIRST
    /// human resolution (note + timestamp) is kept, never overwritten.
    #[tokio::test]
    async fn authorization_review_double_resolve_is_rejected() {
        let h = TestHarness::new("polv-double-resolve");
        let url = "https://example.com/trunc-dr";
        h.store.cache_put(
            &Store::url_hash(url),
            url,
            None,
            None,
            "# Trunc",
            "search-public",
            true,
        );
        let deps = h.deps();
        let out = policy_version_capture(&deps, &policy_req("acme", url))
            .await
            .unwrap();
        let review = out.review.expect("truncated opens a review");
        let deps = h.deps();
        let first = authorization_review_resolve(
            &deps,
            &review.id,
            &resolve_req(Some("sumber asli dibaca: salinan lengkap diperiksa")),
        )
        .unwrap();
        assert_eq!(
            first.resolved_note.as_deref(),
            Some("sumber asli dibaca: salinan lengkap diperiksa")
        );
        let first_at = first.resolved_at.expect("resolution stamped");

        // Second resolve on the same row: 409, nothing overwritten.
        let deps = h.deps();
        match authorization_review_resolve(&deps, &review.id, &resolve_req(None)) {
            Err(CoreError::Conflict(m)) => assert!(
                m.contains("resolved"),
                "the message must say it is already resolved: {}",
                m
            ),
            other => panic!(
                "expected Conflict on double resolve, got {:?}",
                other.map(|_| ())
            ),
        }
        let deps = h.deps();
        let still = authorization_review_get(&deps, &review.id).unwrap();
        assert_eq!(still.status, "resolved");
        assert_eq!(
            still.resolved_note.as_deref(),
            Some("sumber asli dibaca: salinan lengkap diperiksa"),
            "the FIRST note is kept"
        );
        assert_eq!(
            still.resolved_at,
            Some(first_at),
            "the FIRST timestamp is kept"
        );
    }

    /// D1: the ?workspace= parameter on triage list endpoints is
    /// ignored — the list is ALWAYS the calling agent's own workspace.
    #[test]
    fn triage_lists_ignore_foreign_workspace_param() {
        let h = TestHarness::new("polv-ws-param");
        // Foreign rows seeded directly in another workspace.
        h.store
            .authorization_review_put(
                "other-agent",
                "prog-x",
                "polv_foreign",
                REVIEW_REASON_TRUNCATED,
                "https://x.example/p",
            )
            .unwrap();
        let deps = h.deps();
        let listed = authorization_review_list(&deps, Some("other-agent"), None).unwrap();
        assert_eq!(listed.workspace, "tester");
        assert_eq!(listed.total, 0, "foreign reviews must not leak");
        assert_eq!(
            listed.pending, 0,
            "the foreign pending review must not gate us"
        );
        let listed = policy_version_list(&deps, Some("other-agent")).unwrap();
        assert_eq!(listed.workspace, "tester");
        assert_eq!(listed.total, 0, "foreign policy versions must not leak");
    }

    // ---------------------------------------------------------------------
    // Cargo.lock + SBOM parsing
    // ---------------------------------------------------------------------

    #[test]
    fn parse_cargo_lock_extracts_crates_io_packages() {
        let lock = "# This file is automatically @generated by Cargo.\nversion = 3\n\n[[package]]\nname = \"axum\"\nversion = \"0.8.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"research-gateway\"\nversion = \"0.2.0\"\ndependencies = [\n \"axum\",\n]\n\n[[package]]\nname = \"axum\"\nversion = \"0.8.1\"\n\n[[package]]\nname = \"broken-block\"\n\n[metadata]\nwhatever = \"1\"\n";
        let pkgs = parse_cargo_lock(lock);
        assert_eq!(
            pkgs,
            vec![
                Pkg {
                    name: "axum".into(),
                    version: "0.8.1".into(),
                    ecosystem: "crates.io".into()
                },
                Pkg {
                    name: "research-gateway".into(),
                    version: "0.2.0".into(),
                    ecosystem: "crates.io".into()
                },
            ],
            "duplicates collapsed, broken block skipped, metadata ignored"
        );
    }

    #[test]
    fn parse_sbom_minimal_formats() {
        // CycloneDX-like components with purl ecosystem mapping.
        let sbom = serde_json::json!({
            "components": [
                {"name": "openssl", "version": "3.0.2", "purl": "pkg:deb/debian/openssl@3.0.2"},
                {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm"},
                {"name": "no-version"},
                {"version": "1.0.0"}
            ]
        });
        let (pkgs, unscannable) = parse_sbom(&sbom).unwrap();
        assert_eq!(
            pkgs,
            vec![
                Pkg {
                    name: "openssl".into(),
                    version: "3.0.2".into(),
                    ecosystem: "Debian".into()
                },
                Pkg {
                    name: "left-pad".into(),
                    version: "1.3.0".into(),
                    ecosystem: "npm".into()
                },
            ]
        );
        // Items without a name or version are reported unscannable, not
        // silently dropped.
        assert_eq!(unscannable.len(), 2);
        assert!(unscannable
            .iter()
            .any(|u| u.name == "no-version" && u.reason.contains("versi")));
        assert!(unscannable
            .iter()
            .any(|u| u.name == "(tanpa nama)" && u.reason.contains("nama")));

        // SPDX-like packages with versionInfo; no ecosystem -> crates.io.
        let spdx = serde_json::json!({
            "packages": [
                {"name": "requests", "versionInfo": "2.31.0"},
                {"name": "axum", "version": "0.8.1", "ecosystem": "crates.io"}
            ]
        });
        let (pkgs, _) = parse_sbom(&spdx).unwrap();
        assert_eq!(pkgs[0].version, "2.31.0");
        assert_eq!(pkgs[0].ecosystem, "crates.io");
        assert_eq!(pkgs[1].ecosystem, "crates.io");

        // No packages/components array -> parse error (BadInput upstream).
        assert!(parse_sbom(&serde_json::json!({"foo": 1})).is_err());
    }

    /// Bug 2 (Fable QA): Maven packages must be queried with the FULL
    /// `group:name` coordinate (from the CycloneDX `group` field or the
    /// purl namespace) — a bare `log4j-core` name matched nothing on
    /// OSV and looked like a clean scan.
    #[test]
    fn sbom_maven_full_coordinates_and_unscannable() {
        // CycloneDX group + name -> group:name for Maven.
        let cyclonedx = serde_json::json!({
            "components": [
                {"group": "org.apache.logging.log4j", "name": "log4j-core",
                 "version": "2.14.1", "ecosystem": "Maven"}
            ]
        });
        let (pkgs, unscannable) = parse_sbom(&cyclonedx).unwrap();
        assert_eq!(
            pkgs,
            vec![Pkg {
                name: "org.apache.logging.log4j:log4j-core".into(),
                version: "2.14.1".into(),
                ecosystem: "Maven".into(),
            }],
            "group+name must become the full Maven coordinate"
        );
        assert!(unscannable.is_empty());

        // The same package via PURL only: namespace + name + @version.
        let purl_only = serde_json::json!({
            "components": [
                {"name": "log4j-core",
                 "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
            ]
        });
        let (pkgs, _) = parse_sbom(&purl_only).unwrap();
        assert_eq!(pkgs[0].name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(pkgs[0].version, "2.14.1");
        assert_eq!(pkgs[0].ecosystem, "Maven");

        // PURL with explicit version field: the purl name still wins.
        let both = serde_json::json!({
            "components": [
                {"name": "log4j-core", "version": "2.14.1",
                 "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
            ]
        });
        let (pkgs, _) = parse_sbom(&both).unwrap();
        assert_eq!(pkgs[0].name, "org.apache.logging.log4j:log4j-core");

        // Non-Maven purls keep their own coordinate rules: scoped npm
        // keeps @scope/name, Go keeps the module path, PyPI is bare.
        let others = serde_json::json!({
            "components": [
                {"name": "core", "purl": "pkg:npm/%40babel/core@7.0.0"},
                {"name": "mux", "purl": "pkg:golang/github.com/gorilla/mux@1.0.0"},
                {"name": "flask", "version": "2.0.0", "purl": "pkg:pypi/flask@2.0.0"}
            ]
        });
        let (pkgs, _) = parse_sbom(&others).unwrap();
        assert_eq!(pkgs[0].name, "@babel/core");
        assert_eq!(pkgs[0].ecosystem, "npm");
        assert_eq!(pkgs[1].name, "github.com/gorilla/mux");
        assert_eq!(pkgs[1].ecosystem, "Go");
        assert_eq!(pkgs[2].name, "flask");
        assert_eq!(pkgs[2].ecosystem, "PyPI");

        // A `group` on a NON-Maven ecosystem does not become a
        // coordinate — the name stays as-is.
        let npm_group = serde_json::json!({
            "components": [
                {"group": "@babel", "name": "core", "version": "7.0.0", "ecosystem": "npm"}
            ]
        });
        let (pkgs, _) = parse_sbom(&npm_group).unwrap();
        assert_eq!(pkgs[0].name, "core");

        // Unknown purl ecosystem: reported unscannable with the type.
        let unknown = serde_json::json!({
            "components": [
                {"name": "weird", "purl": "pkg:generic/weird/thing@1.0"}
            ]
        });
        let (pkgs, unscannable) = parse_sbom(&unknown).unwrap();
        assert!(pkgs.is_empty());
        assert_eq!(unscannable.len(), 1);
        assert!(unscannable[0].reason.contains("ekosistem tidak dikenal"));
        assert!(unscannable[0].reason.contains("generic"));

        // SPDX externalRefs purl locator is honored too.
        let spdx_purl = serde_json::json!({
            "packages": [
                {"name": "log4j-core", "versionInfo": "2.14.1",
                 "externalRefs": [{"referenceCategory": "purl",
                                   "locator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}
            ]
        });
        let (pkgs, _) = parse_sbom(&spdx_purl).unwrap();
        assert_eq!(pkgs[0].name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(pkgs[0].ecosystem, "Maven");

        // packages_scanned counts only really-queried packages: an SBOM
        // with zero scannable packages still reports its unscannable
        // entries instead of erroring into a clean-looking result.
        let all_bad = serde_json::json!({
            "components": [{"name": "no-version-attr"}]
        });
        let req = AdvisoryScanRequest {
            cargo_lock: None,
            sbom: Some(all_bad),
        };
        let (pkgs, unscannable) = scan_packages(&req).unwrap();
        assert!(pkgs.is_empty());
        assert_eq!(unscannable.len(), 1);
        // A fully empty SBOM is still a BadInput.
        let empty = AdvisoryScanRequest {
            cargo_lock: None,
            sbom: Some(serde_json::json!({"components": []})),
        };
        assert!(matches!(scan_packages(&empty), Err(CoreError::BadInput(_))));
    }

    /// Fable QA v2 bug 2: a CycloneDX component with ONLY group+name+version
    /// (no purl, no ecosystem — verified live input) must be treated as
    /// Maven with the full `group:name` coordinate, not fall to the
    /// crates.io default where OSV finds nothing.
    #[test]
    fn sbom_group_without_purl_is_maven() {
        let sbom = serde_json::json!({"components": [
            {"group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1"}
        ]});
        let (pkgs, unscannable) = parse_sbom(&sbom).unwrap();
        assert_eq!(
            pkgs,
            vec![Pkg {
                name: "org.apache.logging.log4j:log4j-core".into(),
                version: "2.14.1".into(),
                ecosystem: "Maven".into(),
            }],
            "group without purl/ecosystem -> Maven group:name coordinate"
        );
        assert!(unscannable.is_empty());

        // Two groups on the same bare name stay separate packages.
        let two = serde_json::json!({"components": [
            {"group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1"},
            {"group": "com.other", "name": "log4j-core", "version": "2.14.1"}
        ]});
        let (pkgs, _) = parse_sbom(&two).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.iter().any(|p| p.name == "com.other:log4j-core"));
    }

    // ---------------------------------------------------------------------
    // OSV grouping per CVE (mock data, never the real OSV API)
    // ---------------------------------------------------------------------

    fn mock_osv_response() -> Value {
        // Two packages hit by the SAME advisory + one extra advisory on
        // the second package; the third package clean.
        serde_json::json!({
            "results": [
                {"vulns": [
                    {"id": "GHSA-aaaa-bbbb-cccc", "summary": "RCE in axum",
                     "aliases": ["CVE-2026-1234"],
                     "database_specific": {"severity": "HIGH"},
                     "published": "2026-10-01T00:00:00Z"}
                ]},
                {"vulns": [
                    {"id": "GHSA-aaaa-bbbb-cccc", "summary": "RCE in axum",
                     "aliases": ["CVE-2026-1234"]},
                    {"id": "OSV-2026-7777", "summary": "other issue",
                     "aliases": ["CVE-2026-5678"]}
                ]},
                {}
            ]
        })
    }

    fn mock_pkgs() -> Vec<Pkg> {
        vec![
            Pkg {
                name: "axum".into(),
                version: "0.8.1".into(),
                ecosystem: "crates.io".into(),
            },
            Pkg {
                name: "axum-core".into(),
                version: "0.5.0".into(),
                ecosystem: "crates.io".into(),
            },
            Pkg {
                name: "serde".into(),
                version: "1.0.200".into(),
                ecosystem: "crates.io".into(),
            },
        ]
    }

    #[test]
    fn osv_response_grouping_per_cve_with_kev() {
        let pkgs = mock_pkgs();
        let resp = mock_osv_response();
        let hits = osv_hits(&pkgs, &resp).unwrap();
        // Clean package dropped from the hits.
        assert_eq!(hits.len(), 2);

        let groups = group_hits(&hits);
        // ONE group per advisory: GHSA hits both axum and axum-core,
        // plus the separate OSV-2026-7777 advisory on axum-core.
        assert_eq!(groups.len(), 2, "advisories: GHSA (merged), OSV-2026-7777");
        let (vuln, pkgs_hit) = &groups[0];
        assert_eq!(vuln.osv_id, "GHSA-aaaa-bbbb-cccc");
        assert_eq!(vuln.cve_id.as_deref(), Some("CVE-2026-1234"));
        assert_eq!(vuln.severity, "HIGH");
        assert_eq!(pkgs_hit.len(), 2, "duplicate CVE across packages merged");
        assert!(pkgs_hit.iter().any(|p| p.name == "axum"));
        assert!(pkgs_hit.iter().any(|p| p.name == "axum-core"));

        // Shape errors are caught, not trusted.
        assert!(osv_hits(&pkgs, &serde_json::json!({"results": []})).is_err());
        assert!(osv_hits(&pkgs, &serde_json::json!({})).is_err());
    }

    /// Bug 1 (Fable QA): KEV must match ANY CVE alias, not just the
    /// first one — GHSA-fv66-9v8q-g76r aliases CVE-2025-55182 and
    /// GHSA-jfh8-c2jp-5v3q aliases CVE-2021-44228 were false-negatives.
    #[test]
    fn kev_alias_matching_all_cve_aliases() {
        let kev: HashSet<String> = ["CVE-2025-55182".to_string(), "CVE-2021-44228".to_string()]
            .into_iter()
            .collect();
        // The KEV CVE IS an alias -> kev:true (was false when only the
        // single first-CVE field was checked).
        let vuln = OsvVulnHit {
            osv_id: "GHSA-fv66-9v8q-g76r".into(),
            cve_id: Some("CVE-2025-55182".into()),
            aliases: vec!["GHSA-fv66-9v8q-g76r".into(), "CVE-2025-55182".into()],
            summary: String::new(),
            severity: String::new(),
            cvss: String::new(),
            published_at: None,
        };
        assert!(vuln_is_kev(&vuln, &kev), "alias CVE in KEV -> kev:true");

        // The KEV CVE is NOT the first CVE alias -> still kev:true.
        let vuln_multi = OsvVulnHit {
            osv_id: "GHSA-jfh8-c2jp-5v3q".into(),
            cve_id: Some("CVE-2021-45046".into()),
            aliases: vec![
                "GHSA-jfh8-c2jp-5v3q".into(),
                "CVE-2021-45046".into(),
                "CVE-2021-44228".into(),
            ],
            summary: String::new(),
            severity: String::new(),
            cvss: String::new(),
            published_at: None,
        };
        assert!(
            vuln_is_kev(&vuln_multi, &kev),
            "KEV CVE among later aliases"
        );

        // CVE alias NOT in the KEV set -> kev:false.
        let kev_other: HashSet<String> = ["CVE-2029-9999".to_string()].into_iter().collect();
        assert!(
            !vuln_is_kev(&vuln, &kev_other),
            "alias CVE not in KEV -> kev:false"
        );

        // No CVE alias at all -> kev:false (GHSA alone is never a KEV key).
        let vuln_nocve = OsvVulnHit {
            osv_id: "GHSA-xxxx-yyyy-zzzz".into(),
            cve_id: None,
            aliases: vec!["GHSA-xxxx-yyyy-zzzz".into()],
            summary: String::new(),
            severity: String::new(),
            cvss: String::new(),
            published_at: None,
        };
        assert!(!vuln_is_kev(&vuln_nocve, &kev), "no CVE alias -> kev:false");

        // osv_hits keeps EVERY alias so the matching above has the data.
        let pkgs = vec![Pkg {
            name: "react-server-dom-webpack".into(),
            version: "19.0.0".into(),
            ecosystem: "npm".into(),
        }];
        let resp = serde_json::json!({
            "results": [{"vulns": [{
                "id": "GHSA-fv66-9v8q-g76r",
                "aliases": ["CVE-2025-55182", "GHSA-fv66-9v8q-g76r"]
            }]}]
        });
        let hits = osv_hits(&pkgs, &resp).unwrap();
        assert_eq!(
            hits[0].1[0].aliases,
            vec![
                "GHSA-fv66-9v8q-g76r".to_string(),
                "CVE-2025-55182".to_string()
            ],
            "aliases include the raw OSV id and every OSV alias"
        );
        assert!(vuln_is_kev(&hits[0].1[0], &kev));
    }

    /// The full scan pipeline minus the network: scan_from_osv_response
    /// persists advisories + findings with the DEFAULT status, groups
    /// per advisory, and a re-scan keeps a verified status intact.
    #[test]
    fn scan_from_mock_osv_persists_and_groups() {
        let h = TestHarness::new("scan");
        let pkgs = mock_pkgs();
        let resp = mock_osv_response();
        let kev: HashSet<String> = ["CVE-2026-1234".to_string()].into_iter().collect();

        let deps = h.deps();
        let out = scan_from_osv_response(&deps, &pkgs, &resp, &kev, None, Vec::new(), feeds_ok())
            .unwrap();
        assert_eq!(out.workspace, "tester");
        assert_eq!(out.packages_scanned, 3);
        assert!(out.unscannable.is_empty());
        assert_eq!(out.temuan.len(), 2, "GHSA (merged) + OSV-2026-7777");
        let ghsa = out
            .temuan
            .iter()
            .find(|t| t.advisory_id == "CVE-2026-1234")
            .unwrap();
        assert!(ghsa.kev, "CVE-2026-1234 is in the KEV set");
        assert_eq!(ghsa.packages.len(), 2);
        assert!(ghsa.packages.iter().all(|p| p.status == STATUS_ADVISORY));
        let other = out
            .temuan
            .iter()
            .find(|t| t.advisory_id == "CVE-2026-5678")
            .unwrap();
        assert!(!other.kev);
        // The KEV disclaimer is always present.
        assert!(out.note.contains("BUKAN bukti aset spesifik rentan"));

        // Findings persisted, findable via the list, joined with advisories.
        let deps = h.deps();
        let listed = findings_list(&deps, None, None).unwrap();
        assert_eq!(listed.total, 3);
        assert!(listed
            .findings
            .iter()
            .all(|f| f.joined.status == STATUS_ADVISORY));
        let first = &listed.findings[0];
        assert!(
            first.joined.advisory_id.starts_with("CVE")
                || first.joined.advisory_id.starts_with("GHSA")
        );

        // Re-scan: same finding ids (dedup), status still default.
        let deps = h.deps();
        let out2 = scan_from_osv_response(&deps, &pkgs, &resp, &kev, None, Vec::new(), feeds_ok())
            .unwrap();
        let ids1: Vec<&str> = ghsa
            .packages
            .iter()
            .map(|p| p.finding_id.as_str())
            .collect();
        let ghsa2 = out2
            .temuan
            .iter()
            .find(|t| t.advisory_id == "CVE-2026-1234")
            .unwrap();
        let ids2: Vec<&str> = ghsa2
            .packages
            .iter()
            .map(|p| p.finding_id.as_str())
            .collect();
        assert_eq!(ids1, ids2, "re-scan is idempotent");
    }

    /// Bug 3 (Fable QA): GHSA-m5pq-gvj9-9vr8 and RUSTSEC-2022-0013 both
    /// alias CVE-2022-24713 (cargo_lock regex 1.5.4) — they are ONE
    /// advisory: one finding per canonical id, the alias list kept, and
    /// verifying it marks legacy alias findings too.
    #[test]
    fn dedup_alias_one_finding_per_canonical() {
        let h = TestHarness::new("dedup");
        let pkgs = vec![Pkg {
            name: "regex".into(),
            version: "1.5.4".into(),
            ecosystem: "crates.io".into(),
        }];
        let resp = serde_json::json!({
            "results": [{"vulns": [
                {"id": "GHSA-m5pq-gvj9-9vr8",
                 "aliases": ["CVE-2022-24713", "RUSTSEC-2022-0013"],
                 "summary": "regex DoS", "database_specific": {"severity": "HIGH"}},
                {"id": "RUSTSEC-2022-0013", "aliases": ["CVE-2022-24713"]}
            ]}]
        });

        // Pure grouping: both alias hits collapse onto ONE canonical id.
        let hits = osv_hits(&pkgs, &resp).unwrap();
        let groups = group_hits(&hits);
        assert_eq!(
            groups.len(),
            1,
            "GHSA + RUSTSEC aliasing one CVE = one advisory"
        );
        let (vuln, pkgs_hit) = &groups[0];
        assert_eq!(vuln.canonical_id(), "CVE-2022-24713");
        assert_eq!(pkgs_hit.len(), 1);
        for id in ["GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013", "CVE-2022-24713"] {
            assert!(
                vuln.aliases.contains(&id.to_string()),
                "aliases keep {}",
                id
            );
        }

        // Full scan pipeline: ONE temuan (canonical id + aliases), ONE finding.
        let deps = h.deps();
        let kev: HashSet<String> = HashSet::new();
        let out = scan_from_osv_response(&deps, &pkgs, &resp, &kev, None, Vec::new(), feeds_ok())
            .unwrap();
        assert_eq!(out.temuan.len(), 1, "one entry per canonical advisory");
        assert_eq!(out.temuan[0].advisory_id, "CVE-2022-24713");
        assert_eq!(out.temuan[0].cve_id.as_deref(), Some("CVE-2022-24713"));
        assert_eq!(out.temuan[0].packages.len(), 1);
        let fid = out.temuan[0].packages[0].finding_id.clone();

        let deps = h.deps();
        let listed = findings_list(&deps, None, None).unwrap();
        assert_eq!(listed.total, 1, "findings list: one entry, not two");
        let f = &listed.findings[0];
        assert_eq!(f.joined.advisory_id, "CVE-2022-24713");
        assert!(f.aliases.contains(&"GHSA-m5pq-gvj9-9vr8".to_string()));
        assert!(f.aliases.contains(&"RUSTSEC-2022-0013".to_string()));

        // A LEGACY row (created before the fix: one advisory per raw
        // OSV id) sharing the same canonical id still lists as ONE
        // entry, and verifying the canonical finding verifies it too.
        let adv_legacy = h
            .store
            .advisory_put(
                "tester",
                "GHSA-m5pq-gvj9-9vr8",
                Some("CVE-2022-24713"),
                Some("crates.io"),
                "regex",
                None,
                Some("HIGH"),
                None,
                Some("regex DoS"),
                Some(r#"["GHSA-m5pq-gvj9-9vr8","CVE-2022-24713"]"#),
                "osv",
                None,
            )
            .unwrap();
        let (fid_legacy, _) = h
            .store
            .finding_put("tester", &adv_legacy, "regex", "1.5.4")
            .unwrap();
        let deps = h.deps();
        let listed = findings_list(&deps, None, None).unwrap();
        assert_eq!(listed.total, 1, "legacy alias row merges into one entry");
        assert!(listed.findings[0]
            .aliases
            .contains(&"RUSTSEC-2022-0013".to_string()));

        let ev_id = h
            .store
            .evidence_put(
                "tester",
                "regex poc",
                "https://target.example/poc",
                None,
                Some("PoC"),
                None,
                None,
                "manual",
                "regex poc",
                None, // truncated: not under test here
            )
            .unwrap();
        let deps = h.deps();
        let view = advisory_verify(
            &deps,
            &VerifyRequest {
                finding_id: fid,
                evidence_ids: vec![ev_id],
            },
        )
        .unwrap();
        assert_eq!(view.joined.status, STATUS_VERIFIED);
        let legacy = h.store.finding_get("tester", &fid_legacy).unwrap();
        assert_eq!(legacy.status, STATUS_VERIFIED, "alias finding verified too");
    }

    // ---------------------------------------------------------------------
    // P1 dedup/reconciliation (legacy duplicates, DM 159)
    // ---------------------------------------------------------------------

    /// Seed a LEGACY database (rows written before the reconciliation,
    /// one per raw advisory id) for regex 1.5.4 aliasing
    /// CVE-2022-24713: RUSTSEC-2022-0013 (verified + evidence),
    /// GHSA-m5pq-gvj9-9vr8, and — when `include_cve_row` — the fresh
    /// CVE row (no evidence). Returns (evidence id, RUSTSEC fid,
    /// GHSA fid, CVE fid; the last is empty when not seeded).
    fn seed_legacy_regex_rows(
        h: &TestHarness,
        sleep: bool,
        include_cve_row: bool,
    ) -> (String, String, String, String) {
        let ev_id = h
            .store
            .evidence_put(
                "tester",
                "regex 1.5.4 PoC",
                "https://target.example/poc",
                None,
                Some("regex PoC"),
                None,
                None,
                "manual",
                "regex 1.5.4 PoC",
                None, // truncated: not under test here
            )
            .unwrap();
        let adv_rustsec = h
            .store
            .advisory_put(
                "tester",
                "RUSTSEC-2022-0013",
                Some("CVE-2022-24713"),
                Some("crates.io"),
                "regex",
                None,
                Some("HIGH"),
                None,
                Some("regex DoS"),
                Some(r#"["RUSTSEC-2022-0013","CVE-2022-24713"]"#),
                "osv",
                None,
            )
            .unwrap();
        let (fid_rustsec, _) = h
            .store
            .finding_put_legacy("tester", &adv_rustsec, "regex", "1.5.4")
            .unwrap();
        h.store
            .finding_verify("tester", &fid_rustsec, std::slice::from_ref(&ev_id))
            .unwrap();
        if sleep {
            // created_at is second-granular: keep the rows' ages apart.
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        let adv_ghsa = h
            .store
            .advisory_put(
                "tester",
                "GHSA-m5pq-gvj9-9vr8",
                Some("CVE-2022-24713"),
                Some("crates.io"),
                "regex",
                None,
                Some("HIGH"),
                None,
                Some("regex DoS"),
                Some(r#"["GHSA-m5pq-gvj9-9vr8","CVE-2022-24713"]"#),
                "osv",
                None,
            )
            .unwrap();
        let (fid_ghsa, _) = h
            .store
            .finding_put_legacy("tester", &adv_ghsa, "regex", "1.5.4")
            .unwrap();
        if !include_cve_row {
            return (ev_id, fid_rustsec, fid_ghsa, String::new());
        }
        if sleep {
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        let adv_cve = h
            .store
            .advisory_put(
                "tester",
                "CVE-2022-24713",
                Some("CVE-2022-24713"),
                Some("crates.io"),
                "regex",
                None,
                Some("HIGH"),
                None,
                Some("regex DoS"),
                Some(r#"["CVE-2022-24713","GHSA-m5pq-gvj9-9vr8","RUSTSEC-2022-0013"]"#),
                "osv",
                None,
            )
            .unwrap();
        let (fid_cve, _) = h
            .store
            .finding_put_legacy("tester", &adv_cve, "regex", "1.5.4")
            .unwrap();
        (ev_id, fid_rustsec, fid_ghsa, fid_cve)
    }

    /// P1 dedup (startup migration): the LEGACY 3-row database for the
    /// same package + version + CVE reconciles into ONE canonical
    /// CVE-2022-24713 row — verified, legacy evidence still attached,
    /// oldest created_at kept — and the old ids stay referenceable.
    /// Idempotent: a second pass merges nothing.
    #[test]
    fn reconcile_migration_merges_legacy_alias_rows() {
        let h = TestHarness::new("reconcile-mig");
        let (ev_id, fid_rustsec, fid_ghsa, fid_cve) = seed_legacy_regex_rows(&h, true, true);
        let oldest = h
            .store
            .finding_get("tester", &fid_rustsec)
            .unwrap()
            .created_at;
        assert_eq!(
            h.store.finding_list("tester", None).unwrap().len(),
            3,
            "fixture: three legacy rows before the migration"
        );

        // The startup pass: two rows merged away into the canonical one.
        assert_eq!(h.store.reconcile_duplicate_findings().unwrap(), 2);
        // Idempotent: a second run finds nothing left to merge.
        assert_eq!(h.store.reconcile_duplicate_findings().unwrap(), 0);

        let rows = h.store.finding_list("tester", None).unwrap();
        assert_eq!(rows.len(), 1, "one canonical row, not three");
        let f = &rows[0];
        assert_eq!(
            f.advisory_id, "CVE-2022-24713",
            "canonical CVE row survives"
        );
        assert_eq!(f.id, fid_cve);
        assert_eq!(
            f.status, STATUS_VERIFIED,
            "verified wins — never downgraded"
        );
        assert!(
            f.evidence_ids.contains(&ev_id),
            "legacy evidence stays attached"
        );
        assert_eq!(f.created_at, oldest, "oldest created_at kept");
        assert!(
            f.aliases.contains(&"RUSTSEC-2022-0013".to_string())
                && f.aliases.contains(&"GHSA-m5pq-gvj9-9vr8".to_string()),
            "alias list intact on the canonical row"
        );

        // Old ids: physically merged away, but still referenceable —
        // they resolve to the canonical row (status + evidence intact).
        for old in [&fid_rustsec, &fid_ghsa] {
            assert!(h.store.finding_get("tester", old).is_none());
            let resolved = h.store.finding_resolve("tester", old).unwrap();
            assert_eq!(resolved.id, fid_cve);
            assert_eq!(resolved.status, STATUS_VERIFIED);
            assert!(resolved.evidence_ids.is_some());
        }
        // The merged row still cites the evidence: deleting it is refused.
        match h.store.evidence_delete("tester", &ev_id) {
            Ok(crate::store::EvidenceDeleteOutcome::ReferencedByFindings(n)) => {
                assert!(n >= 1, "evidence still referenced: {}", n)
            }
            other => panic!("expected ReferencedByFindings, got {:?}", other),
        }

        // Verifying THROUGH a legacy id lands on the canonical row.
        let deps = h.deps();
        let view = advisory_verify(
            &deps,
            &VerifyRequest {
                finding_id: fid_rustsec.clone(),
                evidence_ids: vec![ev_id.clone()],
            },
        )
        .unwrap();
        assert_eq!(view.joined.id, fid_cve);
        assert_eq!(view.joined.status, STATUS_VERIFIED);
        assert_eq!(view.joined.evidence_ids, vec![ev_id]);
    }

    /// P1 dedup (scan path): re-scanning regex 1.5.4 against a
    /// workspace with LEGACY rows reconciles them into the canonical
    /// CVE row instead of adding another duplicate — the old verified
    /// status + evidence survive — and a second scan adds no rows.
    #[test]
    fn reconcile_scan_merges_legacy_rows_and_rescan_is_stable() {
        let h = TestHarness::new("reconcile-scan");
        // Legacy: RUSTSEC (verified + evidence) + GHSA; the CVE row
        // does NOT exist yet — it arrives with the new scan (DM 159).
        let (ev_id, fid_rustsec, fid_ghsa, _) = seed_legacy_regex_rows(&h, false, false);
        assert_eq!(
            h.store.finding_list("tester", None).unwrap().len(),
            2,
            "fixture: two legacy rows before the retest scan"
        );

        // The scan: one hit for regex 1.5.4, canonical CVE-2022-24713
        // (the live OSV shape: GHSA id + CVE/RUSTSEC aliases).
        let pkgs = vec![Pkg {
            name: "regex".into(),
            version: "1.5.4".into(),
            ecosystem: "crates.io".into(),
        }];
        let hit = OsvVulnHit {
            osv_id: "GHSA-m5pq-gvj9-9vr8".into(),
            cve_id: Some("CVE-2022-24713".into()),
            aliases: vec![
                "GHSA-m5pq-gvj9-9vr8".into(),
                "CVE-2022-24713".into(),
                "RUSTSEC-2022-0013".into(),
            ],
            summary: "Rust's regex crate vulnerable to regular expression denial of service".into(),
            severity: "HIGH".into(),
            cvss: String::new(),
            published_at: None,
        };
        let hits = vec![(pkgs[0].clone(), vec![hit])];
        let deps = h.deps();
        let out = scan_from_hits(
            &deps,
            &pkgs,
            hits,
            &HashSet::new(),
            None,
            None,
            Vec::new(),
            feeds_ok(),
        )
        .unwrap();
        assert_eq!(out.temuan.len(), 1);
        assert_eq!(out.temuan[0].advisory_id, "CVE-2022-24713");
        assert_eq!(out.temuan[0].packages.len(), 1);
        let pkg = &out.temuan[0].packages[0];
        let fid = pkg.finding_id.clone();
        assert_eq!(
            pkg.status, STATUS_VERIFIED,
            "legacy verified status carried over"
        );

        // ONE physical row now — not a fourth duplicate.
        let rows = h.store.finding_list("tester", None).unwrap();
        assert_eq!(rows.len(), 1, "reconciled into one row");
        assert_eq!(rows[0].advisory_id, "CVE-2022-24713");
        assert_eq!(rows[0].status, STATUS_VERIFIED);
        assert!(rows[0].evidence_ids.contains(&ev_id));
        assert!(rows[0].aliases.contains(&"RUSTSEC-2022-0013".to_string()));

        // Legacy ids: gone physically, still resolvable to the survivor.
        for old in [&fid_rustsec, &fid_ghsa] {
            assert!(h.store.finding_get("tester", old).is_none());
            assert_eq!(h.store.finding_resolve("tester", old).unwrap().id, fid);
        }

        // Re-scan (2x in a row): same finding id, still one row — a
        // re-scan must never add rows back.
        let deps = h.deps();
        let hit2 = OsvVulnHit {
            osv_id: "GHSA-m5pq-gvj9-9vr8".into(),
            cve_id: Some("CVE-2022-24713".into()),
            aliases: vec![
                "GHSA-m5pq-gvj9-9vr8".into(),
                "CVE-2022-24713".into(),
                "RUSTSEC-2022-0013".into(),
            ],
            summary: String::new(),
            severity: "HIGH".into(),
            cvss: String::new(),
            published_at: None,
        };
        let out2 = scan_from_hits(
            &deps,
            &pkgs,
            vec![(pkgs[0].clone(), vec![hit2])],
            &HashSet::new(),
            None,
            None,
            Vec::new(),
            feeds_ok(),
        )
        .unwrap();
        assert_eq!(
            out2.temuan[0].packages[0].finding_id, fid,
            "same finding id"
        );
        assert_eq!(out2.temuan[0].packages[0].status, STATUS_VERIFIED);
        assert_eq!(
            h.store.finding_list("tester", None).unwrap().len(),
            1,
            "re-scan adds no rows"
        );

        // The findings list API still shows ONE entry per canonical id.
        let deps = h.deps();
        let listed = findings_list(&deps, None, None).unwrap();
        assert_eq!(listed.total, 1);
        assert_eq!(listed.findings[0].joined.advisory_id, "CVE-2022-24713");
        assert_eq!(listed.findings[0].joined.status, STATUS_VERIFIED);
        assert!(listed.findings[0]
            .aliases
            .contains(&"RUSTSEC-2022-0013".to_string()));
    }

    // ---------------------------------------------------------------------
    // Verify: unknown evidence id -> 400; valid -> verified
    // ---------------------------------------------------------------------

    #[test]
    fn verify_rejects_unknown_evidence_ids() {
        let h = TestHarness::new("verify");
        // Seed: evidence + one advisory + one finding.
        let ev_id = h
            .store
            .evidence_put(
                "tester",
                "proof md",
                "https://target.example/poc",
                None,
                Some("PoC"),
                None,
                None,
                "manual",
                "proof md",
                None, // truncated: not under test here
            )
            .unwrap();
        let adv_row = h
            .store
            .advisory_put(
                "tester",
                "GHSA-zzz",
                Some("CVE-2026-9999"),
                Some("crates.io"),
                "axum",
                None,
                Some("HIGH"),
                None,
                Some("bad"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid, status) = h
            .store
            .finding_put("tester", &adv_row, "axum", "0.8.1")
            .unwrap();
        assert_eq!(status, STATUS_ADVISORY);

        // Unknown evidence id -> BadInput (HTTP 400).
        let deps = h.deps();
        let bad = VerifyRequest {
            finding_id: fid.clone(),
            evidence_ids: vec![ev_id.clone(), "ev_doesnotexist".into()],
        };
        match advisory_verify(&deps, &bad) {
            Err(CoreError::BadInput(m)) => assert!(m.contains("ev_doesnotexist"), "{}", m),
            other => panic!("expected BadInput, got {:?}", other.map(|_| ())),
        }
        // Unknown finding -> NotFound.
        let deps = h.deps();
        let nf = VerifyRequest {
            finding_id: "fnd_nope".into(),
            evidence_ids: vec![ev_id.clone()],
        };
        assert!(matches!(
            advisory_verify(&deps, &nf),
            Err(CoreError::NotFound(_))
        ));
        // Evidence from ANOTHER workspace does not count as known.
        let other_ws = h
            .store
            .evidence_put(
                "fable",
                "other ws proof",
                "https://x.example",
                None,
                None,
                None,
                None,
                "manual",
                "other ws proof",
                None, // truncated: not under test here
            )
            .unwrap();
        let deps = h.deps();
        let cross = VerifyRequest {
            finding_id: fid.clone(),
            evidence_ids: vec![other_ws],
        };
        assert!(matches!(
            advisory_verify(&deps, &cross),
            Err(CoreError::BadInput(_))
        ));

        // Valid verify: status flips, evidence ids stored.
        let deps = h.deps();
        let good = VerifyRequest {
            finding_id: fid.clone(),
            evidence_ids: vec![ev_id.clone()],
        };
        let view = advisory_verify(&deps, &good).unwrap();
        assert_eq!(view.joined.status, STATUS_VERIFIED);
        assert_eq!(view.joined.evidence_ids, vec![ev_id.clone()]);
        // Empty evidence_ids -> BadInput.
        let deps = h.deps();
        let empty = VerifyRequest {
            finding_id: fid,
            evidence_ids: vec![],
        };
        assert!(matches!(
            advisory_verify(&deps, &empty),
            Err(CoreError::BadInput(_))
        ));

        // Status filter round-trip.
        let deps = h.deps();
        let verified = findings_list(&deps, None, Some(STATUS_VERIFIED)).unwrap();
        assert_eq!(verified.total, 1);
        assert_eq!(verified.findings[0].joined.package, "axum");
        let deps = h.deps();
        let bad_status = findings_list(&deps, None, Some("bogus"));
        assert!(matches!(bad_status, Err(CoreError::BadInput(_))));
    }

    // ---------------------------------------------------------------------
    // KEV cache
    // ---------------------------------------------------------------------

    #[test]
    fn kev_cache_roundtrip_and_freshness() {
        let h = TestHarness::new("kev");
        // No cache yet.
        assert!(h.store.kev_cache_get().is_none());
        let cves = vec!["CVE-2026-1234".to_string(), "CVE-2025-0001".to_string()];
        h.store
            .kev_cache_put(&serde_json::to_string(&cves).unwrap());
        let (fetched_at, json) = h.store.kev_cache_get().unwrap();
        assert!(fetched_at > 0);
        assert_eq!(
            parse_kev(&json),
            cves.clone().into_iter().collect::<HashSet<_>>()
        );
        // Freshness: strictly under one hour is fresh; an hour or more is stale.
        assert!(kev_cache_fresh(
            fetched_at,
            fetched_at + KEV_REFRESH_SECS - 1
        ));
        assert!(!kev_cache_fresh(fetched_at, fetched_at + KEV_REFRESH_SECS));
        // A corrupted cache degrades to an empty set (never a failure).
        assert!(parse_kev("not json").is_empty());
        // Overwrite refreshes the single row.
        h.store
            .kev_cache_put(&serde_json::to_string(&vec!["CVE-2026-5678".to_string()]).unwrap());
        let (_, json2) = h.store.kev_cache_get().unwrap();
        assert!(parse_kev(&json2).contains("CVE-2026-5678"));
    }

    // ---------------------------------------------------------------------
    // Report draft: finding without evidence -> "belum ada evidence"
    // ---------------------------------------------------------------------

    #[test]
    fn report_draft_without_evidence_says_belum_ada_evidence() {
        let h = TestHarness::new("draft");
        // One finding WITHOUT evidence, one WITH.
        let adv_a = h
            .store
            .advisory_put(
                "tester",
                "GHSA-noev",
                Some("CVE-2026-1111"),
                Some("crates.io"),
                "serde",
                None,
                Some("LOW"),
                None,
                Some("no evidence finding"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid_a, _) = h
            .store
            .finding_put("tester", &adv_a, "serde", "1.0.0")
            .unwrap();
        let adv_b = h
            .store
            .advisory_put(
                "tester",
                "GHSA-withev",
                Some("CVE-2026-2222"),
                Some("crates.io"),
                "axum",
                None,
                Some("CRITICAL"),
                None,
                Some("verified finding"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid_b, _) = h
            .store
            .finding_put("tester", &adv_b, "axum", "0.8.1")
            .unwrap();
        let ev_id = h
            .store
            .evidence_put(
                "tester",
                "poc body",
                "https://target.example/poc",
                None,
                Some("PoC"),
                None,
                None,
                "manual",
                "poc body",
                // The capture is known-complete (a short manual PoC body
                // never hit the cap). Under the P1 cache fix None no
                // longer coerces to "false" — it means unknown, so this
                // must say Some(false) explicitly for "capture lengkap".
                Some(false),
            )
            .unwrap();
        h.store
            .finding_verify("tester", &fid_b, std::slice::from_ref(&ev_id))
            .unwrap();

        let deps = h.deps();
        let req = ReportDraftRequest {
            finding_ids: vec![fid_a.clone(), fid_b.clone()],
            title: None,
            template: None,
        };
        let out = report_draft(&deps, &req).unwrap();
        assert!(out.draft_markdown.contains("# Laporan Triase Bug Bounty"));
        assert!(
            out.draft_markdown.contains("belum ada evidence"),
            "must say belum ada evidence"
        );
        assert!(out.draft_markdown.contains("https://target.example/poc"));
        assert!(out.draft_markdown.contains("GHSA-withev"));
        assert!(out.draft_markdown.contains("## Belum Diketahui"));
        assert_eq!(out.evidence_ids, vec![ev_id.clone()]);
        assert!(out.belum_diketahui.iter().any(|s| s.contains(&fid_a)));
        assert!(out
            .belum_diketahui
            .iter()
            .any(|s| s.contains("belum ada evidence")));
        // P0 #2 (d): the draft exports each citation's provenance —
        // structured (citations[]) and in the markdown evidence lines.
        assert_eq!(out.citations.len(), 1);
        let cit = &out.citations[0];
        assert_eq!(cit.evidence_id, ev_id);
        assert_eq!(cit.url, "https://target.example/poc");
        assert_eq!(cit.provider.as_deref(), Some("manual"));
        assert_eq!(cit.truncated, Some(false));
        assert!(!cit.content_hash.is_empty());
        assert!(cit.fetched_at > 0);
        assert!(
            out.draft_markdown.contains("provider manual"),
            "provider in the markdown sitasi"
        );
        assert!(
            out.draft_markdown.contains("capture lengkap"),
            "completeness flag in the markdown sitasi"
        );
        assert!(
            out.draft_markdown
                .contains(&format!("hash {}", &cit.content_hash[..12])),
            "content hash prefix in the markdown sitasi"
        );

        // Unknown template -> BadInput; unknown finding -> NotFound;
        // empty finding_ids -> BadInput.
        let deps = h.deps();
        let bad_tpl = ReportDraftRequest {
            finding_ids: vec![fid_a.clone()],
            title: None,
            template: Some("fancy".into()),
        };
        assert!(matches!(
            report_draft(&deps, &bad_tpl),
            Err(CoreError::BadInput(_))
        ));
        let deps = h.deps();
        let nf = ReportDraftRequest {
            finding_ids: vec!["fnd_nope".into()],
            title: None,
            template: None,
        };
        assert!(matches!(
            report_draft(&deps, &nf),
            Err(CoreError::NotFound(_))
        ));
        let deps = h.deps();
        let empty = ReportDraftRequest {
            finding_ids: vec![],
            title: None,
            template: None,
        };
        assert!(matches!(
            report_draft(&deps, &empty),
            Err(CoreError::BadInput(_))
        ));
    }

    /// P1 cache fetched_at fix: a LEGACY evidence row stored before the
    /// truncated flag existed (None = UNKNOWN) is never promoted to
    /// "capture lengkap" in the draft — the sitasi says the completeness
    /// status is unknown, and the structured citation carries None.
    #[test]
    fn report_draft_unknown_truncated_flag_is_never_claimed_complete() {
        let h = TestHarness::new("draftunknown");
        let adv = h
            .store
            .advisory_put(
                "tester",
                "GHSA-unk",
                Some("CVE-2026-3333"),
                Some("crates.io"),
                "tokio",
                None,
                Some("HIGH"),
                None,
                Some("unknown flag finding"),
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid, _) = h
            .store
            .finding_put("tester", &adv, "tokio", "1.0.0")
            .unwrap();
        let ev_id = h
            .store
            .evidence_put(
                "tester",
                "poc body",
                "https://target.example/unknown",
                None,
                Some("PoC"),
                None,
                None,
                "manual",
                "poc body",
                None, // legacy row: the flag never existed — UNKNOWN
            )
            .unwrap();
        h.store
            .finding_verify("tester", &fid, std::slice::from_ref(&ev_id))
            .unwrap();

        let deps = h.deps();
        let out = report_draft(
            &deps,
            &ReportDraftRequest {
                finding_ids: vec![fid],
                title: None,
                template: None,
            },
        )
        .unwrap();
        assert_eq!(out.citations.len(), 1);
        let cit = &out.citations[0];
        assert_eq!(cit.evidence_id, ev_id);
        assert_eq!(
            cit.truncated, None,
            "unknown stays unknown — never Some(false)"
        );
        assert!(
            out.draft_markdown
                .contains("status kelengkapan capture tidak diketahui"),
            "sitasi says the completeness status is unknown"
        );
        assert!(
            !out.draft_markdown.contains("capture lengkap"),
            "an unknown flag is never claimed complete"
        );
    }

    /// Bug 4 (Fable QA): the draft shows the CVE (from the canonical
    /// alias chain), severity and ringkasan from the stored advisory
    /// metadata; when metadata is MISSING it says
    /// "metadata tidak tersedia" explicitly — never a bare "-".
    #[test]
    fn report_draft_shows_metadata_or_says_unavailable() {
        let h = TestHarness::new("draftmeta");

        // Advisory WITH full metadata (regex-style canonical row).
        let adv_full = h
            .store
            .advisory_put(
                "tester",
                "CVE-2022-24713",
                Some("CVE-2022-24713"),
                Some("crates.io"),
                "regex",
                None,
                Some("HIGH"),
                None,
                Some("Uncontrolled search path for regex"),
                Some(r#"["CVE-2022-24713","GHSA-m5pq-gvj9-9vr8","RUSTSEC-2022-0013"]"#),
                "osv",
                None,
            )
            .unwrap();
        let (fid_full, _) = h
            .store
            .finding_put("tester", &adv_full, "regex", "1.5.4")
            .unwrap();

        // Advisory WITHOUT any metadata.
        let adv_empty = h
            .store
            .advisory_put(
                "tester",
                "GHSA-empty-meta",
                None,
                None,
                "mystery",
                None,
                None,
                None,
                None,
                None,
                "osv",
                None,
            )
            .unwrap();
        let (fid_empty, _) = h
            .store
            .finding_put("tester", &adv_empty, "mystery", "0.1.0")
            .unwrap();

        let deps = h.deps();
        let out = report_draft(
            &deps,
            &ReportDraftRequest {
                finding_ids: vec![fid_full.clone(), fid_empty.clone()],
                title: None,
                template: None,
            },
        )
        .unwrap();
        let md = &out.draft_markdown;

        // Full metadata finding: CVE, severity and ringkasan all shown.
        assert!(md.contains("CVE-2022-24713"), "canonical CVE shown");
        assert!(md.contains("Severity: HIGH"), "severity shown");
        assert!(md.contains("Ringkasan: Uncontrolled search path for regex"));
        assert!(md.contains("- KEV: tidak"));

        // Empty metadata finding: explicit "metadata tidak tersedia",
        // never a "-" placeholder as a value.
        assert!(
            md.contains(META_UNAVAILABLE),
            "missing metadata stated explicitly"
        );
        assert!(!md.contains("Severity: -"), "no bare '-' severity");
        assert!(!md.contains("Ringkasan: -"), "no bare '-' ringkasan");
        assert!(!md.contains("tanpa CVE"), "no misleading 'tanpa CVE'");

        // Dedup: requesting the same canonical advisory twice (a legacy
        // alias row) writes ONE entry.
        let adv_legacy = h
            .store
            .advisory_put(
                "tester",
                "GHSA-m5pq-gvj9-9vr8",
                Some("CVE-2022-24713"),
                Some("crates.io"),
                "regex",
                None,
                Some("HIGH"),
                None,
                Some("Uncontrolled search path for regex"),
                Some(r#"["GHSA-m5pq-gvj9-9vr8","CVE-2022-24713"]"#),
                "osv",
                None,
            )
            .unwrap();
        let (fid_legacy, _) = h
            .store
            .finding_put("tester", &adv_legacy, "regex", "1.5.4")
            .unwrap();
        let deps = h.deps();
        let out = report_draft(
            &deps,
            &ReportDraftRequest {
                finding_ids: vec![fid_full.clone(), fid_legacy.clone()],
                title: None,
                template: None,
            },
        )
        .unwrap();
        assert_eq!(
            out.draft_markdown.matches("### 1.").count(),
            1,
            "one entry for the canonical advisory"
        );
        assert!(
            !out.draft_markdown.contains("### 2."),
            "no second alias entry"
        );
    }

    // ---------------------------------------------------------------------
    // REAL OSV fixtures (verified against the live api.osv.dev by QA —
    // NOT mock data). Mock-only tests are exactly what let the first fix
    // pass while the live API returned none of the metadata, so these
    // fixtures reproduce the LIVE wire shapes:
    //   - querybatch answers carry ONLY id + modified;
    //   - aliases / summary / severity live ONLY in GET /v1/vulns/{id}.
    // ---------------------------------------------------------------------

    /// LIVE querybatch response for regex 1.5.4 (crates.io): two vulns,
    /// id + modified only — no aliases, no summary, no severity.
    fn real_querybatch_regex_154() -> Value {
        serde_json::json!({
            "results": [{
                "vulns": [
                    {"id": "GHSA-m5pq-gvj9-9vr8", "modified": "2023-11-02T05:12:58.521596Z"},
                    {"id": "RUSTSEC-2022-0013", "modified": "2023-11-03T17:26:29.802816Z"}
                ]
            }]
        })
    }

    /// LIVE detail response (GET /v1/vulns/GHSA-m5pq-gvj9-9vr8),
    /// trimmed to the fields this gateway consumes.
    fn real_detail_regex_ghsa() -> Value {
        serde_json::json!({
            "id": "GHSA-m5pq-gvj9-9vr8",
            "summary": "Rust's regex crate vulnerable to regular expression denial of service",
            "aliases": ["CVE-2022-24713", "RUSTSEC-2022-0013"],
            "modified": "2023-11-02T05:12:58.521596Z",
            "published": "2022-03-08T22:20:00Z",
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
            }],
            "database_specific": {"severity": "HIGH"}
        })
    }

    /// LIVE detail response for the second alias id of the same advisory
    /// (GET /v1/vulns/RUSTSEC-2022-0013): it aliases the same CVE.
    fn real_detail_regex_rustsec() -> Value {
        serde_json::json!({
            "id": "RUSTSEC-2022-0013",
            "summary": "Rust's regex crate vulnerable to regular expression denial of service",
            "aliases": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8"],
            "modified": "2023-11-03T17:26:29.802816Z",
            "published": "2022-03-08T22:20:00Z",
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
            }],
            "database_specific": {"severity": "HIGH"}
        })
    }

    /// LIVE detail response (GET /v1/vulns/GHSA-jfh8-c2jp-5v3q) for
    /// log4j-core 2.14.1 (Maven).
    fn real_detail_log4j_ghsa() -> Value {
        serde_json::json!({
            "id": "GHSA-jfh8-c2jp-5v3q",
            "summary": "Remote code injection in Log4j",
            "aliases": ["CVE-2021-44228"],
            "modified": "2023-06-15T21:59:34.531915Z",
            "published": "2021-12-12T21:31:00Z",
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H"
            }],
            "database_specific": {"severity": "CRITICAL"}
        })
    }

    /// LIVE detail response (GET /v1/vulns/GHSA-fv66-9v8q-g76r) for
    /// react-server-dom-webpack 19.0.0 (npm).
    fn real_detail_react_ghsa() -> Value {
        serde_json::json!({
            "id": "GHSA-fv66-9v8q-g76r",
            "summary": "React Server Components are Vulnerable to RCE",
            "aliases": ["CVE-2025-55182"],
            "modified": "2025-10-30T16:47:36.098Z",
            "published": "2025-10-30T16:47:36Z",
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
            }],
            "database_specific": {"severity": "CRITICAL"}
        })
    }

    /// The live CISA KEV set relevant to these fixtures (both CVEs are
    /// listed in the feed — verified by QA).
    fn real_kev_set() -> HashSet<String> {
        ["CVE-2021-44228".to_string(), "CVE-2025-55182".to_string()]
            .into_iter()
            .collect()
    }

    /// THE ROOT CAUSE, pinned by a test: the LIVE querybatch response
    /// carries NO metadata — right after the batch query every hit is an
    /// id-only skeleton. This is why the first fix (which read
    /// aliases/summary/severity from querybatch) passed its mock tests
    /// but returned empty metadata, kev:false and no dedup in
    /// production.
    #[test]
    fn live_querybatch_shape_has_no_metadata() {
        let pkgs = vec![Pkg {
            name: "regex".into(),
            version: "1.5.4".into(),
            ecosystem: "crates.io".into(),
        }];
        let hits = osv_hits(&pkgs, &real_querybatch_regex_154()).unwrap();
        assert_eq!(hits.len(), 1);
        let vulns = &hits[0].1;
        assert_eq!(vulns.len(), 2);
        for v in vulns {
            assert_eq!(
                v.aliases,
                vec![v.osv_id.clone()],
                "no aliases in the live shape"
            );
            assert!(v.cve_id.is_none(), "no cve_id in the live shape");
            assert!(v.summary.is_empty(), "no summary in the live shape");
            assert!(v.severity.is_empty(), "no severity in the live shape");
            // And therefore, pre-enrichment: no KEV and no dedup possible.
            assert!(!vuln_is_kev(v, &real_kev_set()), "skeleton is never KEV");
        }
        assert_eq!(
            unique_vuln_ids(&hits),
            vec![
                "GHSA-m5pq-gvj9-9vr8".to_string(),
                "RUSTSEC-2022-0013".to_string()
            ],
            "unique ids in first-appearance order"
        );
    }

    /// The DETAIL endpoint fills aliases / summary / severity / CVSS:
    /// parse_osv_detail on the real fixture responses.
    #[test]
    fn osv_detail_parse_real_fixtures() {
        let regex_hit = parse_osv_detail(&real_detail_regex_ghsa()).unwrap();
        assert_eq!(regex_hit.osv_id, "GHSA-m5pq-gvj9-9vr8");
        assert_eq!(regex_hit.cve_id.as_deref(), Some("CVE-2022-24713"));
        for id in ["GHSA-m5pq-gvj9-9vr8", "CVE-2022-24713", "RUSTSEC-2022-0013"] {
            assert!(regex_hit.aliases.contains(&id.to_string()), "alias {}", id);
        }
        assert_eq!(
            regex_hit.summary,
            "Rust's regex crate vulnerable to regular expression denial of service"
        );
        assert_eq!(regex_hit.severity, "HIGH");
        assert_eq!(
            regex_hit.cvss,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
        );

        let log4j = parse_osv_detail(&real_detail_log4j_ghsa()).unwrap();
        assert_eq!(log4j.cve_id.as_deref(), Some("CVE-2021-44228"));
        assert_eq!(log4j.severity, "CRITICAL");
        assert_eq!(
            log4j.cvss,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H"
        );

        let react = parse_osv_detail(&real_detail_react_ghsa()).unwrap();
        assert_eq!(react.cve_id.as_deref(), Some("CVE-2025-55182"));
        assert_eq!(react.severity, "CRITICAL");

        // No id -> None (an unparsable cached body never panics).
        assert!(parse_osv_detail(&serde_json::json!({"modified": "x"})).is_none());
    }

    /// KEV after enrichment uses the DETAIL aliases (Fable QA v2 bug 1):
    /// GHSA-jfh8-c2jp-5v3q (CVE-2021-44228) and GHSA-fv66-9v8q-g76r
    /// (CVE-2025-55182) are both listed in the CISA KEV feed; the regex
    /// advisory (CVE-2022-24713) is not.
    #[test]
    fn kev_true_from_real_detail_aliases() {
        let kev = real_kev_set();
        for detail in [real_detail_log4j_ghsa(), real_detail_react_ghsa()] {
            let hit = parse_osv_detail(&detail).unwrap();
            assert!(
                vuln_is_kev(&hit, &kev),
                "{} must be KEV via its alias",
                hit.osv_id
            );
        }
        let regex_hit = parse_osv_detail(&real_detail_regex_ghsa()).unwrap();
        assert!(
            !vuln_is_kev(&regex_hit, &kev),
            "CVE-2022-24713 is not in KEV"
        );

        // Enrichment end-to-end: id-only querybatch hits become KEV
        // after the detail is merged in.
        let pkgs = vec![Pkg {
            name: "react-server-dom-webpack".into(),
            version: "19.0.0".into(),
            ecosystem: "npm".into(),
        }];
        let batch = serde_json::json!({
            "results": [{"vulns": [{"id": "GHSA-fv66-9v8q-g76r", "modified": "2025-10-30T16:47:36.098Z"}]}]
        });
        let hits = osv_hits(&pkgs, &batch).unwrap();
        assert!(!vuln_is_kev(&hits[0].1[0], &kev), "skeleton: no alias yet");
        let details = HashMap::from([(
            "GHSA-fv66-9v8q-g76r".to_string(),
            parse_osv_detail(&real_detail_react_ghsa()).unwrap(),
        )]);
        let enriched = enrich_hits_with_details(hits, &details);
        assert!(
            vuln_is_kev(&enriched[0].1[0], &kev),
            "enriched hit is KEV via detail alias"
        );
    }

    /// Fable QA v2 bug 3, LIVE shapes: the regex 1.5.4 scan returns TWO
    /// vuln ids from querybatch — after detail enrichment they collapse
    /// into ONE finding on the canonical CVE-2022-24713, with the full
    /// alias list and real metadata, stored and listed as one entry.
    #[test]
    fn dedup_regex_live_pipeline_one_finding() {
        let h = TestHarness::new("deduplive");
        let pkgs = vec![Pkg {
            name: "regex".into(),
            version: "1.5.4".into(),
            ecosystem: "crates.io".into(),
        }];
        let hits = osv_hits(&pkgs, &real_querybatch_regex_154()).unwrap();
        let details = HashMap::from([
            (
                "GHSA-m5pq-gvj9-9vr8".to_string(),
                parse_osv_detail(&real_detail_regex_ghsa()).unwrap(),
            ),
            (
                "RUSTSEC-2022-0013".to_string(),
                parse_osv_detail(&real_detail_regex_rustsec()).unwrap(),
            ),
        ]);
        let enriched = enrich_hits_with_details(hits, &details);
        let groups = group_hits(&enriched);
        assert_eq!(groups.len(), 1, "two alias ids, ONE advisory");
        let (vuln, _) = &groups[0];
        assert_eq!(vuln.canonical_id(), "CVE-2022-24713");
        for id in ["GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013", "CVE-2022-24713"] {
            assert!(
                vuln.aliases.contains(&id.to_string()),
                "aliases keep {}",
                id
            );
        }
        assert_eq!(vuln.severity, "HIGH");
        assert!(!vuln.summary.is_empty());

        // Persisted: one temuan, one finding.
        let deps = h.deps();
        let out = scan_from_hits(
            &deps,
            &pkgs,
            enriched,
            &real_kev_set(),
            None,
            None,
            Vec::new(),
            feeds_ok(),
        )
        .unwrap();
        assert_eq!(out.temuan.len(), 1);
        let t = &out.temuan[0];
        assert_eq!(t.advisory_id, "CVE-2022-24713");
        assert_eq!(t.cve_id.as_deref(), Some("CVE-2022-24713"));
        assert_eq!(t.severity.as_deref(), Some("HIGH"));
        assert_eq!(
            t.cvss.as_deref(),
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
        );
        assert!(t.summary.as_deref().unwrap().contains("denial of service"));
        assert!(!t.kev, "CVE-2022-24713 is not in KEV");
        assert_eq!(t.packages.len(), 1);
        let fid = t.packages[0].finding_id.clone();

        let deps = h.deps();
        let listed = findings_list(&deps, None, None).unwrap();
        assert_eq!(listed.total, 1, "one stored entry, not one per alias id");
        assert_eq!(listed.findings[0].joined.advisory_id, "CVE-2022-24713");

        // Fable QA v2 bug 4: the draft shows the REAL metadata — CVE,
        // severity, CVSS vector, ringkasan — never "metadata tidak
        // tersedia" for an advisory whose detail was fetched.
        let deps = h.deps();
        let draft = report_draft(
            &deps,
            &ReportDraftRequest {
                finding_ids: vec![fid],
                title: None,
                template: None,
            },
        )
        .unwrap();
        assert!(
            draft.draft_markdown.contains("CVE-2022-24713"),
            "draft carries the CVE"
        );
        assert!(
            draft.draft_markdown.contains("HIGH"),
            "draft carries the severity"
        );
        assert!(
            draft
                .draft_markdown
                .contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            "draft carries the CVSS vector"
        );
        assert!(
            draft
                .draft_markdown
                .contains("Rust's regex crate vulnerable to regular expression denial of service"),
            "draft carries the ringkasan"
        );
        assert!(
            !draft.draft_markdown.contains(META_UNAVAILABLE),
            "no unavailable placeholders with real metadata"
        );
    }

    /// The OSV detail DB cache roundtrip + TTL bound.
    #[test]
    fn osv_detail_cache_roundtrip_and_freshness() {
        assert!(osv_detail_cache_fresh(
            1_000,
            1_000 + OSV_DETAIL_TTL_SECS - 1
        ));
        assert!(!osv_detail_cache_fresh(1_000, 1_000 + OSV_DETAIL_TTL_SECS));
        let h = TestHarness::new("osvcache");
        assert!(h.store.osv_detail_get("GHSA-m5pq-gvj9-9vr8").is_none());
        let raw = real_detail_regex_ghsa().to_string();
        h.store.osv_detail_put("GHSA-m5pq-gvj9-9vr8", &raw);
        let (fetched_at, cached) = h.store.osv_detail_get("GHSA-m5pq-gvj9-9vr8").unwrap();
        assert!(osv_detail_cache_fresh(fetched_at, now_i64()));
        let parsed = serde_json::from_str::<Value>(&cached)
            .ok()
            .and_then(|v| parse_osv_detail(&v));
        assert_eq!(parsed.unwrap().cve_id.as_deref(), Some("CVE-2022-24713"));
    }

    /// The LIVE CISA KEV feed shape (verified live): entries live under
    /// top-level `vulnerabilities` with per-item `cveID`; the per-item
    /// `cisaExploitAdd` field is a DATE — reading it as the entry array
    /// (the pre-v2 bug) silently produced an empty KEV set.
    #[test]
    fn kev_feed_parse_live_shape() {
        let feed = serde_json::json!({
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "2026.11.27",
            "count": 2,
            "vulnerabilities": [
                {"cveID": "CVE-2021-44228", "vendorProject": "Apache",
                 "product": "Log4j2", "dateAdded": "2021-11-10",
                 "cisaExploitAdd": "2021-11-10", "cisaActionDue": "2021-11-24",
                 "shortDescription": "Apache Log4j2 remote code execution"},
                {"cveID": "CVE-2025-55182", "vendorProject": "React",
                 "product": "React Server Components", "dateAdded": "2025-10-30",
                 "cisaExploitAdd": "2025-10-30", "cisaActionDue": "2025-11-20",
                 "shortDescription": "React Server Components RCE"}
            ]
        });
        let parsed = parse_kev_feed(&feed).unwrap();
        assert_eq!(parsed.cves.len(), 2);
        assert!(parsed.cves.contains(&"CVE-2021-44228".to_string()));
        assert!(parsed.cves.contains(&"CVE-2025-55182".to_string()));
        // The feed's own edition is carried along (P1 #3 (b)) — the
        // recorded live value.
        assert_eq!(parsed.version.as_deref(), Some("2026.11.27"));

        // The OLD wrong parse (cisaExploitAdd as the entry array) yields
        // NOTHING — pinned so it can never look like a success again.
        assert!(
            feed.get("cisaExploitAdd")
                .and_then(|v| v.as_array())
                .is_none(),
            "cisaExploitAdd is a per-item field, not the entry array"
        );

        // A body without usable entries is an error, never an empty list.
        assert!(parse_kev_feed(&serde_json::json!({"title": "x"})).is_err());
        assert!(parse_kev_feed(&serde_json::json!({"vulnerabilities": []})).is_err());
    }

    // -----------------------------------------------------------------
    // P1 #3 regression suite — recorded LIVE OSV/KEV fixtures (29 Nov,
    // direct from api.osv.dev / the CISA feed), never mock data.
    // -----------------------------------------------------------------

    /// LIVE querybatch response for org.apache.logging.log4j:log4j-core
    /// 2.14.1 (Maven) — EIGHT advisories, id + modified only.
    fn real_querybatch_log4j_maven() -> Value {
        serde_json::json!({ "results": [{ "vulns": [
            {"id": "GHSA-3pxv-7cmr-fjr4", "modified": "2026-09-10T03:50:42.492278Z"},
            {"id": "GHSA-6hg6-v5c8-fphq", "modified": "2026-09-10T03:50:43.570169Z"},
            {"id": "GHSA-7rjr-3q55-vv33", "modified": "2026-10-02T20:30:05.438504Z"},
            {"id": "GHSA-8489-44mv-ggj8", "modified": "2026-06-09T10:45:14.253296Z"},
            {"id": "GHSA-h383-gmxw-35v2", "modified": "2026-10-26T15:30:05.719203Z"},
            {"id": "GHSA-jfh8-c2jp-5v3q", "modified": "2025-10-22T19:37:02.616807Z"},
            {"id": "GHSA-p6xc-xr62-6r2g", "modified": "2026-06-09T10:30:14.432177Z"},
            {"id": "GHSA-vc5p-v9hr-52mj", "modified": "2026-09-10T03:50:32.126499Z"}
        ]}]})
    }

    /// LIVE querybatch response for a TWO-package cargo scan: regex
    /// 1.5.4 (two alias ids of ONE advisory) + serde 1.0.219 (clean —
    /// zero vulns; the clean package must still be visible in the
    /// response, P1 #3 (a)).
    fn real_querybatch_regex_serde() -> Value {
        serde_json::json!({ "results": [
            {"vulns": [
                {"id": "GHSA-m5pq-gvj9-9vr8", "modified": "2023-11-08T04:08:33.272453Z"},
                {"id": "RUSTSEC-2022-0013", "modified": "2023-11-08T04:08:33.272453Z"}
            ]},
            {"vulns": []}
        ]})
    }

    /// P1 #3 (d)(i)+(ii): a Maven component with ONLY group+name+version
    /// (no PURL — verified live input) must be queried with the full
    /// group:name coordinate and produce REAL findings; the Log4Shell
    /// advisory GHSA-jfh8-c2jp-5v3q aliases CVE-2021-44228, which is in
    /// the KEV set -> kev:true, severity CRITICAL.
    #[tokio::test]
    async fn regression_maven_group_name_log4j_kev_positive() {
        // (i) parse: group+name without purl -> full Maven coordinate.
        let sbom = serde_json::json!({"components": [
            {"group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1"}
        ]});
        let (pkgs, unscannable) = parse_sbom(&sbom).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(pkgs[0].ecosystem, "Maven");
        assert!(unscannable.is_empty());

        // The recorded live querybatch answer + the Log4Shell detail.
        let hits = osv_hits(&pkgs, &real_querybatch_log4j_maven()).unwrap();
        let details = HashMap::from([(
            "GHSA-jfh8-c2jp-5v3q".to_string(),
            parse_osv_detail(&real_detail_log4j_ghsa()).unwrap(),
        )]);
        let enriched = enrich_hits_with_details(hits, &details);

        // Full pipeline with the recorded live KEV set.
        let h = TestHarness::new("reglog4j");
        let deps = h.deps();
        let out = scan_from_hits(
            &deps,
            &pkgs,
            enriched,
            &real_kev_set(),
            None,
            None,
            Vec::new(),
            feeds_ok(),
        )
        .unwrap();

        // (ii) KEV positive: CVE-2021-44228, kev:true, CRITICAL.
        let log4shell = out
            .temuan
            .iter()
            .find(|t| t.advisory_id == "CVE-2021-44228")
            .expect("Log4Shell advisory present");
        assert!(log4shell.kev, "CVE-2021-44228 is in the KEV set");
        assert_eq!(log4shell.severity.as_deref(), Some("CRITICAL"));
        assert_eq!(
            log4shell.cvss.as_deref(),
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H")
        );
        assert_eq!(log4shell.packages.len(), 1);
        assert_eq!(
            log4shell.packages[0].package,
            "org.apache.logging.log4j:log4j-core"
        );

        // All EIGHT live advisories are findings (7 id-only skeletons +
        // the enriched Log4Shell) — the same count the live scan showed.
        assert_eq!(out.temuan.len(), 8);

        // (a) The per-package list: the package is visible with its
        // temuan count, and the legacy fields stay intact.
        assert_eq!(out.packages_scanned, 1);
        assert_eq!(out.package_scan.len(), 1);
        let entry = &out.package_scan[0];
        assert_eq!(entry.status, "scanned");
        assert_eq!(entry.name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(entry.version.as_deref(), Some("2.14.1"));
        assert_eq!(entry.ecosystem.as_deref(), Some("Maven"));
        assert_eq!(entry.temuan_count, Some(8));
        assert!(out.unscannable.is_empty());
        assert_eq!(out.feeds.osv.status, "ok");
        // (c) The advisory/verified separation is untouched: default
        // status is "advisori cocok", the KEV disclaimer stays.
        assert!(log4shell
            .packages
            .iter()
            .all(|p| p.status == STATUS_ADVISORY));
        assert!(out.note.contains("BUKAN bukti aset spesifik rentan"));
    }

    /// P1 #3 (d)(iii) + (a): regex 1.5.4 + serde 1.0.219 from a recorded
    /// live querybatch — ONE canonical advisory CVE-2022-24713 (both
    /// alias ids collapse), and the CLEAN serde package is explicitly
    /// visible as scanned with 0 findings.
    #[tokio::test]
    async fn regression_regex_alias_canonical_and_clean_package_visible() {
        let pkgs = vec![
            Pkg {
                name: "regex".into(),
                version: "1.5.4".into(),
                ecosystem: "crates.io".into(),
            },
            Pkg {
                name: "serde".into(),
                version: "1.0.219".into(),
                ecosystem: "crates.io".into(),
            },
        ];
        let hits = osv_hits(&pkgs, &real_querybatch_regex_serde()).unwrap();
        let details = HashMap::from([
            (
                "GHSA-m5pq-gvj9-9vr8".to_string(),
                parse_osv_detail(&real_detail_regex_ghsa()).unwrap(),
            ),
            (
                "RUSTSEC-2022-0013".to_string(),
                parse_osv_detail(&real_detail_regex_rustsec()).unwrap(),
            ),
        ]);
        let enriched = enrich_hits_with_details(hits, &details);

        let h = TestHarness::new("regregex");
        let deps = h.deps();
        let out = scan_from_hits(
            &deps,
            &pkgs,
            enriched,
            &real_kev_set(),
            None,
            None,
            Vec::new(),
            feeds_ok(),
        )
        .unwrap();

        // ONE canonical temuan: CVE-2022-24713, HIGH, both aliases kept.
        assert_eq!(out.temuan.len(), 1);
        let t = &out.temuan[0];
        assert_eq!(t.advisory_id, "CVE-2022-24713");
        assert_eq!(t.severity.as_deref(), Some("HIGH"));
        for id in ["GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013", "CVE-2022-24713"] {
            assert!(t.aliases.contains(&id.to_string()), "alias {}", id);
        }
        assert!(!t.kev, "CVE-2022-24713 is not in KEV");

        // (a) BOTH packages visible: the vulnerable one with 1 temuan,
        // the clean one with 0 — "scanned and clean" is now a stated
        // fact, not an absence.
        assert_eq!(out.package_scan.len(), 2);
        let regex = out.package_scan.iter().find(|e| e.name == "regex").unwrap();
        assert_eq!(regex.status, "scanned");
        assert_eq!(regex.temuan_count, Some(1));
        let serde_entry = out.package_scan.iter().find(|e| e.name == "serde").unwrap();
        assert_eq!(serde_entry.status, "scanned");
        assert_eq!(
            serde_entry.temuan_count,
            Some(0),
            "clean package explicit, not missing"
        );
        // Legacy fields unchanged.
        assert_eq!(out.packages_scanned, 2);
        assert!(out.unscannable.is_empty());
    }

    /// P1 #3 (d)(iv) + (b): a FAILED OSV feed must surface as status
    /// "unknown" — every package marked "failed" (NOT scanned, NOT
    /// clean), temuan empty but the response explicitly says why. The
    /// failure is injected at the transport boundary (the same Result
    /// the live reqwest call produces).
    #[tokio::test]
    async fn regression_osv_feed_failure_is_unknown_not_clean() {
        let h = TestHarness::new("regfail");
        let pkgs = vec![
            Pkg {
                name: "regex".into(),
                version: "1.5.4".into(),
                ecosystem: "crates.io".into(),
            },
            Pkg {
                name: "serde".into(),
                version: "1.0.219".into(),
                ecosystem: "crates.io".into(),
            },
        ];
        let osv = OsvClient::new(); // never used: the query result is Err
        let deps = h.deps();
        let out = scan_pipeline(
            &deps,
            &osv,
            &pkgs,
            Err("osv request failed: dns lookup failed".to_string()),
            real_kev_set(),
            KevFeedState {
                status: "ok".into(),
                fetched_at: Some(1_000),
                version: Some("2026.11.27".into()),
                count: 2,
                error: None,
            },
            None,
            Vec::new(),
        )
        .await
        .unwrap();

        // (b) The OSV feed state is UNKNOWN, with the error — never a
        // silent empty temuan that reads as "clean".
        assert_eq!(out.feeds.osv.status, "unknown");
        assert!(out
            .feeds
            .osv
            .error
            .as_deref()
            .unwrap()
            .contains("osv request failed"));
        assert!(out.feeds.osv.queried_at.is_none());
        // Every package: failed, never checked, temuan_count null.
        assert_eq!(out.temuan.len(), 0);
        assert_eq!(out.package_scan.len(), 2);
        for e in &out.package_scan {
            assert_eq!(e.status, "failed", "{} must be failed, not scanned", e.name);
            assert_eq!(e.temuan_count, None);
            assert!(e.reason.as_deref().unwrap().contains("osv request failed"));
        }
        // Legacy fields still truthful: the packages were parsed, just
        // not answered.
        assert_eq!(out.packages_scanned, 2);
        assert!(out.unscannable.is_empty());
        // KEV state is carried independently (it did succeed here).
        assert_eq!(out.feeds.kev.status, "ok");
        assert_eq!(out.feeds.kev.version.as_deref(), Some("2026.11.27"));

        // An unparsable OSV response degrades the same way — unknown,
        // never trusted.
        let deps = h.deps();
        let out2 = scan_pipeline(
            &deps,
            &osv,
            &pkgs,
            Ok(serde_json::json!({"nope": 1})),
            HashSet::new(),
            KevFeedState {
                status: "unknown".into(),
                fetched_at: None,
                version: None,
                count: 0,
                error: None,
            },
            None,
            Vec::new(),
        )
        .await
        .unwrap();
        assert_eq!(out2.feeds.osv.status, "unknown");
        assert!(out2.package_scan.iter().all(|e| e.status == "failed"));
    }

    /// P1 #3 (b) KEV side: the degradation path after a failed refresh
    /// — a stale cache is status "stale" with the legacy warning; NO
    /// cache at all is status "unknown" with the "tidak tersedia"
    /// warning. Never a silent empty set that reads as "no KEV".
    #[test]
    fn kev_degraded_stale_vs_unknown() {
        // No cache: unknown + the legacy warning text.
        let (set, state, warning) = kev_degraded("kev request failed: timeout".to_string(), None);
        assert!(set.is_empty());
        assert_eq!(state.status, "unknown");
        assert_eq!(state.fetched_at, None);
        assert_eq!(state.count, 0);
        assert!(state.error.as_deref().unwrap().contains("timeout"));
        assert_eq!(
            warning.as_deref(),
            Some("kev feed tidak tersedia: kev request failed: timeout")
        );

        // Stale cache (legacy array shape): used, status "stale",
        // version unknown for the legacy shape, legacy warning text.
        let (set, state, warning) = kev_degraded(
            "kev feed returned status 503".to_string(),
            Some((1_000, r#"["CVE-2021-44228"]"#.to_string())),
        );
        assert!(set.contains("CVE-2021-44228"));
        assert_eq!(state.status, "stale");
        assert_eq!(state.fetched_at, Some(1_000));
        assert_eq!(state.count, 1);
        assert!(state.error.as_deref().unwrap().contains("503"));
        assert_eq!(
            warning.as_deref(),
            Some("kev refresh failed, pakai cache lama")
        );

        // Stale cache (envelope shape): the catalog version is still
        // reported — the caller knows WHICH KEV edition produced the
        // flags even though the refresh failed.
        let (set, state, _) = kev_degraded(
            "x".to_string(),
            Some((
                2_000,
                kev_cache_envelope(&["CVE-2025-55182".to_string()], Some("2026.11.27")),
            )),
        );
        assert!(set.contains("CVE-2025-55182"));
        assert_eq!(state.status, "stale");
        assert_eq!(state.version.as_deref(), Some("2026.11.27"));
    }

    /// P1 #3 (b): the KEV cache roundtrip keeps the catalog version.
    /// Both shapes read: the legacy bare array and the new envelope.
    #[test]
    fn kev_cache_envelope_roundtrip() {
        // Envelope: set + version.
        let json = kev_cache_envelope(
            &["CVE-2021-44228".to_string(), "CVE-2025-55182".to_string()],
            Some("2026.11.27"),
        );
        let (set, version) = parse_kev_cached(&json);
        assert_eq!(set.len(), 2);
        assert!(set.contains("CVE-2021-44228"));
        assert_eq!(version.as_deref(), Some("2026.11.27"));

        // Legacy bare array: set, no version.
        let (set, version) = parse_kev_cached(r#"["CVE-2021-44228"]"#);
        assert_eq!(set.len(), 1);
        assert_eq!(version, None);

        // Corrupted cache: empty set, never a failure.
        let (set, version) = parse_kev_cached("not json");
        assert!(set.is_empty());
        assert_eq!(version, None);

        // Through the store: put envelope, get set + version back.
        let h = TestHarness::new("kevenv");
        h.store.kev_cache_put(&kev_cache_envelope(
            &["CVE-2021-44228".to_string()],
            Some("2026.11.27"),
        ));
        let (fetched_at, cached) = h.store.kev_cache_get().unwrap();
        assert!(fetched_at > 0);
        let (set, version) = parse_kev_cached(&cached);
        assert!(set.contains("CVE-2021-44228"));
        assert_eq!(version.as_deref(), Some("2026.11.27"));
    }

    // -----------------------------------------------------------------
    // Disclosure cases (Tugas 4 / P1)
    // -----------------------------------------------------------------

    fn dc_create_req(channel: &str) -> DisclosureCreateRequest {
        DisclosureCreateRequest {
            channel: channel.to_string(),
            program: None,
            title: Some("XSS di halaman tagihan".to_string()),
            report_ref: Some("rpt_demo".to_string()),
            report_id: None,
            version: "v1".to_string(),
        }
    }

    fn dc_patch(status: Option<&str>) -> DisclosurePatchRequest {
        DisclosurePatchRequest {
            status: status.map(|s| s.to_string()),
            program: None,
            title: None,
            report_id: None,
            version: None,
            consent: None,
            closed_automatically: None,
            policy: None,
        }
    }

    #[test]
    fn disclosure_lifecycle_github_happy_path_until_exportable() {
        let h = TestHarness::new("dcv-happy");
        let deps = h.deps();

        let case = disclosure_case_create(&deps, &dc_create_req("github")).unwrap();
        assert_eq!(case.status, DISCLOSURE_STATUS_DRAFT_READY);
        assert!(
            !case.export.exportable,
            "gerbang ekspor tertutup sejak awal"
        );

        // Kirim privat butuh report_id dulu.
        let e = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                report_id: None,
                status: Some(DISCLOSURE_STATUS_SENT_PRIVATE.into()),
                ..dc_patch(None)
            },
        )
        .unwrap_err();
        assert!(matches!(e, CoreError::BadInput(_)));

        let c = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                report_id: Some("H1-987654".into()),
                status: Some(DISCLOSURE_STATUS_SENT_PRIVATE.into()),
                ..dc_patch(None)
            },
        )
        .unwrap();
        assert_eq!(c.status, DISCLOSURE_STATUS_SENT_PRIVATE);
        assert!(c.submitted_at.is_some());

        let c = disclosure_case_patch(
            &deps,
            &case.id,
            &dc_patch(Some(DISCLOSURE_STATUS_RESPONDED)),
        )
        .unwrap();
        assert_eq!(c.status, DISCLOSURE_STATUS_RESPONDED);

        // Menuju "boleh dipublikasikan" butuh persetujuan versi yang
        // tepat — belum ada consent -> 400.
        let e = disclosure_case_patch(
            &deps,
            &case.id,
            &dc_patch(Some(DISCLOSURE_STATUS_PUBLISHABLE)),
        )
        .unwrap_err();
        assert!(matches!(e, CoreError::BadInput(_)));

        // Persetujuan untuk VERSI LAIN tidak membuang gerbang.
        let _ = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                consent: Some(DisclosureConsentInput {
                    by: "Sekar".into(),
                    version: "v0".into(),
                }),
                ..dc_patch(None)
            },
        )
        .unwrap();
        let e = disclosure_case_patch(
            &deps,
            &case.id,
            &dc_patch(Some(DISCLOSURE_STATUS_PUBLISHABLE)),
        )
        .unwrap_err();
        assert!(matches!(e, CoreError::BadInput(_)));

        // Kebijakan program GitHub belum dicek -> tetap diblokir.
        let consent_v1 = DisclosurePatchRequest {
            consent: Some(DisclosureConsentInput {
                by: "Sekar".into(),
                version: "v1".into(),
            }),
            ..dc_patch(None)
        };
        let _c = disclosure_case_patch(&deps, &case.id, &consent_v1).unwrap();
        let e = disclosure_case_export(&deps, &case.id).unwrap_err();
        assert!(matches!(e, CoreError::Conflict(ref m) if m.contains("kebijakan program")));

        // Cek kebijakan program (bukan tenggat generik) -> terbuka.
        let c = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                policy: Some(DisclosurePolicyInput {
                    permits: true,
                    note: Some("program policy permits disclosure after fix".into()),
                }),
                status: Some(DISCLOSURE_STATUS_PUBLISHABLE.into()),
                ..dc_patch(None)
            },
        )
        .unwrap();
        assert_eq!(c.status, DISCLOSURE_STATUS_PUBLISHABLE);
        assert!(c.export.exportable);
        assert!(c.export.blockers.is_empty());

        // Ganti versi laporan -> persetujuan lama tidak berlaku lagi.
        let c = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                version: Some("v2".into()),
                ..dc_patch(None)
            },
        )
        .unwrap();
        assert!(!c.export.exportable);
        assert!(c.export.blockers.iter().any(|b| b.contains("versi lain")));
    }

    /// TES PENERIMAAN WAJIB: laporan privat yang ditutup otomatis
    /// TIDAK BOLEH berubah jadi publik — transisi status ditolak keras,
    /// gerbang ekspor memblokir, dan penanda auto-close sticky.
    #[test]
    fn disclosure_auto_closed_private_case_never_becomes_public() {
        let h = TestHarness::new("dcv-autoclosed");
        let deps = h.deps();

        let case = disclosure_case_create(&deps, &dc_create_req("github")).unwrap();
        let _ = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                report_id: Some("H1-123456".into()),
                status: Some(DISCLOSURE_STATUS_SENT_PRIVATE.into()),
                ..dc_patch(None)
            },
        )
        .unwrap();
        let _ = disclosure_case_patch(
            &deps,
            &case.id,
            &dc_patch(Some(DISCLOSURE_STATUS_RESPONDED)),
        )
        .unwrap();
        let _ = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                consent: Some(DisclosureConsentInput {
                    by: "Sekar".into(),
                    version: "v1".into(),
                }),
                policy: Some(DisclosurePolicyInput {
                    permits: true,
                    note: None,
                }),
                ..dc_patch(None)
            },
        )
        .unwrap();

        // Platform menutup kasus secara otomatis.
        let c = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                closed_automatically: Some(true),
                ..dc_patch(None)
            },
        )
        .unwrap();
        assert!(c.closed_automatically);
        assert!(!c.export.exportable);
        assert!(c
            .export
            .blockers
            .iter()
            .any(|b| b.contains("ditutup otomatis")));

        // Transisi ke "boleh dipublikasikan" DITOLAK KERAS (409).
        let e = disclosure_case_patch(
            &deps,
            &case.id,
            &dc_patch(Some(DISCLOSURE_STATUS_PUBLISHABLE)),
        )
        .unwrap_err();
        assert!(matches!(e, CoreError::Conflict(ref m) if m.contains("ditutup otomatis")));

        // Gerbang ekspor juga memblokir (409), apa pun field lainnya.
        let e = disclosure_case_export(&deps, &case.id).unwrap_err();
        assert!(matches!(e, CoreError::Conflict(ref m) if m.contains("ditutup otomatis")));

        // Penanda auto-close sticky: tidak bisa di-unset.
        let e = disclosure_case_patch(
            &deps,
            &case.id,
            &DisclosurePatchRequest {
                closed_automatically: Some(false),
                ..dc_patch(None)
            },
        )
        .unwrap_err();
        assert!(matches!(e, CoreError::Conflict(_)));

        // Status kasus tetap privat — tidak pernah berubah jadi publik.
        let c = disclosure_case_get(&deps, &case.id).unwrap();
        assert_eq!(c.status, DISCLOSURE_STATUS_RESPONDED);
        assert!(!c.export.exportable);
    }

    #[test]
    fn disclosure_onedoc_doctolib_block_public_export_by_program_rule() {
        let h = TestHarness::new("dcv-blocked-channels");
        let deps = h.deps();

        for channel in ["onedoc", "doctolib"] {
            let case = disclosure_case_create(&deps, &dc_create_req(channel)).unwrap();
            // Lengkapi semua syarat lain supaya SATU-SATUNYA blocker
            // adalah aturan program.
            let _ = disclosure_case_patch(
                &deps,
                &case.id,
                &DisclosurePatchRequest {
                    report_id: Some(format!("{}-42", channel)),
                    status: Some(DISCLOSURE_STATUS_SENT_PRIVATE.into()),
                    ..dc_patch(None)
                },
            )
            .unwrap();
            let _ = disclosure_case_patch(
                &deps,
                &case.id,
                &dc_patch(Some(DISCLOSURE_STATUS_RESPONDED)),
            )
            .unwrap();
            let _ = disclosure_case_patch(
                &deps,
                &case.id,
                &DisclosurePatchRequest {
                    consent: Some(DisclosureConsentInput {
                        by: "Sekar".into(),
                        version: "v1".into(),
                    }),
                    status: Some(DISCLOSURE_STATUS_PUBLISHABLE.into()),
                    ..dc_patch(None)
                },
            )
            .unwrap();

            let c = disclosure_case_get(&deps, &case.id).unwrap();
            assert_eq!(c.status, DISCLOSURE_STATUS_PUBLISHABLE);
            assert!(
                !c.export.exportable,
                "{} tidak boleh diekspor publik",
                channel
            );
            assert!(c
                .export
                .blockers
                .iter()
                .any(|b| b.contains("dilarang oleh aturan program")));
            let e = disclosure_case_export(&deps, &case.id).unwrap_err();
            assert!(matches!(e, CoreError::Conflict(_)));
        }
    }

    #[test]
    fn disclosure_validation_and_transitions() {
        let h = TestHarness::new("dcv-validation");
        let deps = h.deps();

        // Kanal tidak dikenal -> 400.
        let mut bad = dc_create_req("hackerone");
        bad.channel = "hackerone".into();
        assert!(matches!(
            disclosure_case_create(&deps, &bad),
            Err(CoreError::BadInput(_))
        ));

        // version kosong -> 400.
        let mut nov = dc_create_req("github");
        nov.version = "  ".into();
        assert!(matches!(
            disclosure_case_create(&deps, &nov),
            Err(CoreError::BadInput(_))
        ));

        // Body PATCH kosong -> 400.
        let case = disclosure_case_create(&deps, &dc_create_req("github")).unwrap();
        assert!(matches!(
            disclosure_case_patch(&deps, &case.id, &dc_patch(None)),
            Err(CoreError::BadInput(_))
        ));

        // Lompatan status (draf siap -> ditanggapi) -> 400.
        assert!(matches!(
            disclosure_case_patch(
                &deps,
                &case.id,
                &dc_patch(Some(DISCLOSURE_STATUS_RESPONDED))
            ),
            Err(CoreError::BadInput(_))
        ));

        // Status tidak dikenal -> 400.
        assert!(matches!(
            disclosure_case_patch(&deps, &case.id, &dc_patch(Some("dipublikasikan"))),
            Err(CoreError::BadInput(_))
        ));

        // Status sama -> 409.
        assert!(matches!(
            disclosure_case_patch(
                &deps,
                &case.id,
                &dc_patch(Some(DISCLOSURE_STATUS_DRAFT_READY))
            ),
            Err(CoreError::Conflict(_))
        ));

        // Filter list: nilai tidak dikenal -> 400; workspace-scoped.
        assert!(matches!(
            disclosure_case_list(&deps, None, Some("publik"), None),
            Err(CoreError::BadInput(_))
        ));
        assert!(matches!(
            disclosure_case_list(&deps, None, None, Some("gitlab")),
            Err(CoreError::BadInput(_))
        ));
        let listed = disclosure_case_list(&deps, None, None, None).unwrap();
        assert_eq!(listed.workspace, "tester");
        assert_eq!(listed.total, 1);

        // Kasus workspace lain tidak terlihat / tidak bisa di-patch
        // (body PATCH harus berisi supaya cek NotFound yang teruji).
        assert!(matches!(
            disclosure_case_get(&deps, "dsc_nope"),
            Err(CoreError::NotFound(_))
        ));
        assert!(matches!(
            disclosure_case_patch(
                &deps,
                "dsc_nope",
                &DisclosurePatchRequest {
                    title: Some("x".into()),
                    ..dc_patch(None)
                }
            ),
            Err(CoreError::NotFound(_))
        ));
    }
}
