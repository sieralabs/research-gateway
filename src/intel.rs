//! Shared intel — Item 6 of the coverage/intel lane.
//!
//! Three deterministic guarantees, no LLM anywhere:
//!
//! 1. **Sharing is per row and opt-in.** Evidence is private by default
//!    (`visibility = "private"`). A row explicitly shared as `team`
//!    becomes readable by every valid agent key; the owning workspace
//!    keeps ownership, so only the owner can re-share, edit or delete it.
//!    Reads take a scope: `own` (mine), `team` (other agents' shared rows)
//!    or `all` (both, the default), and every read is scoped in SQL —
//!    never filtered after the fact.
//! 2. **Word search.** `q=` splits into words that must ALL match (FTS5,
//!    with a LIKE fallback when the index is unavailable), plus `entity=`
//!    and `source=` filters, instead of the old phrase-only match.
//! 3. **Entity rollup.** `GET /v1/research/entity/{name}` gathers evidence
//!    tagged with the entity (after alias resolution) and the caller's
//!    monitors/findings for it; `POST /v1/research/entities/merge` folds
//!    one entity into another ("ACME Inc" -> "acme.com") in one
//!    transaction and records the alias.
//!
//! `evidence?url=a,b` resolves bookmarked URLs straight to evidence ids —
//! the lookup a triager makes when a report cites a URL rather than an id.

use serde::{Deserialize, Serialize};

use crate::core::{CoreError, Deps};
use crate::metrics::ROUTE_EVIDENCE_INTEL;
use crate::store::{
    EntityCounts, IntelFilter, IntelHit, EVIDENCE_SCOPE_ALL, EVIDENCE_SCOPE_OWN,
    EVIDENCE_SCOPE_TEAM, EVIDENCE_VISIBILITY_PRIVATE, EVIDENCE_VISIBILITY_TEAM,
};

/// Default/maximum rows for the intel reads (same bounds as the evidence
/// list, so one client limit applies everywhere).
pub const INTEL_DEFAULT_LIMIT: u32 = 20;
pub const INTEL_MAX_LIMIT: u32 = 100;
/// Hard cap on how many comma-separated URLs one lookup may carry.
pub const URL_LOOKUP_MAX: usize = 50;

/// Everything the evidence list/search endpoints accept, already parsed.
#[derive(Debug, Clone, Default)]
pub struct IntelParams {
    pub limit: Option<u32>,
    pub since: Option<i64>,
    pub scope: Option<String>,
    pub entity: Option<String>,
    pub source: Option<String>,
    /// Exact host filter (no subdomain wildcard).
    pub host: Option<String>,
    /// Case-insensitive URL/path substring filter.
    pub url_filter: Option<String>,
    pub q: Option<String>,
    /// Exact-URL lookup: lists EVERY stored version of these URLs.
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntelOutcome {
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub total: usize,
    pub results: Vec<IntelHit>,
    /// URL lookup only: the URLs that resolved (lowercased, in request
    /// order) and the ones with no visible evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntityOutcome {
    /// Canonical entity after alias resolution.
    pub entity: String,
    pub scope: String,
    pub total: usize,
    pub results: Vec<IntelHit>,
    /// The caller's own monitors/findings for this entity (never team
    /// data: monitors and findings are not shared).
    pub counts: EntityCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntityMergeOutcome {
    pub from: String,
    pub into: String,
    pub evidence_retagged: usize,
    pub aliases_repointed: usize,
}

/// Validate a scope value; None means the `all` default.
pub(crate) fn parse_scope(raw: Option<&str>) -> Result<String, CoreError> {
    let scope = raw.map(str::trim).unwrap_or("");
    Ok(match scope {
        "" | EVIDENCE_SCOPE_ALL => EVIDENCE_SCOPE_ALL,
        EVIDENCE_SCOPE_OWN => EVIDENCE_SCOPE_OWN,
        EVIDENCE_SCOPE_TEAM => EVIDENCE_SCOPE_TEAM,
        other => {
            return Err(CoreError::BadInput(format!(
                "scope must be own, team or all (got {})",
                other
            )))
        }
    }
    .to_string())
}

pub(crate) fn parse_limit(raw: Option<u32>) -> Result<u32, CoreError> {
    match raw {
        None => Ok(INTEL_DEFAULT_LIMIT),
        Some(l) if (1..=INTEL_MAX_LIMIT).contains(&l) => Ok(l),
        Some(_) => Err(CoreError::BadInput(format!(
            "limit must be between 1 and {}",
            INTEL_MAX_LIMIT
        ))),
    }
}

/// Split `evidence?url=a,b,c` into trimmed URLs, rejecting empty entries
/// and anything that is not an absolute http(s) URL, and cap the count.
pub(crate) fn parse_urls(raw: &str) -> Result<Vec<String>, CoreError> {
    let urls: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .collect();
    if urls.is_empty() {
        return Err(CoreError::BadInput(
            "url must list at least one absolute http(s) URL".into(),
        ));
    }
    if urls.len() > URL_LOOKUP_MAX {
        return Err(CoreError::BadInput(format!(
            "url accepts at most {} comma-separated URLs",
            URL_LOOKUP_MAX
        )));
    }
    for u in &urls {
        if !crate::history::valid_cdx_url(u) {
            return Err(CoreError::BadInput(format!(
                "url entry is not an absolute http(s) URL: {}",
                u
            )));
        }
    }
    Ok(urls)
}

/// Resolve the raw `entity` value of a request to the canonical name of
/// the caller, or `None` when the field is absent or blank (leave the tag
/// unchanged). Aliases resolve to their canonical target before writing.
fn resolve_entity(deps: &Deps<'_>, entity: Option<&str>) -> Option<Option<String>> {
    entity.map(|raw| {
        let raw = raw.trim();
        if raw.is_empty() {
            None
        } else {
            Some(deps.store.entity_resolve(deps.agent, raw))
        }
    })
}

/// Apply sharing/entity to one already-saved row (shared intel). Called
/// after create and from the patch wrapper; `share` is validated by
/// `parse_share` before this runs, so a bad value never reaches the DB.
pub fn apply_intel_meta(
    deps: &Deps<'_>,
    id: &str,
    share: Option<&str>,
    entity: Option<&str>,
) -> Result<(), CoreError> {
    let share = parse_share(share)?;
    let entity = resolve_entity(deps, entity);
    if deps
        .store
        .evidence_set_intel_meta(
            deps.agent,
            id,
            share.as_deref(),
            entity.as_ref().map(|e| e.as_deref()),
        )
        .map_err(store_err)?
    {
        Ok(())
    } else {
        Err(CoreError::NotFound(format!("evidence {} not found", id)))
    }
}

/// Create body = the existing manual-evidence body plus the two shared
/// intel fields, flattened so the old shape keeps working unchanged.
#[derive(Debug, Deserialize)]
pub struct EvidenceCreateExt {
    #[serde(flatten)]
    pub base: crate::core::EvidenceManualRequest,
    #[serde(default)]
    pub share: Option<String>,
    #[serde(default)]
    pub entity: Option<String>,
}

/// Patch body = the existing patch body plus share/entity. A patch that
/// carries ONLY share/entity skips the metadata update (which requires at
/// least one metadata field) but still enforces ownership.
#[derive(Debug, Deserialize)]
pub struct EvidencePatchExt {
    #[serde(flatten)]
    pub base: crate::core::EvidencePatchRequest,
    #[serde(default)]
    pub share: Option<String>,
    #[serde(default)]
    pub entity: Option<String>,
}

/// Validate + apply a patch that may also change sharing/entity.
pub fn patch_with_intel(
    deps: &Deps<'_>,
    id: &str,
    ext: &EvidencePatchExt,
) -> Result<crate::store::Evidence, CoreError> {
    let has_meta =
        ext.base.title.is_some() || ext.base.snippet.is_some() || ext.base.program.is_some();
    let share = parse_share(ext.share.as_deref())?;
    let entity = resolve_entity(deps, ext.entity.as_deref());
    if !has_meta && share.is_none() && entity.is_none() {
        return Err(CoreError::BadInput(
            "body must include at least one of title, snippet, program, share, or entity".into(),
        ));
    }
    // Text, share level and entity commit in ONE owner-scoped transaction:
    // a reader sees the old text while the row is private, or the new text
    // once it is shared — never the pre-sanitised text on a row that is
    // already shared. It also proves ownership: a teammate may read a
    // shared row but never patch (or re-share) it.
    let applied = deps
        .store
        .evidence_patch_intel(
            deps.agent,
            id,
            ext.base.title.as_deref().map(str::trim),
            ext.base.snippet.as_deref().map(str::trim),
            ext.base.program.as_deref().map(str::trim),
            share.as_deref(),
            entity.as_ref().map(|e| e.as_deref()),
        )
        .map_err(store_err)?;
    if !applied {
        return Err(CoreError::NotFound(format!("evidence {} not found", id)));
    }
    deps.store
        .evidence_get(id)
        .ok_or_else(|| CoreError::NotFound(format!("evidence {} not found", id)))
}

fn store_err(e: String) -> CoreError {
    CoreError::upstream(format!("evidence store failure: {}", e))
}

/// GET /v1/research/evidence — one entry point for three reads:
/// exact-URL lookup (`url=`), word search (`q=`), or a plain scoped list.
/// `url` wins over `q`, and both ignore `workspace` (always the caller's
/// own workspace plus explicitly shared rows).
pub fn intel_read(deps: &Deps<'_>, params: &IntelParams) -> Result<IntelOutcome, CoreError> {
    let scope = parse_scope(params.scope.as_deref())?;
    let limit = parse_limit(params.limit)?;
    let entity = params
        .entity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| deps.store.entity_resolve(deps.agent, s));
    let source = params
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(raw) = params.url.as_deref().filter(|s| !s.trim().is_empty()) {
        let urls = parse_urls(raw)?;
        // Every stored version of each URL (Item 6 #4), not the newest
        // only: one page can hold several captures over time.
        let mut results: Vec<IntelHit> = Vec::new();
        let mut matched: Vec<String> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for u in &urls {
            let mut versions = deps
                .store
                .evidence_versions_by_url(deps.agent, &scope, u, limit)
                .map_err(store_err)?;
            if versions.is_empty() {
                missing.push(u.clone());
            } else {
                matched.push(u.clone());
                results.append(&mut versions);
            }
        }
        let total = results.len();
        return Ok(IntelOutcome {
            scope,
            q: None,
            engine: None,
            entity,
            source,
            total,
            results,
            matched: Some(matched),
            missing: Some(missing),
        });
    }

    match params.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => {
            let filter = IntelFilter {
                entity: entity.as_deref(),
                source: source.as_deref(),
                host: params.host.as_deref(),
                url: params.url_filter.as_deref(),
                ..IntelFilter::new(&scope)
            };
            let (results, total, engine) = deps
                .store
                .evidence_search_ranked(deps.agent, &filter, q, limit)
                .map_err(store_err)?;
            deps.metrics.record_provider(ROUTE_EVIDENCE_INTEL, engine);
            Ok(IntelOutcome {
                scope,
                q: Some(q.to_string()),
                engine: Some(engine),
                entity,
                source,
                total,
                results,
                matched: None,
                missing: None,
            })
        }
        None => {
            let filter = IntelFilter {
                since: params.since,
                entity: entity.as_deref(),
                source: source.as_deref(),
                host: params.host.as_deref(),
                url: params.url_filter.as_deref(),
                ..IntelFilter::new(&scope)
            };
            let (results, total) = deps
                .store
                .evidence_list_visible(deps.agent, &filter, limit)
                .map_err(store_err)?;
            Ok(IntelOutcome {
                scope,
                q: None,
                engine: None,
                entity,
                source,
                total,
                results,
                matched: None,
                missing: None,
            })
        }
    }
}

/// GET /v1/research/entity/{name} — alias-resolved rollup.
pub fn entity_rollup(
    deps: &Deps<'_>,
    name: &str,
    limit: Option<u32>,
    scope: Option<&str>,
) -> Result<EntityOutcome, CoreError> {
    let raw = name.trim();
    if raw.is_empty() {
        return Err(CoreError::BadInput("entity name is required".into()));
    }
    if raw.len() > 200 {
        return Err(CoreError::BadInput(
            "entity name is too long (max 200)".into(),
        ));
    }
    let entity = deps.store.entity_resolve(deps.agent, raw);
    let scope = parse_scope(scope)?;
    let limit = parse_limit(limit)?;
    let (results, total) = deps
        .store
        .evidence_list_visible(
            deps.agent,
            &IntelFilter {
                entity: Some(&entity),
                ..IntelFilter::new(&scope)
            },
            limit,
        )
        .map_err(store_err)?;
    let counts = deps
        .store
        .entity_counts(deps.agent, &entity)
        .map_err(store_err)?;
    Ok(EntityOutcome {
        entity,
        scope,
        total,
        results,
        counts,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct EntityMergeRequest {
    pub from: String,
    pub into: String,
}

/// POST /v1/research/entities/merge.
pub fn entity_merge(
    deps: &Deps<'_>,
    req: &EntityMergeRequest,
) -> Result<EntityMergeOutcome, CoreError> {
    let from = req.from.trim();
    let into = req.into.trim();
    if from.is_empty() || into.is_empty() {
        return Err(CoreError::BadInput(
            "from and into are both required".into(),
        ));
    }
    if from.len() > 200 || into.len() > 200 {
        return Err(CoreError::BadInput(
            "entity names are too long (max 200)".into(),
        ));
    }
    let (evidence_retagged, aliases_repointed) = deps
        .store
        .entity_merge(deps.agent, from, into)
        .map_err(|e| match e.as_str() {
            "from and into must differ" => CoreError::BadInput(e),
            _ => store_err(e),
        })?;
    Ok(EntityMergeOutcome {
        from: from.to_lowercase(),
        into: into.to_lowercase(),
        evidence_retagged,
        aliases_repointed,
    })
}

/// Normalize a share value from a request body; None means "leave as is".
pub(crate) fn parse_share(raw: Option<&str>) -> Result<Option<String>, CoreError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(EVIDENCE_VISIBILITY_PRIVATE) => Ok(Some(EVIDENCE_VISIBILITY_PRIVATE.into())),
        Some(EVIDENCE_VISIBILITY_TEAM) => Ok(Some(EVIDENCE_VISIBILITY_TEAM.into())),
        Some(other) => Err(CoreError::BadInput(format!(
            "share must be {} or {} (got {})",
            EVIDENCE_VISIBILITY_PRIVATE, EVIDENCE_VISIBILITY_TEAM, other
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_defaults_to_all_and_rejects_junk() {
        assert_eq!(parse_scope(None).unwrap(), EVIDENCE_SCOPE_ALL);
        assert_eq!(parse_scope(Some(" ")).unwrap(), EVIDENCE_SCOPE_ALL);
        assert_eq!(parse_scope(Some("own")).unwrap(), EVIDENCE_SCOPE_OWN);
        assert_eq!(parse_scope(Some("team")).unwrap(), EVIDENCE_SCOPE_TEAM);
        assert!(matches!(
            parse_scope(Some("everyone")),
            Err(CoreError::BadInput(_))
        ));
    }

    #[test]
    fn share_values_are_explicit() {
        assert_eq!(parse_share(None).unwrap(), None);
        assert_eq!(
            parse_share(Some("team")).unwrap().as_deref(),
            Some(EVIDENCE_VISIBILITY_TEAM)
        );
        assert!(matches!(
            parse_share(Some("public")),
            Err(CoreError::BadInput(_))
        ));
    }

    #[test]
    fn url_list_parsing_is_strict_and_capped() {
        let urls = parse_urls("https://a.example/x, https://b.example/y").expect("valid");
        assert_eq!(urls.len(), 2);
        assert!(matches!(parse_urls(" , "), Err(CoreError::BadInput(_))));
        assert!(matches!(
            parse_urls("ftp://a.example/x"),
            Err(CoreError::BadInput(_))
        ));
        let many = (0..URL_LOOKUP_MAX + 1)
            .map(|i| format!("https://a.example/{}", i))
            .collect::<Vec<_>>()
            .join(",");
        assert!(matches!(parse_urls(&many), Err(CoreError::BadInput(_))));
    }

    #[test]
    fn limits_are_bounded() {
        assert_eq!(parse_limit(None).unwrap(), INTEL_DEFAULT_LIMIT);
        assert!(parse_limit(Some(INTEL_MAX_LIMIT)).is_ok());
        assert!(parse_limit(Some(INTEL_MAX_LIMIT + 1)).is_err());
    }
}
