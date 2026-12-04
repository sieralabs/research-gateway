//! In-memory per-route metrics: cache hit/miss, fallback reasons,
//! 429/402 counts, latency p50/p95, and per-day summaries.
//!
//! NO external SaaS, no new dependencies. Counters are keyed by UTC day
//! (YYYY-MM-DD) and by route; latency keeps the most recent samples per
//! route (ring) for percentile reads. Everything lives in process
//! memory: a restart resets the numbers (the daily summary is a
//! rolling in-memory window, not durable analytics).
//!
//! Read it with: GET /v1/research/metrics (any valid agent key; wired in
//! main.rs). The coordinator can also grep the structured log lines
//! (event=cache_hit/cache_miss/fallback_fired/fallback_skipped/upstream_429/
//! upstream_402) emitted from core.rs.

use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Route names (also used as structured-log route tags).
pub const ROUTE_SEARCH: &str = "/v1/research/search";
pub const ROUTE_FETCH: &str = "/v1/research/fetch";
pub const ROUTE_AISA_SEARCH: &str = "/v1/research/aisa/search";
/// X (Twitter) coverage endpoint (Item 5).
pub const ROUTE_SOCIAL_X: &str = "/v1/research/social/x";
/// Web history endpoint (Item 7).
pub const ROUTE_HISTORY: &str = "/v1/research/history";
/// Site map endpoint (Item 7).
pub const ROUTE_MAP: &str = "/v1/research/map";
/// Shared-intel reads (Item 6): evidence list/search/lookup and entity
/// rollup all share one route tag so per-route latency stays comparable.
pub const ROUTE_EVIDENCE_INTEL: &str = "/v1/research/evidence";

/// How many recent latency samples to keep per route for percentiles.
const LATENCY_SAMPLES: usize = 1024;

/// Counters for one route on one UTC day.
#[derive(Default, Clone)]
struct RouteCounters {
    requests: u64,
    cache_hits: u64,
    cache_misses: u64,
    /// 429s this gateway returned to agents (per-agent quota, global
    /// caps, queue timeouts, upstream exhaustion surfaced as 429).
    agent_429: u64,
    /// 429s seen from an upstream provider.
    upstream_429: u64,
    /// 402s seen from an upstream provider (credits exhausted).
    upstream_402: u64,
    fallback_fired: u64,
    /// reason -> count (unconfigured, disallowed_url, ...).
    fallback_skipped: HashMap<String, u64>,
    /// provider -> count (search-public, search-keyed, firecrawl,
    /// cache).
    providers: HashMap<String, u64>,
}

#[derive(Default)]
struct Inner {
    /// UTC day -> route -> counters.
    days: HashMap<String, HashMap<String, RouteCounters>>,
    /// UTC day -> agent -> usage counters (revised #2: per-agent
    /// accounting, never a gate).
    agents: HashMap<String, HashMap<String, AgentCounters>>,
    /// Most recent latency samples (micros) per route, all days.
    latency: HashMap<String, VecDeque<u64>>,
}

/// Per-agent daily usage (accounting only).
#[derive(Default, Clone)]
struct AgentCounters {
    requests: u64,
    /// Times the agent crossed the 10/min per-route reference rate.
    over_rate: u64,
}

pub struct Metrics {
    inner: Mutex<Inner>,
}

/// UTC date as YYYY-MM-DD (civil-from-days; no chrono dependency).
fn utc_today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Nearest-rank percentile of an ASCENDING-sorted list. Returns 0 for an
/// empty list.
fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (p / 100.0 * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

impl Metrics {
    pub fn new() -> Metrics {
        Metrics {
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Run `f` against today's counters for `route`. Never panics on
    /// lock failure (silently drops the sample; metrics are best-effort).
    fn with_route(&self, route: &str, f: impl FnOnce(&mut RouteCounters)) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let day = inner
            .days
            .entry(utc_today())
            .or_default()
            .entry(route.to_string())
            .or_default();
        f(day);
        // Keep the map bounded: only the last ~35 days matter.
        if inner.days.len() > 35 {
            let mut days: Vec<String> = inner.days.keys().cloned().collect();
            days.sort_unstable();
            while days.len() > 35 {
                let oldest = days.remove(0);
                inner.days.remove(&oldest);
            }
        }
    }

    /// Run `f` against today's per-agent counters (best-effort).
    fn with_agent(&self, agent: &str, f: impl FnOnce(&mut AgentCounters)) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let counters = inner
            .agents
            .entry(utc_today())
            .or_default()
            .entry(agent.to_string())
            .or_default();
        f(counters);
        if inner.agents.len() > 35 {
            let mut days: Vec<String> = inner.agents.keys().cloned().collect();
            days.sort_unstable();
            while days.len() > 35 {
                let oldest = days.remove(0);
                inner.agents.remove(&oldest);
            }
        }
    }

    /// One authenticated request by `agent` on `route` (revised #2:
    /// per-agent usage is accounting, not a gate).
    pub fn record_agent_request(&self, agent: &str, _route: &str) {
        self.with_agent(agent, |c| c.requests += 1);
    }

    /// `agent` crossed the 10/min per-route reference rate (recorded,
    /// never enforced).
    pub fn record_agent_over_rate(&self, agent: &str, _route: &str) {
        self.with_agent(agent, |c| c.over_rate += 1);
    }

    /// A request reached the route (recorded by the auth middleware).
    pub fn record_request(&self, route: &str) {
        self.with_route(route, |c| c.requests += 1);
    }

    /// Cache hit or miss on the fetch route.
    pub fn record_cache(&self, route: &str, hit: bool) {
        self.with_route(route, |c| {
            if hit {
                c.cache_hits += 1;
            } else {
                c.cache_misses += 1;
            }
        });
    }

    /// A 429 this gateway returned to an agent.
    pub fn record_agent_429(&self, route: &str) {
        self.with_route(route, |c| c.agent_429 += 1);
    }

    /// A 429 seen from an upstream provider.
    pub fn record_upstream_429(&self, route: &str) {
        self.with_route(route, |c| c.upstream_429 += 1);
    }

    /// A 402 seen from an upstream provider (credits exhausted).
    pub fn record_upstream_402(&self, route: &str) {
        self.with_route(route, |c| c.upstream_402 += 1);
    }

    /// The Firecrawl fallback scrape actually fired; `reason` says why
    /// (search_inadequate | search_failed).
    pub fn record_fallback_fired(&self, route: &str, reason: &str) {
        self.with_route(route, |c| c.fallback_fired += 1);
        // Reason detail goes to the structured log; the counter is the
        // useful in-memory aggregate.
        tracing::info!(
            route = route,
            event = "fallback_fired",
            reason = reason,
            "metrics"
        );
    }

    /// The fallback was considered and NOT fired; `reason` says why
    /// (unconfigured | disallowed_url).
    pub fn record_fallback_skipped(&self, route: &str, reason: &str) {
        self.with_route(route, |c| {
            *c.fallback_skipped.entry(reason.to_string()).or_insert(0) += 1;
        });
        tracing::info!(
            route = route,
            event = "fallback_skipped",
            reason = reason,
            "metrics"
        );
    }

    /// Which provider produced a successful outcome.
    pub fn record_provider(&self, route: &str, provider: &str) {
        self.with_route(route, |c| {
            *c.providers.entry(provider.to_string()).or_insert(0) += 1;
        });
    }

    /// Record one latency sample (micros) for `route`.
    pub fn record_latency(&self, route: &str, micros: u64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let q = inner.latency.entry(route.to_string()).or_default();
        if q.len() == LATENCY_SAMPLES {
            q.pop_front();
        }
        q.push_back(micros);
    }

    /// JSON snapshot: the most recent `days` UTC days of per-route
    /// counters plus current p50/p95 latency per route. Read by the
    /// GET /v1/research/metrics endpoint.
    pub fn snapshot(&self, days: usize) -> serde_json::Value {
        let Ok(inner) = self.inner.lock() else {
            return json!({});
        };
        let mut day_keys: Vec<&String> = inner.days.keys().collect();
        day_keys.sort_unstable();
        let start = day_keys.len().saturating_sub(days);
        let days_json: Vec<serde_json::Value> = day_keys[start..]
            .iter()
            .rev()
            .map(|day| {
                let routes = inner
                    .days
                    .get(*day)
                    .map(|routes| {
                        routes
                            .iter()
                            .map(|(route, c)| {
                                (
                                    route.clone(),
                                    json!({
                                        "requests": c.requests,
                                        "cache_hits": c.cache_hits,
                                        "cache_misses": c.cache_misses,
                                        "agent_429": c.agent_429,
                                        "upstream_429": c.upstream_429,
                                        "upstream_402": c.upstream_402,
                                        "fallback_fired": c.fallback_fired,
                                        "fallback_skipped": c.fallback_skipped,
                                        "providers": c.providers,
                                    }),
                                )
                            })
                            .collect::<serde_json::Map<String, serde_json::Value>>()
                    })
                    .unwrap_or_default();
                let agents = inner
                    .agents
                    .get(*day)
                    .map(|agents| {
                        agents
                            .iter()
                            .map(|(agent, c)| {
                                (
                                    agent.clone(),
                                    json!({
                                        "requests": c.requests,
                                        "over_reference_rate": c.over_rate,
                                    }),
                                )
                            })
                            .collect::<serde_json::Map<String, serde_json::Value>>()
                    })
                    .unwrap_or_default();
                json!({"date": day, "routes": routes, "agents": agents})
            })
            .collect();

        let latency: serde_json::Map<String, serde_json::Value> = inner
            .latency
            .iter()
            .map(|(route, samples)| {
                let mut sorted: Vec<u64> = samples.iter().copied().collect();
                sorted.sort_unstable();
                let v = json!({
                    "samples": sorted.len(),
                    "p50_us": percentile(&sorted, 50.0),
                    "p95_us": percentile(&sorted, 95.0),
                });
                (route.clone(), v)
            })
            .collect();

        json!({
            "today": utc_today(),
            "days": days_json,
            "latency": latency,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_per_route() {
        let m = Metrics::new();
        m.record_request(ROUTE_SEARCH);
        m.record_request(ROUTE_SEARCH);
        m.record_agent_429(ROUTE_SEARCH);
        m.record_cache(ROUTE_FETCH, true);
        m.record_cache(ROUTE_FETCH, false);
        m.record_upstream_429(ROUTE_FETCH);
        m.record_upstream_402(ROUTE_FETCH);
        m.record_fallback_fired(ROUTE_FETCH, "search_inadequate");
        m.record_fallback_skipped(ROUTE_FETCH, "unconfigured");
        m.record_fallback_skipped(ROUTE_FETCH, "unconfigured");
        m.record_provider(ROUTE_SEARCH, "search-public");
        m.record_agent_request("fable", ROUTE_SEARCH);
        m.record_agent_request("fable", ROUTE_FETCH);
        m.record_agent_request("fable", ROUTE_FETCH);
        m.record_agent_over_rate("fable", ROUTE_FETCH);

        let snap = m.snapshot(7);
        assert_eq!(snap["today"], json!(utc_today()));
        let today = &snap["days"][0];
        assert_eq!(today["date"], json!(utc_today()));
        assert_eq!(today["routes"][ROUTE_SEARCH]["requests"], json!(2));
        assert_eq!(today["routes"][ROUTE_SEARCH]["agent_429"], json!(1));
        assert_eq!(
            today["routes"][ROUTE_SEARCH]["providers"]["search-public"],
            json!(1)
        );
        assert_eq!(today["routes"][ROUTE_FETCH]["cache_hits"], json!(1));
        assert_eq!(today["routes"][ROUTE_FETCH]["cache_misses"], json!(1));
        assert_eq!(today["routes"][ROUTE_FETCH]["upstream_429"], json!(1));
        assert_eq!(today["routes"][ROUTE_FETCH]["upstream_402"], json!(1));
        assert_eq!(today["routes"][ROUTE_FETCH]["fallback_fired"], json!(1));
        assert_eq!(
            today["routes"][ROUTE_FETCH]["fallback_skipped"]["unconfigured"],
            json!(2)
        );
        // Per-agent usage (revised #2): accounting only.
        assert_eq!(today["agents"]["fable"]["requests"], json!(3));
        assert_eq!(today["agents"]["fable"]["over_reference_rate"], json!(1));
    }

    #[test]
    fn percentile_nearest_rank() {
        // 1..=100 ascending: p50 = 50, p95 = 95.
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&sorted, 50.0), 50);
        assert_eq!(percentile(&sorted, 95.0), 95);
        assert_eq!(percentile(&[], 50.0), 0);
        assert_eq!(percentile(&[7], 50.0), 7);
        assert_eq!(percentile(&[7], 95.0), 7);
    }

    #[tokio::test]
    async fn latency_ring_bounded_and_sorted_on_read() {
        let m = Metrics::new();
        for i in 0..(LATENCY_SAMPLES + 100) {
            m.record_latency(ROUTE_FETCH, (i % 500) as u64);
        }
        let snap = m.snapshot(1);
        let lat = &snap["latency"][ROUTE_FETCH];
        assert_eq!(lat["samples"], json!(LATENCY_SAMPLES));
        assert!(lat["p50_us"].as_u64().unwrap() <= lat["p95_us"].as_u64().unwrap());
        assert!(lat["p95_us"].as_u64().unwrap() > 0);
    }
}
