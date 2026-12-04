# IMPL REPORT — Research gateway: ALL 5 improvements (#1-#5)

Scope expansion (user order 28 Nov ~15:20 WIB). Stages implemented in order;
one section per stage below, each with its own `cargo test` run and local
commit. Repo is local-only (no remote, no push). Service NOT restarted by
this agent — the coordinator deploys after tests pass.

---

## Stage #1 — Firecrawl maximal Free-tier fallback scrape — DONE

- Commit: `b62ca15` (with IMPL-REPORT-maximal-firecrawl.md for full detail).
- `FirecrawlScrapeBody` upgraded from `{url, formats:["markdown"]}` to the
  maximal Free-tier v2 body, every option verified against the official
  docs.firecrawl.dev scrape endpoint reference + pricing page:
  `onlyMainContent:false`, `maxAge:0` (always fresh), `waitFor:5000`,
  `timeout:120000`, `blockAds:true`, `removeBase64Images:true` (the real
  API field name; the brief's "removeBase64" does not exist),
  `proxy:"auto"` (docs: enhanced/auto proxies carry no credit surcharge).
- reqwest client timeout raised 60 s → 150 s (covers the 120 s Firecrawl
  timeout + margin).
- Guardrails kept intact: markdown only; no `actions` (read-only);
  fallback-only-when-Keenable-fails; max 2 parallel; credits 150/agent +
  900/cycle; 402 never retried; allowlist untouched.
- Honest cost: credits unchanged (1 credit/page on every plan, none of the
  options surcharged); time per fallback scrape materially worse by design
  (fresh fetch + 5 s wait, worst case 120 s).
- Tests: `cargo test` 2/2 passed (exact serialized body incl. absence of
  `actions`; timeout-margin assertion). Build 0 warnings.
- Runbook line appended 2026-11-28 15:22 WIB.
- Unverified: whether Firecrawl cache hits are billed differently (docs
  describe maxAge as a speed lever only); live API behavior (no live calls
  made — coordinator deploys).

---

## Stage #2 — KEY ROTATION, no new limits (REVISED 28 Nov ~15:22 WIB) — DONE

**Cancellation:** the original stage #2 (global limits, commit a1f7cbe)
was CANCELLED by user order and reverted fully with `git revert`
(commit c1cb56f): no Keenable parallel limit, no bounded queues, no
keyed-overflow-only-on-429 policy. User's words: "jangan ada
batasan-batasan, nanti pusing lagi; maksimalkan dari API key yang ada
aja; kalau udah habis ganti key."

### What replaced it
1. **Firecrawl key rotation** (src/upstream.rs): the client now takes a
   LIST of keys (FIRECRAWL_API_KEY, then FIRECRAWL_API_KEY_2 — both
   verified present in /root/research-gateway.env; values never read
   into any output). On 402 the key is marked exhausted for the
   billing cycle and the next key is tried immediately; the SAME key is
   never retried after its own 402 until the cycle (YYYY-MM) changes or
   the process restarts — the "never retry a 402" guardrail is kept
   per key. On 429 the next key is tried immediately (separate rate
   bucket); when ALL keys are rate-limited the FIRST observed
   Retry-After is returned to the agent — upstream Retry-After is
   always honored, never ignored. Transport/timeout/status errors are
   key-independent and surface as-is (no pointless rotation). When every
   key is exhausted the agent gets a single 429 "quota exhausted (402,
   all keys)" — agents never see an error while any key works.
2. **Quotas are metrics-only, never hard blocks:**
   - Firecrawl credit reservation (150/agent, 900/cycle) became
     `Store::record_firecrawl_credit` — pure accounting (atomic
     increment kept); caps remain ONLY as reference numbers reported by
     the metrics endpoint.
   - Per-agent per-route 10/min became `AuthState::count_route_rate`:
     every request is counted and ALLOWED; crossing the reference rate
     is recorded as a metric (`over_reference_rate`), never a 429.
   - The metrics snapshot now carries per-agent usage, and the
     /v1/research/metrics response shows the ACTIVE Firecrawl key
     (label like "firecrawl-2") + per-key exhausted flags (labels only,
     never key values).
3. **No new limits anywhere.** The pre-existing mechanisms that predate
   this whole task are unchanged: the upstream Keenable 5/sec + 800/hour
   keyless-protection caps and the Firecrawl 5/min + 2-parallel scrape
   slot. Interpretation (stated plainly): the user's order cancels OUR
   self-imposed blocks from a1f7cbe and converts quota gates to
   accounting; the pre-existing caps were kept because they exist to
   stay under Keenable's real 1,000/hour keyless limit and Firecrawl's
   Free concurrency, i.e. they respect UPSTREAM limits (same spirit as
   "respect Retry-After"). If the coordinator wants those gone too,
   they are two small deletions in auth.rs.

### QA (rotation proof, no live upstream needed)
Unit tests simulate the exhausted-key/402 scenario the brief asks for:
`rotation_switches_key_on_402_without_error` (key 1 -> 402, gateway
switches to key 2, caller gets SUCCESS, key 1 marked exhausted for the
cycle and never retried), `rotation_all_keys_402_reports_quota_exhausted`,
`rotation_respects_retry_after_when_all_keys_rate_limited` (429 ->
switch; all-429 -> Retry-After 30 returned), rotation skipping on
transport errors, and the no-keys/unconfigured case. Metrics tests
assert the per-agent map and reference-rate flags appear in the daily
snapshot; the endpoint shows active key + exhausted flags.

### Honest tradeoff (accepted by user order)
Without hard blocks, one heavy-research agent CAN drain a Firecrawl key
faster and skew per-agent usage; with 2 keys the practical ceiling per
cycle is ~2,000 credits before ALL keys 402 (each key 1,000 Free).
That is the user's explicit order: maximize the keys, switch when
exhausted, never gate agents. The metrics endpoint exists precisely so
the coordinator can watch usage and add keys (env file + restart per
docs/restart-runbook.md) before that happens.

### Tests
`cargo test`: **18 passed, 0 failed** (5 new rotation tests + rewritten
metrics-only quota tests + accounting-only store test; the a1f7cbe
limit tests were removed with the revert). Build: 0 warnings.

---

## Stage #3 — Measure bottlenecks, not just uptime — DONE

> Revision note (revised #2): the metrics endpoint was EXTENDED after the
> original stage #3 — the daily snapshot now also carries a per-agent
> `agents` map (requests + over_reference_rate), and the response adds
> `firecrawl_keys` (active rotation key + per-key 402-exhausted flags,
> labels only, never key values) plus cap references marked as
> accounting-only. The middleware no longer generates per-agent 429s
> at all (the 10/min rate is a recorded reference, never a gate); it
> now records per-agent requests + over-reference flags instead. See
> the revised stage #2 section above.

### What was added (no external SaaS, no new dependencies)
1. **`src/metrics.rs`** (new module): in-memory, per-route, per-UTC-day
   counters — requests, cache hits/misses, agent-facing 429s, upstream
   429/402 counts, fallback fired + skip reasons (unconfigured,
   disallowed_url, ...), provider breakdown (keenable-public,
   keenable-keyed, firecrawl, cache) — plus a bounded latency ring
   (last 1024 samples/route) with nearest-rank p50/p95 on read. Days
   map is pruned to ~35 days.
2. **`GET /v1/research/metrics`** (agent-key auth, same middleware and
   per-agent quota as other routes): returns the last 7 UTC days of
   counters, p50/p95 latency per route, and **remaining Firecrawl
   credits** for the current cycle (per-agent remaining vs 150, total
   remaining vs 900) via a new `Store::firecrawl_credit_usage`.
3. **Structured log lines** the coordinator can grep:
   `event=fallback_fired reason=keenable_inadequate|keenable_failed`,
   `event=fallback_skipped reason=unconfigured|disallowed_url`
   (route-tagged), in addition to the existing per-request lines.
4. Instrumentation: middleware records requests + per-agent 429s;
   core.rs records cache hit/miss, provider, upstream 429/402 and
   fallback decisions; handlers record latency and agent-facing 429s
   (single place — no double counting).

### Scope notes
- Metrics are strictly read-only telemetry; they can never fail a
  request (best-effort, lock failures drop the sample).
- In-memory: a restart resets counters. The 24h cache and the SQLite
  credit ledger are untouched.
- Bonus fix found while instrumenting: removed a dead leftover line in
  the Firecrawl path from stage #2 (a second, unused
  `acquire_firecrawl_slot()` binding; the real permit was already held
  — behavior was correct, the line was misleading).

### Tests
`cargo test`: **11 passed, 0 failed** (4 new: counters accumulation +
snapshot shape, nearest-rank percentiles, bounded latency ring, credit
usage snapshot per cycle). Build: 0 warnings.

### Not verifiable here
Live metrics output (needs deploy). The endpoint handler itself is
thin glue over unit-tested pieces; the endpoint response shape was
verified via the snapshot unit test.

---

## Stage #4 — One fetch per URL + max_age_s — DONE

### Singleflight (coalescing identical concurrent fetches)
- New module `src/singleflight.rs`: `Singleflight<T>` — the first
  caller for a key becomes the LEADER and runs the work; concurrent
  callers with the same key become FOLLOWERS and await the leader's
  result (tokio watch channel). No new external dependencies.
- Wired into `core::fetch`: the cache-miss pipeline (SSRF check,
  Keenable public/keyed, Firecrawl fallback) runs through
  `Singleflight<Result<FetchOutcome, CoreError>>` keyed by the URL
  hash — two agents fetching the same URL at the same time trigger ONE
  upstream fetch, result shared (a follower gets the leader's outcome
  as-is, `cached:false`).
- Safety: if the leader is dropped without publishing (panic/abort),
  the channel closes, followers see the error and run the work
  themselves — never a hang. After publishing, the flight is retired,
  so later requests start fresh flights (asserted by test). Lock
  failures degrade to running solo.

### max_age_s (optional freshness bound)
- `FetchRequest.max_age_s` (optional, serde default None):
  - Absent -> behavior 100% unchanged (24h TTL cache).
  - `0` -> live fetch: the cache is skipped entirely (news/deadline
    pages); the fresh result is still cached for later default reads.
  - `1..=86400` -> serve only entries younger than that many seconds.
  - `> 86400` -> 400 bad_input (the cache never holds older entries).
- `Store::cache_get` now takes the effective max-age bound (callers
  pass the request value or the 24h default).

### Notes
- Each coalesced follower still counts as its own request and cache
  miss in metrics, but the provider counter reflects actual upstream
  work (leader only) — metrics stay honest about real bottlenecks.
- The 24h cache TTL itself is unchanged; auth/quotas/SSRF untouched.

### Tests
`cargo test`: **16 passed, 0 failed** (5 new: coalescing of 8
concurrent flights into 1 execution; distinct keys + sequential rerun
freshness; oversized max_age_s rejection; default-TTL cache hit
through core::fetch; max_age_s=0 bypassing even a fresh cache entry —
proved via SSRF failure on a non-resolvable host, no live upstream
HTTP in tests). Build: 0 warnings.

### Not verifiable here
Concurrent coalescing under the real deployed service (needs deploy);
the mechanics are covered by async unit tests.

---

## Stage #5 — Hot reload key: DEFERRED (runbook only) — DONE, no code

Per the brief, hot reload was NOT built. Deliverable:
`docs/restart-runbook.md` — one planned restart + smoke test + rollback,
ready for use before the Solana build (1–5 Dec). Covers:
- Adding a key to /root/research-gateway-keys (format, mode 600, backup
  first, keys never echoed; provider keys go in the .env via systemd
  LoadCredential, not the keys file).
- Build+test BEFORE restart (cargo test must pass first), systemctl
  restart, and what a restart resets (in-memory metrics/singleflight/
  rate windows) vs what survives (SQLite cache + credit ledger).
- Smoke test: /healthz, one search, one fetch, and new-key/removed-key
  auth verification.
- Rollback: keys-file restore from .bak for key mistakes; previous
  binary restore for bad deploys; journalctl triage; stop-fix-start
  for flapping.
No service restart, deploy, or env/keys modification was performed by
this run (coordinator deploys). No tests required for a docs-only
change; `cargo test` remains 16/16 from stage #4.

---

## Final QA — all six agent keys through the running gateway

Method: one search (`{"query":"rust programming language","limit":3}`) +
one fetch (`https://en.wikipedia.org/wiki/Rust_(programming_language)`)
per key, live against the RUNNING deployed gateway (old build — the
coordinator deploys the new code after this report). Keys were read from
/root/research-gateway-keys into shell variables only; no key value was
printed, logged, or written anywhere.

| agent  | search | fetch |
|--------|--------|-------|
| fable  | 200, keenable-public, 3 results | 200, keenable-public, 20000 chars (live, then cached) |
| vibe   | 200, keenable-public, 3 results | 200, cache hit, 20000 chars |
| mlai   | 200, keenable-public, 3 results | 200, cache hit, 20000 chars |
| hunter | 200, keenable-public, 3 results | 200, cache hit, 20000 chars |
| amunisi| 200, keenable-public, 3 results | 200, cache hit, 20000 chars |
| sekar  | 200, keenable-public, 3 results | 200, cache hit, 20000 chars |

**All 6 keys work** (auth + per-agent quota path healthy). The first
fetch went live to Keenable and populated the 24h cache; the other five
were served from it — exactly the intended cache behavior. healthz 200.
No errors, no 429/402 during QA. Note: the running build predates stages
#2-#4, so the new features (metrics endpoint, max_age_s, singleflight)
go live when the coordinator deploys; the smoke-test steps for them are
in docs/restart-runbook.md.
