# Restart runbook — research-gateway key/ deploy procedure

**Scope.** One PLANNED restart + smoke test + rollback, to be used before
the Solana build (1–5 Dec). Hot reload is intentionally NOT implemented:
agent keys (`/root/research-gateway-keys`), provider credentials
(`/root/research-gateway.env`) and configuration are read exactly once at
startup, so any key addition or env change requires this restart.

**Rules.**
- NEVER print, log, or paste key values anywhere (chat, tickets, logs).
  Every command below reads keys straight from the file into a shell
  variable; nothing is echoed.
- All steps run as root on the droplet. The service is systemd unit
  `research-gateway` (`/etc/systemd/system/research-gateway.service`,
  `Restart=always`, `RestartSec=3`).
- A restart resets IN-MEMORY state only: metrics counters, singleflight
  map, rate-limit windows. The SQLite state at
  `/var/lib/research-gateway/gateway.db` (24h fetch cache + Firecrawl
  credit ledger) survives.

## 0. Preconditions

```bash
systemctl is-active research-gateway      # expect: active
git -C /root/research-gateway log --oneline -1   # note the commit being deployed
git -C /root/research-gateway status --short     # expect clean (or known files)
```

## 1. Add a key to /root/research-gateway-keys

File format: one agent per line, `name=<64 hex chars>`, `#` comments and
blank lines ignored. Mode must stay 600.

```bash
cp /root/research-gateway-keys /root/research-gateway-keys.bak   # rollback point
printf '%s=<the-new-64-hex-key>\n' >> /root/research-gateway-keys  # NEVER echo the key
chmod 600 /root/research-gateway-keys
grep -c '=' /root/research-gateway-keys   # sanity: line count went up by 1
```

Notes:
- Keys are loaded once at startup (`AuthState::load`); the running
  process does NOT see the new line until the restart in step 2.
- Duplicate key values across lines are not allowed (first wins on
  lookup); give every agent its own unique key.
- To add a provider key (SEARCH_API_KEY / FIRECRAWL_API_KEY) instead,
  edit `/root/research-gateway.env` (systemd hands it to the process via
  `LoadCredential=gateway-env:`). Same restart applies. Do not put
  provider keys in the keys file.

## 2. Build (only when deploying new code) + restart

For a pure key addition the binary is unchanged — skip the build.
For a code deploy:

```bash
cd /root/research-gateway
cp target/release/research-gateway target/release/research-gateway.bak  # rollback binary
git pull --ff-only        # or: git checkout <known-good-commit>
cargo build --release && cargo test --release  # must pass BEFORE restarting
```

Restart:

```bash
systemctl restart research-gateway
sleep 2
systemctl is-active research-gateway        # expect: active
```

## 3. Smoke test (healthz + one search + one fetch)

```bash
# 3a. Health: expect {"status":"ok"} and HTTP 200.
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3100/healthz

# 3b. One search with an EXISTING agent key (never print the value):
KEY=$(grep -m1 '^<agent-name>=' /root/research-gateway-keys | cut -d= -f2)
curl -sS -X POST http://127.0.0.1:3100/v1/research/search \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"query":"rust programming language","limit":3}'
# expect: HTTP 200, JSON with "provider":"search-public" (or -keyed) + results

# 3c. One fetch (uses the 24h cache; second call returns "cached":true):
curl -sS -X POST http://127.0.0.1:3100/v1/research/fetch \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"url":"https://en.wikipedia.org/wiki/Rust_(programming_language)"}'
# expect: HTTP 200, JSON with "provider":"search-*"|"firecrawl"|"cache", "markdown"

# 3d. New key specifically (when one was added in step 1): repeat 3b/3c
# with the NEW agent's name. Expect 200. An old key removed from the file
# must now return 401.
```

Pass criteria: healthz 200, search 200 with results, fetch 200 with
markdown, and the new key authenticates while removed keys get 401.

## 4. Rollback if the service fails to come up

```bash
systemctl status research-gateway --no-pager -l | head -20
journalctl -u research-gateway -n 50 --no-pager   # look for the boot error
```

- **Fails after a key addition** (unit active but restarting / auth init
  failed: "no keys found", malformed line): restore the keys file and
  restart again:
  ```bash
  cp /root/research-gateway-keys.bak /root/research-gateway-keys
  chmod 600 /root/research-gateway-keys
  systemctl restart research-gateway
  ```
- **Fails after a code deploy** (bind error, panic at startup, failing
  smoke tests): restore the previous binary and restart:
  ```bash
  cd /root/research-gateway
  git checkout <previous-known-good-commit>
  cp target/release/research-gateway.bak target/release/research-gateway
  systemctl restart research-gateway
  ```
  Then re-run step 3 smoke test before declaring the rollback complete.
- If `Restart=always` is flapping the unit, `systemctl stop
  research-gateway` first, fix, then `systemctl start`. Stopped time is
  agent-visible downtime: keep it short.
- Keys-file mistakes are always recoverable via the `.bak`; the SQLite
  state and the env file are untouched by this procedure.

## 5. After success

- Append a line to /root/RUNBOOK.md (WIB time, no secrets).
- Remove the `.bak` files once the deploy is confirmed stable (optional;
  they contain no secrets — the keys backup DOES, keep it 600 or delete
  it after confirming).

## 6. Behaviour notes for the read-cap release (50k / links / batch)

Agent-visible changes that ride along with the next code deploy. No config
or env change is required for any of them.

- `POST /v1/research/fetch` — the markdown cap is 50,000 characters (was
  20,000). The response now also carries `links[{url,text}]` (default 50
  links, `links: 0` turns them off), `total_chars` and `published_at`.
  `max_age_s: 0` forces a live read instead of the 24h cache.
- `POST /v1/research/fetch/batch` — up to 10 URLs per call without a
  provider key, 20 when `SEARCH_API_KEY` is set in
  `/root/research-gateway.env`. A dead URL comes back inline as
  `{url, error}` and the rest of the batch still succeeds. Exceeding the
  cap is a 400: `urls accepts at most 20 URLs per call`.
- `POST /v1/research/search` — `limit` is capped at 50 (default 10). New
  filters: `published_before`, `indexed_after` / `indexed_before` (the
  provider's wire names are `acquired_*`; the gateway maps them), plus
  `exclude_domains`, `site` (now accepts host + path), `mode` and
  `snippet_max_length`. Results carry `acquired_at`.
- `POST /v1/research/aisa/search` — new `topic`, `time_range`,
  `start_date`, `end_date`, `include_domains`, `exclude_domains`; results
  carry `published_at`.
- A cache hit (entry younger than 24h) returns the stored markdown only:
  the `links`, `total_chars` and `published_at` keys are absent from the
  JSON (not empty, not null). A caller that needs the links must send
  `max_age_s: 0`.

Operational consequences:

- To drop the 24h fetch cache without touching evidence (e.g. upstream
  changed a page and agents keep reading the old copy):
  ```bash
  systemctl stop research-gateway        # no in-flight fetch can rewrite the rows
  # the sqlite3 CLI is not installed on the droplet; python3 is.
  python3 -c "import sqlite3; c = sqlite3.connect('/var/lib/research-gateway/gateway.db'); c.execute('DELETE FROM fetch_cache'); c.commit(); c.close()"
  systemctl start research-gateway       # also clears the in-memory singleflight map
  ```
  Evidence rows live in `evidence` and are not affected. A restart alone
  does NOT clear the cache — only the DELETE does.
- `links` and `total_chars` are response-only and are not written to the
  evidence table. `published_at` IS stored when evidence is saved.
- Rollback is a plain `git revert <sha>` followed by step 2 (build) and
  step 4 (verify). No schema migration was added, so the previous binary
  reads the same DB without changes.
