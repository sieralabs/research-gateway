# Independent test report — 4 bug-bounty features, research gateway

Date: 2026-11-30 (WIB)
Tester: QA Opus (key `mlai`, scratch namespace `qa-opus-20261130`)
Target: live gateway on this droplet — `http://127.0.0.1:3100`, master `14dd69c`
Method: black-box HTTP only (no direct DB access, no restart, no code changes), cross-checked against
`src/main.rs`, `src/core.rs`, `src/store.rs`, `src/triage.rs`, `src/auth.rs`, `src/llm.rs`, plus the unit suite run in an
isolated `CARGO_TARGET_DIR=/tmp/qa-target`.

Secrets: the API key was read from `/root/research-gateway-keys` at request time and never printed, logged or written.
No other agent's key was used.

Workspace note: writes derive their workspace from the agent key (`mlai`); `?workspace=` only affects reads and the
sweep. Test objects were therefore tagged `qa-opus-20261130-*` (program names / titles) so no real programme data was
touched. No live service or database was restarted or modified.

---

## Verdict per feature

| # | Feature | Verdict | Short reason |
|---|---|---|---|
| 1 | Policy versions + authorization reviews (P0) | **PASS with defects** | Gate, review flow, truncation and safe-harbor-as-data work; version history and rule retention are lossy; a sign-in-wall copy counts as "complete" |
| 2 | Evidence intake review (P0) | **FAIL** | Local redaction leaks: an email in a URL query string and an IPv4 address followed by a period are stored **raw** |
| 3 | Retention + audit (P1) | **PASS** | Per-program policy, unique upsert, close stamps once, 409/404, audit metadata only, sweep purges evidence + FTS + fetch_cache and counts skipped references |
| 4 | Disclosure cases (P1) | **PASS** | One-step-only transitions, version-bound consent, sticky platform closures, policy.permits gate, OneDoc/Doctolib export block |

Overall: **3 of 4 features meet their acceptance criteria; feature 2 fails on its core promise** ("only the minimum
redacted version is stored"). All 138 unit tests pass, but they do not cover the two redaction leaks.

---

## Feature 1 — Policy versions + authorization reviews: PASS with defects

### Passed checks (live)

1. **Truncated copy opens a pending human review.** A real 20,000-char-truncated page captured into a
   Doctolib-tagged program:
   ```
   POST /v1/research/policy-versions
   {"program_name":"qa-opus-20261130-doctolib","source_url":"https://docs.github.com/en/site-policy/github-terms/github-terms-of-service","rule":"Doctolib: publikasi laporan dilarang oleh aturan program.","max_age_s":0}
   -> 200 status=truncated complete=false review_required=true
      review.reason=truncated  review.status=pending
      review.required_action="perlu baca sumber asli: baca dokumen resmi di source_url; jangan menyimpulkan bagian yang hilang"
      raw_markdown length = 20000
   ```
2. **Export is held while pending.**
   ```
   POST /v1/research/report/draft {"finding_ids":["find_dummy"]}
   -> 409 conflict "1 tinjauan otorisasi masih pending — kasus terkait harus ditinjau manusia dulu (perlu baca sumber asli; ...)"
   ```
3. **Resolve (human) unblocks**: `POST /v1/research/authorization-reviews/rev_580ee007c18d/resolve` `{"note":"..."}`
   -> 200 `status=resolved`; the same report/draft call then reached finding lookup (`404 finding find_dummy not
   found`), i.e. past the gate.
4. **Status filter**: `GET /authorization-reviews?status=pending|resolved` works; `status=bogus` -> 400
   `bad_input "status must be \"pending\" or \"resolved\""`.
5. **Changed and ambiguous copies open reviews**: a re-capture with different content gives `status=changed`;
   `"ambiguous":true` gives `status=ambiguous`; both `review_required=true`, reason matches.
6. **Complete copy stays current**: `status=current`, `complete=true`, `review_required=false`.
7. **Safe harbor recorded as data, not code**: stored `rule_text` returned verbatim from the row:
   ```
   polv_67877a400b9f | qa-opus-20261130-github-safe | current | complete True
     rule_text: "Persetujuan internal SIERA TIDAK memperluas izin ke layanan pihak ketiga (GitHub safe harbor)."
   ```
   No code branch tests safe-harbor text; the export gate does not special-case it.
8. Input validation: empty/blank `program_name` -> 400; `javascript:` URL -> 400; unknown review id -> 404.

### Defects

#### F1-1 (medium) — policy "versions" are not versioned; re-capture erases `rule_text`
`store::policy_version_put` computes a deterministic id from `(workspace, program_name)` and upserts, overwriting the
previous row (`src/store.rs:2201-2260`). Three captures of `qa-opus-20261130-doctolib-amb` (rule on the first capture,
none on the next two) left exactly **one** row and `rule_text = NULL`:
```
GET /v1/research/policy-versions/polv_e9a6a64d0d87
-> {"program_name":"qa-opus-20261130-doctolib-amb","status":"changed","complete":true,
    "rule_version":"729d78f60ddb", ...}   (no rule_text; capture #1's rule data is gone)
```
Impact: the official-copy history is lost (only the latest snapshot exists), and compliance data such as the GitHub
safe-harbor statement silently disappears if a program is re-captured without re-sending `rule`. The acceptance text
("each program stores source URL, fetch time, rule version, copy completeness") holds only for the latest snapshot.

#### F1-2 (medium) — re-capture silently wipes a resolved human decision
Authorization reviews use the same deterministic-id upsert (`src/store.rs:2304-2335`). Repro:
```
capture ambiguous        -> rev_c2fb7cf2b4fc  pending
resolve {note:"HUMAN DECISION: sumber asli dibaca ..."} -> resolved, resolved_note kept
capture ambiguous again  -> the SAME id rev_c2fb7cf2b4fc, status=pending, resolved_note=None, resolved_at=None
POST /report/draft       -> 409 again
```
Impact: a human approval (and its note/timestamp) is discarded without an audit trail; anyone able to re-capture the
program can re-block exports. There is no append-only resolution history; re-resolving also overwrites the note.

#### F1-3 (medium, spec gap) — a sign-in wall is recorded as a complete, current policy copy
The real Doctolib YesWeHack page returns a 1,262-char "Sign in - YesWeHack" page. Captured as a policy version:
```
POST /policy-versions {"program_name":"qa-opus-20261130-doctolib-signin","source_url":"https://yeswehack.com/programs/doctolib"}
-> 200 status=current complete=true review_required=false, raw_markdown length=1262
```
Completeness is judged only by byte truncation of the fetch; the gateway cannot tell that the copy contains no policy,
so no human review opens for exactly the Doctolib case the spec calls out. (`ambiguous` is the only workaround and
depends on the caller.)

#### F1-4 (observation) — the gate is workspace-wide; summarize is not gated
One pending review blocks `report/draft` for the whole workspace (`src/triage.rs:2180-2205`), so in a shared workspace
one program's review stops every program's drafts. `summarize` and `triage/draft` are **not** gated (`src/llm.rs` has no
review check), so evidence can still be summarized to the external LLM while a policy review is pending. The acceptance
text names only `report/draft`, so this is risk, not failure.

---

## Feature 2 — Evidence intake review: FAIL

### What passed

- **Local redaction runs and is stored**: emails/phones/tokens are replaced (`[REDACTED:email]`, `[REDACTED:phone]`,
  `token=[REDACTED]`); `GET /evidence/{id}` shows only redacted text for those fields.
- **Private data holds/rejects before storing**:
  - `contains_private_data=true` without synthetic -> **409** `"held: the submission contains private data (e.g. patient
    names); submit a redacted version — nothing was stored"`.
  - `contains_private_data=true` + `synthetic=true` -> **400** `"rejected: a synthetic evidence submission cannot
    contain private data ..."`.
  - Marker detection: `"title":"Patient: John Doe ..."` with `contains_private_data=false` -> **409** hold.
- **Synthetic illustrations are labelled**: title prefixed `[SYNTHETIC ILLUSTRATION]`, markdown header added,
  idempotent on an already-labelled submission; response `synthetic_labeled=true`.
- **No external LLM on this path**: response `llm_forwarded=false`; handler and helpers (`src/core.rs:1794-2004`)
  contain no LLM/HTTP calls, only local redaction functions. `summarize` is a different endpoint.
- Invalid URL -> 400. Every rejection path stores nothing.

### Defect F2-1 (high) — an email in the URL query string is stored raw

`redact_url_parameters` only masks keys containing token/key/session/auth/password/passwd/secret/signature/sig/jwt/code
(`src/core.rs:1733-1745`); `email` is not masked, and the URL is not passed through the email/IP redactors afterwards.

```
POST /v1/research/evidence/intake-review
{"url":"https://example.com/ticket?token=abc123SECRET&email=raw@example.com",
 "title":"qa repro A","snippet":"contact alice@example.com","source":"manual"}
-> 200 {"decision":"stored","redactions":{"emails":1,"url_parameters":1,...},"llm_forwarded":false}

GET /v1/research/evidence/ev_56bb3ab2ae4d
-> url: "https://example.com/ticket?token=[REDACTED]&email=raw@example.com"
   snippet: "contact [REDACTED:email]"
```
The personal email is persisted and indexed unredacted, contradicting "redaksi lokal sebelum simpan
(email/telepon/IP/param URL sensitif); hanya versi redaksi minimum yang disimpan".

### Defect F2-2 (high) — an IPv4 address followed by a period is not redacted

`redact_ipv4_addresses` rejects a candidate when the character after the fourth group is `.` (treated as part of a
longer digit/dot run, `src/core.rs:1593-1672`), so a sentence-ending period defeats detection. If the digits match the
phone heuristic it is mislabelled `[REDACTED:phone]`; otherwise it is stored raw.

```
POST /v1/research/evidence/intake-review
{"url":"https://example.com/page","title":"qa repro B","snippet":"Host 10.0.0.5.","markdown":"Origin 10.0.0.5.","source":"manual"}
-> 200 {"decision":"stored","redactions":{"emails":0,"ip_addresses":0,"phone_numbers":0,"url_parameters":0}}

GET /v1/research/evidence/ev_b126cca54d44
-> snippet: "Host 10.0.0.5."
   markdown: "Origin 10.0.0.5."
```
Earlier variant with `203.0.113.77.` was masked as `[REDACTED:phone]` (ip count 0), proving the IP detector missed it
and only the phone rule caught it by luck.

### Observation
Secrets typed in prose (`API key token=abc123SECRET`) are not redacted — outside the stated scope (URL params only),
noted for completeness. Raw test evidence was deleted after capture; the repro above recreates it.

---

## Feature 3 — Retention + audit: PASS

1. **Per-program policy, unique upsert**: `POST /evidence/retention {"program":"qa-...-ret","retention_days":0}` ->
   `backup_days=30` default; a second POST for the same program (`retention_days=7, backup_days=45`) returned the same
   row id (`ret_09714be6ac73`), i.e. `UNIQUE(workspace, program)` behaviour.
2. **Range validation**: `retention_days` -1 and 3651 -> 400; `backup_days` -1 and 4000 -> 400; blank program -> 400;
   program >200 chars -> 400.
3. **Close stamps once**: `POST /retention/close {"program":"qa-...-ret"}` -> `expires_at - closed_at = 604800 s`
   (7 days), `backup_expires_at - expires_at = 3888000 s` (45 days). Second close -> **409** "case ... is already
   closed"; policy update after close -> **409** "... the policy is final"; close without policy -> **404** "no
   retention policy for program ... — set one first".
4. **PATCH evidence program**: `PATCH /evidence/{id} {"program":"qa-...-sweep"}` -> 200, stored; blank program clears
   the tag; unknown evidence -> 404.
5. **Sweep**: policy `retention_days=0` + close + `GET /evidence/retention?workspace=mlai` returned
   ```
   purged: {"program":"qa-opus-20261130-sweep","purged_evidence":1,"skipped_referenced":1,
            "cache_deleted":0,"purged_at":1796014548}
   ```
   The unreferenced evidence then returned **404**; the evidence cited by a finding (via `POST /advisory/verify`)
   survived and was counted in `skipped_referenced`. A second GET did not re-purge (`purged: []`).
6. **Fetch-cache derivative**: fetch of a fresh URL + tag + 0-day close -> sweep reported
   `{"purged_evidence":1,"cache_deleted":1,...}`. FTS rows are removed by the `evidence_ad` trigger
   (`src/store.rs:325-341`).
7. **Audit events**: `GET /evidence/{id}` logs `access`, `POST /triage/draft` logs `export`, sweep logs
   `retention_purge`. Event keys are exactly `{action, agent, at, evidence_id, id, workspace}`; no markdown/snippet or
   raw redaction test strings appear in the log. Counts observed: `export:1, access:6, retention_purge:1`.

### Security observation S-1 (high, not exercised)
`resolve_workspace` accepts any `workspace` string (`src/core.rs:1217-1220`) and `retention_list` passes it straight to
`retention_sweep` (`src/core.rs:2086-2098`, `src/store.rs:1628+`). A read therefore has a destructive side effect in
whatever workspace is named: any valid key could call `GET /evidence/retention?workspace=<other>` and purge that
workspace's expired evidence. The same unscoped parameter applies to `GET /audit-events` and
`GET /disclosure-cases` (read-only). This was **not** exercised against other workspaces to avoid deleting other
tenants' data; it is reported from code plus the fact that `?workspace=qa-opus-20261130` is honoured verbatim.

---

## Feature 4 — Disclosure cases: PASS

Live sequence on GitHub case `dsc_66eddbfc035f` and programme variants:

1. Create `github` v1 -> `status=draf siap`.
2. Illegal jump `draf siap -> ditanggapi` -> **400**; same status -> **409**.
3. `dikirim privat` without `report_id` -> **400**; with `report_id` -> 200, then `ditanggapi` -> 200.
4. `boleh dipublikasikan` without consent -> **400**; consent for `"version":"2"` while case is v1 -> refused
   (**400** on transition); consent v1 -> transition 200.
5. Export gate is policy-driven, not deadline-driven: policy not checked -> **409**; `policy.permits=false` -> **409**
   denied; `policy.permits=true` -> **200** export.
6. Consent bound to the exact version: bumping `version` to 2 after consent v1 -> export **409**
   `persetujuan untuk versi lain ("1" bukan "2")`.
7. OneDoc and Doctolib: after full progression with consent v1 and `policy.permits=true`, transition to
   `boleh dipublikasikan` is allowed (tracking only) but export is **409**:
   `"ekspor publik diblokir: program OneDoc: publikasi laporan dilarang oleh aturan program"` (Doctolib equivalent
   observed).
8. Sticky platform closure: `PATCH {"closed_automatically":true}` then `PATCH {"closed_automatically":false}` -> **409**;
   a later `boleh dipublikasikan` -> **409**; export -> **409** `"kasus ditutup otomatis oleh platform — tidak boleh
   diumumkan; status masih \"ditanggapi\" ..."`. Never exportable.
9. Validation: unknown channel -> 400; blank version -> 400; empty PATCH body -> 400; bad status filter -> 400;
   unknown id on GET/PATCH/export -> 404. List filter (`status`, `channel`) works.

### Observations
- The OneDoc/Doctolib publication ban is hardcoded in code (`src/triage.rs:2632-2636`) while the GitHub rule is data.
  Behaviour matches the spec; only safe-harbor-as-data was explicitly required, so this is a note.
- `GET /disclosure-cases?workspace=` is unscoped like S-1 (read-only).

---

## Automated suite

```
CARGO_TARGET_DIR=/tmp/qa-target cargo test --offline
running 139 tests
test result: ok. 138 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 3.00s
```
The repo's `target/` (live production binary) was not touched; compilation used `/tmp/qa-target`. The suite passes but
does not cover the two redaction leaks.

---

## Bug list

| ID | Severity | Feature | One-line repro |
|---|---|---|---|
| F2-1 | High | intake review | `email=` query param survives; stored URL keeps `email=raw@example.com` |
| F2-2 | High | intake review | `Host 10.0.0.5.` stored raw (IP detector rejects trailing period) |
| F1-1 | Medium | policy versions | re-capture upserts one row and sets `rule_text=NULL`, losing recorded rule data |
| F1-2 | Medium | policy versions | re-capture resets a resolved review to pending, erasing `resolved_note`/`resolved_at` |
| F1-3 | Medium (gap) | policy versions | 1,262-char sign-in wall stored as `current/complete`, no review (Doctolib YesWeHack) |
| S-1 | High (code) | retention/audit | `?workspace=` unscoped; GET retention triggers destructive sweep in the named workspace |
| F1-4 | Low | policy versions | workspace-wide export gate; `summarize`/`triage/draft` not gated |

## Residual test data (workspace `mlai`, tagged `qa-opus-20261130-*`)

Left behind because the API has no delete for these types: 7 policy-version rows, 4 resolved authorization-review rows,
4 disclosure cases, retention policies for the qa programs, 1 finding (`fnd_5b2109ed7f72`) and 1 evidence row still
referenced by it (`ev_0f08b90d9fe4`, delete returns 409). All other test evidence was deleted via
`DELETE /evidence/{id}`; no pending reviews remain (`pending: 0`), so no other workspace export is blocked.

## Overall verdict

**Not fully accepted.** Features 1, 3 and 4 behave as specified, with medium-severity data-retention defects in policy
versioning. Feature 2 fails its core acceptance criterion: personal data (email in URL, IPv4 at sentence end) is stored
unredacted, so "only the minimum redacted version is stored" is not true. The unit suite (138/0) does not catch this.
Highest-priority fixes: F2-1, F2-2, then S-1.
