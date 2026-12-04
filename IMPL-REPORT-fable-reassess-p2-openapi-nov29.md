# IMPL-REPORT — Fable reassess P2 (DM 159): schema respons OpenAPI lengkap

Tanggal: 2026-11-29 (WIB). Pekerja di worktree `/tmp/gateway-openapi`, branch `fix/openapi-schemas` (base master 726602f). Commit: **ecb850b07bb27b00fda8623524c1d30967e5d1ac** ("Add OpenAPI response schemas for all operations (P2 DM 159)") — commit LOKAL, repo tidak punya remote (`git remote -v` kosong), tidak ada push.

## Temuan yang diperbaiki
Sebelumnya SEMUA respons 200 di `/openapi.json` hanya menyebut `application/json` tanpa schema (helper `std_responses()` di `src/docs.rs`). Komponen schema yang ada hanya request + Error. Setelah perubahan: 23 operasi `/v1/*` memuat `$ref` ke schema respons di `components.schemas`, dan GET /healthz + /openapi.json mendeklarasikan `application/json`, GET /docs mendeklarasikan `text/html` (deskripsi/content-type saja, tanpa JSON schema — sesuai lingkup tugas).

## Yang diubah (hanya dokumentasi + test — TIDAK ada perubahan handler/logika/format respons)
1. `src/docs.rs`:
   - `std_responses()` → `std_responses(schema: &str)`: respons 200 kini `content.application/json.schema.$ref` ke schema respons operasi tsb. Respons error tetap `$ref` komponen `Error` yang sudah ada (`error_ref`).
   - Schema respons baru di `components.schemas`, ditulis dari struct `Serialize` asli di `src/core.rs`, `src/store.rs`, `src/triage.rs`, `src/llm.rs` dan handler metrics (`src/main.rs`) — bukan karangan. Semua menyertakan field envelope `request_id` (uuid) yang diinjeksi `ok_with_request_id` di SEMUA respons 200. Field opsional (`skip_serializing_if`) didokumentasikan tanpa `nullable` (absen saat kosong); field `Option` TANPA skip (mis. `kev_warning`, `temuan_count`, `firecrawl_keys.active`) ditandai `nullable: true`.
   - Blok schema dipecah jadi fungsi `request_schemas()`, `response_schemas_research()`, `response_schemas_triage()` + merge di `component_schemas()` karena satu `json!` raksasa melewati recursion limit makro.
2. `src/main.rs`: atribut crate `#![recursion_limit = "512"]` (spec schema tree dalam `json!` melebihi default 128) + 1 test baru.
3. Test baru `openapi_response_schemas_complete_and_refs_resolve`: (a) semua `$ref` di seluruh spec resolve, (b) tiap operasi `/v1/*` 200 mereferensi schema yang ada dan mendokumentasikan `request_id`, (c) rute publik punya content-type yang benar.

## Operasi yang dilengkapi schema respons (23 operasi)
| Operasi | Schema |
|---|---|
| POST /v1/research/search | SearchResponse (+SearchResultItem) |
| POST /v1/research/fetch | FetchResponse |
| GET /v1/research/metrics | MetricsResponse (metrics snapshot 7 hari: days[].routes/agents, latency p50/p95; firecrawl_keys; firecrawl_credits per_agent) |
| GET /v1/research/evidence | EvidenceListResponse (+EvidenceSummary) |
| POST /v1/research/evidence | EvidenceCreateResponse |
| GET/PATCH /v1/research/evidence/{id} | EvidenceResponse (Evidence penuh + request_id, via allOf) |
| DELETE /v1/research/evidence/{id} | DeletedResponse |
| POST /v1/research/evidence/search | EvidenceSearchResponse |
| GET /v1/research/monitor | MonitorListResponse (+Monitor) |
| POST /v1/research/monitor | MonitorResponse |
| DELETE /v1/research/monitor/{id} | DeletedResponse |
| POST /v1/research/monitor/{id}/check | MonitorCheckResponse (changed, old/new_hash, old/new_evidence_id, diff[] kind added/removed, diff_truncated) |
| GET /v1/research/scope | ScopeListResponse (+Scope) |
| POST /v1/research/scope | ScopeResponse |
| GET /v1/research/scope/{id} | ScopeResponse |
| DELETE /v1/research/scope/{id} | DeletedResponse |
| POST /v1/research/advisory/scan | ScanResponse (+ScanTemuan/ScanPkg/UnscannablePkg/PkgScanEntry/OsvFeedState/KevFeedState; `package_scan[].status` enum scanned/unsupported/unscannable/failed, `feeds.osv.status` enum ok/unknown, `feeds.kev.status` enum ok/stale/unknown) |
| POST /v1/research/advisory/verify | FindingResponse (FindingView + request_id) |
| GET /v1/research/advisory/findings | FindingsListResponse |
| POST /v1/research/report/draft | ReportDraftResponse (+Citation) |
| POST /v1/research/summarize | SummarizeResponse (+Claim/SkippedSource/LlmUsage) |
| POST /v1/research/triage/draft | TriageDraftResponse (+LlmUsage) |

## Uji contoh terhadap respons LIVE (wajib — dilakukan, bukan klaim)
Binary worktree ini (build `--release` dari commit ecb850b) dijalankan di **127.0.0.1:3101** dengan DB sementara `/tmp/gw-p2-live/gateway.db` + key file sementara (`testagent-p2`). TIDAK menyentuh DB produksi `/var/lib/research-gateway/gateway.db`, tidak menyentuh service live 3100, tidak restart apa pun. Skrip validator (`/tmp/gw-p2-live/live_check.py`) memvalidasi body respons nyata terhadap schema spec (required/type/nullable/enum, plus flag untuk field live yang tidak terdeskripsi schema).

Hasil: **27/27 OK, 0 mismatch**:
- POST search, POST fetch (example.com), GET metrics: OK
- evidence create/list/get/patch/delete/search: OK (GET evidence/{id} dan PATCH cocok dengan EvidenceResponse; evidence-search mengembalikan persis field EvidenceSummary: id, url, title, snippet, fetched_at)
- monitor create/list/check (check ke-1 dan ke-2, dengan ignore_pattern)/delete: OK
- advisory/scan (fixture Cargo.lock kecil: regex 1.3.1 + serde 1.0.100): OK — scan live menemukan CVE-2022-24713 (regex), `package_scan[]` dan `feeds` tampil sesuai schema; GET findings: OK; verify (finding + evidence id): OK — contoh live: `{id: fnd_fb856862cb03, advisory_id: CVE-2022-24713, status: "temuan terverifikasi", kev: false, evidence_ids: [ev_f6cccb5b3392]}` cocok dengan FindingView; report/draft: OK (draft_markdown + citations sesuai schema)
- LLM: summarize (1 evidence) dan triage/draft (1 finding terverifikasi) — masing-masing 1 panggilan kecil ke upstream Muse, 200, bentuk cocok (ringkasan/claims/skipped/usage untuk summarize; ringkasan/finding_ids/evidence_ids/belum_diketahui untuk triage draft)
- scope create (example.com)/list/get/delete: OK
- GET /healthz + /openapi.json → `application/json`, GET /docs → `text/html`: OK

Catatan jujur soal cakupan verifikasi: validator mengecabek field wajib/tipe/enum dari body live; cabang opsional yang memang absen pada contoh live tertentu (mis. `final_url` pada example.com tanpa redirect, `detail_warning` saat detail OSV sehat) tidak terlihat di contoh itu tapi bentuknya diambil langsung dari struct Serialize di kode (skip_serializing_if = absen saat kosong), bukan dikarang. Tidak ada field "unverified" — semua properti schema dilacak dari kode + lolos live check yang relevan.

## Validasi spec
Spec tetap OpenAPI 3.0.3, 20 path, semua `$ref` resolve (dicek parser JSON + walker di test regresi baru, dan oleh skrip live). Test juga memastikan tiap operasi `/v1/*` 200 mereferensi schema yang mendokumentasikan `request_id`.

## cargo test / build
- `cargo test`: **90/90 hijau** (89 lama + 1 test baru `openapi_response_schemas_complete_and_refs_resolve`).
- `cargo build --release`: lolos.

## Artefak
- Branch `fix/openapi-schemas`, commit lokal **ecb850b** (tidak ada remote; tidak ada push, tidak ada repo GitHub baru).
- Server uji di 3101 + DB/key sementara sudah dimatikan dan dihapus dari proses (file sisa hanya di /tmp/gw-p2-live, bisa dibersihkan).
- Tidak ada secret yang diprint; key upstream hanya dibaca proses dari env file yang sudah ada.

## Belum dideploy
Perubahan ini hanya di worktree `/tmp/gateway-openapi` (branch fix/openapi-schemas), BELUM merge ke master dan BELUM dideploy ke service 3100 — sesuai lingkup tugas.
