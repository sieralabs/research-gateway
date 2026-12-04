# IMPL-REPORT — Evidence Retention + Audit Events (Tugas 3 P1)

Branch: `feat/evidence-retention` (dari master e35ee4b). Tidak di-merge,
tidak di-deploy. DB live tidak disentuh; semua tes memakai DB temp.

## Fitur

Retensi per program + jejak audit akses/ekspor evidence, mengikuti pola
repo (handler axum di main.rs, logika transport-agnostic di core.rs,
persistensi di store.rs, dokumentasi OpenAPI di docs.rs/docs.html).

### Endpoint baru (semua workspace-scoped, auth sama seperti /v1/*)

- `POST /v1/research/evidence/retention` `{program, retention_days
  (0..=3650), backup_days? (default 30)}` — kebijakan retensi PER
  PROGRAM (UNIQUE(workspace, program)); ditolak 409 setelah kasus
  ditutup (tanggal yang distempel adalah catatan kewajiban).
- `POST /v1/research/evidence/retention/close` `{program}` — tutup
  kasus: `closed_at`, `expires_at = closed_at + retention_days`,
  `backup_expires_at = expires_at + backup_days` distempel SEKALI
  (double close 409; tanpa kebijakan 404).
- `GET /v1/research/evidence/retention?workspace=` — sweep kasus
  closed+kedaluwarsa+belum dipurge dulu (manual, tanpa scheduler —
  sama seperti monitor), lalu daftar kebijakan + hasil sweep.
- `GET /v1/research/audit-events?workspace=&evidence_id=&limit=&since=`
  — log audit, terbaru dulu.

### Sweep purge (NIST SP 800-92 disposition + GDPR Art. 5)

- Menghapus evidence bertag program di workspace tersebut; baris FTS
  ikut lewat trigger `evidence_ad` (turunan indeks).
- Turunan cache: baris `fetch_cache` dengan URL sama ikut dihapus
  (salinan isi bukti di layer cache).
- Evidence yang masih dirujuk finding se-workspace DITAHAN dan dihitung
  di `skipped_referenced` (aturan sama dengan DELETE manual — finding
  tidak pernah diam-diam rusak); sweep berikutnya mengulang.
- Tiap purge dicatat sebagai event audit `retention_purge` per id
  evidence; `purged_at` distempel di kebijakan.

### Audit log (`audit_events`)

Kolom: id, workspace, evidence_id, action, agent, at. TIDAK ADA kolom
isi bukti (url/title/snippet/markdown tidak pernah masuk log).

- `access` — GET /v1/research/evidence/{id} sukses (gagal audit =
  gagal baca; tidak ada jalur baca penuh yang melewati log).
- `export` — isi evidence keluar dari evidence store ke artefak lain:
  /report/draft, /summarize, /triage/draft.
- `retention_purge` — tiap evidence yang dihapus sweep.

### Perubahan skema (idempoten, pola ALTER repo)

- Tabel baru `audit_events` + `retention_policies` (CREATE IF NOT
  EXISTS).
- Migrasi (repo tidak pakai migrasi bernomor; pola `ALTER ... ADD
  COLUMN` idempoten di `store.rs`, ditandai komentar
  "evidence-retention"): kolom `evidence.program` — tag bebas yang
  menautkan evidence ke kebijakan retensi program.
- `PATCH /v1/research/evidence/{id}` kini menerima `program` ("" =
  hapus tag); validasi "min satu field" jadi title|snippet|program.

## File yang diubah

- `src/store.rs` — skema, migrasi, tipe, audit/retensi metode.
- `src/core.rs` — tipe request/outcome, validasi, fungsi
  retention/audit; `evidence_get` mencatat access; `evidence_patch`
  mendukung program.
- `src/main.rs` — 4 handler + 5 tes baru.
- `src/auth.rs` — 3 rute baru.
- `src/llm.rs` / `src/triage.rs` — catat event export di
  summarize/triage draft/report draft.
- `src/docs.rs` / `src/docs.html` — OpenAPI + quickstart.

## Tes

`cargo test` (CARGO_TARGET_DIR=/tmp/gateway-retention-target):
**114 lolos, 0 gagal, 1 diabaikan** (live AIsa, `--ignored` saja) —
109 lama + 5 baru:

1. `retention_per_program_purges_expired_case_and_derivatives`
2. `retention_validation_and_close_state_rules`
3. `retention_sweep_keeps_evidence_cited_by_findings`
4. `audit_events_record_access_and_export_without_content`
5. `evidence_patch_program_tag_set_and_clear`

## Untuk Sekar (belum dilakukan sesi ini)

- Merge `feat/evidence-retention` ke master bila QA lulus.
- Deploy = build release + restart research-gateway.service (migrasi
  berjalan otomatis saat startup; kolom aliases/program additive, data
  lama utuh).
- Verifikasi live: smoke rute baru dengan key agen mana pun.
