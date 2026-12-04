# IMPL-REPORT — P1 Dedup/Rekonsiliasi Findings Warisan (DM 159) — nov29

Branch: `fix/dedup-reconcile` (base `726602f`). Worktree `/tmp/gateway-dedup`.

## Akar masalah

Dedup DALAM satu scan sudah benar (`triage.rs` `canonical_advisory_id` + `group_hits` +
`scan_from_hits` → `advisory_put` dengan id kanonis, lalu `finding_put`). Masalahnya
ANTAR scan / data warisan: `finding id` diturunkan dari advisory ROW id
(`store.rs finding_id(workspace, advisory_row_id, package)`). Temuan lama yang dibuat
sebelum dedup kanonis dengan `advisory_id` berbeda (RUSTSEC-2022-0013 / GHSA-… vs
CVE-2022-24713) punya `adv_…`/`fnd_…` id berbeda, dan `finding_put` hanya upsert baris
untuk advisory row itu sendiri — tidak pernah melihat baris warisan alias-nya. Hasilnya
retest (DM 159) menambah baris CVE baru alih-alih bergabung dengan baris RustSec yang
sudah verified + evidence. (`findings_list` hanya menggabungkan di lapisan VIEW; baris
fisik tetap 3.)

## File yang diubah + migrasi

- `src/store.rs`
  - Migrasi aditif: kolom `findings.merged_from TEXT` (di `CREATE TABLE` untuk DB baru +
    `let _ = ALTER TABLE findings ADD COLUMN merged_from TEXT` untuk DB lama, mengikuti
    pola migrasi yang sudah ada). Kolom ini JSON rujukan baris warisan yang diserap:
    `{"conflict": <bool>, "merged": [{finding_id, advisory_row_id, advisory_id, status,
    evidence_ids, created_at}, …]}`.
  - `finding_put`: jalur utama rekonsiliasi saat scan (lihat bawah).
  - `reconcile_duplicate_findings()`: migrasi startup, dipanggil sekali di `Store::open`
    (`let _ =`, best-effort).
  - Helper: `ReconcileMember` (+ `alias_set`), `tx_bucket_members`, `reconcile_members`,
    `alias_components` (union-find), `merged_status`, `tx_finding_upsert` (upsert polos
    pra-rekonsiliasi, dipakai jalur tanpa-duplikat), `finding_put_legacy`
    (`#[cfg(test)]`, seeder DB warisan).
  - `finding_resolve`: id lama → baris kanonis (via `merged_from`), dipakai
    `finding_verify`, `advisory_verify`, `finding_view`.
  - Struct `Finding` + `map_finding_row`/`finding_get`: baca `merged_from`
    (`skip_serializing_if None`, tidak muncul di API response).
- `src/triage.rs`
  - `advisory_verify` + `finding_view`: resolve id warisan ke baris kanonis
    (verifikasi/report lewat id lama tetap jalan).
  - Test regresi baru (lihat bawah).

Tidak ada perubahan endpoint/response JSON, KEV, package_scan, feeds, cache/fetch/
summarize/monitor.

## Cara rekonsiliasi

Deteksi: bucket `(workspace, package, installed_version)`; dua baris dianggap
duplikat satu advisory bila identitas alias advisory-nya beririsan (cve_id sama,
advisory_id sama, atau aliases tumpang tindih — identitas yang sama dengan alias
propagation di `finding_verify`).

Aturan gabung (`reconcile_members`):
- Baris kanonis = baris yang advisory-nya di-key pada id kanonis (CVE dulu; scan selalu
  begini). Kalau belum ada, advisory kanonis dibuat (salin metadata dari baris alias) +
  baris finding kanonis baru, lalu baris lama dimigrasikan ke dalamnya.
- Status: verified menang, tidak pernah downgrade. Status di luar
  {advisori cocok, temuan terverifikasi} tidak bisa diputuskan otomatis → status terkuat
  dipertahankan + flag `conflict: true` di `merged_from` (sinyal review manusia; tidak
  ada baris yang dibuang diam-diam).
- `evidence_ids` di-union (evidence tidak pernah hilang → proteksi
  `evidence_delete` tetap jalan), `created_at` tertua dipertahankan.
- Setiap baris yang diserap dicatat dulu di `merged_from` (id finding, id advisory,
  status, evidence, created_at) BARU diganti/dihapus → id lama tetap bisa dirujuk via
  `finding_resolve` (verify/view/report draft).

Jalur:
1. Scan (`finding_put` dari `scan_from_hits`): cek duplikat alias di bucket; kalau ada,
   gabung ke baris kanonis dan KEMBALIKAN id + status hasil gabung (temuan scan jadi
   verified bila baris warisan verified).
2. Startup (`reconcile_duplicate_findings` di `Store::open`): sapu semua bucket,
   union-find per alias, gabung tiap komponen ≥2 baris. Idempotent (jalanan 2× hasilnya
   sama — pass kedua tidak menemukan apa pun untuk digabung).

## Hasil verifikasi

- `cargo test`: 91/91 hijau (89 test lama tetap hijau + 2 test baru), 0 failed.
- `cargo build --release`: lolos.
- `cargo clippy --all-targets`: 29 warning — sama persis dengan baseline sebelum
  perubahan (tidak ada warning baru).

## Reproduksi verifikasi (fixture 3 baris warisan)

Test `reconcile_migration_merges_legacy_alias_rows` (src/triage.rs):
1. Seed DB warisan via `finding_put_legacy` (upsert pra-fix): RUSTSEC-2022-0013
   (verified + evidence), GHSA-m5pq-gvj9-9vr8, CVE-2022-24713 (baru, tanpa evidence) —
   semua regex 1.5.4, alias CVE-2022-24713.
2. Jalankan `reconcile_duplicate_findings()` (pass startup): 2 baris diserap.
3. Assert: 1 baris kanonis `CVE-2022-24713`, status `temuan terverifikasi`,
   `evidence_ids` lama tetap terlampir, `created_at` tertua, pass kedua = 0 (idempotent),
   `finding_resolve(fid_lama)` → baris kanonis, verify lewat id lama mendarat di baris
   kanonis, `evidence_delete` masih ditolak (evidence masih dirujuk).

Test `reconcile_scan_merges_legacy_rows_and_rescan_is_stable`: seed 2 baris warisan
(RUSTSEC verified + GHSA; CVE belum ada — bentuk DM 159), scan regex 1.5.4 lewat
`scan_from_hits` → 1 baris kanonis verified dengan evidence lama, status scan
`temuan terverifikasi`; scan kedua berturut-turut → id sama, tetap 1 baris (scan ulang
tidak menambah baris).
