# IMPL REPORT — Fix 4 Bug QA Fable (DM 150, 29 Nov)

Branch: `fix/fable-qa-nov29` (worktree `/root/research-gateway-fable-qa`), dibuat dari master `6ab7f32`.
Tidak ada deploy, tidak ada restart service, tidak ada perubahan DB live — semua kerja kode + test di worktree.

## Ringkasan test

`cargo test --release` di worktree: **57 lulus / 0 gagal** (master sebelumnya 53; 4 test baru ditambahkan, 0 test lama dihapus).
Test hanya lewat fungsi murni + DB temp/in-memory (`scan_from_osv_response`, `parse_sbom`, `group_hits`, `vuln_is_kev`, `report_draft`) — tidak ada panggilan OSV/KEV live dari test.

## Bug 1 — TINGGI: KEV false-negative (alias CVE tidak dicocokkan)

Commit `20791f8`. File: `src/triage.rs`.

- `OsvVulnHit` dapat field baru `aliases: Vec<String>` — SEMUA alias OSV termasuk ID OSV mentah, diisi di `osv_hits`.
- `vuln_is_kev` sekarang true bila SALAH SATU alias CVE (bukan hanya `cve_id` pertama) ada di set KEV.
- Repro tercakup di unit test: GHSA-fv66-9v8q-g76r / CVE-2025-55182 dan GHSA-jfh8-c2jp-5v3q / CVE-2021-44228 (KEV CVE bukan alias pertama) → `kev:true`.
- Pencocokan semua-alias di jalur baris tersimpan (findings list, finding view, draft) diselesaikan di commit Bug 3/Bug 4 lewat kolom `aliases` (`row_is_kev` + `finding_view`), karena sebelum kolom itu ada baris DB hanya menyimpan satu `cve_id`.

Test baru: `kev_alias_matching_all_cve_aliases` (alias CVE di KEV → true; alias CVE tidak di KEV → false; tanpa alias CVE → false).

## Bug 2 — TINGGI: SBOM Maven standar kehilangan hasil

Commit `7cf4b5b`. File: `src/triage.rs`.

- `parse_sbom` sekarang membentuk koordinat paket lengkap yang dikirim ke OSV:
  - CycloneDX `group` + `name` → `group:name` untuk Maven (ekosistem lain pakai `name` apa adanya).
  - `purl` (termasuk SPDX `externalRefs[].locator`) diutamakan daripada `name` mentah: Maven → `namespace:name` (contoh `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` → `org.apache.logging.log4j:log4j-core`); Go/npm → path utuh (`@babel/core`, `github.com/gorilla/mux`); lainnya → nama bare. Versi `@version` PURL jadi fallback bila tidak ada field versi.
- Paket yang TIDAK bisa di-query (tanpa nama/versi, atau ekosistem PURL tidak dikenal) dilaporkan di field baru `unscannable` pada respons scan (`ScanOutcome`), tidak lagi hilang diam-diam. `packages_scanned` hanya menghitung paket yang benar-benar di-query; SBOM dengan nol paket scannable melewati panggilan OSV dan tetap mengembalikan daftar unscannable.

Test baru: `sbom_maven_full_coordinates_and_unscannable` ({group: org.apache.logging.log4j, name: log4j-core, version: 2.14.1} → `Pkg {name: "org.apache.logging.log4j:log4j-core", ecosystem: "Maven"}`; PURL → nama sama; paket tanpa nama/versi → unscannable, bukan hilang).

## Bug 3 — SEDANG: Alias OSV jadi dua temuan

Commit `a982617`. File: `src/triage.rs`, `src/store.rs`, `src/llm.rs` (satu call test).

- ID kanonis = CVE pertama dari aliases, else GHSA pertama, else ID OSV mentah (`canonical_advisory_id`).
- `group_hits` mengelompokkan berdasarkan ID kanonis (bukan `osv_id` mentah) dan menggabungkan daftar alias + metadata.
- Scan menyimpan SATU baris advisory per advisori kanonis: `advisory_put` dapat kolom `aliases` (JSON semua alias). Migrasi aman: kolom `aliases TEXT` ditambahkan di CREATE TABLE + `ALTER TABLE advisories ADD COLUMN aliases TEXT` idempoten untuk DB existing — data lama tidak dihapus.
- `ScanTemuan` dan `FindingView` punya field `aliases`; findings list menampilkan SATU entri per advisori kanonis per paket/versi (baris legacy pra-fix digabung, alias di-union, verified dipilih sebagai representatif).
- `finding_verify` (store) menular: semua finding lain di workspace yang sama yang berbagi ID kanonis (cve_id / advisory_id / aliases LIKE) ikut jadi "temuan terverifikasi" — status saja, evidence_ids finding lain tidak diubah.

Test baru: `dedup_alias_one_finding_per_canonical` — GHSA-m5pq-gvj9-9vr8 + RUSTSEC-2022-0013 (keduanya alias CVE-2022-24713) untuk regex 1.5.4 → SATU group/temuan/finding dengan canonical CVE-2022-24713 dan aliases berisi ketiga ID; verify menandai finding alias legacy juga.

## Bug 4 — SEDANG: Draft hilangkan CVE/severity/ringkasan

Commit `0b87e5c`. File: `src/triage.rs`.

- `report_draft` menampilkan CVE dari rantai alias kanonis (`cve_id`, else alias CVE), severity + ringkasan + ecosystem dari metadata advisory tersimpan.
- Metadata kosong ditulis eksplisit `"metadata tidak tersedia"` (konstanta `META_UNAVAILABLE`) — tidak ada lagi `"-"` atau `"tanpa CVE"` sebagai placeholder nilai.
- Flag KEV memakai pencocokan semua-alias (`finding_view`).
- Dedup Bug 3 diterapkan di draft: meminta kedua finding id alias advisori yang sama menghasilkan SATU entri.

Test baru: `report_draft_shows_metadata_or_says_unavailable` — finding dengan cve+severity+summary tampil ketiganya; finding metadata kosong menampilkan "metadata tidak tersedia" dan TIDAK menampilkan "Severity: -"/"Ringkasan: -"; duplikat alias → satu entri.

## Catatan untuk deploy (Sekar)

- Perlu migrasi DB ringan saat deploy: `ALTER TABLE advisories ADD COLUMN aliases TEXT` dijalankan otomatis dan idempoten saat service start (duplikat-kolom diabaikan) — tidak ada data dihapus; baris lama tetap valid (aliases NULL).
- Perlu restart service seperti biasa untuk build baru (tidak dilakukan di task ini sesuai instruksi).
- Baris finding/advisory lama (pra-fix, satu per alias) TIDAK diubah: mereka tetap digabung secara tampilan (findings list/draft) dan verify menular ke aliasnya, jadi tidak perlu backfill.
- Respons scan mendapat field baru `unscannable`; findings/temuan mendapat field baru `aliases` — additive, tidak merusak konsumen lama.

## Commit

- `20791f8` Bug 1 — KEV: match ALL CVE aliases, not just the first
- `7cf4b5b` Bug 2 — SBOM: full Maven coordinates (group:name / purl) + unscannable report
- `a982617` Bug 3 — Dedup OSV aliases into ONE canonical finding
- `0b87e5c` Bug 4 — Report draft: CVE/severity/ringkasan from stored metadata, explicit "metadata tidak tersedia"
