# IMPL REPORT — SIERA tool Fase 2: Triase bug bounty (Fable DM 143)

Status: SELESAI + DEPLOYED. Tanggal: 2026-11-29 (WIB). Repo: /root/research-gateway.
Test: `cargo test --release` **38/38 lulus, 0 failed** (28 test lama Fase 0+1 + 10 test baru). Service live di https://tool.sieralabs.com (127.0.0.1:3100, systemd `research-gateway`).

## Apa yang berubah

PRINSIP dijaga penuh: tool ini pusat EVIDENCE + TRIASE, bukan scanner. Tidak ada endpoint scan/recon/enum/port; satu-satunya outbound baru adalah OSV API publik (read-only, tanpa key) dan CISA KEV feed (cache di SQLite, refresh maksimal 1x/jam). Advisory lookup hanya dari lockfile/SBOM yang di-upload user. Jalur utama search/fetch/metrics/evidence/monitor TIDAK diubah — semua endpoint baru terpisah dan tidak pernah dipanggil dari jalur itu (dipastikan lewat arsitektur: logika triase di modul `src/triage.rs` tersendiri).

### File yang diubah / ditambah

- `src/triage.rs` (BARU, ~1.000 baris): seluruh logika triase — parsing Cargo.lock + SBOM, parsing scope konservatif, klien OSV querybatch + CISA KEV (reqwest, timeout 30s, connect 10s), grouping temuan per advisory, verify, draf laporan. 9 test baru di sini.
- `src/store.rs`: 4 tabel baru (`CREATE TABLE IF NOT EXISTS`, aman untuk DB existing di /var/lib/research-gateway/gateway.db) + metode CRUD:
  - `program_scopes(id scp_+12hex sha256(workspace:url), workspace, program_name, url, fetched_at, scope_in, scope_out, restrictions, raw_markdown, content_hash, permission_label)` — upsert per (workspace,url), scoped per workspace.
  - `advisories(id adv_+12hex, workspace, advisory_id, cve_id, ecosystem, package, version_range, severity, summary, source, published_at, fetched_at; UNIQUE(workspace,advisory_id,package))`.
  - `findings(id fnd_+12hex, workspace, advisory_id(→row advisories), package, installed_version, status, evidence_ids JSON, created_at, updated_at)` — re-scan idempotent; status "temuan terverifikasi" + evidence_ids TIDAK pernah direset oleh scan ulang.
  - `kev_cache(id=1, fetched_at, cves JSON)` — refresh maksimal 1x/jam, tidak pernah per scan; saat feed gagal dipakai cache lama (kev_warning di respons) atau set kosong — KEV tidak pernah memblokir scan.
- `src/main.rs`: 8 handler baru + `AppState` memegang `OsvClient`/`KevClient`; `parse_json_body_sized` untuk body scan hingga 2 MiB (endpoint lain tetap 64 KiB); `query_param_decoded` (+/%20 decode) untuk filter status "temuan terverifikasi" (1 unit test). Handler lama tidak berubah.
- `src/auth.rs`: route baru di `v1_router`, semua di bawah `auth_middleware` (Bearer/X-Api-Key, log nama agent, error shape `{"request_id","error":{...}}` sama seperti endpoint lain). Tidak ada endpoint publik baru.

### Tabel lama (fetch_cache, firecrawl_credits, evidence + FTS5, monitors): TIDAK diubah.

## Endpoint baru (semua auth Bearer/X-Api-Key, response bawa request_id)

| Endpoint | Fungsi |
|---|---|
| `POST /v1/research/scope` `{program_name, url}` | Fetch halaman program LEWAT JALUR FETCH YANG ADA (cache 24h + singleflight + caps + auto-save evidence Fase 1), simpan snapshot scope. `permission_label` = "jelas" bila halaman memuat kata scope/permission/allowed, selain itu "cek manual". Field scope_in/scope_out/restrictions hanya diisi bila ada section heading yang bisa diparse (in scope / out of scope / restrictions-rules-permissions); sisanya kosong — TIDAK ADA tebakan, raw_markdown disimpan apa adanya. |
| `GET /v1/research/scope?workspace=` | List snapshot per workspace (fetched_at desc). Workspace default = workspace agent pemanggil. |
| `GET /v1/research/scope/{id}` | Detail snapshot (workspace-scoped; 404 lintas workspace). |
| `DELETE /v1/research/scope/{id}` | Hapus snapshot (workspace-scoped). |
| `POST /v1/research/advisory/scan` `{cargo_lock \| sbom}` | Terima ISI Cargo.lock (teks → ecosystem "crates.io") ATAU SBOM JSON (`packages` ala SPDX atau `components` ala CycloneDX; item {name, version|versionInfo, ecosystem?|purl?}; tanpa keduanya default "crates.io"). Max 100 paket/scan (>100 → 400), body max 2 MiB. Query OSV querybatch (public, tanpa key, read-only), cocokkan CISA KEV via cache. Kembalikan temuan DIKELOMPOKKAN per advisory (CVE sama kena banyak paket → satu entri dengan daftar paket + finding_id masing-masing). Tiap temuan: advisory_id, cve_id, severity, summary, source "osv", kev, status. Catatan tetap ada di respons: kev=true BUKAN bukti aset spesifik rentan. Advisories + findings dipersist; duplikat scan ulang = idempoten. |
| `POST /v1/research/advisory/verify` `{finding_id, evidence_ids[]}` | Ubah status finding jadi "temuan terverifikasi" HANYA dengan evidence yang ada (id tak dikenal → 400 `bad_input`; evidence workspace lain tidak diterima; finding tak dikenal → 404). Simpan evidence_ids di finding. |
| `GET /v1/research/advisory/findings?workspace=&status=` | List findings join advisories (+ flag kev dari cache; filter status opsional: "advisori cocok" / "temuan terverifikasi", nilai lain → 400). |
| `POST /v1/research/report/draft` `{finding_ids[], title?, template?}` | Draf laporan markdown dari findings + evidence terlink: judul, ringkasan per finding (advisory, CVE, paket, versi, severity, KEV?, status), daftar evidence dikutip (id + url + fetched_at), bagian "Belum Diketahui". Finding TANPA evidence → baris "belum ada evidence" + masuk belum_diketahui — TIDAK ADA yang dikarang. Respons {draft_markdown, finding_ids, evidence_ids, belum_diketahui}. Draf tidak dikirim ke mana pun (read-only). template hanya "default". |

Batasan status (dijaga tegas): status default SELALU "advisori cocok" (paket+versi cocok advisory, bukan bukti aset rentan). "temuan terverifikasi" hanya lewat verify dengan evidence valid. KEV=true hanya berarti eksploitasi publik diketahui — disclaimer ini selalu ada di respons scan dan di draf laporan.

## Cara test

```bash
cd /root/research-gateway && cargo test --release   # 38 passed, 0 failed
```

Test baru (10, semua tanpa network — OSV/KEV pakai mock/cache temp):
1. `triage::tests::scope_label_jelas_vs_cek_manual` — label jelas (keyword ada, section terparse; keyword inline → field kosong) vs cek manual (tanpa keyword).
2. `triage::tests::scope_snapshot_via_fetch_and_roundtrip` — snapshot lewat jalur fetch asli (cache hit), id scp_+12hex, evidence auto-save tetap jalan, list/get/delete workspace-scoped.
3. `triage::tests::parse_cargo_lock_extracts_crates_io_packages` — [[package]] → crates.io, duplikat collapse, blok rusak/metadata diabaikan.
4. `triage::tests::parse_sbom_minimal_formats` — components/packages, purl→ecosystem, versionInfo, item tanpa nama/versi di-skip, default crates.io, format tanpa array → error.
5. `triage::tests::osv_response_grouping_per_cve_with_kev` — mock OSV: 1 advisory kena 2 paket → 1 grup; paket bersih hilang; respons bentuk salah → error.
6. `triage::tests::scan_from_mock_osv_persists_and_groups` — pipeline scan vs mock: persist advisories+findings, status default "advisori cocok", idempoten, note KEV ada.
7. `triage::tests::verify_rejects_unknown_evidence_ids` — id evidence tak dikenal → 400, evidence workspace lain → 400, kosong → 400, valid → "temuan terverifikasi", filter status jalan, status bogus → 400.
8. `triage::tests::kev_cache_roundtrip_and_freshness` — cache roundtrip, batas segar 1 jam (3599 segar, 3600 basi), cache korup → set kosong.
9. `triage::tests::report_draft_without_evidence_says_belum_ada_evidence` — finding tanpa evidence → "belum ada evidence" di draf + belum_diketahui; template tak dikenal → 400; finding tak dikenal → 404.
10. `main::tests::query_param_decoded_handles_plus_and_percent` — decode +/%20 untuk filter status.

## Smoke test live (pasca-deploy, key agent vibe, nilai key tidak pernah dicetak)

- healthz 200; endpoint lama search/fetch/metrics 200; Fase 1 evidence (list/create/get/FTS) + monitor 200. Tanpa key → 401.
- Fase 2: scope create example.com 200 (label "jelas" — halaman itu memang menyebut "permission"), list/get 200, id tak dikenal 404, delete 200.
- advisory scan live: SBOM 2 paket (jinja2 2.11.3 + left-pad 1.3.0) → 200, 8 temuan dari OSV asli, KEV feed ter-fetch & cache (scan kedua <1s), temuan tergroup per advisory, kev_warning null. Cargo.lock kecil → 200. Body >100 paket → 400; cargo_lock+sbom sekaligus → 400.
- verify: evidence id tak dikenal → 400; valid → 200 status "temuan terverifikasi" + evidence_ids tersimpan; finding tak dikenal → 404.
- findings list: filter "temuan terverifikasi" → 200 (total 1), "advisori cocok" → 200 (total 7), status bogus → 400. Filter dengan + dan %20 dua-duanya jalan.
- report draft: 200, draft_markdown berisi ringkasan temuan + evidence dikutip (ev id + url + fetched_at), finding terverifikasi → belum_diketahui kosong; smoke finding tanpa evidence sebelumnya menghasilkan "belum ada evidence" di draf.

## Batasan & catatan

- `version_range` di tabel advisories dibiarkan kosong: OSV querybatch mencocokkan versi terpasang secara eksak, jadi rentang rentan tidak diparse (tidak ada tebakan). Severity = `database_specific.severity` OSV, fallback CVSS score string, kosong bila tidak ada.
- Ecosystem SBOM tanpa `ecosystem`/`purl` default "crates.io" (ecosystem utama gateway ini; ada `ecosystem` atau `purl` selalu menang).
- `permission_label` berbasis keyword sesuai brief — halaman yang menyebut kata "permission" dalam konteks non-scope tetap dilabel "jelas" (aturan brief), tapi field scope tetap kosong bila tidak ada section yang bisa diparse.
- KEV flag di findings list/draf dibaca dari cache (tanpa fetch); setelah 1 jam flag baru di-refresh saat scan berikutnya.
- Tidak ada endpoint untuk hapus findings/advisories (scan ulang idempoten; kebutuhan cleanup bisa ditambah di fase berikutnya bila diminta).
- Rollback: `git checkout 3d658aa` + `cp target/release/research-gateway.bak target/release/research-gateway && systemctl restart research-gateway` (lihat docs/restart-runbook.md §4). Tabel baru aman ditinggal (tidak dibaca binary lama).
