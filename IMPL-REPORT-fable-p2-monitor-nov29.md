# IMPL-REPORT — P2 #5: Monitor menghasilkan perubahan yang bisa langsung dinilai

Tanggal: 2026-11-29 (branch `fix/fable-p2-monitor-nov29`, merge `4b80ebf`, commit isi `07d0cdf` + `b07a819`)
Baseline: master `a72ba86` (P1 #3 ter-merge + ter-deploy). Pekerjaan oleh Vibe, tanpa Opus/ML.ai.

## Apa yang diminta vs apa yang dikerjakan

### (a) Respons check memuat diff lama/baru yang dikaitkan ke ID capture

Field baru (ADITIF) di `MonitorCheckOutcome` — field lama `changed`, `old_hash`, `new_hash`, `fetched_at` UTUH, klien lama tidak rusak:

```json
{
  "changed": true,
  "old_hash": "6bc4...", "new_hash": "cccd...", "fetched_at": 1795929118,
  "old_evidence_id": "ev_0fbf2b6bc238",
  "new_evidence_id": "ev_fce8edfc7295",
  "diff": [
    {"kind": "removed", "content": "  \"uuid\": \"0244b144-...\""},
    {"kind": "added",   "content": "  \"uuid\": \"fb86d381-...\""}
  ],
  "diff_truncated": false
}
```

- `old_evidence_id` / `new_evidence_id`: capture (evidence) check sebelumnya dan check ini. Keduanya diambil gratis dari pipeline fetch yang memang auto-save evidence per check (sejak P0 #2a fetch sudah mengembalikan `evidence_id`); id lama disimpan sebagai kolom baru `last_evidence_id` di monitor (migrasi aditif).
- `diff[]`: baris `removed`/`added` antara markdown evidence lama vs baru. Algoritma: trim prefix/suffix umum, lalu LCS baris pada bagian tengah (bound 4 juta sel; lebih dari itu fallback wholesale remove+add — tetap terbatas dan terbaca). Blok yang diganti tampil sebagai removed dulu, added kemudian.
- Caps: maks 100 entri / 4.000 karakter konten; yang terpotong menandai `diff_truncated: true`.
- `diff` kosong bila tidak ada perubahan, atau pada check pertama (tidak ada pembanding), atau bila evidence lama sudah tidak tersimpan (dihapus) — `changed` tetap dihitung dari hash.
- `old_evidence_id`/`old_hash`/`diff` kosong pada check pertama; `changed=true` seperti sebelumnya (perilaku check pertama tidak berubah).

### (b) Opsi abaikan bagian berisik (ignore pattern)

- `ignore_pattern` opsional di `MonitorCreateRequest` — **substring** (bukan regex): dipilih karena paling sederhana dan crate `regex` TIDAK ada di Cargo.toml (dicek dulu sesuai brief); tanpa dependensi baru.
- Baris yang MENGANDUNG substring pola DIKECUALIKAN dari perhitungan hash DAN dari diff → timestamp/counter/UUID acak tidak memicu false change.
- Disimpan di monitor via migrasi aditif (kolom `ignore_pattern`). Monitor lama tanpa pola: perilaku TIDAK berubah — tanpa pola hash tetap `sha256(markdown)` persis seperti sebelumnya, jadi monitor yang ada tidak "bangun" changed palsu pasca-deploy.
- Validasi: trim; kosong = tidak ada pola; maks 200 karakter (lebih → 400 bad_input, ditolak bukan dipotong diam-diam).
- Mengubah pola = hapus + buat ulang monitor. TIDAK ada endpoint PATCH monitor dan TIDAK dibuat di P2 #5 (sesuai brief — bukan trivial, karena harus memikirkan reset baseline hash saat pola berganti; dicatat sebagai sisa, bukan dikerjakan diam-diam).

### Yang TIDAK dikerjakan (sesuai batasan brief)

- Tidak ada scheduler/digest AgentHub (di luar scope, opsional).
- Tidak ada perubahan bentuk respons sukses lain; semua field baru aditif.
- Tidak menambah dependensi (regex tidak ditambahkan).

## Detail teknis

- `src/store.rs`: migrasi aditif `ALTER TABLE monitors ADD COLUMN ignore_pattern TEXT` + `ADD COLUMN last_evidence_id TEXT` (error duplicate-column diabaikan — idempoten, pola migrasi yang sudah ada di repo); `monitor_add` menerima pola; `monitor_record_check` ikut menyimpan `last_evidence_id` dengan `COALESCE(?new, last_evidence_id)` agar id lama tidak terhapus saat capture kosong (markdown kosong → evidence tidak tersimpan); `Monitor` di respons list juga membawa `ignore_pattern` + `last_evidence_id` (skip bila None).
- `src/core.rs`: `monitor_check` dipecah — `fetch` tetap di `monitor_check` (async, singleflight, max_age_s=0), logika hash/diff/pencatatan dipindah ke `monitor_check_record` (sync) agar logika diff+pola teruji tanpa upstream. Hash dengan pola = sha256 dari baris tersaring (join "\n"); tanpa pola = sha256(markdown) penuh (kompatibilitas byte-identik).
- `src/docs.rs`: ringkasan openapi /docs untuk POST /monitor (ignore_pattern) dan POST /monitor/{id}/check (diff + evidence id + caps).

## Test

`cargo test` **89/89 lulus** (83 baseline + 6 baru; 0 gagal). Test baru di `src/core.rs`:

1. `monitor_check_changed_page_yields_diff_and_evidence_ids` — (i) halaman berubah: check kedua `changed=true`, diff `removed`+`added` baris yang tepat, `old_evidence_id` = evidence check pertama, `new_evidence_id` berbeda, hash bergerak.
2. `monitor_check_ignore_pattern_suppresses_noise` — (ii) hanya baris berisik (uuid) berganti: `changed=false`, hash efektif TIDAK bergerak, diff kosong, pola round-trip lewat store.
3. `monitor_check_unchanged_page_empty_diff` — (iii) halaman sama: `changed=false`, diff kosong, `old_evidence_id` = capture sebelumnya.
4. `monitor_check_first_check_behaves_as_before` — (iv) check pertama tanpa hash lama: `changed=true`, `old_hash`/`old_evidence_id` tidak ada, diff kosong (perilaku lama).
5. `monitor_check_diff_is_capped_and_flagged` — diff melebihi caps dipotong dan `diff_truncated=true`, ≤100 baris / ≤4.000 karakter.
6. `monitor_add_rejects_oversized_ignore_pattern` — pola >200 karakter ditolak 400.

Aturan regresi dihormati: unit test bukan bukti akhir — verifikasi live di bawah (wajib sebelum dinyatakan selesai).

## Verifikasi LIVE (dari droplet, http://127.0.0.1:3100, key vibe)

Deploy: merge ke master `4b80ebf` → `cargo build --release` → `systemctl restart research-gateway.service` → aktif, `/healthz` 200.

- **(a) httpbin.org/uuid tanpa pola** (monitor `mon_a8199321a8ef`): check 1 → `changed=true`, diff kosong, `new_evidence_id=ev_0fbf2b6bc238`, tanpa `old_evidence_id` (check pertama). Check 2 → `changed=true`, diff `[removed "uuid": "0244b144-…", added "uuid": "fb86d381-…"]`, `old_evidence_id=ev_0fbf2b6bc238`, `new_evidence_id=ev_fce8edfc7295`, `old_hash` = hash check 1. — SESUAI.
- **(b) httpbin.org/uuid DENGAN `ignore_pattern` "uuid"** (monitor `mon_39395e6619fb`): check 1 → `changed=true` (baseline). Check 2 (UUID baru dari httpbin) → `changed=false`, `new_hash` IDENTIK dengan check 1 (hash efektif diam), diff kosong. Noise diabaikan. — SESUAI.
- **(c) https://example.com** (monitor `mon_32d0099ed3f4`, halaman stabil): check 1 → `changed=true` (baseline). Check 2 → `changed=false`, diff kosong, `new_evidence_id == old_evidence_id` (konten sama → dedup evidence ke id yang sama, konsisten dengan desain dedup). — SESUAI.
- Ketiga monitor uji DIHAPUS (DELETE) setelah selesai; list monitor workspace kosong kembali.
- Catatan: evidence hasil check uji (ev_…) tersisa di workspace vibe — itu data gateway normal (bukan monitor), dibiarkan sesuai perilaku auto-save fetch.

## Sisa / catatan

- Tidak ada endpoint PATCH monitor (ubah pola = delete + re-create) — disengaja sesuai brief; bila nanti dibutuhkan, pertimbangkan reset baseline hash saat pola berganti.
- Monitor lama (pra-P2) punya `last_evidence_id` NULL: diff baru tersedia mulai check kedua SETELAH deploy pertama mereka (check pertama pasca-deploy mengisi baseline capture id). `changed` tetap benar dari hash sejak dulu.
- Diff LCS dibatasi 4 juta sel; di atas itu fallback wholesale (region tengah dilaporkan remove-all + add-all) — tetap benar secara semantik, hanya lebih kasar.
- Rollback: `git checkout a72ba86 && cargo build --release && systemctl restart research-gateway.service` (migrasi kolom aditif aman untuk binary lama — kolom ekstra diabaikan).
