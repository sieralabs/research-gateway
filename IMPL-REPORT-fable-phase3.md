# IMPL-REPORT — SIERA tool Fase 3: LLM Muse Spark Contributor (Fable DM 143)

Status: SELESAI + DEPLOYED (commit `6372833`, service research-gateway aktif,
/healthz 200). Test `cargo test --release`: **44/44 lulus, 0 failed**
(38 test lama Fase 0–2 tetap lulus + 6 test baru). Fase 1 dan Fase 2 tidak
diubah perilakunya; smoke test lama tetap 200.

## Apa yang berubah

| File | Perubahan |
|---|---|
| `src/llm.rs` (BARU, ~1000 baris) | Modul LLM: `MetaMuseClient`, abstraksi `MuseBackend` (untuk mock), konstruksi prompt, parsing + validasi sitasi, `summarize()`, `triage_draft()`, 6 unit test dengan mock |
| `src/config.rs` | Field `meta_api_key` (dari `META_API_KEY`, pola sama seperti `keenable_api_key`; env var menang atas file). Tidak pernah di-log (Config tanpa `Debug`) |
| `src/main.rs` | `mod llm`; `AppState.llm: Arc<MetaMuseClient>`; handler `handle_summarize` + `handle_triage_draft`; `llm_error_response` (503/400/404/502/429/504); latency metric route `/v1/research/summarize` |
| `src/auth.rs` | 2 route baru di `v1_router` (tetap di belakang `auth_middleware`, rate-limit per-route metrics-only yang sudah ada otomatis berlaku) |
| `src/upstream.rs` | `send_json` jadi `pub(crate)` (dipakai ulang client Meta); tidak ada perubahan perilaku Keenable/Firecrawl |

## Endpoint baru (auth Bearer, error shape `{request_id, error{code,message}}`)

### POST /v1/research/summarize
Body `{"evidence_ids": [...], "task": "ringkas"|"kelompokkan_duplikat"|"draf_triase"?}`
(default `ringkas`).

- Max **10 evidence/panggilan** (id unik; duplikat digabung); id kosong/lebih
  dari 10 → 400. Setiap id HARUS ada di evidence store **workspace agent**
  (id dari workspace lain = tidak dikenal → 400, sama seperti Fase 2 verify).
- Konteks prompt: title, snippet, url, fetched_at, markdown **dipotong maks
  2000 karakter/item** (char-boundary safe).
- Panggilan: `POST https://api.meta.ai/v1/chat/completions`, model
  `muse-spark-1.3-contributor`, temperature **0.2**, `max_tokens` **2000**,
  timeout **120 dtk**, header `Authorization: Bearer META_API_KEY`
  (key hanya hidup di dalam client; tidak pernah di-log/di-return).
- Output wajib JSON `{"ringkasan", "evidence_ids", "belum_diketahui"}`.
  **Validasi sitasi di kode**: `evidence_ids` dari model yang tidak ada di
  input **DIBUANG** (klaim tanpa dukungan gugur — dibuang, bukan
  diteruskan); `belum_diketahui` diteruskan apa adanya. Output tak terparse
  (termasuk setelah toleransi code-fence ` ```json `) → **502
  `llm_bad_output`**, teks mentah TIDAK pernah dikembalikan.
- `META_API_KEY` kosong → **503 `llm_not_configured`** (tidak crash).
- Respons: `{ringkasan, evidence_ids (subset tervalidasi), belum_diketahui,
  model: "muse-spark-1.3-contributor", usage? {input_tokens, output_tokens},
  request_id}`.

### POST /v1/research/triage/draft
Body `{"finding_ids": [...]}` (max 10; fase 2 sudah ada, jadi aktif).

- Finding tidak ada di workspace → **404**. Finding tanpa evidence terlink
  → 400 (belum ada bukti untuk didraf; verifikasi dulu lewat
  `/v1/research/advisory/verify`). Total evidence terlink > 10 → 400.
- Konteks: info finding (advisory, package, versi, status, severity, cve,
  kev) + evidence terlink (dipotong 2000 char/item), task `draf_triase`,
  jalur panggilan LLM + validasi sitasi sama dengan summarize.
- Respons: `{ringkasan (draf triase), finding_ids, evidence_ids tervalidasi,
  belum_diketahui, model, usage?, request_id}`.

## Prinsip read-only (dipenuhi)

- LLM **tanpa tools, tanpa function calling, tanpa akses network/hak kirim**
  — prompt eksplisit menyatakan itu dan body request hanya field chat
  standar. Gateway hanya mengirim evidence yang agent minta diringkas ke
  api.meta.ai, ke tempat lain tidak ada yang dikirim.
- Endpoint terpisah; **tidak pernah dipanggil dari search/fetch** — jalur
  utama tidak bisa melambat karenanya.
- Log panggilan hanya `task`, `evidence_count`, `prompt_chars` — tanpa key,
  tanpa isi prompt (dicek di journalctl pasca-deploy).
- Tidak ada perubahan perilaku search/fetch/metrics/evidence/monitor/scope/
  advisory/report yang sudah ada (hanya `send_json` dipromosikan ke
  `pub(crate)`).

## Cara test

```bash
cd /root/research-gateway && cargo test --release   # 44 passed, 0 failed
```

6 test baru (semua pakai **mock backend LLM**, tidak menyentuh api.meta.ai):

1. `llm::tests::unknown_evidence_id_is_400_and_never_calls_the_llm` — id tak
   dikenal / workspace lain / list kosong / >10 id / task tak dikenal → 400,
   dan LLM tidak pernah dipanggil (counter mock = 0).
2. `llm::tests::unconfigured_backend_is_503_not_configured` — key kosong →
   `NotConfigured` (503), tanpa panggilan upstream; juga cek
   `MetaMuseClient` unconfigured tepat pada key kosong.
3. `llm::tests::llm_output_parsed_and_citations_validated` — JSON valid
   (termasuk berbungkus code fence) parse OK; teks non-JSON / JSON rusak →
   `BadOutput` (502, teks mentah tidak lolos); id di luar input dibuang, id
   input selamat; `usage` + `model` diteruskan.
4. `llm::tests::prompt_truncates_markdown_over_2000_chars` — markdown 2417
   karakter dipotong tepat 2000 (ekor hilang, jumlah filler persis
   2000 − head); markdown pendek tidak dipotong; instruksi task berbeda per
   task; konteks finding hanya di prompt triase.
5. `llm::tests::triage_draft_validates_findings_and_evidence` — finding tak
   dikenal → 404; finding tanpa evidence → 400; setelah verify + evidence →
   draf dengan sitasi tervalidasi (LLM tak pernah dipanggil pada kasus gagal).
6. `llm::tests::normalize_task_defaults_to_ringkas` — default task, task
   valid/invalid, dedup id + penolakan id kosong.

## Biaya / token per panggilan (smoke live, key vibe)

| Endpoint | Input | Token masuk | Token keluar | Catatan |
|---|---|---|---|---|
| `/v1/research/summarize` (task ringkas) | 2 evidence, prompt 3.932 char | 968 | 1465 | output mendekati max_tokens 2000 — ringkasan 2 evidence memang panjang |
| `/v1/research/triage/draft` | 1 finding + 1 evidence, prompt 1.264 char | 355 | 1548 | evidence smoke Fase 2 (bodi pendek), jadi drafnya tipis — sesuai prinsip "hanya dari evidence" |

Batas biaya per panggilan (hard-coded): max 10 evidence, 2000 char markdown/
item, `max_tokens` 2000, temperature 0.2, 1 upstream request. Rate limit
per-route yang sudah ada (metrics-only 10/menit referensi + log) berlaku
otomatis lewat middleware.

## Batasan / catatan aktivasi

- **Sitasi divalidasi di kode**: `evidence_ids` model diiris dengan daftar
  input; id di luar input dibuang diam-diam (tidak error, tidak diteruskan).
  Ini keputusan sesuai brief ("klaim tanpa dukungan gugur — dibuang").
- Output model yang dibungkus ` ```json ... ``` ` masih diterima (satu blok
  fence dilucuti); selain itu semua output non-JSON → 502 tanpa teks mentah.
- `kelompokkan_duplikat` dan `draf_triase` lewat summarize dipakai sebagai
  instruksi prompt; kualitas pengelompokan bergantung model, bukan jaminan
  gateway. `belum_diketahui` diteruskan apa adanya (tidak divalidasi isi —
  memang bukan klaim yang mensitasi evidence).
- `usage` hanya muncul bila API mengembalikan prompt/completion tokens.
- Unit test tidak pernah memanggil api.meta.ai (mock `MuseBackend`);
  panggilan asli hanya terjadi saat smoke live 2x di atas.
- Fase 2 `finding_view` dipakai untuk konteks triase (read-only, KEV dari
  cache). Evidence terlink yang sudah dihapus dari store di-drop dari
  prompt, bukan dikarang.

## Cara verifikasi cepat (live)

```bash
KEY=$(grep -m1 '^vibe=' /root/research-gateway-keys | cut -d= -f2)  # jangan print
curl -sS http://127.0.0.1:3100/healthz                              # 200
# 1 evidence nyata -> ringkasan (lihat usage di respons)
curl -sS -X POST http://127.0.0.1:3100/v1/research/summarize \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"evidence_ids":["<ev_id_dari_/evidence?workspace=vibe>"],"task":"ringkas"}'
# validasi: 401 tanpa key; 400 id tak dikenal/task salah; 404 finding tak ada
```

Rollback: `git checkout 3d658aa` + `cp target/release/research-gateway.bak
target/release/research-gateway && systemctl restart research-gateway`
(prosedur docs/restart-runbook.md). Binary backup `.bak` tersedia.
