# IMPL REPORT — Fable P0 #1 + P0 #2 (fix/fable-p0-nov29)

Tanggal: 2026-11-29 (04:41 UTC / 11:41 WIB). Dikerjakan oleh Vibe (Mistral) sesuai brief koordinator.
Branch: `fix/fable-p0-nov29` dari master `50210c8`, di-merge ke master dengan `--no-ff`.
Master HEAD akhir: **`7375004`** (merge `d707f56` + satu commit perbaikan akar masalah di atasnya).
Deploy: `cargo build --release` + `systemctl restart research-gateway.service` (04:34 UTC), live di 127.0.0.1:3100.

## Commit

| Commit | Isi |
|---|---|
| `2ce2be1` | P0 #1: retry kegagalan transient (5xx/transport/timeout, 1x, backoff 500 ms), repair-parse JSON embedded + satu re-ask ketat untuk balasan non-JSON, logging kategori kegagalan, processed/skipped di respons summarize, test envelope error |
| `679f676` | P0 #2 (a): respons fetch membawa `evidence_id` |
| `76c6797` | P0 #2 (b): provenance capture (kolom `truncated` di evidence + final_url di evidence & cache; migrasi ALTER TABLE aditif; tampil di GET evidence) |
| `95200fc` | P0 #2 (c): summarize mengembalikan `claims[{text, evidence_id, quote}]` tervalidasi terhadap input |
| `962856e` | P0 #2 (d): report/draft mengekspor `citations[]` + sitasi kaya di markdown |
| `d707f56` | Merge branch ke master |
| `7375004` | P0 #1 akar masalah: Muse reasoning overrun — `content: Option`, `MUSE_MAX_TOKENS` 2000→8000, log konten kosong (finish_reason/refused) |

## P0 #1 — summarize 2 dokumen gagal 502 (DM 156)

### Temuan investigasi
1. **Envelope.** Semua varian `LlmError` (termasuk kedua 502: `llm_bad_output` dan `upstream_error`) SUDAH mengembalikan envelope JSON ber-`request_id` lewat `auth::error_response` — tidak ada jalur di gateway yang menghasilkan 502 text/plain polos. Pengamatan "text/plain tanpa request_id" dari Fable hampir pasti berasal dari lapisan perantara (Traefik/Cloudflare) atau rendering client, bukan dari body gateway.
2. **Tidak ada timeout lokal ~13 detik.** Timeout klien: Keenable 30 s, Firecrawl 150 s, Muse 120 s. Durasi ~13 s adalah LATENSI kegagalan upstream Meta, bukan timeout gateway.
3. **Akar masalah sebenarnya (ditemukan live, dengan evidence ID persis Fable):** model Muse adalah model REASONING — token penalaran internal ditagih dari anggaran `max_tokens` yang sama. Pada prompt 2 evidence, penalaran membakar 1.998 dari 2.000 token sehingga API menjawab 200 dengan `message.content = NULL` + `finish_reason: "length"`. `ChatMessageOut.content: String` gagal me-decode `null` → reqwest "error decoding response body" → kegagalan transport → 502 `upstream_error`. Sifat intermiten asli: kadang penalaran selesai dalam anggaran → 200. Ini juga menjelaskan kenapa 1 dokumen lebih sering berhasil dan 4 catatan pendek berhasil.
4. Kegagalan lain yang terlihat di log kategori baru: satu balasan yang tidak bisa diparse (sekarang ditangani repair-parse/re-ask).

### Perbaikan
- Retry satu kali untuk kegagalan transient (upstream 5xx, transport, timeout) dengan backoff 500 ms; 429/402/4xx langsung gagal (tidak di-retry).
- Balasan non-JSON: (1) strip code-fence, (2) repair-parse objek JSON yang ter embedding di prosa, (3) satu re-ask dengan instruksi JSON lebih ketat; masih buruk → 502 `llm_bad_output` (teks mentah tidak pernah diteruskan).
- `ChatMessageOut.content: Option<String>` + `refusal` + `finish_reason` — bentuk `content:null` kini didecode, tidak crash; konten kosong dicatat sebagai kategori (`llm muse empty content` dengan finish_reason/refused), tidak pernah berisi prompt/balasan/key.
- `MUSE_MAX_TOKENS` 2000 → 8000 (penalaran + balasan JSON muat; 1.998 token reasoning terbakar pada prompt 2-evidence).
- Logging kategori kegagalan per attempt: `rate_limited|timeout|quota_exhausted|status_NNN|transport|bad_output` + task + attempt + evidence_count. Tidak pernah log isi prompt, isi evidence, balasan, atau key.
- Respons summarize kini membawa `processed[]` (ID yang benar-benar dikirim ke prompt) dan `skipped[]` (ID dari request yang tidak dapat diproses beserta alasannya; alasan unknown vs milik workspace lain sengaja identik — tidak ada kebocoran eksistensi). Perilaku berubah dari error 400 menjadi skip hanya pada kasus CAMPURAN; request di mana TIDAK ADA id yang valid tetap 400. Respons sukses yang sudah ada tidak berubah bentuknya (field lama tetap, field baru aditif).

## P0 #2 — sitasi dapat diaudit

- **(a)** Respons `POST /v1/research/fetch` kini membawa `evidence_id` (baris evidence yang dibuat/didedup oleh fetch tersebut, per workspace pemanggil).
- **(b)** Provenance capture tersimpan BERSAMA baris evidence: flag `truncated` (kolom baru, migrasi `ALTER TABLE evidence ADD COLUMN truncated INTEGER` — aditif, baris lama tetap terbaca false, tidak ada yang dihapus/ditulis ulang), `final_url` (dari `url` per-item Keenable dan `metadata.sourceURL` Firecrawl; cache juga dapat kolom `final_url`+`truncated` sehingga cache-hit jujur soal kelengkapan), `fetched_at`, `source` (provider), `content_hash`. `GET /v1/research/evidence/{id}` menampilkan semuanya. Refresh dengan flag unknown (`None`) mempertahankan nilai tersimpan; refresh dengan flag diketahui menimpanya.
- **(c)** Respons summarize menambah `claims[{text, evidence_id, quote}]` — tiap klaim membawa sitasi; `evidence_id` tiap klaim divalidasi DI KODE terhadap daftar input (aturan sama dengan `evidence_ids`): klaim dengan ID di luar input atau teks kosong DIBUANG, ID tidak pernah dikarang. Prompt kini meminta claims + menandai evidence yang dipotong sehingga model tidak membuat klaim tentang bagian yang tidak terlihat. Field lama (`ringkasan`, `evidence_ids`, `belum_diketahui`) tetap.
- **(d)** `POST /v1/research/report/draft` kini mengembalikan `citations[]` (evidence_id, url, final_url, provider, fetched_at, content_hash, truncated) DAN baris sitasi di markdown diperkaya (provider, final URL, prefiks hash, status lengkap/dipotong).

## Tes

`cargo test`: **75 passed; 0 failed** (suite penuh, master HEAD `7375004`). Test regresi baru:
- (i) mock backend gagal transient (502/503/timeout/transport) lalu sukses → 200; 429/402/401 tidak di-retry → error terpetakan.
- (ii) balasan non-JSON: embedded-JSON diperbaiki tanpa panggilan kedua; garbage → satu re-ask; tetap garbage → `BadOutput` (502 envelope, teks mentah tidak pernah lolos).
- (iii) semua 7 varian `LlmError` → envelope JSON ber-`request_id` + content-type application/json (tes unit + tes HTTP 503).
- (iv) fetch cache-hit mengembalikan `evidence_id` sama pada fetch ulang (dedup).
- (v) claims divalidasi terhadap ID input; ID karangan/tanpa ID dibuang; claims absen di balasan → tetap 200 dengan `claims: []`.
- (vi) bentuk Meta `content:null` + `finish_reason:"length"` didecode (bukan crash) — akar masalah live.
- (vii) provenance: insert/refresh flag truncated (None mempertahankan, Some menimpa), cache round-trip final_url+truncated.
- (viii) unknown id campuran → 200 processed/skipped; semua unknown → 400 tanpa memanggil LLM.

## Verifikasi live (127.0.0.1:3100, service berjalan, data asli)

1. **P0 #1 (evidence persis Fable `ev_a0e0cb29c5bc` + `ev_2f539d9f7c8a`, key fable):** setelah perbaikan akar masalah, **3/3 kali HTTP 200** (18,2 s / 28,4 s / 22,4 s), semuanya ber-`request_id`, `processed` = kedua ID, `skipped` = [], `claims` 6–8 buah dengan `evidence_id` valid + `quote`. (Sebelum perbaikan akar masalah, repro 3x semuanya 502 `upstream_error` — envelope JSON benar, dan log kategori langsung menunjuk ke transport decode failure yang membawa ke penemuan reasoning overrun.)
2. **Jalur kegagalan dipaksa:** instance scratch (port 3101) dengan key Meta tidak valid → 502 `application/json` `{"error":{"code":"upstream_error",...},"request_id":"..."}` — bukan text/plain. Instance scratch sudah dimatikan dan DB-nya dihapus.
3. **P0 #2 (a):** fetch example.com → respons memuat `evidence_id`.
4. **P0 #2 (b):** GET evidence fetch W3C (`https://www.w3.org/TR/WCAG22/`, live fetch, markdown 20.000 karakter) → `truncated: true` tersimpan di baris evidence + `source: keenable` + hash + final_url. (Persis gap yang Fable laporkan: dulu fetch bilang truncated:true tapi baris evidence tidak memuat penanda itu.) final_url juga terverifikasi mengalir ke baris dedup yang sudah ada (COALESCE).
5. **P0 #2 (c):** lihat butir 1 — tiap claim membawa evidence_id valid + quote; uji tambahan 1 ID valid + 1 ID tak dikenal → 200 dengan `processed:[valid]`, `skipped:[{id, alasan}]`.
6. **P0 #2 (d):** report/draft 2 finding terverifikasi milik sekar → `citations[]` berisi provider/truncated/hash/fetched_at per evidence + baris sitasi markdown diperkaya.

## Catatan / asumsi / sisa kerja

- **Keputusan desain (perlu diketahui koordinator):** ID yang tidak dikenal pada request summarize kini DILEWATI dengan alasan (sebelumnya: seluruh request 400). Request yang tidak punya satu pun ID valid tetap 400, dan validasi tetap ketat (tidak ada ID dikarang; unknown vs workspace lain tidak dapat dibedakan). Jika koordinator ingin perilaku lama (400 pada ID apa pun yang tidak dikenal), itu perubahan satu fungsi (`load_evidence`).
- `MUSE_MAX_TOKENS` 8000: biaya per panggilan naik (model reasoning menagih token penalaran dari anggaran yang sama); maks 3 panggilan per request (1 + 1 retry transient + 1 re-ask).
- Baris evidence lama (pra-migrasi) mempertahankan NULL pada flag truncated (dibaca false) dan final_url kosong — provenance berlaku untuk capture baru.
- EvidenceSummary (list/search) belum memuat flag truncated — hanya record penuh (GET by id) yang memuatnya; belum diminta oleh brief.
- Tidak ada sisa kerja yang diketahui untuk P0 #1 dan P0 #2 (a)-(d); semua terverifikasi live.
