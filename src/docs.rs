//! Self-service API documentation (P1 #4): the static quickstart page
//! served at GET /docs (no auth — a new agent must be able to read how
//! to authenticate BEFORE it has a key) and the machine-readable
//! OpenAPI 3.0 spec at GET /openapi.json. Both routes bypass the auth
//! middleware; every documented limit is taken from the code (see the
//! per-file constants referenced in the spec description).

use serde_json::json;

/// The quickstart page (single static HTML file, no external assets).
pub const DOCS_HTML: &str = include_str!("docs.html");

/// OpenAPI 3.0 spec, built as a serde_json value so the response is
/// always valid JSON. Paths, parameters, limits and response shapes
/// mirror src/main.rs (routes), src/core.rs, src/triage.rs, src/llm.rs
/// and src/auth.rs (envelope + status codes).
pub fn openapi_json() -> serde_json::Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Research Gateway",
            "version": "0.2.0",
            "description": "Gateway riset untuk agen: web search, fetch halaman + penyimpanan evidence, triase advisori (OSV + CISA KEV), dan ringkasan LLM (read-only, sitasi divalidasi di kode). Quickstart manusiawi: GET /docs (tanpa auth). Batas utama: body 64 KiB (advisory/scan 2 MiB), markdown 20.000 karakter, search limit maks 50, evidence list maks 50, summarize maks 10 evidence (2.000 karakter/item), triage/draft maks 10 finding, monitor 20/workspace, scan maks 100 paket, cache fetch TTL 24 jam, rate global search provider 5/dtk + 800/jam per endpoint. AIsa search (/v1/research/aisa/search): lookup saja (tanpa ekstraksi penuh), cap per-agen 50 lookup/hari (UTC) DITERAPKAN, rate global 5/menit, biaya settled per panggilan dilaporkan di respons. Profil kompetitor (/v1/research/extract): maks 10 URL per call, 40 field, schema 20.000 karakter, tiap field membawa evidence_id; /v1/research/profiles/compare 2-10 profil. Watch rival (/v1/research/watch): maks 100/workspace, interval 10m..90d, perubahan disimpan sebagai evidence sekali dan disajikan ulang dengan evidence_id sama."
        },
        "servers": [
            { "url": "https://tool.sieralabs.com", "description": "live" },
            { "url": "http://127.0.0.1:3100", "description": "server lokal" }
        ],
        "security": [ { "bearerAuth": [] }, { "apiKeyHeader": [] } ],
        "tags": [
            { "name": "public", "description": "Tanpa auth" },
            { "name": "research", "description": "Search + fetch + metrics" },
            { "name": "evidence", "description": "Penyimpanan bukti (Fable fase 1)" },
            { "name": "monitor", "description": "Monitoring URL manual" },
            { "name": "profiles", "description": "Profil kompetitor dari ekstraksi bertipe (preset/custom schema)" },
            { "name": "watch", "description": "Watch rival: monitor halaman/topik milik provider, perubahan tersimpan sebagai evidence" },
            { "name": "triase", "description": "Triase bug bounty (Fable fase 2)" },
            { "name": "llm", "description": "Ringkasan LLM read-only (Fable fase 3)" }
        ],
        "paths": {
            "/healthz": {
                "get": {
                    "tags": ["public"],
                    "summary": "Health check",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "{\"status\":\"ok\"} — tanpa request_id",
                            "content": { "application/json": {} }
                        }
                    }
                }
            },
            "/docs": {
                "get": {
                    "tags": ["public"],
                    "summary": "Quickstart HTML (halaman ini dokumentasi utama)",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "Halaman quickstart HTML statis (tanpa asset eksternal)",
                            "content": { "text/html": {} }
                        }
                    }
                }
            },
            "/openapi.json": {
                "get": {
                    "tags": ["public"],
                    "summary": "Spesifikasi OpenAPI ini",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "Dokumen OpenAPI 3.0.3 (JSON)",
                            "content": { "application/json": {} }
                        }
                    }
                }
            },
            "/v1/research/search": {
                "post": {
                    "tags": ["research"],
                    "summary": "Web search (search provider; hasil otomatis tersimpan sebagai evidence ringan)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SearchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("SearchResponse")
                }
            },
            "/v1/research/fetch": {
                "post": {
                    "tags": ["research"],
                    "summary": "Fetch satu halaman jadi markdown (cache 24 jam, singleflight, fallback Firecrawl; evidence penuh otomatis tersimpan)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FetchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("FetchResponse")
                }
            },
            "/v1/research/fetch/batch": {
                "post": {
                    "tags": ["research"],
                    "summary": "Fetch up to 10 URLs (20 with a provider key) in one call: per-URL cache reuse, one upstream call for the misses, and {url,error} per dead page instead of a failed batch",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FetchBatchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("FetchBatchResponse")
                }
            },
            "/v1/research/batch": {
                "post": {
                    "tags": ["research"],
                    "summary": "Run up to 20 independent search queries or URL fetches in one call, with per-item results and errors",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/BatchRequest" } } }
                    },
                    "responses": std_responses_with_pagination_link("BatchResponse")
                }
            },
            "/v1/research/metrics": {
                "get": {
                    "tags": ["research"],
                    "summary": "Metrik rute (7 hari) + status kunci Firecrawl + kredit per siklus + pemakaian AIsa per agen",
                    "responses": std_responses("MetricsResponse")
                }
            },
            "/v1/research/aisa/search": {
                "post": {
                    "tags": ["research"],
                    "summary": "Pencarian web ber-sitasi via AIsa (search passthrough) — untuk menemukan review/keluhan pengguna; hasil otomatis tersimpan sebagai evidence ringan; cap per-agen per-hari DITERAPKAN",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AisaSearchRequest" } } }
                    },
                    "responses": std_responses("AisaSearchResponse")
                }
            },
            "/v1/research/evidence": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Evidence terbaru workspace agen pemanggil (parameter workspace diterima tapi diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "integer", "description": "unix timestamp (detik)" } }
                    ],
                    "responses": std_responses("EvidenceListResponse")
                },
                "post": {
                    "tags": ["evidence"],
                    "summary": "Upload evidence manual (markdown dipotong 20.000 karakter)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidenceManualRequest" } } }
                    },
                    "responses": std_responses("EvidenceCreateResponse")
                }
            },
            "/v1/research/evidence/search": {
                "post": {
                    "tags": ["evidence"],
                    "summary": "Pencarian teks penuh (FTS5) di evidence tersimpan — BUKAN search upstream",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidenceSearchRequest" } } }
                    },
                    "responses": std_responses("EvidenceSearchResponse")
                }
            },
            "/v1/research/evidence/intake-review": {
                "post": {
                    "tags": ["evidence"],
                    "summary": "Review bukti bounty SEBELUM simpan: redaksi LOKAL (email/telepon/IP/param URL sensitif; TANPA panggilan LLM eksternal), ilustrasi sintetis WAJIB diberi label, data pribadi (mis. nama pasien) -> 409 minta versi disunting / sintetis + data pribadi -> 400 ditolak; hanya versi redaksi minimum yang disimpan",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidenceIntakeReviewRequest" } } }
                    },
                    "responses": std_responses("EvidenceIntakeReviewResponse")
                }
            },
            "/v1/research/evidence/retention": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Kebijakan retensi per program workspace agen pemanggil; sweep kasus kedaluwarsa dulu HANYA di workspace agen pemanggil (parameter workspace diabaikan; evidence + turunan indeks/cache dihapus, yang masih dirujuk finding dilewati dan dicoba ulang sweep berikutnya)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("RetentionListResponse")
                },
                "post": {
                    "tags": ["evidence"],
                    "summary": "Set/update kebijakan retensi SATU program (retensi per program, bukan satu angka global; ditolak setelah kasus ditutup)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RetentionPolicyRequest" } } }
                    },
                    "responses": std_responses("RetentionPolicyResponse")
                }
            },
            "/v1/research/evidence/retention/close": {
                "post": {
                    "tags": ["evidence"],
                    "summary": "Tutup kasus satu program: closed_at + expires_at (masa simpan per kewajiban program) + backup_expires_at distempel sekali",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RetentionCloseRequest" } } }
                    },
                    "responses": std_responses("RetentionPolicyResponse")
                }
            },
            "/v1/research/audit-events": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Log siapa mengakses/mengekspor versi evidence mana kapan (metadata saja — isi bukti tidak pernah masuk log; selalu workspace agen pemanggil, parameter workspace diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "evidence_id", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "integer", "description": "unix timestamp (detik)" } }
                    ],
                    "responses": std_responses("AuditEventsResponse")
                }
            },
            "/v1/research/evidence/{id}": {
                "get": {
                    "tags": ["evidence"],
                    "summary": "Satu evidence penuh (workspace-scoped)",
                    "parameters": [ path_id("evidence", "ev_...") ],
                    "responses": std_responses("EvidenceResponse")
                },
                "patch": {
                    "tags": ["evidence"],
                    "summary": "Koreksi metadata (title/snippet saja; min satu field)",
                    "parameters": [ path_id("evidence", "ev_...") ],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvidencePatchRequest" } } }
                    },
                    "responses": std_responses("EvidenceResponse")
                },
                "delete": {
                    "tags": ["evidence"],
                    "summary": "Hapus evidence (409 bila masih dirujuk finding)",
                    "parameters": [ path_id("evidence", "ev_...") ],
                    "responses": std_responses("DeletedResponse")
                }
            },
            "/v1/research/monitor": {
                "get": {
                    "tags": ["monitor"],
                    "summary": "Daftar monitor + status check terakhir",
                    "responses": std_responses("MonitorListResponse")
                },
                "post": {
                    "tags": ["monitor"],
                    "summary": "Daftarkan URL untuk monitoring manual (maks 20/workspace; check_interval_s >= 60; ignore_pattern opsional: substring — baris yang cocok dikecualikan dari hash+diff)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MonitorCreateRequest" } } }
                    },
                    "responses": std_responses("MonitorResponse")
                }
            },
            "/v1/research/monitor/{id}": {
                "delete": {
                    "tags": ["monitor"],
                    "summary": "Hapus monitor",
                    "parameters": [ path_id("monitor", "mon_...") ],
                    "responses": std_responses("DeletedResponse")
                }
            },
            "/v1/research/monitor/{id}/check": {
                "post": {
                    "tags": ["monitor"],
                    "summary": "Fetch URL sekali SEKARANG, diff hash + diff baris (old/new_evidence_id, diff[].kind added/removed, cap 100 baris / 4.000 karakter, diff_truncated)",
                    "parameters": [ path_id("monitor", "mon_...") ],
                    "responses": std_responses("MonitorCheckResponse")
                }
            },
            "/v1/research/extract": {
                "post": {
                    "tags": ["profiles"],
                    "summary": "Ekstraksi profil kompetitor bertipe untuk 1-10 URL. Preset: hackathon, project, company; atau profile=custom + schema (root type object, maks 20.000 karakter, maks 40 field). Tiap field membawa evidence_id capture halaman asal (termasuk field kosong: empty=true, bukan dihilangkan). URL gagal fetch tidak menggagalkan call: satu baris status=failed + semua field empty.",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ExtractRequest" } } }
                    },
                    "responses": std_responses("ExtractResponse")
                }
            },
            "/v1/research/profiles/compare": {
                "get": {
                    "tags": ["profiles"],
                    "summary": "Bandingkan 2-10 profil tersimpan field per field: satu baris per field, satu sel per profil, tiap sel membawa evidence_id sendiri. Sel kosong eksplisit (empty=true). Profil agen lain = 404.",
                    "parameters": [
                        {
                            "name": "ids",
                            "in": "query",
                            "required": true,
                            "schema": { "type": "string" },
                            "description": "comma-separated profile ids (prof_...)",
                            "example": "prof_ab12cd34ef56,prof_99aa88bb77cc"
                        }
                    ],
                    "responses": std_responses("ProfilesCompareResponse")
                }
            },
            "/v1/research/watch": {
                "get": {
                    "tags": ["watch"],
                    "summary": "Daftar watch milik agen pemanggil (maks 100/workspace) + status provider (status terakhir yang tercatat saat watch dibuat, bukan cek live)",
                    "description": "status adalah nilai yang tercatat saat watch dibuat, bukan pembacaan langsung ke provider. Panggilan /changes tidak memperbarui status, sehingga watch yang di-pause di sisi provider tetap tampil dengan status yang tercatat.",
                    "responses": std_responses("WatchListResponse")
                },
                "post": {
                    "tags": ["watch"],
                    "summary": "Buat watch rival. kind=page (url; watch_for content|links|text, default diset; sensitivity meaningful|any, default meaningful) atau kind=topic (query + domains opsional; min_importance 1-5, default 3). interval default 6h (page) / 12h (topic), batas 10m..90d. Butuh SEARCH_API_KEY: monitor milik organisasi provider.",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/WatchCreateRequest" } } }
                    },
                    "responses": std_responses("WatchResponse")
                }
            },
            "/v1/research/watch/{id}": {
                "delete": {
                    "tags": ["watch"],
                    "summary": "Hapus watch + monitor provider-nya (monitor yang sudah hilang di provider tetap dihapus lokal)",
                    "parameters": [ path_id("watch", "watch_ab12cd34ef56") ],
                    "responses": std_responses("DeletedWatchResponse")
                }
            },
            "/v1/research/watch/{id}/changes": {
                "get": {
                    "tags": ["watch"],
                    "summary": "Perubahan sejak watch dibuat. page: versi perubahan (summary, items, diff, notified). topic: hasil baru di atas min_importance. Tiap perubahan disimpan SEKALI sebagai evidence (source=watch) dan dipanggil ulang dengan evidence_id yang sama.",
                    "parameters": [
                        path_id("watch", "watch_ab12cd34ef56"),
                        {
                            "name": "limit",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "integer", "minimum": 1, "maximum": 50, "default": 20 }
                        },
                        {
                            "name": "cursor",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" },
                            "description": "cursor halaman berikutnya dari next_cursor"
                        }
                    ],
                    "responses": std_responses("WatchChangesResponse")
                }
            },
            "/v1/research/scope": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Snapshot scope per workspace agen pemanggil (parameter workspace diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("ScopeListResponse")
                },
                "post": {
                    "tags": ["triase"],
                    "summary": "Fetch halaman program bug bounty + simpan snapshot scope (parse konservatif)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ScopeCreateRequest" } } }
                    },
                    "responses": std_responses("ScopeResponse")
                }
            },
            "/v1/research/scope/{id}": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Satu snapshot scope (workspace-scoped)",
                    "parameters": [ path_id("scope", "sc_...") ],
                    "responses": std_responses("ScopeResponse")
                },
                "delete": {
                    "tags": ["triase"],
                    "summary": "Hapus snapshot scope",
                    "parameters": [ path_id("scope", "sc_...") ],
                    "responses": std_responses("DeletedResponse")
                }
            },
            "/v1/research/policy-versions": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Versi aturan program terbaru per workspace agen pemanggil (sumber resmi, waktu pengambilan, versi, kelengkapan salinan) + jumlah tinjauan otorisasi pending (parameter workspace diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("PolicyVersionListResponse")
                },
                "post": {
                    "tags": ["triase"],
                    "summary": "Ambil versi aturan program dari sumber resmi (lewat pipeline fetch + evidence otomatis). Salinan TERPOTONG / ambigu / BERUBAH membuka tinjauan otorisasi manusia (perlu baca sumber asli) dan menahan ekspor report/draft",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/PolicyVersionCreateRequest" } } }
                    },
                    "responses": std_responses("PolicyVersionResponse")
                }
            },
            "/v1/research/policy-versions/{id}": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Satu versi aturan (workspace-scoped)",
                    "parameters": [ path_id("policy version", "polv_...") ],
                    "responses": std_responses("PolicyVersionGetResponse")
                }
            },
            "/v1/research/authorization-reviews": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Tinjauan otorisasi workspace agen pemanggil (status pending menahan ekspor; setiap baris menyuruh manusia membaca sumber asli — bagian yang hilang TIDAK dirangkum; parameter workspace diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "status", "in": "query", "required": false, "schema": { "type": "string", "enum": ["pending", "resolved"] } }
                    ],
                    "responses": std_responses("AuthorizationReviewListResponse")
                }
            },
            "/v1/research/authorization-reviews/{id}": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Satu tinjauan otorisasi (workspace-scoped)",
                    "parameters": [ path_id("authorization review", "rev_...") ],
                    "responses": std_responses("AuthorizationReviewResponse")
                }
            },
            "/v1/research/authorization-reviews/{id}/resolve": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Manusia menyelesaikan tinjauan (sudah membaca sumber asli) — meniadakan penahanan ekspor; resolve kedua → 409 (resolusi pertama dijaga)",
                    "parameters": [ path_id("authorization review", "rev_...") ],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AuthorizationReviewResolveRequest" } } }
                    },
                    "responses": std_responses("AuthorizationReviewResponse")
                }
            },
            "/v1/research/advisory/scan": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Scan Cargo.lock/SBOM → advisori OSV + CISA KEV; finding tersimpan (maks 100 paket; body maks 2 MiB). Respons memuat package_scan[] (status per paket: scanned/unsupported/unscannable/failed + jumlah temuan) dan feeds (status OSV/KEV, versi KEV + waktu feed; feed gagal → status \"unknown\", bukan bersih)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AdvisoryScanRequest" } } }
                    },
                    "responses": std_responses("ScanResponse")
                }
            },
            "/v1/research/advisory/verify": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Naikkan finding ke \"temuan terverifikasi\" dengan evidence valid (id tak dikenal → 400)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/VerifyRequest" } } }
                    },
                    "responses": std_responses("FindingResponse")
                }
            },
            "/v1/research/advisory/findings": {
                "get": {
                    "tags": ["triase"],
                    "summary": "Daftar finding workspace agen pemanggil (dengan info advisori; filter status: \"advisori cocok\" / \"temuan terverifikasi\"; parameter workspace diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "status", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": std_responses("FindingsListResponse")
                }
            },
            "/v1/research/report/draft": {
                "post": {
                    "tags": ["triase"],
                    "summary": "Draf laporan markdown dari finding + evidence tervalidasi, dengan sitasi ter-audit",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ReportDraftRequest" } } }
                    },
                    "responses": std_responses("ReportDraftResponse")
                }
            },
            "/v1/research/summarize": {
                "post": {
                    "tags": ["llm"],
                    "summary": "Ringkas 1-10 evidence (15-30 detik; id tak dikenal masuk skipped[]; sitasi divalidasi di kode)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SummarizeRequest" } } }
                    },
                    "responses": std_responses("SummarizeResponse")
                }
            },
            "/v1/research/triage/draft": {
                "post": {
                    "tags": ["llm"],
                    "summary": "Draf triase LLM dari finding terverifikasi (maks 10; butuh evidence terlink)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TriageDraftRequest" } } }
                    },
                    "responses": std_responses("TriageDraftResponse")
                }
            },
            "/v1/research/disclosure-cases": {
                "get": {
                    "tags": ["disclosure"],
                    "summary": "Daftar kasus pengungkapan workspace agen pemanggil (filter status/channel; nilai filter tidak dikenal → 400; parameter workspace diabaikan)",
                    "parameters": [
                        { "name": "workspace", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "status", "in": "query", "required": false, "schema": { "type": "string", "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"] } },
                        { "name": "channel", "in": "query", "required": false, "schema": { "type": "string", "enum": ["onedoc", "doctolib", "github"] } }
                    ],
                    "responses": std_responses("DisclosureCaseListResponse")
                },
                "post": {
                    "tags": ["disclosure"],
                    "summary": "Buka kasus pelacakan pengungkapan (status awal \"draf siap\"; MELACAK, tidak mengirim/mempublikasikan apa pun)",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DisclosureCaseCreateRequest" } } }
                    },
                    "responses": std_responses("DisclosureCaseResponse")
                }
            },
            "/v1/research/disclosure-cases/{id}": {
                "get": {
                    "tags": ["disclosure"],
                    "summary": "Satu kasus + gerbang ekspor publik (blockers[] selalu dihitung dari aturan program)",
                    "parameters": [path_id("kasus disclosure", "dsc_0123456789ab")],
                    "responses": std_responses("DisclosureCaseResponse")
                },
                "patch": {
                    "tags": ["disclosure"],
                    "summary": "Perbarui pelacukan: transisi status hanya maju satu langkah (draf siap → dikirim privat → ditanggapi → boleh dipublikasikan); \"boleh dipublikasikan\" butuh report_id + persetujuan versi yang tepat dan DITOLAK 409 untuk kasus yang ditutup otomatis; closed_automatically sticky",
                    "parameters": [path_id("kasus disclosure", "dsc_0123456789ab")],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DisclosureCasePatchRequest" } } }
                    },
                    "responses": std_responses("DisclosureCaseResponse")
                }
            },
            "/v1/research/disclosure-cases/{id}/export": {
                "post": {
                    "tags": ["disclosure"],
                    "summary": "Gerbang ekspor publik: 200 bila tanpa blocker, 409 + daftar blocker bila ada (kasus ditutup otomatis TIDAK PERNAH lolos; OneDoc/Doctolib diblokir aturan program; GitHub butuh hasil cek kebijakan program). Tidak pernah mempublikasikan apa pun",
                    "parameters": [path_id("kasus disclosure", "dsc_0123456789ab")],
                    "responses": std_responses("DisclosureCaseResponse")
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer", "description": "Authorization: Bearer <key agen>" },
                "apiKeyHeader": { "type": "apiKey", "in": "header", "name": "X-Api-Key", "description": "X-Api-Key: <key agen>" }
            },
            "schemas": component_schemas()
        }
    })
}

/// The components.schemas object: request schemas + response
/// schemas (P2 DM 159) + the shared Error envelope. Kept in its own
/// function so the json! macro nesting stays shallow.
/// Request schemas (one per requestBody) + the shared Error envelope.
fn request_schemas() -> serde_json::Value {
    json!({
        "SearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": { "type": "string", "description": "wajib, non-kosong" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 },
                "site": { "type": "string", "description": "domain, optionally with a path (arxiv.org/list/cs.AI); no scheme, port or query" },
                "published_after": { "type": "string", "description": "YYYY-MM-DD atau ISO 8601" },
                "published_before": { "type": "string", "description": "YYYY-MM-DD atau ISO 8601" },
                "indexed_after": { "type": "string", "description": "YYYY-MM-DD atau ISO 8601; filters on when the provider acquired its copy (wire field acquired_after)" },
                "indexed_before": { "type": "string", "description": "YYYY-MM-DD atau ISO 8601; acquired_before" },
                "exclude_domains": { "type": "array", "items": { "type": "string" }, "maxItems": 20, "description": "bare domains to drop from the results" },
                "mode": { "type": "string", "description": "provider retrieval mode, passed through" },
                "snippet_max_length": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "snippet length in characters" },
                "sort": { "type": "string", "enum": ["relevance", "freshness"], "default": "relevance", "description": "freshness sorts newest published_at first, undated results last" },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "zero-based result offset; offset is capped at 50 because the provider exposes one ranked 50-result window" }
            }
        },
        "AisaSearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": { "type": "string", "description": "wajib, non-kosong — mis. \"<produk> complaints\" atau \"<layanan> user reviews\"" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 10, "default": 5, "description": "results per call; this route caps at 10, unlike /v1/research/search which caps at 50" },
                "topic": { "type": "string", "enum": ["general", "news"], "default": "general", "description": "news results carry published_at" },
                "time_range": { "type": "string", "description": "day | week | month | year | d..d" },
                "start_date": { "type": "string", "description": "YYYY-MM-DD" },
                "end_date": { "type": "string", "description": "YYYY-MM-DD" },
                "include_domains": { "type": "array", "items": { "type": "string" } },
                "exclude_domains": { "type": "array", "items": { "type": "string" } }
            }
        },
        "FetchRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string", "description": "URL http/https absolut" },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400, "description": "0 = paksa fresh (lewati cache, provider reads live via retrieval.max_age_hours=0); default (tidak diisi) = cache sampai TTL 24 jam" },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 50, "description": "links returned per page as {url,text}; 0 = none" },
                "raw": { "type": "boolean", "default": false, "description": "true = direct credentialess GET; body is untouched UTF-8 text with target status and response headers, never markdown fences or HTML wrapping" },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "zero-based character offset; offset + max_chars must be at most 500000" },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "default": 50000, "description": "characters returned in this response; larger windows can page beyond the default 50000" }
            }
        },
        "FetchBatchRequest": {
            "type": "object",
            "required": ["urls"],
            "properties": {
                "urls": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 20, "description": "up to 10 URLs without a provider key, 20 with one; one dead URL never fails the batch" },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400, "description": "same semantics as /v1/research/fetch" },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000, "default": 50 },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "shared zero-based character offset for every URL" },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "default": 50000, "description": "shared character window for every URL" }
            }
        },
        "BatchRequest": {
            "type": "object",
            "description": "Mixed batch. Use items for per-operation options, or the urls/queries shorthand. At most 20 total operations.",
            "properties": {
                "items": {
                    "type": "array", "maxItems": 20,
                    "items": {
                        "type": "object",
                        "description": "Exactly one of url or query. Search items accept the SearchRequest fields; URL items accept the FetchRequest fields.",
                        "properties": {
                            "url": { "type": "string" },
                            "query": { "type": "string" },
                            "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                            "site": { "type": "string" },
                            "sort": { "type": "string", "enum": ["relevance", "freshness"] },
                            "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                            "links": { "type": "integer", "minimum": 0, "maximum": 1000 },
                            "raw": { "type": "boolean" },
                            "offset": { "type": "integer", "minimum": 0, "description": "result offset for query items; character offset for URL items" },
                            "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000 }
                        }
                    }
                },
                "urls": { "type": "array", "items": { "type": "string" }, "description": "URL shorthand using the shared fetch defaults" },
                "queries": { "type": "array", "items": { "type": "string" }, "description": "query shorthand using default search options; use items form to paginate a search" },
                "max_age_s": { "type": "integer", "minimum": 0, "maximum": 86400 },
                "links": { "type": "integer", "minimum": 0, "maximum": 1000 },
                "raw": { "type": "boolean", "default": false },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "shared fetch character offset; it does not apply to query shorthand" },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 500000, "default": 50000 }
            }
        },
        "EvidenceManualRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "markdown": { "type": "string", "description": "dipotong di 20.000 karakter" },
                "source": { "type": "string", "enum": ["manual", "search", "firecrawl"] }
            }
        },
        "EvidenceSearchRequest": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "workspace": { "type": "string" },
                "query": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 }
            }
        },
        "EvidenceIntakeReviewRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "markdown": { "type": "string", "description": "dipotong di 20.000 karakter (SETELAH redaksi lokal)" },
                "source": { "type": "string", "enum": ["manual", "search", "firecrawl"] },
                "synthetic": { "type": "boolean", "description": "ilustrasi sintetis (bukan bukti asli) — WAJIB diberi label saat disimpan" },
                "contains_private_data": { "type": "boolean", "description": "deklarasi ada data pribadi (mis. nama pasien): evidence asli ditahan (409, minta versi disunting), sintetis ditolak (400); tidak ada yang disimpan" }
            }
        },
        "EvidenceIntakeReviewResponse": {
            "type": "object",
            "required": ["id", "decision", "synthetic", "synthetic_labeled", "redactions", "llm_forwarded", "request_id"],
            "properties": {
                "id": { "type": "string", "description": "id evidence versi redaksi minimum (ev_..., dedup via content_hash versi redaksi)" },
                "decision": { "type": "string", "enum": ["stored"] },
                "synthetic": { "type": "boolean" },
                "synthetic_labeled": { "type": "boolean" },
                "redactions": {
                    "type": "object",
                    "required": ["emails", "phone_numbers", "ip_addresses", "url_parameters"],
                    "properties": {
                        "emails": { "type": "integer" },
                        "phone_numbers": { "type": "integer" },
                        "ip_addresses": { "type": "integer" },
                        "url_parameters": { "type": "integer" }
                    }
                },
                "llm_forwarded": { "type": "boolean", "description": "selalu false — jalur intake tidak pernah meneruskan bukti ke LLM eksternal" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidencePatchRequest": {
            "type": "object",
            "description": "min satu field; string kosong menghapus nilai",
            "properties": {
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "program": { "type": "string", "description": "tag program (retensi); string kosong menghapus tag (untagged = tidak pernah di-purge retensi)" }
            }
        },
        "RetentionPolicyRequest": {
            "type": "object",
            "required": ["program", "retention_days"],
            "properties": {
                "program": { "type": "string", "description": "nama program bug bounty (maks 200 karakter)" },
                "retention_days": { "type": "integer", "minimum": 0, "maximum": 3650, "description": "masa simpan (hari) sejak kasus ditutup; 0 = purge di sweep berikutnya" },
                "backup_days": { "type": "integer", "minimum": 0, "maximum": 3650, "default": 30, "description": "tenggang backup SETELAH masa simpan berakhir (backup_expires_at)" }
            }
        },
        "RetentionCloseRequest": {
            "type": "object",
            "required": ["program"],
            "properties": {
                "program": { "type": "string" }
            }
        },
        "MonitorCreateRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": { "type": "string" },
                "label": { "type": "string" },
                "check_interval_s": { "type": "integer", "description": ">= 60; 0/tidak diisi = manual saja" },
                "ignore_pattern": { "type": "string", "description": "opsional, substring maks 200 karakter; baris yang mengandung pola dikecualikan dari hash + diff check (abaikan bagian berisik); mengubah pola = hapus + buat ulang monitor" }
            }
        },
        "ScopeCreateRequest": {
            "type": "object",
            "required": ["program_name", "url"],
            "properties": {
                "program_name": { "type": "string" },
                "url": { "type": "string" }
            }
        },
        "PolicyVersionCreateRequest": {
            "type": "object",
            "required": ["program_name", "source_url"],
            "properties": {
                "program_name": { "type": "string", "description": "nama program (mis. doctolib-public-bug-bounty-program)" },
                "source_url": { "type": "string", "description": "URL sumber resmi aturan program (dibaca manusia saat tinjauan pending)" },
                "rule_version": { "type": "string", "description": "label versi aturan (opsional; default awalan content hash)" },
                "rule": { "type": "string", "description": "aturan yang direkam VERBATIM sebagai data (bukan pengecualian kode), mis. safe harbor GitHub: persetujuan internal SIERA tidak memperluas izin ke layanan pihak ketiga" },
                "ambiguous": { "type": "boolean", "description": "penanda pemanggil: teks aturan ambigu → perlu tinjauan manusia" },
                "max_age_s": { "type": "integer", "description": "batas segar cache (0 = paksa fetch live)" }
            }
        },
        "AuthorizationReviewResolveRequest": {
            "type": "object",
            "description": "Body resolve (boleh {}); catatan opsional manusia.",
            "properties": {
                "note": { "type": "string", "description": "catatan manusia saat menyelesaikan tinjauan (mis. isi sumber asli)" }
            }
        },
        "AdvisoryScanRequest": {
            "type": "object",
            "description": "Salah satu dari cargo_lock atau sbom (keduanya → 400); body maks 2 MiB; maks 100 paket",
            "properties": {
                "cargo_lock": { "type": "string", "description": "isi file Cargo.lock" },
                "sbom": { "description": "objek JSON SBOM atau string JSON berisi satu" }
            }
        },
        "VerifyRequest": {
            "type": "object",
            "required": ["finding_id", "evidence_ids"],
            "properties": {
                "finding_id": { "type": "string" },
                "evidence_ids": { "type": "array", "items": { "type": "string" } }
            }
        },
        "ReportDraftRequest": {
            "type": "object",
            "required": ["finding_ids"],
            "properties": {
                "finding_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "title": { "type": "string", "default": "Laporan Triase Bug Bounty" },
                "template": { "type": "string", "enum": ["default"] }
            }
        },
        "SummarizeRequest": {
            "type": "object",
            "required": ["evidence_ids"],
            "properties": {
                "evidence_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10 },
                "task": { "type": "string", "enum": ["ringkas", "kelompokkan_duplikat", "draf_triase"], "default": "ringkas" }
            }
        },
        "TriageDraftRequest": {
            "type": "object",
            "required": ["finding_ids"],
            "properties": {
                "finding_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10 }
            }
        },
        "DisclosureCaseCreateRequest": {
            "type": "object",
            "required": ["channel", "version"],
            "properties": {
                "channel": { "type": "string", "enum": ["onedoc", "doctolib", "github"], "description": "kanal resmi (github = GitHub di HackerOne)" },
                "program": { "type": "string", "description": "nama program (opsional)" },
                "title": { "type": "string" },
                "report_ref": { "type": "string", "description": "referensi internal (mis. id draf laporan), bukan id platform" },
                "report_id": { "type": "string", "description": "ID laporan di kanal resmi bila sudah diketahui" },
                "version": { "type": "string", "description": "versi laporan saat ini — persetujuan nanti harus menyebut versi yang sama persis" }
            }
        },
        "DisclosureConsent": {
            "type": "object",
            "required": ["by", "version"],
            "properties": {
                "by": { "type": "string", "description": "manusia yang menyetujui" },
                "version": { "type": "string", "description": "versi laporan yang disetujui" }
            }
        },
        "DisclosurePolicy": {
            "type": "object",
            "required": ["permits"],
            "properties": {
                "permits": { "type": "boolean", "description": "hasil cek KEBIJAKAN program (GitHub di HackerOne) — bukan tenggat generik" },
                "note": { "type": "string" }
            }
        },
        "DisclosureCasePatchRequest": {
            "type": "object",
            "description": "minimal satu field; transisi status hanya maju satu langkah; closed_automatically sticky",
            "properties": {
                "status": { "type": "string", "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"] },
                "program": { "type": "string" },
                "title": { "type": "string" },
                "report_id": { "type": "string" },
                "version": { "type": "string", "description": "versi baru — membatalkan kecocokan persetujuan lama" },
                "consent": { "$ref": "#/components/schemas/DisclosureConsent" },
                "closed_automatically": { "type": "boolean", "description": "true = platform menutup kasus otomatis; sticky, kasus seperti itu tidak pernah boleh diumumkan" },
                "policy": { "$ref": "#/components/schemas/DisclosurePolicy" }
            }
        },
        // -------------------- response schemas (P2 DM 159) ----------
        // Bentuk respons 200 per operasi, diambil dari struct
        // Serialize di src/core.rs, src/store.rs, src/triage.rs,
        // src/llm.rs dan handler metrics (src/main.rs); field
        // request_id ditambahkan oleh ok_with_request_id pada
        // SEMUA respons 200. Field opsional (skip_serializing_if)
        // absen dari respons saat kosong, bukan null.
        "Error": {
            "type": "object",
            "required": ["request_id", "error"],
            "properties": {
                "request_id": { "type": "string", "format": "uuid" },
                "error": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "string", "description": "bad_input | unauthorized | not_found | method_not_allowed | conflict | rate_limited | internal | upstream_error | llm_bad_output | llm_not_configured | upstream_timeout" },
                        "message": { "type": "string" },
                        "retry_after_s": { "type": "integer", "description": "hanya pada 429" }
                    }
                }
            }
        }
    })
}

/// Response schemas: search/fetch/metrics + evidence + monitor + scope.
fn response_schemas_research() -> serde_json::Value {
    json!({
        "SearchResultItem": {
            "type": "object",
            "required": ["url", "title", "snippet", "published_at"],
            "properties": {
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "published_at": { "type": "string", "nullable": true, "description": "publication time when the provider knows it; always present, null when unknown" },
                "acquired_at": { "type": "string", "description": "when the provider acquired its copy — the honest age of the snippet, and what indexed_after/indexed_before filter on" }
            }
        },
        "SearchResponse": {
            "type": "object",
            "required": ["provider", "results", "offset", "limit", "request_id"],
            "properties": {
                "provider": { "type": "string" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/SearchResultItem" } },
                "offset": { "type": "integer", "description": "result offset applied to this response" },
                "limit": { "type": "integer", "description": "result window requested for this response" },
                "next_offset": { "type": "integer", "description": "offset for the next result page when another result is known inside the provider window" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "AisaResultItem": {
            "type": "object",
            "required": ["url", "title", "snippet"],
            "properties": {
                "url": { "type": "string", "description": "halaman sumber (sitasi)" },
                "title": { "type": "string" },
                "snippet": { "type": "string", "description": "kutipan singkat dari halaman (maks 2.000 karakter; bukan ekstraksi penuh)" },
                "score": { "type": "number", "description": "relevansi 0..1 dari upstream, bila dilaporkan" },
                "published_at": { "type": "string", "description": "present on news results: publication date" }
            }
        },
        "AisaSearchResponse": {
            "type": "object",
            "required": ["provider", "query", "results", "cost_usd", "cost_known", "lookups_today", "daily_cap", "request_id"],
            "properties": {
                "provider": { "type": "string", "description": "selalu \"aisa-search\"" },
                "query": { "type": "string" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/AisaResultItem" } },
                "cost_usd": { "type": "number", "nullable": true, "description": "biaya panggilan ini yang DISETELKAN (header X-AISA-Customer-Cost-Micros-USD); null = tidak dilaporkan (TIDAK berarti gratis)" },
                "cost_known": { "type": "boolean" },
                "lookups_today": { "type": "integer", "description": "lookup agen ini hari ini (UTC), termasuk yang ini" },
                "daily_cap": { "type": "integer", "description": "cap per-agen per-hari yang diterapkan (default 50)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "FetchPage": {
            "type": "object",
            "required": ["provider", "url", "truncated", "cached", "offset", "max_chars"],
            "properties": {
                "provider": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string", "description": "URL akhir setelah redirect, bila upstream melaporkan" },
                "title": { "type": "string" },
                "markdown": { "type": "string", "description": "extracted markdown; omitted on raw responses" },
                "body": { "type": "string", "description": "untouched target body for raw:true" },
                "status": { "type": "integer", "description": "target HTTP status for raw:true" },
                "headers": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string" } }, "description": "target response headers for raw:true; lowercase names, separate values" },
                "truncated": { "type": "boolean", "nullable": true },
                "cached": { "type": "boolean" },
                "links": { "type": "array", "items": { "type": "object", "properties": { "url": { "type": "string" }, "text": { "type": "string" } } }, "description": "the page's own links as the provider reported them; the key is absent on cache hits, so a caller that needs links sends max_age_s: 0" },
                "total_chars": { "type": "integer", "description": "page length before max_chars; equal to the markdown length when nothing was cut; absent on cache hits and incomplete raw reads" },
                "offset": { "type": "integer" },
                "max_chars": { "type": "integer" },
                "next_offset": { "type": "integer", "description": "offset for the next page when truncated is true" },
                "published_at": { "type": "string", "nullable": true, "description": "absent on cache hits" },
                "evidence_id": { "type": "string", "description": "evidence penuh yang otomatis tersimpan (absen bila tidak bisa disimpan)" }
            }
        },
        "FetchResponse": {
            "type": "object",
            "required": ["provider", "url", "truncated", "cached", "offset", "max_chars", "request_id"],
            "properties": {
                "provider": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string", "description": "URL akhir setelah redirect, bila upstream melaporkan" },
                "title": { "type": "string" },
                "markdown": { "type": "string", "description": "extracted markdown; omitted on raw responses" },
                "body": { "type": "string", "description": "untouched target body for raw:true" },
                "status": { "type": "integer", "description": "target HTTP status for raw:true" },
                "headers": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string" } }, "description": "target response headers for raw:true; lowercase names, separate values" },
                "truncated": { "type": "boolean", "nullable": true },
                "cached": { "type": "boolean" },
                "links": { "type": "array", "items": { "type": "object", "properties": { "url": { "type": "string" }, "text": { "type": "string" } } }, "description": "the page's own links as the provider reported them; the key is absent on cache hits, so a caller that needs links sends max_age_s: 0" },
                "total_chars": { "type": "integer", "description": "page length before max_chars; equal to the markdown length when nothing was cut; absent on cache hits and incomplete raw reads" },
                "offset": { "type": "integer" },
                "max_chars": { "type": "integer" },
                "next_offset": { "type": "integer", "description": "offset for the next page when truncated is true" },
                "published_at": { "type": "string", "nullable": true, "description": "absent on cache hits" },
                "evidence_id": { "type": "string", "description": "evidence penuh yang otomatis tersimpan (absen bila tidak bisa disimpan)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "FetchBatchResponse": {
            "type": "object",
            "required": ["provider", "results", "request_id"],
            "properties": {
                "provider": { "type": "string" },
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["url"],
                        "properties": {
                            "url": { "type": "string" },
                            "page": { "$ref": "#/components/schemas/FetchPage", "description": "present when the page was fetched; a batch item carries no request_id of its own" },
                            "error": { "type": "object", "properties": { "code": { "type": "string" }, "message": { "type": "string" } }, "description": "present when this URL failed; the rest of the batch still succeeded" }
                        }
                    }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "BatchResponse": {
            "type": "object",
            "required": ["results", "request_id"],
            "properties": {
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["index", "kind"],
                        "properties": {
                            "index": { "type": "integer" },
                            "kind": { "type": "string", "enum": ["search", "fetch", "invalid"] },
                            "url": { "type": "string" },
                            "query": { "type": "string" },
                            "search": {
                                "type": "object",
                                "required": ["provider", "results", "offset", "limit"],
                                "properties": {
                                    "provider": { "type": "string" },
                                    "results": { "type": "array", "items": { "$ref": "#/components/schemas/SearchResultItem" } },
                                    "offset": { "type": "integer" },
                                    "limit": { "type": "integer" },
                                    "next_offset": { "type": "integer" }
                                },
                                "description": "search result for a query item; unlike the standalone endpoint it carries no request_id of its own"
                            },
                            "page": { "$ref": "#/components/schemas/FetchPage" },
                            "error": { "type": "object", "properties": { "code": { "type": "string" }, "message": { "type": "string" } } }
                        }
                    }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "MetricsResponse": {
            "type": "object",
            "required": ["metrics", "firecrawl_keys", "firecrawl_credits", "aisa", "request_id"],
            "properties": {
                "metrics": {
                    "type": "object",
                    "required": ["today", "days", "latency"],
                    "properties": {
                        "today": { "type": "string", "description": "tanggal UTC hari ini (YYYY-MM-DD)" },
                        "days": {
                            "type": "array",
                            "description": "7 hari UTC terakhir, terbaru dulu (in-memory; restart reset)",
                            "items": {
                                "type": "object",
                                "required": ["date", "routes", "agents"],
                                "properties": {
                                    "date": { "type": "string" },
                                    "routes": {
                                        "type": "object",
                                        "description": "rute -> counter",
                                        "additionalProperties": {
                                            "type": "object",
                                            "required": ["requests", "cache_hits", "cache_misses", "agent_429", "upstream_429", "upstream_402", "fallback_fired", "fallback_skipped", "providers"],
                                            "properties": {
                                                "requests": { "type": "integer" },
                                                "cache_hits": { "type": "integer" },
                                                "cache_misses": { "type": "integer" },
                                                "agent_429": { "type": "integer" },
                                                "upstream_429": { "type": "integer" },
                                                "upstream_402": { "type": "integer" },
                                                "fallback_fired": { "type": "integer" },
                                                "fallback_skipped": { "type": "object", "additionalProperties": { "type": "integer" }, "description": "alasan -> jumlah" },
                                                "providers": { "type": "object", "additionalProperties": { "type": "integer" }, "description": "provider -> jumlah" }
                                            }
                                        }
                                    },
                                    "agents": {
                                        "type": "object",
                                        "description": "agen -> pemakaian harian",
                                        "additionalProperties": {
                                            "type": "object",
                                            "required": ["requests", "over_reference_rate"],
                                            "properties": {
                                                "requests": { "type": "integer" },
                                                "over_reference_rate": { "type": "integer" }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "latency": {
                            "type": "object",
                            "description": "rute -> sampel latensi terkini",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["samples", "p50_us", "p95_us"],
                                "properties": {
                                    "samples": { "type": "integer" },
                                    "p50_us": { "type": "integer" },
                                    "p95_us": { "type": "integer" }
                                }
                            }
                        }
                    }
                },
                "firecrawl_keys": {
                    "type": "object",
                    "required": ["count", "active", "keys"],
                    "properties": {
                        "count": { "type": "integer" },
                        "active": { "type": "string", "nullable": true, "description": "label kunci aktif (firecrawl-N), null bila tidak ada" },
                        "keys": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["label", "active", "exhausted_402"],
                                "properties": {
                                    "label": { "type": "string", "description": "label saja, nilai kunci TIDAK PERNAH disertakan" },
                                    "active": { "type": "boolean" },
                                    "exhausted_402": { "type": "boolean" }
                                }
                            }
                        }
                    }
                },
                "firecrawl_credits": {
                    "type": "object",
                    "required": ["cycle", "cap_reference", "note", "total_used", "per_agent"],
                    "properties": {
                        "cycle": { "type": "string", "description": "siklus tagihan YYYY-MM" },
                        "cap_reference": {
                            "type": "object",
                            "required": ["per_agent", "total"],
                            "properties": {
                                "per_agent": { "type": "integer" },
                                "total": { "type": "integer" }
                            }
                        },
                        "note": { "type": "string" },
                        "total_used": { "type": "integer" },
                        "per_agent": {
                            "type": "object",
                            "description": "agen -> pemakaian kredit siklus ini",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["used", "remaining_vs_cap", "cap_reference"],
                                "properties": {
                                    "used": { "type": "integer" },
                                    "remaining_vs_cap": { "type": "integer" },
                                    "cap_reference": { "type": "integer" }
                                }
                            }
                        }
                    }
                },
                "aisa": {
                    "type": "object",
                    "required": ["configured", "day", "cap_enforced", "per_agent"],
                    "properties": {
                        "configured": { "type": "boolean", "description": "AISA_API_KEY terpasang" },
                        "day": { "type": "string", "description": "jendela harian UTC (YYYY-MM-DD)" },
                        "cap_enforced": {
                            "type": "object",
                            "required": ["per_agent_per_day", "global_per_min"],
                            "properties": {
                                "per_agent_per_day": { "type": "integer", "description": "DITERAPKAN (429 bila terlampaui)" },
                                "global_per_min": { "type": "integer" }
                            }
                        },
                        "per_agent": {
                            "type": "object",
                            "description": "agen -> lookup + biaya settled hari ini",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["lookups", "cost_usd", "remaining_vs_cap"],
                                "properties": {
                                    "lookups": { "type": "integer" },
                                    "cost_usd": { "type": "number" },
                                    "remaining_vs_cap": { "type": "integer" }
                                }
                            }
                        }
                    }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidenceSummary": {
            "type": "object",
            "description": "Satu evidence tanpa badan markdown (list + hasil pencarian FTS).",
            "required": ["id", "url", "fetched_at"],
            "properties": {
                "id": { "type": "string" },
                "url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "published_at": { "type": "string" }
            }
        },
        "Evidence": {
            "type": "object",
            "description": "Satu evidence penuh (markdown disertakan).",
            "required": ["id", "workspace", "url", "content_hash", "fetched_at", "truncated", "markdown"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string" },
                "title": { "type": "string" },
                "snippet": { "type": "string" },
                "content_hash": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "published_at": { "type": "string" },
                "source": { "type": "string", "description": "manual | search | firecrawl" },
                "truncated": { "type": "boolean", "nullable": true, "description": "apakah markdown capture ini terpotong di cap; null = tidak diketahui (capture era lama sebelum flag ada)" },
                "program": { "type": "string", "description": "tag program (retensi per program); absen = untagged" },
                "markdown": { "type": "string" }
            }
        },
        "EvidenceResponse": {
            "description": "Evidence penuh + request_id (respons GET dan PATCH /v1/research/evidence/{id}).",
            "allOf": [
                { "$ref": "#/components/schemas/Evidence" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "EvidenceListResponse": {
            "type": "object",
            "required": ["workspace", "total", "evidence", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "evidence": { "type": "array", "items": { "$ref": "#/components/schemas/EvidenceSummary" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidenceCreateResponse": {
            "type": "object",
            "required": ["id", "request_id"],
            "properties": {
                "id": { "type": "string", "description": "id evidence yang tersimpan (ev_..., dedup via content_hash)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "EvidenceSearchResponse": {
            "type": "object",
            "required": ["workspace", "query", "total", "results", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "query": { "type": "string" },
                "total": { "type": "integer" },
                "results": { "type": "array", "items": { "$ref": "#/components/schemas/EvidenceSummary" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "DeletedResponse": {
            "type": "object",
            "description": "Respons delete evidence/monitor/scope.",
            "required": ["deleted", "request_id"],
            "properties": {
                "deleted": { "type": "string", "description": "id yang barusan dihapus" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "RetentionPolicy": {
            "type": "object",
            "description": "Kebijakan retensi satu program (retensi per program, bukan satu angka global).",
            "required": ["id", "workspace", "program", "retention_days", "backup_days", "created_at", "updated_at"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "program": { "type": "string" },
                "retention_days": { "type": "integer", "description": "masa simpan (hari) sejak kasus ditutup" },
                "backup_days": { "type": "integer", "description": "tenggang backup setelah masa simpan berakhir" },
                "closed_at": { "type": "integer", "description": "unix timestamp (detik); absen = kasus belum ditutup" },
                "expires_at": { "type": "integer", "description": "closed_at + retention_days; purges mulai di sini" },
                "backup_expires_at": { "type": "integer", "description": "expires_at + backup_days; backup harus sudah dihapus" },
                "purged_at": { "type": "integer", "description": "unix timestamp sweep purge terakhir" },
                "created_at": { "type": "integer" },
                "updated_at": { "type": "integer" }
            }
        },
        "RetentionPolicyResponse": {
            "type": "object",
            "required": ["policy", "request_id"],
            "properties": {
                "policy": { "$ref": "#/components/schemas/RetentionPolicy" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "RetentionPurge": {
            "type": "object",
            "description": "Hasil sweep satu kasus kedaluwarsa.",
            "required": ["program", "purged_evidence", "skipped_referenced", "cache_deleted", "purged_at"],
            "properties": {
                "program": { "type": "string" },
                "purged_evidence": { "type": "integer", "description": "evidence dihapus (FTS ikut via trigger)" },
                "skipped_referenced": { "type": "integer", "description": "evidence DIBELIT TAHAN karena masih dirujuk finding — diulang sweep berikutnya" },
                "cache_deleted": { "type": "integer", "description": "baris fetch_cache (turunan) dihapus untuk URL yang sama" },
                "purged_at": { "type": "integer" }
            }
        },
        "RetentionListResponse": {
            "type": "object",
            "required": ["workspace", "policies", "purged", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "policies": { "type": "array", "items": { "$ref": "#/components/schemas/RetentionPolicy" } },
                "purged": { "type": "array", "items": { "$ref": "#/components/schemas/RetentionPurge" }, "description": "hasil sweep panggilan ini (kasus closed + kedaluwarsa + belum dipurge)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "AuditEvent": {
            "type": "object",
            "description": "Satu event akses/ekspor evidence — tanpa isi bukti (hanya siapa/versi mana/kapan).",
            "required": ["id", "workspace", "evidence_id", "action", "agent", "at"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "evidence_id": { "type": "string" },
                "action": { "type": "string", "description": "access | export | retention_purge" },
                "agent": { "type": "string" },
                "at": { "type": "integer", "description": "unix timestamp (detik)" }
            }
        },
        "AuditEventsResponse": {
            "type": "object",
            "required": ["workspace", "total", "events", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "evidence_id": { "type": "string", "description": "filter panggilan ini (absen bila tanpa filter)" },
                "total": { "type": "integer" },
                "events": { "type": "array", "items": { "$ref": "#/components/schemas/AuditEvent" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Monitor": {
            "type": "object",
            "description": "Satu URL terpantau (check manual; belum ada scheduler).",
            "required": ["id", "workspace", "url", "created_at"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "url": { "type": "string" },
                "label": { "type": "string" },
                "last_hash": { "type": "string" },
                "last_checked_at": { "type": "integer", "description": "unix timestamp (detik), absen sebelum check pertama" },
                "last_changed": { "type": "boolean", "description": "apakah check TERAKHIR menemukan perubahan" },
                "created_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "check_interval_s": { "type": "integer" },
                "ignore_pattern": { "type": "string", "description": "substring; baris yang cocok dikecualikan dari hash + diff" },
                "last_evidence_id": { "type": "string", "description": "evidence id capture check terakhir yang sukses" }
            }
        },
        "MonitorResponse": {
            "description": "Monitor yang baru dibuat + request_id.",
            "allOf": [
                { "$ref": "#/components/schemas/Monitor" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "MonitorListResponse": {
            "type": "object",
            "required": ["monitors", "request_id"],
            "properties": {
                "monitors": { "type": "array", "items": { "$ref": "#/components/schemas/Monitor" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "MonitorCheckResponse": {
            "type": "object",
            "required": ["changed", "new_hash", "fetched_at", "diff", "diff_truncated", "request_id"],
            "properties": {
                "changed": { "type": "boolean" },
                "old_hash": { "type": "string", "description": "hash capture sebelumnya (absen pada check pertama)" },
                "new_hash": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "old_evidence_id": { "type": "string", "description": "sisi lama diff (absen pada check pertama)" },
                "new_evidence_id": { "type": "string", "description": "sisi baru diff — capture check ini" },
                "diff": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["kind", "content"],
                        "properties": {
                            "kind": { "type": "string", "enum": ["added", "removed"] },
                            "content": { "type": "string" }
                        }
                    },
                    "description": "maks 100 baris / 4.000 karakter konten"
                },
                "diff_truncated": { "type": "boolean", "description": "true bila diff dipotong oleh cap" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Scope": {
            "type": "object",
            "description": "Satu snapshot scope program (field yang gagal diparse absen; raw_markdown selalu ada).",
            "required": ["id", "workspace", "url", "fetched_at", "raw_markdown", "content_hash", "permission_label"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "program_name": { "type": "string" },
                "url": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "scope_in": { "type": "string" },
                "scope_out": { "type": "string" },
                "restrictions": { "type": "string" },
                "raw_markdown": { "type": "string" },
                "content_hash": { "type": "string" },
                "permission_label": { "type": "string", "description": "hasil parse konservatif izin program (mis. in-scope terbatas)" }
            }
        },
        "ScopeResponse": {
            "description": "Snapshot scope + request_id (respons POST dan GET /v1/research/scope).",
            "allOf": [
                { "$ref": "#/components/schemas/Scope" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "ScopeListResponse": {
            "type": "object",
            "required": ["workspace", "total", "scopes", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "scopes": { "type": "array", "items": { "$ref": "#/components/schemas/Scope" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "PolicyVersion": {
            "type": "object",
            "required": ["id", "workspace", "program_name", "source_url", "fetched_at", "rule_version", "content_hash", "status", "raw_markdown", "created_at"],
            "properties": {
                "id": { "type": "string", "description": "polv_ + 12 hex — satu baris per program per workspace (versi TERBARU)" },
                "workspace": { "type": "string" },
                "program_name": { "type": "string" },
                "source_url": { "type": "string", "description": "sumber resmi aturan program (URL)" },
                "fetched_at": { "type": "integer", "description": "waktu pengambilan asli (unix detik)" },
                "rule_version": { "type": "string", "description": "label versi aturan (default awalan content hash)" },
                "content_hash": { "type": "string" },
                "complete": { "type": "boolean", "nullable": true, "description": "apakah salinan lengkap; null = tidak diketahui (capture lama, TIDAK pernah diklaim lengkap)" },
                "status": { "type": "string", "enum": ["current", "changed", "truncated", "ambiguous"], "description": "vonis saat pengambilan; selain current membuka tinjauan manusia" },
                "raw_markdown": { "type": "string", "description": "salinan aturan apa adanya (bisa terpotong — cek complete)" },
                "rule_text": { "type": "string", "description": "aturan yang direkam VERBATIM sebagai data (bukan pengecualian kode)" },
                "created_at": { "type": "integer", "description": "unix timestamp (detik)" }
            }
        },
        "AuthorizationReview": {
            "type": "object",
            "required": ["id", "workspace", "program_name", "policy_version_id", "reason", "source_url", "status", "required_action", "created_at"],
            "properties": {
                "id": { "type": "string", "description": "rev_ + 12 hex — satu baris per (program, alasan)" },
                "workspace": { "type": "string" },
                "program_name": { "type": "string" },
                "policy_version_id": { "type": "string", "description": "versi aturan yang memicu tinjauan" },
                "reason": { "type": "string", "enum": ["truncated", "changed", "ambiguous"] },
                "source_url": { "type": "string", "description": "sumber asli yang harus dibaca manusia" },
                "status": { "type": "string", "enum": ["pending", "resolved"], "description": "pending menahan ekspor report/draft" },
                "required_action": { "type": "string", "description": "\"perlu baca sumber asli\" — bagian yang hilang TIDAK dirangkum gateway" },
                "created_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "resolved_at": { "type": "integer", "description": "unix timestamp (detik), saat manusia menyelesaikan" },
                "resolved_note": { "type": "string", "description": "catatan manusia saat resolve" }
            }
        },
        "PolicyVersionResponse": {
            "type": "object",
            "required": ["policy_version", "review_required", "request_id"],
            "properties": {
                "policy_version": { "$ref": "#/components/schemas/PolicyVersion" },
                "review_required": { "type": "boolean", "description": "true = capture ini membuka tinjauan otorisasi manusia" },
                "review": { "$ref": "#/components/schemas/AuthorizationReview", "description": "tinjauan yang dibuka (hanya saat review_required)" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "PolicyVersionGetResponse": {
            "description": "Satu versi aturan + request_id (respons GET /v1/research/policy-versions/{id}).",
            "allOf": [
                { "$ref": "#/components/schemas/PolicyVersion" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "PolicyVersionListResponse": {
            "type": "object",
            "required": ["workspace", "total", "pending_reviews", "policy_versions", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "pending_reviews": { "type": "integer", "description": "tinjauan pending di workspace ini — non-nol menahan ekspor" },
                "policy_versions": { "type": "array", "items": { "$ref": "#/components/schemas/PolicyVersion" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "AuthorizationReviewResponse": {
            "description": "Satu tinjauan otorisasi + request_id (respons GET by id dan POST resolve).",
            "allOf": [
                { "$ref": "#/components/schemas/AuthorizationReview" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "AuthorizationReviewListResponse": {
            "type": "object",
            "required": ["workspace", "total", "pending", "reviews", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "pending": { "type": "integer", "description": "tinjauan pending di workspace ini — non-nol menahan ekspor" },
                "reviews": { "type": "array", "items": { "$ref": "#/components/schemas/AuthorizationReview" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
    })
}

/// Response schemas: advisory scan/verify/findings, report draft, LLM summarize + triage draft.
fn response_schemas_triage() -> serde_json::Value {
    json!({
        "ScanPkg": {
            "type": "object",
            "required": ["finding_id", "package", "installed_version", "status"],
            "properties": {
                "finding_id": { "type": "string" },
                "package": { "type": "string" },
                "installed_version": { "type": "string" },
                "status": { "type": "string" }
            }
        },
        "ScanTemuan": {
            "type": "object",
            "description": "Satu advisori (dimerge per advisori, satu advisori untuk banyak paket muncul SEKALI).",
            "required": ["advisory_id", "source", "kev", "status", "packages"],
            "properties": {
                "advisory_id": { "type": "string", "description": "id kanonis (CVE bila ada, kalau tidak GHSA/id OSV)" },
                "cve_id": { "type": "string" },
                "severity": { "type": "string" },
                "cvss": { "type": "string", "description": "vektor CVSS dari detail OSV" },
                "summary": { "type": "string" },
                "aliases": { "type": "array", "items": { "type": "string" } },
                "source": { "type": "string" },
                "kev": { "type": "boolean", "description": "advisori ada di CISA KEV" },
                "status": { "type": "string" },
                "packages": { "type": "array", "items": { "$ref": "#/components/schemas/ScanPkg" } }
            }
        },
        "UnscannablePkg": {
            "type": "object",
            "required": ["name", "reason"],
            "properties": {
                "name": { "type": "string", "description": "identifier best-effort: nama, purl, atau (tanpa nama)" },
                "reason": { "type": "string" }
            }
        },
        "PkgScanEntry": {
            "type": "object",
            "description": "Satu paket dari upload + hasilnya — 'scanned dan bersih' bisa dibedakan dari 'tidak pernah dicek'.",
            "required": ["name", "status", "temuan_count"],
            "properties": {
                "name": { "type": "string", "nullable": true },
                "version": { "type": "string" },
                "ecosystem": { "type": "string" },
                "status": { "type": "string", "enum": ["scanned", "unsupported", "unscannable", "failed"] },
                "temuan_count": { "type": "integer", "nullable": true, "description": "jumlah advisori kanonis; null bila paket tidak berhasil diquery" },
                "reason": { "type": "string" }
            }
        },
        "OsvFeedState": {
            "type": "object",
            "required": ["status", "detail_available", "detail_missing"],
            "properties": {
                "status": { "type": "string", "enum": ["ok", "unknown"], "description": "unknown = paket TIDAK bersih, tidak pernah dicek" },
                "queried_at": { "type": "integer", "description": "unix timestamp (detik) querybatch sukses" },
                "detail_available": { "type": "integer" },
                "detail_missing": { "type": "integer" },
                "error": { "type": "string" }
            }
        },
        "KevFeedState": {
            "type": "object",
            "required": ["status", "count"],
            "properties": {
                "status": { "type": "string", "enum": ["ok", "stale", "unknown"] },
                "fetched_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "version": { "type": "string", "description": "catalogVersion feed KEV" },
                "count": { "type": "integer", "description": "jumlah CVE di set yang dipakai scan ini" },
                "error": { "type": "string" }
            }
        },
        "ScanResponse": {
            "type": "object",
            "required": ["workspace", "packages_scanned", "temuan", "unscannable", "kev_warning", "package_scan", "feeds", "note", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "packages_scanned": { "type": "integer", "description": "hanya paket yang benar-benar diquery ke OSV" },
                "temuan": { "type": "array", "items": { "$ref": "#/components/schemas/ScanTemuan" } },
                "unscannable": { "type": "array", "items": { "$ref": "#/components/schemas/UnscannablePkg" } },
                "kev_warning": { "type": "string", "nullable": true, "description": "peringatan feed KEV (stale/unknown), null bila sehat" },
                "detail_warning": { "type": "string", "description": "peringatan fetch detail OSV terbatas/gagal" },
                "package_scan": { "type": "array", "items": { "$ref": "#/components/schemas/PkgScanEntry" } },
                "feeds": {
                    "type": "object",
                    "required": ["osv", "kev"],
                    "properties": {
                        "osv": { "$ref": "#/components/schemas/OsvFeedState" },
                        "kev": { "$ref": "#/components/schemas/KevFeedState" }
                    }
                },
                "note": { "type": "string" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "FindingView": {
            "type": "object",
            "description": "Satu finding + info advisori (join) + status KEV.",
            "required": ["id", "workspace", "package", "installed_version", "status", "evidence_ids", "created_at", "updated_at", "advisory_id", "kev"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "package": { "type": "string" },
                "installed_version": { "type": "string" },
                "status": { "type": "string", "description": "advisori cocok | temuan terverifikasi" },
                "evidence_ids": { "type": "array", "items": { "type": "string" }, "description": "evidence terlink (kosong sebelum verify)" },
                "created_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "updated_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "advisory_id": { "type": "string", "description": "id advisori OSV (mis. GHSA-...), bukan id internal" },
                "cve_id": { "type": "string" },
                "ecosystem": { "type": "string" },
                "severity": { "type": "string" },
                "cvss": { "type": "string", "description": "vektor CVSS dari detail OSV" },
                "summary": { "type": "string" },
                "source": { "type": "string" },
                "aliases": { "type": "array", "items": { "type": "string" } },
                "kev": { "type": "boolean" }
            }
        },
        "FindingResponse": {
            "description": "Finding yang baru diverifikasi + request_id (respons POST /v1/research/advisory/verify).",
            "allOf": [
                { "$ref": "#/components/schemas/FindingView" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "FindingsListResponse": {
            "type": "object",
            "required": ["workspace", "total", "findings", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "findings": { "type": "array", "items": { "$ref": "#/components/schemas/FindingView" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Citation": {
            "type": "object",
            "description": "Provenance satu evidence yang disitasi draf.",
            "required": ["evidence_id", "url", "fetched_at", "content_hash", "truncated"],
            "properties": {
                "evidence_id": { "type": "string" },
                "url": { "type": "string" },
                "final_url": { "type": "string" },
                "provider": { "type": "string" },
                "fetched_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "content_hash": { "type": "string" },
                "truncated": { "type": "boolean", "nullable": true }
            }
        },
        "ReportDraftResponse": {
            "type": "object",
            "required": ["draft_markdown", "finding_ids", "evidence_ids", "belum_diketahui", "citations", "request_id"],
            "properties": {
                "draft_markdown": { "type": "string" },
                "finding_ids": { "type": "array", "items": { "type": "string" } },
                "evidence_ids": { "type": "array", "items": { "type": "string" } },
                "belum_diketahui": { "type": "array", "items": { "type": "string" }, "description": "id yang tidak bisa dikonfirmasi dari evidence" },
                "citations": { "type": "array", "items": { "$ref": "#/components/schemas/Citation" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "Claim": {
            "type": "object",
            "description": "Satu klaim + sitasinya; evidence_id divalidasi DI KODE terhadap input.",
            "required": ["text", "evidence_id"],
            "properties": {
                "text": { "type": "string" },
                "evidence_id": { "type": "string" },
                "quote": { "type": "string", "description": "kutipan singkat dari evidence sebagai anchor" }
            }
        },
        "SkippedSource": {
            "type": "object",
            "required": ["evidence_id", "reason"],
            "properties": {
                "evidence_id": { "type": "string" },
                "reason": { "type": "string" }
            }
        },
        "LlmUsage": {
            "type": "object",
            "required": ["input_tokens", "output_tokens"],
            "properties": {
                "input_tokens": { "type": "integer" },
                "output_tokens": { "type": "integer" }
            }
        },
        "SummarizeResponse": {
            "type": "object",
            "required": ["ringkasan", "evidence_ids", "belum_diketahui", "claims", "model", "processed", "skipped", "request_id"],
            "properties": {
                "ringkasan": { "type": "string" },
                "evidence_ids": { "type": "array", "items": { "type": "string" }, "description": "subset TERTERVISI dari evidence_ids request" },
                "belum_diketahui": { "type": "array", "items": { "type": "string" } },
                "claims": { "type": "array", "items": { "$ref": "#/components/schemas/Claim" } },
                "model": { "type": "string" },
                "usage": { "$ref": "#/components/schemas/LlmUsage" },
                "processed": { "type": "array", "items": { "type": "string" }, "description": "id yang benar-benar dikirim ke prompt" },
                "skipped": { "type": "array", "items": { "$ref": "#/components/schemas/SkippedSource" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "TriageDraftResponse": {
            "type": "object",
            "required": ["ringkasan", "finding_ids", "evidence_ids", "belum_diketahui", "model", "request_id"],
            "properties": {
                "ringkasan": { "type": "string" },
                "finding_ids": { "type": "array", "items": { "type": "string" } },
                "evidence_ids": { "type": "array", "items": { "type": "string" } },
                "belum_diketahui": { "type": "array", "items": { "type": "string" } },
                "model": { "type": "string" },
                "usage": { "$ref": "#/components/schemas/LlmUsage" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "DisclosureExportGate": {
            "type": "object",
            "required": ["exportable", "blockers"],
            "properties": {
                "exportable": { "type": "boolean" },
                "blockers": { "type": "array", "items": { "type": "string" }, "description": "alasan pemblokiran; kosong = ekspor boleh (keputusan tetap milik manusia)" }
            }
        },
        "DisclosureCase": {
            "type": "object",
            "required": ["id", "workspace", "channel", "status", "version", "closed_automatically", "created_at", "updated_at", "export"],
            "properties": {
                "id": { "type": "string" },
                "workspace": { "type": "string" },
                "channel": { "type": "string", "enum": ["onedoc", "doctolib", "github"] },
                "program": { "type": "string" },
                "title": { "type": "string" },
                "report_ref": { "type": "string" },
                "report_id": { "type": "string" },
                "status": { "type": "string", "enum": ["draf siap", "dikirim privat", "ditanggapi", "boleh dipublikasikan"] },
                "version": { "type": "string" },
                "consented_version": { "type": "string" },
                "consented_by": { "type": "string" },
                "consented_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "closed_automatically": { "type": "boolean", "description": "sticky — kasus yang ditutup otomatis tidak pernah boleh diumumkan" },
                "policy_permits": { "type": "boolean", "description": "hasil cek kebijakan program (GitHub di HackerOne); null = belum dicek" },
                "policy_note": { "type": "string" },
                "policy_checked_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "submitted_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "created_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "updated_at": { "type": "integer", "description": "unix timestamp (detik)" },
                "export": { "$ref": "#/components/schemas/DisclosureExportGate" }
            }
        },
        "DisclosureCaseResponse": {
            "description": "Kasus disclosure + gerbang ekspor + request_id (respons POST/PATCH/GET /v1/research/disclosure-cases/{id} dan POST .../export).",
            "allOf": [
                { "$ref": "#/components/schemas/DisclosureCase" },
                {
                    "type": "object",
                    "required": ["request_id"],
                    "properties": { "request_id": { "type": "string", "format": "uuid" } }
                }
            ]
        },
        "DisclosureCaseListResponse": {
            "type": "object",
            "required": ["workspace", "total", "cases", "request_id"],
            "properties": {
                "workspace": { "type": "string" },
                "total": { "type": "integer" },
                "cases": { "type": "array", "items": { "$ref": "#/components/schemas/DisclosureCase" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
    })
}

/// components.schemas for the compare/track lane (profiles + watch).
fn response_schemas_compare() -> serde_json::Value {
    json!({
        "ExtractRequest": {
            "type": "object",
            "required": ["urls"],
            "properties": {
                "urls": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": 10,
                    "description": "URL http(s) yang diprofilkan; duplikat digabung"
                },
                "profile": {
                    "type": "string",
                    "enum": ["hackathon", "project", "company", "custom"],
                    "description": "preset field; wajib, kecuali caller langsung mengirim schema"
                },
                "schema": {
                    "type": "object",
                    "description": "JSON Schema root type=object (maks 20.000 karakter, maks 40 field). Tidak boleh digabung dengan preset."
                }
            }
        },
        "ExtractField": {
            "type": "object",
            "required": ["name", "value", "empty"],
            "properties": {
                "name": { "type": "string", "nullable": true },
                "value": { "description": "nilai hasil ekstraksi; null saat empty" },
                "empty": {
                    "type": "boolean",
                    "description": "true = provider tidak menemukan field ini; sel tetap ada, bukan dihilangkan"
                },
                "evidence_id": {
                    "type": "string",
                    "nullable": true,
                    "description": "referensi evidence capture halaman yang dianalisis untuk nilai ini; saat empty, id ini menunjuk capture tempat extractor bekerja (bukan bukti bahwa field benar-benar tidak ada), dan null bila tidak ada capture tersimpan (misalnya URL gagal diambil atau capture gagal disimpan)"
                }
            }
        },
        "ExtractProfile": {
            "type": "object",
            "required": ["profile_id", "url", "status", "fields"],
            "properties": {
                "profile_id": { "type": "string", "description": "prof_..." },
                "url": { "type": "string" },
                "status": { "type": "string", "enum": ["ok", "partial", "failed"] },
                "evidence_id": { "type": "string", "nullable": true, "description": "capture halaman; null saat status=failed" },
                "error": {
                    "type": "object",
                    "properties": {
                        "code": { "type": "string" },
                        "message": { "type": "string" }
                    }
                },
                "fields": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ExtractField" }
                }
            }
        },
        "ExtractResponse": {
            "type": "object",
            "required": ["profile", "ok", "failed", "profiles", "request_id"],
            "properties": {
                "profile": { "type": "string" },
                "ok": { "type": "integer" },
                "failed": { "type": "integer" },
                "profiles": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ExtractProfile" }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "ProfileColumn": {
            "type": "object",
            "properties": {
                "profile_id": { "type": "string" },
                "url": { "type": "string" },
                "profile": { "type": "string" },
                "status": { "type": "string" },
                "evidence_id": { "type": "string", "nullable": true }
            }
        },
        "CompareCell": {
            "type": "object",
            "required": ["profile_id", "value", "empty"],
            "properties": {
                "profile_id": { "type": "string" },
                "value": { "description": "null saat empty" },
                "empty": { "type": "boolean" },
                "evidence_id": { "type": "string", "nullable": true }
            }
        },
        "CompareRow": {
            "type": "object",
            "required": ["field", "cells"],
            "properties": {
                "field": { "type": "string" },
                "cells": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/CompareCell" }
                }
            }
        },
        "ProfilesCompareResponse": {
            "type": "object",
            "required": ["profiles", "fields", "rows", "empty_cells", "request_id"],
            "properties": {
                "profiles": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ProfileColumn" }
                },
                "fields": { "type": "array", "items": { "type": "string" } },
                "rows": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/CompareRow" }
                },
                "empty_cells": { "type": "integer", "description": "jumlah sel kosong: besar celah yang harus ditutup" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "WatchCreateRequest": {
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": { "type": "string", "enum": ["page", "topic"] },
                "url": { "type": "string", "description": "wajib untuk kind=page" },
                "query": { "type": "string", "maxLength": 400, "description": "wajib untuk kind=topic" },
                "domains": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 10,
                    "description": "batasi hasil topic ke domain ini (domain polos, tanpa skema)"
                },
                "watch_for": { "type": "string", "enum": ["content", "links", "text"] },
                "sensitivity": { "type": "string", "enum": ["meaningful", "any"], "default": "meaningful" },
                "interval": { "type": "string", "description": "10m..90d; default 6h (page) / 12h (topic)", "example": "6h" },
                "min_importance": { "type": "integer", "minimum": 1, "maximum": 5, "default": 3 },
                "name": { "type": "string", "maxLength": 120 }
            }
        },
        "Watch": {
            "type": "object",
            "required": ["watch_id", "kind", "target", "interval", "monitor_id", "status", "created_at"],
            "properties": {
                "watch_id": { "type": "string", "description": "watch_..." },
                "kind": { "type": "string" },
                "target": { "type": "string", "description": "URL (page) atau query (topic)" },
                "name": { "type": "string", "nullable": true },
                "interval": { "type": "string" },
                "monitor_id": { "type": "string", "description": "id monitor di provider" },
                "status": { "type": "string", "enum": ["active", "paused", "completed", "disabled", "deleting"] },
                "created_at": { "type": "integer" },
                "watch_for": { "type": "string" },
                "sensitivity": { "type": "string" },
                "min_importance": { "type": "integer" }
            }
        },
        "WatchResponse": {
            "type": "object",
            "required": ["watch", "request_id"],
            "properties": {
                "watch": { "$ref": "#/components/schemas/Watch" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "WatchListResponse": {
            "type": "object",
            "required": ["count", "watches", "request_id"],
            "properties": {
                "count": { "type": "integer" },
                "watches": { "type": "array", "items": { "$ref": "#/components/schemas/Watch" } },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "ChangeItem": {
            "type": "object",
            "required": ["item_id", "evidence_id"],
            "properties": {
                "item_id": { "type": "string", "description": "id versi (page) atau url|matched_at (topic)" },
                "evidence_id": { "type": "string", "nullable": true, "description": "evidence capture perubahan ini; null bila capture-nya sudah dipurge retention" },
                "version": { "type": "integer" },
                "url": { "type": "string" },
                "title": { "type": "string" },
                "summary": { "type": "string" },
                "items": { "type": "array", "items": { "type": "string" } },
                "diff": { "description": "diff baris dari provider (page)" },
                "fetched_at": { "type": "string" },
                "matched_at": { "type": "string" },
                "importance": { "type": "integer" },
                "notified": { "type": "boolean" }
            }
        },
        "WatchChangesResponse": {
            "type": "object",
            "required": ["watch_id", "kind", "monitor_id", "status", "has_more", "changes", "request_id"],
            "properties": {
                "watch_id": { "type": "string" },
                "kind": { "type": "string" },
                "monitor_id": { "type": "string" },
                "status": { "type": "string" },
                "has_more": { "type": "boolean" },
                "next_cursor": { "type": "string", "nullable": true },
                "changes": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ChangeItem" }
                },
                "request_id": { "type": "string", "format": "uuid" }
            }
        },
        "DeletedWatchResponse": {
            "type": "object",
            "required": ["watch_id", "deleted", "request_id"],
            "properties": {
                "watch_id": { "type": "string" },
                "deleted": { "type": "boolean" },
                "request_id": { "type": "string", "format": "uuid" }
            }
        }
    })
}

/// components.schemas: the merged request + response + Error schemas.
/// Split across functions so each json! expansion stays small enough for
/// the default macro recursion limit.
fn component_schemas() -> serde_json::Value {
    let mut out = request_schemas();
    for part in [
        response_schemas_research(),
        response_schemas_triage(),
        response_schemas_compare(),
    ] {
        if let (serde_json::Value::Object(dst), serde_json::Value::Object(src)) = (&mut out, part) {
            for (k, v) in src {
                dst.insert(k, v);
            }
        }
    }
    out
}

fn path_id(what: &str, example: &str) -> serde_json::Value {
    json!({
        "name": "id",
        "in": "path",
        "required": true,
        "schema": { "type": "string" },
        "description": format!("id {}", what),
        "example": example
    })
}

/// The standard response block: 200 (fields + request_id, schema
/// per operation) plus the shared error statuses
/// (400/401/404/405/409/429/502/503/504).
fn std_responses(schema: &str) -> serde_json::Value {
    json!({
        "200": {
            "description": "Sukses: field hasil + request_id",
            "content": {
                "application/json": {
                    "schema": { "$ref": format!("#/components/schemas/{}", schema) }
                }
            }
        },
        "400": error_ref("bad_input"),
        "401": error_ref("unauthorized"),
        "404": error_ref("not_found"),
        "405": error_ref("method_not_allowed"),
        "409": error_ref("conflict"),
        "429": error_ref("rate_limited (dengan retry_after_s)"),
        "502": error_ref("upstream_error / llm_bad_output"),
        "503": error_ref("llm_not_configured"),
        "504": error_ref("upstream_timeout")
    })
}

/// Standard responses for the paginated research operations. The Link
/// header is present only when a next page is known. Its target is a
/// continuation descriptor for this POST API (repeat the original JSON body
/// with the encoded pagination fields changed), not a GET URL.
fn std_responses_with_pagination_link(schema: &str) -> serde_json::Value {
    let mut responses = std_responses(schema);
    responses["200"]["headers"] = json!({
        "Link": {
            "description": "RFC 8288 pagination link with rel=\"next\", present only when a next page is known. Examples: </v1/research/fetch?offset=50000&max_chars=50000>; rel=\"next\" and </v1/research/search?offset=10&limit=10>; rel=\"next\". Batch responses can carry multiple comma-separated link-values; item=N identifies the zero-based batch item. Repeat the original JSON POST body with these pagination fields changed. urls/queries batch shorthand cannot carry a search cursor; use items form with an item-level offset. Fetch capture is bounded at 500000 characters, so a missing link is not proof that content beyond that boundary does not exist.",
            "schema": { "type": "string" }
        }
    });
    responses
}

fn error_ref(description: &str) -> serde_json::Value {
    json!({
        "description": description,
        "content": {
            "application/json": { "schema": { "$ref": "#/components/schemas/Error" } }
        }
    })
}
