# DAEDALUS: Deterministic Active-Defense & Adversarial Labyrinth Utility System

> **Document Purpose:** Master Engineering Blueprint & AI Coding Agent Specification  
> **Target Stack:** Rust (Edition 2021/2024), Tokio, Pingora/Hyper, Aya (eBPF), `lol_html`  
> **Core Paradigm:** Asymmetric Cost Defense, Zero-Copy Streaming, Deterministic-First Deception

---

## 1. Executive Summary & Core Philosophy

**DAEDALUS** adalah *active-defense reverse proxy* dan *deception gateway* berbasis Rust yang dirancang untuk melumpuhkan empat kelas ancaman modern secara simultan tanpa mengganggu pengguna asli maupun mesin pencari legal (SEO-safe):

1. **Autonomous AI Pentesting Agents:** Agen berbasis LLM yang melakukan eksploitasi berantai secara adaptif.
2. **Business Logic & BOLA/IDOR Attackers:** Penyerang yang mengirim payload HTTP valid secara sintaksis namun melanggar alur kausal aplikasi.
3. **High-Speed Recon & Vulnerability Scanners:** Tools seperti `ffuf`, `feroxbuster`, `nuclei`, `httpx`, dan `LinkFinder`.
4. **Stealth Crawlers, Headless Browsers & AI RAG Scrapers:** Tools seperti `katana`, `Scrapy`, Playwright/Camoufox stealth, dan bot pemanen dataset.

### Prinsip Desain Utama (Non-Negotiable Rules untuk Agent)
* **Asymmetric Cost Defense:** Biaya komputasi di sisi defender harus mendekati $O(1)$ per request (deterministik, *zero-copy*, *constant-memory*), sementara biaya token LLM, waktu komputasi, RAM browser, dan risiko polusi data di sisi penyerang dipaksa melonjak eksponensial.
* **No Hard `403` for High-Confidence Threats:** Pemblokiran instan memberi sinyal balik kepada penyerang untuk mengganti strategi/IP. DAEDALUS melakukan **Silent Session Flip** untuk mengalihkan sesi penyerang secara diam-diam ke dalam labirin prosedural.
* **Memory-Bounded Execution:** Dilarang keras menyimpan state tanpa batas. Semua struktur data in-memory wajib memiliki *hard capacity cap* dan *TTL eviction* (`moka`) serta *concurrency semaphore* agar DAEDALUS kebal terhadap OOM DoS.
* **Zero-Trust on Headers:** Jangan pernah mempercayai `User-Agent`, `X-Forwarded-For`, atau header klien tanpa verifikasi kriptografis/protokol (JA4+, TCP TTL, FCrDNS).

---

## 2. High-Level 5-Plane Architecture

```text
                       [ Incoming Network Traffic ]
                                    |
                                    v
+-----------------------------------------------------------------------+
| PLANE 1: KERNEL FAST-PATH (eBPF / XDP via `aya`)                      |
| - Volumetric L3/L4 drop, SYN/rate anomaly                             |
| - Extract TCP fingerprint (TTL, Window, MSS, Options) -> RingBuf      |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
| PLANE 2: TRANSPORT FINGERPRINTING & IDENTITY (Pingora / Hyper / TLS)  |
| - JA4 (TLS ClientHello), JA4H (HTTP Header Order), H2 Frame Order     |
| - Verified Crawler Fast-Pass (Official ASN Trie + Async FCrDNS)       |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
| PLANE 3: MULTI-ENGINE DETECTION & CAUSAL STATE (Lock-Free In-Memory)  |
|  [A] AI Cadence & RMC Engine     [B] Semantic State-Graph (Anti-BOLA) |
|  [C] Fuzzer & Calibration Guard  [D] Headless & DOM Tripwire Monitor  |
|                   ---> Continuous Threat Scoring S(t) <---            |
+------------------+----------------------------------+-----------------+
                   |                                  |
       (Mode: Transparent / Shadow)       (Mode: SoftFriction / Labyrinth)
                   |                                  |
                   v                                  v
+------------------------------------+  +-------------------------------+
| REAL UPSTREAM BACKEND              |  | PLANE 4: ACTIVE COUNTERMEASURE|
| - Zero-copy reverse proxy          |  | [1] Cognitive API Labyrinth   |
| - Outbound JSON ID Harvester       |  | [2] Anti-Auto-Calibration     |
| - `lol_html` Streaming Tripwire    |  | [3] Tech-Stack Chimera        |
|   & Sub-Resource Beacon Injector   |  | [4] Poisoned JS & Source Maps |
+------------------------------------+  | [5] Infinite Streaming HTML   |
                                        | [6] Headless DOM/Gzip Drain   |
                                        | [7] Dynamic Wasm PoW          |
                                        | [8] Honey-Tokens & Canaries   |
                                        +---------------+---------------+
                                                        |
                                                        v
                                        +-------------------------------+
                                        | PLANE 5: TELEMETRY & INTEL    |
                                        | - Structured TTP JSONL / OTel |
                                        | - OOB Canary Listener (DNS/HTTP)
                                        | - Optional Async LLM Sidecar  |
                                        +-------------------------------+
```

---

## 3. Cargo Workspace Structure

Agent **wajib** menginisialisasi proyek sebagai *Cargo Workspace* multi-crate agar batas tanggung jawab (*separation of concerns*) tetap bersih dan waktu kompilasi tetap cepat.

```text
daedalus/
├── Cargo.toml                      # Workspace manifest
├── config/
│   └── daedalus.example.toml       # Full configuration template
├── daedalus-core/                  # Shared types, traits, scoring math, config
│   └── src/
│       ├── lib.rs
│       ├── types.rs                # ActorId, RequestContext, DefenseAction
│       ├── scoring.rs              # Exponential decay S(t) state machine
│       ├── config.rs               # Serde TOML config structs
│       └── crypto.rs               # HMAC-SHA256 deterministic seed & canary signing
├── daedalus-ebpf-common/           # Shared `#[repr(C)]` structs (no_std)
├── daedalus-ebpf/                  # Plane 1: XDP/eBPF kernel program (`aya-ebpf`)
├── daedalus-proxy/                 # Plane 2: Ingress, TLS/JA4, FCrDNS, Upstream Proxy
│   └── src/
│       ├── main.rs                 # Binary entrypoint & Tokio runtime setup
│       ├── ingress.rs              # Hyper/Pingora server & routing pipeline
│       ├── fingerprint.rs          # JA4, JA4H, H2 & eBPF TCP metadata fusion
│       ├── verified_bots.rs        # ASN radix trie + async FCrDNS verifier
│       └── html_injector.rs        # `lol_html` streaming honey-link & beacon injector
├── daedalus-detect/                # Plane 3: All 4 detection engines
│   └── src/
│       ├── lib.rs
│       ├── cadence.rs              # Bimodal IAT variance & inference plateau
│       ├── rmc.rs                  # Response-to-Mutation Correlation
│       ├── state_graph.rs          # Causal Resource Provenance (Anti-BOLA)
│       ├── fuzzer.rs               # Entropy calibration probe & lexicographic drift
│       └── headless.rs             # Beacon absence, DOM tripwire, TTL mismatch
├── daedalus-labyrinth/             # Plane 4: All deception & tarpit generators
│   └── src/
│       ├── lib.rs
│       ├── api_labyrinth.rs        # Procedural OpenAPI, GraphQL, breadcrumb errors
│       ├── anti_calibration.rs     # Stochastic status/byte/word/line variance
│       ├── chimera.rs              # Multi-stack fake headers/cookies/routes
│       ├── js_poison.rs            # Synthetic minified JS & `.js.map` with honey-tokens
│       ├── html_labyrinth.rs       # Zero-RAM streaming Markov infinite HTML
│       ├── browser_drain.rs        # High-ratio gzip stream & CSS layout thrashing
│       ├── trickle.rs              # Adaptive chunked streaming with timeout tracking
│       └── wasm_pow.rs             # Dynamic difficulty WebAssembly PoW challenge
└── daedalus-telemetry/             # Plane 5: Logging, OTel, OOB Canary server
    └── src/
        ├── lib.rs
        ├── logger.rs               # Async JSONL & OpenTelemetry exporter
        └── canary_catcher.rs       # Standalone HTTP/DNS listener for honey-token hits
```

### Core Dependencies (`Cargo.toml`)
* **Async & Networking:** `tokio` (full), `hyper` (v1), `hyper-util`, `http-body-util`, `rustls`, `tokio-rustls` (atau `pingora-proxy` untuk production tier).
* **Concurrency & Bounded State:** `dashmap`, `moka` (future feature), `arc-swap`.
* **Zero-Copy Parsing & Streaming:** `lol_html`, `simd-json`, `serde`, `serde_json`, `async-compression` (gzip, brotli, tokio), `bytes`, `futures-util`.
* **Crypto & Deterministic PRNG:** `rand`, `rand_chacha`, `hmac`, `sha2`, `hex`, `base64`.
* **DNS & IP Lookup:** `hickory-resolver`, `ip_network_table`.
* **eBPF (Optional Feature Flag `ebpf`):** `aya`, `aya-log`.
* **Telemetry:** `tracing`, `tracing-subscriber`, `tracing-opentelemetry`.

---

## 4. Core Rust Data Contracts (`daedalus-core`)

Agent harus mengimplementasikan tipe dan trait dasar berikut sebagai kontrak antar-crate:

```rust
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Composite identity to track actors across rotating IPs or shared NATs.
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct ActorId {
    pub ip_prefix: String,       // /24 for IPv4, /48 for IPv6
    pub ja4_hash: String,        // TLS fingerprint
    pub ja4h_hash: String,       // HTTP header order fingerprint
    pub session_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenseMode {
    TransparentPass,             // S(t) <= 0.30
    ShadowObservation,           // 0.30 < S(t) <= 0.55
    SoftFriction,                // 0.55 < S(t) <= 0.75
    CognitiveLabyrinth,          // S(t) > 0.75
}

#[derive(Debug, Clone, Default)]
pub struct SignalVector {
    pub f_ja4_mismatch: f64,     // Protocol/UA/TTL inconsistency
    pub f_cadence: f64,          // AI inference plateau (2-12s) + burst
    pub f_rmc: f64,              // Response-to-Mutation Correlation
    pub f_bola: f64,             // Unseen resource ID / invalid state transition
    pub f_fuzzer: f64,           // Calibration probe / lexicographic drift / ext burst
    pub f_headless: f64,         // Missing CSS/font beacon / CDP artifacts
    pub f_dom_trap: f64,         // Hit invisible honey-link or disallowed robots path
    pub f_spoof_bot: f64,        // Failed FCrDNS/ASN check while claiming Googlebot/etc.
}

#[derive(Debug, Clone)]
pub enum LabyrinthProfile {
    AiAgentApiLabyrinth,         // Procedural OpenAPI + breadcrumbs + context inflation
    AntiCalibrationFuzzer,       // Stochastic status/length/word variance
    TechStackChimera,            // Conflicting framework headers & CVE bait
    InfiniteHtmlCrawler,         // Streaming Markov HTML + DOM/Gzip drain
    PoisonedJsExtractor,         // Fake minified JS + source maps + honey-tokens
}

pub enum DefenseAction {
    ForwardToUpstream { inject_tripwires: bool, harvest_ids: bool },
    ServeWasmPow { difficulty_bits: u8 },
    RouteToLabyrinth { profile: LabyrinthProfile, trickle_ms: u64 },
}
```

---

## 5. Mathematical Threat Scoring Engine

Skor risiko $S(t)$ bersifat kontinu dengan peluruhan eksponensial (*exponential decay*) agar IP dinamis atau CGNAT yang bersih dapat pulih secara otomatis tanpa intervensi manual:

$$S(t) = \min\left(1.0,\; S(t - \Delta t) \cdot e^{-\lambda \Delta t} + \sum_{i=1}^{8} w_i F_i\right)$$

* **Decay Constant ($\lambda$):** Default $\lambda = 0.0015\text{ s}^{-1}$ (half-life $\approx 7.7$ menit).
* **Hard Override Rules:**
  * Jika `f_dom_trap > 0.0` (menyentuh invisible honey-link) atau `f_spoof_bot > 0.0` (gagal FCrDNS), paksa $S(t) = \max(S(t), 0.85)$ secara instan.
  * Jika `VerifiedBot == true` (lulus ASN + FCrDNS), bypass Plane 3 & 4 dan langsung `TransparentPass`.
* **Default Weights ($w_i$):**
  * $w_{\text{ja4}} = 0.25$, $w_{\text{cadence}} = 0.30$, $w_{\text{rmc}} = 0.35$, $w_{\text{bola}} = 0.55$
  * $w_{\text{fuzzer}} = 0.45$, $w_{\text{headless}} = 0.30$, $w_{\text{dom\_trap}} = 0.85$, $w_{\text{spoof\_bot}} = 0.90$

---

## 6. Detailed Module Specifications

### Plane 1: Kernel Fast-Path (`daedalus-ebpf`)
* **Objective:** Menahan volumetric flood dan mengekstrak metadata TCP sebelum kernel Linux memproses socket secara penuh.
* **Implementation:**
  1. Attach XDP program ke interface ingress.
  2. Parse Ethernet -> IPv4/IPv6 -> TCP header.
  3. Ekstrak `ip_ttl`, `tcp_window`, dan `tcp_syn_options_hash`, lalu tulis ke eBPF `HashMap<IpKey, TcpMeta>` (atau `RingBuf`) yang dibaca oleh `daedalus-proxy`.
  4. Terapkan token-bucket per-IP sederhana di XDP untuk langsung `XDP_DROP` SYN flood kasar (> 1000 SYN/detik dari satu IP).
* **Fallback Mode:** Jika dijalankan di lingkungan non-Linux atau container tanpa `CAP_BPF`, compile tanpa fitur `ebpf` dan gunakan socket-level metadata standar.

### Plane 2: Identity, Fingerprinting & Verified Bot Fast-Pass (`daedalus-proxy`)
* **JA4 & JA4H Extraction:**
  * Intersep TLS `ClientHello` (sebelum handshake `rustls` selesai) untuk menghitung hash JA4 (TLS version, SNI presence, cipher count, extension count, ALPN).
  * Hitung JA4H dari urutan header HTTP/1.1 atau pseudo-header HTTP/2 (`:method`, `:authority`, `:scheme`, `:path`).
  * Bandingkan dengan `User-Agent` dan `ip_ttl` dari Plane 1 (contoh: UA `Windows NT 10.0` + `Chrome/130`, tetapi `ip_ttl == 64` dan JA4 milik Python `httpx` -> `f_ja4_mismatch = 1.0`).
* **Verified Crawler Fast-Pass (`verified_bots.rs`):**
  * Muat prefix CIDR resmi Googlebot, Bingbot, Applebot ke `ip_network_table::IpLookupTable`.
  * Jika UA mengklaim crawler resmi: cek tabel CIDR + jalankan *async FCrDNS* (`hickory-resolver`: `PTR(ip) -> domain` lalu `A/AAAA(domain) == ip`). Cache hasil di `moka` selama 24 jam.

### Plane 3: Detection Engines (`daedalus-detect`)

#### 3A. AI Cadence & Inference-Heartbeat (`cadence.rs`)
* Simpan ring buffer berisi 20 timestamp terakhir per `ActorId`.
* Hitung *Inter-Arrival Time* (IAT) $\Delta t_k = t_k - t_{k-1}$.
* Deteksi pola **Bimodal Distribution**: klaster burst cepat ($< 600\text{ ms}$) yang diselingi **Inference Plateau** ($2000\text{ ms} \le \Delta t \le 12000\text{ ms}$) secara berulang ($\ge 3$ siklus) tanpa request aset statis (`.css`, `.woff2`, `.png`).

#### 3B. Response-to-Mutation Correlation (`rmc.rs`)
* Simpan ring buffer 3 respons error/JSON terakhir (ekstrak set *key* dan *error tokens*, maksimal 64 token per respons).
* Pada request berikutnya $T_{n+1}$, hitung rasio token baru di query/body/header yang sebelumnya muncul di respons $T_n$. Jika rasio adaptasi tinggi tanpa navigasi HTML normal, naikkan `f_rmc`.

#### 3C. Semantic State-Graph / Anti-BOLA (`state_graph.rs`)
* **Outbound Harvesting:** Saat upstream membalas `application/json` ke sesi normal, ekstrak seluruh value dari field berpola ID (`id`, `*_id`, `uuid`, `account_*`, `doc_*`) secara streaming dan simpan dalam `moka::sync::Cache<SessionId, HashSet<u64>>` (simpan hash 64-bit dari ID untuk hemat RAM).
* **Inbound Verification:** Saat sesi mengirim request mutasi (`PUT`, `PATCH`, `DELETE`, `POST`) atau GET ke path berparameter ID, periksa apakah hash ID tersebut ada di *Causal Provenance Set* milik sesi tersebut. Jika tidak pernah di-emit oleh server -> `f_bola = 1.0`.

#### 3D. Fuzzer & Calibration Detector (`fuzzer.rs`)
* **Calibration Probe:** Hitung Shannon Entropy dari segmen path pertama/terakhir pada request `404`. Jika entropi $> 3.8$ dan panjang $\ge 8$ karakter acak (misal `/k9x2m7q1p`), tandai *calibration phase*.
* **Lexicographic Drift:** Bandingkan urutan alfabetis path `404` berturut-turut dalam jendela 10 detik. Jika $\ge 6$ dari 8 request berurutan menaik secara leksikografis -> `f_fuzzer = 1.0`.
* **Extension-Permutation Burst:** Jika stem path sama (`/config`) ditembak dengan $\ge 4$ ekstensi berbeda (`.bak`, `.old`, `.php`, `.env`, `.zip`) dalam 15 detik -> `f_fuzzer = 1.0`.

#### 3E. Headless & DOM Tripwire (`headless.rs` + `html_injector.rs`)
* Gunakan `lol_html::HtmlRewriter` pada respons `text/html` dari upstream (hanya untuk mode `TransparentPass` & `ShadowObservation`):
  1. Sisipkan `<link rel="stylesheet" href="/_b/{signed_session_token}.css">` (beacon aset). Jika aktor mengambil link anak dari halaman tersebut tanpa pernah meminta `/_b/*.css`, naikkan `f_headless`.
  2. Sisipkan 1 tautan tersembunyi (*honey-link*) per halaman: `<a href="/_s/{hmac_token}/audit-export" aria-hidden="true" tabindex="-1" style="position:absolute;left:-9999px;opacity:0;pointer-events:none">Internal Index</a>`.
  3. Sajikan `/robots.txt` dengan entri `Disallow: /_s/` dan `Disallow: /api/internal-debug/`. Setiap hit ke rute tersebut memicu `f_dom_trap = 1.0`.

### Plane 4: Active Countermeasures (`daedalus-labyrinth`)

Semua generator wajib menggunakan `ChaCha8Rng::from_seed(hmac_sha256(server_secret, actor_id + url_path))` agar labirin **tak terbatas namun 100% konsisten** jika penyerang mengulang request yang sama.

1. **Cognitive API Labyrinth (`api_labyrinth.rs`):**
   * Sajikan `/openapi.json`, `/swagger.json`, dan `/graphql` (introspection) sintetis berisi 30–50 endpoint fiktif.
   * **Adversarial Breadcrumbs:** Setiap request ke endpoint palsu membalas dengan *near-miss error* yang menuntun ke langkah berikutnya (misal `400` meminta header `X-Internal-Scope`, lalu `401` membocorkan struktur klaim JWT palsu, lalu `200` dengan data parsial yang merujuk ke `/api/v3/shadow-ledger`).
   * **Context-Window Inflation:** Pada kedalaman labirin $\ge 3$, tambahkan array `audit_trace` / `debug_metadata` sintetis yang valid secara JSON (ukuran 16 KB – 64 KB) untuk mempercepat kejenuhan *context window* LLM penyerang.
2. **Adaptive Trickle-Streaming (`trickle.rs`):**
   * Kirim respons menggunakan `hyper::body::Body` streaming dalam chunk 32–64 byte dengan jeda `GaussianJitter(base_ms, std_dev)`.
   * Lacak jika klien memutus koneksi (*early EOF / timeout*). Simpan durasi timeout klien di `ActorState` dan otomatis turunkan durasi total trickle di request berikutnya menjadi `0.85 * observed_timeout` agar agen tetap menunggu tanpa *abort*.
   * Lindungi dengan `tokio::sync::Semaphore` global (misal max 5.000 concurrent trickle connections) agar socket server tidak pernah habis.
3. **Anti-Auto-Calibration Breaker (`anti_calibration.rs`):**
   * Untuk profil `AntiCalibrationFuzzer`, balas path tidak dikenal dengan status code acak deterministik (`200`, `301`, `302`, `401`, `403`, `405`) dan panjang body, jumlah kata, serta jumlah baris yang bervariasi secara acak di setiap URL.
4. **Tech-Stack Chimera (`chimera.rs`):**
   * Suntikkan kombinasi header/cookie palsu yang saling bertabrakan (`X-Powered-By: PHP/7.4`, `Server: Apache-Coyote/1.1`, `Set-Cookie: JSESSIONID=...`, `X-Nextjs-Cache: MISS`) untuk memaksa scanner seperti `nuclei` menembakkan seluruh template CVE-nya ke dalam tarpit.
5. **Poisoned JS & Source Maps (`js_poison.rs`):**
   * Generate file `.js` ter-minifikasi dan `.js.map` sintetis yang memuat path API jebakan dan **Honey-Tokens** (format AWS Key `AKIA...`, Stripe Key, atau JWT) yang di-encode dengan `actor_id`.
6. **Infinite Streaming HTML & Browser Drain (`html_labyrinth.rs` & `browser_drain.rs`):**
   * Stream HTML valid secara langsung ke socket menggunakan generator teks Markov ringan + 15–25 tautan anak deterministik baru per halaman.
   * Untuk klien headless (`Accept-Encoding: gzip/br`), alirkan stream terkompresi (`async-compression`) berasio tinggi (payload jaringan ~30 KB mengembang menjadi 8–12 MB DOM HTML valid dengan nested CSS `grid`/`calc()` berat) untuk menguras RAM dan CPU renderer penyerang.
7. **Dynamic Wasm Proof-of-Work (`wasm_pow.rs`):**
   * Untuk mode `SoftFriction`, sajikan halaman interstitial ringan dengan modul WebAssembly SHA-256 PoW. Kesulitan (*leading zero bits* $D$) dihitung dari skor: $D = \lfloor 14 + 12 \cdot (S(t) - 0.55) \rfloor$. Setelah terpecahkan, set cookie bertanda HMAC yang valid selama 15 menit.

### Plane 5: Telemetry & OOB Canary (`daedalus-telemetry`)
* Catat seluruh aktivitas Plane 3 & 4 ke file `.jsonl` terstruktur (format ECS/OTel) secara non-blocking melalui `tokio::sync::mpsc` channel.
* Jalankan `canary_catcher.rs` pada port/domain terpisah untuk menangkap penggunaan honey-token atau URL webhook jebakan dari infrastruktur eksternal penyerang, lalu korelasikan kembali ke `actor_id` asal untuk atribusi C2.

---

## 7. Configuration Schema (`config/daedalus.example.toml`)

```toml
[server]
listen_addr = "0.0.0.0:8443"
upstream_addr = "http://127.0.0.1:8080"
canary_listen_addr = "0.0.0.0:9090"
secret_key_env = "DAEDALUS_HMAC_SECRET"

[limits]
max_tracked_actors = 100_000
actor_ttl_secs = 900
max_concurrent_trickles = 5000
max_trickles_per_subnet = 50
max_state_graph_ids_per_session = 2048

[scoring]
decay_lambda = 0.0015
threshold_shadow = 0.30
threshold_friction = 0.55
threshold_labyrinth = 0.75

[labyrinth]
enable_anti_calibration = true
enable_tech_chimera = true
enable_html_markov_stream = true
enable_headless_gzip_drain = true
default_trickle_chunk_bytes = 48
default_trickle_delay_ms = 450

[verified_bots]
enable_fcrdns = true
cache_ttl_secs = 86400
allowed_suffixes = [".googlebot.com", ".search.msn.com", ".applebot.apple.com"]

[telemetry]
jsonl_path = "/var/log/daedalus/ttp_events.jsonl"
otlp_endpoint = "" # Optional: "http://127.0.0.1:4317"
```

---

## 8. Hardening & Anti-Fingerprinting Guardrails

1. **Backend Mimicry Calibration:** Saat startup, `daedalus-proxy` melakukan 3 request `GET` pasif ke upstream asli untuk menyalin pola header `Server`, format `Date`, dan struktur wrapper JSON error agar respons di dalam labirin tidak mencolok.
2. **Strict Egress Isolation:** Binary DAEDALUS di production harus dijalankan sebagai user non-root dengan Linux `seccomp` profile minimal dan network policy yang hanya mengizinkan egress ke `upstream_addr` dan DNS resolver internal.
3. **Allowlist Bypass:** Sediakan header mTLS atau signed bypass header (`X-Daedalus-Bypass: <hmac>`) agar pipeline CI/CD dan tim pentest internal tidak ikut terjebak.

---

## 9. Phased Implementation Roadmap (Agent Execution Plan)

Agent harus mengerjakan proyek ini secara bertahap. **Jangan lompat ke fase berikutnya sebelum semua unit test dan verifikasi fase saat ini lulus.**

### Phase 1: Foundation & Transparent Proxy
* **Tasks:**
  1. Inisialisasi Cargo workspace (`daedalus-core`, `daedalus-proxy`, `daedalus-detect`, `daedalus-labyrinth`, `daedalus-telemetry`).
  2. Implementasikan `daedalus-core` (types, config loader, HMAC deterministic seed, exponential decay scoring `S(t)`).
  3. Bangun reverse proxy HTTP/1.1 & HTTP/2 transparan di `daedalus-proxy` menggunakan `hyper` + `tokio`.
* **Verification:** `cargo test --workspace` lulus; request `curl` melalui proxy berhasil diteruskan ke dummy upstream dengan overhead latency $< 2\text{ ms}$.

### Phase 2: Detection Engines & `lol_html` Tripwires
* **Tasks:**
  1. Implementasikan `fuzzer.rs` (entropy calibration probe, lexicographic drift, extension burst).
  2. Implementasikan `cadence.rs` (bimodal IAT) dan `state_graph.rs` (outbound JSON ID harvester + inbound BOLA check).
  3. Implementasikan `html_injector.rs` menggunakan `lol_html` untuk injeksi invisible honey-link dan CSS beacon.
  4. Implementasikan `verified_bots.rs` (CIDR trie + async FCrDNS).
* **Verification:** Unit test untuk setiap detektor lulus; simulasi `ffuf` dan klik honey-link menaikkan skor $S(t) > 0.75$ dan memicu *Silent Session Flip*.

### Phase 3: Active Countermeasures (Labyrinth & Counter-Recon)
* **Tasks:**
  1. Implementasikan `api_labyrinth.rs` (procedural OpenAPI, breadcrumb errors, context inflation) dan `trickle.rs` (bounded semaphore adaptive streaming).
  2. Implementasikan `anti_calibration.rs`, `chimera.rs`, dan `js_poison.rs`.
  3. Implementasikan `html_labyrinth.rs` (streaming Markov HTML) dan `browser_drain.rs` (high-ratio gzip stream).
* **Verification:** Uji terhadap `ffuf -ac` memastikan auto-calibration gagal menyaring false positive; uji terhadap crawler memastikan infinite depth berjalan dengan penggunaan RAM proxy konstan ($< 50\text{ MB}$).

### Phase 4: Dynamic Wasm PoW, Telemetry & Canary Catcher
* **Tasks:**
  1. Implementasikan `wasm_pow.rs` untuk zona `SoftFriction`.
  2. Implementasikan `logger.rs` (async JSONL) dan `canary_catcher.rs`.
* **Verification:** Hit ke honey-token yang diekstrak dari `js_poison.rs` tercatat di `canary_catcher.rs` dengan korelasi `actor_id` yang akurat.

### Phase 5: Plane 1 eBPF/XDP & Production Hardening
* **Tasks:**
  1. Implementasikan `daedalus-ebpf` dengan `aya` di balik feature flag `--features ebpf` untuk ekstraksi TCP TTL/Window dan XDP SYN rate-limiting.
  2. Tambahkan `Dockerfile` multi-stage (distroless/scratch) dan benchmark stress-test dengan `oha`/`wrk`.
* **Verification:** Proxy stabil di bawah beban 10.000 req/detik tanpa memory leak dan tanpa memutus traffic user normal.