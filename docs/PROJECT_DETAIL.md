# DAEDALUS: Dokumen Detail Proyek

Dokumen ini menjelaskan implementasi DAEDALUS sebagaimana adanya di kode: arsitektur, algoritma, format data, konstanta, konfigurasi, deployment, pengujian, dan keterbatasannya. Rancangan awal ada di [blueprint](../daedalus_full_system_architecture_agent_implementation_blueprint.md); bila keduanya berbeda, bagian [Penyimpangan dari blueprint](#18-penyimpangan-dari-blueprint) menjelaskan alasannya.

**Pembaca:** engineer yang mengembangkan, meninjau, atau mengoperasikan DAEDALUS. Untuk belajar dari contoh dan untuk operasi harian, mulai dari [playbook](PLAYBOOK.md).

## Daftar isi

1. [Ringkasan](#1-ringkasan)
2. [Arsitektur](#2-arsitektur)
3. [Struktur repositori](#3-struktur-repositori)
4. [Siklus hidup request](#4-siklus-hidup-request)
5. [Identitas aktor](#5-identitas-aktor)
6. [Plane 1: jalur cepat kernel](#6-plane-1-jalur-cepat-kernel)
7. [Plane 2: ingress dan proxy](#7-plane-2-ingress-dan-proxy)
8. [Plane 3: deteksi dan skor](#8-plane-3-deteksi-dan-skor)
9. [Plane 4: labirin dan kontramedis](#9-plane-4-labirin-dan-kontramedis)
10. [Plane 5: honey-token, canary, dan telemetri](#10-plane-5-honey-token-canary-dan-telemetri)
11. [Kriptografi](#11-kriptografi)
12. [URL dan cookie yang dipesan](#12-url-dan-cookie-yang-dipesan)
13. [Konfigurasi](#13-konfigurasi)
14. [Build dan deployment](#14-build-dan-deployment)
15. [Hardening](#15-hardening)
16. [Pengujian dan hasil](#16-pengujian-dan-hasil)
17. [Batas sumber daya](#17-batas-sumber-daya)
18. [Penyimpangan dari blueprint](#18-penyimpangan-dari-blueprint)
19. [Keterbatasan yang diketahui](#19-keterbatasan-yang-diketahui)
20. [Panduan pengembangan lanjutan](#20-panduan-pengembangan-lanjutan)
21. [Pemecahan masalah](#21-pemecahan-masalah)

---

## 1. Ringkasan

DAEDALUS adalah reverse proxy yang dipasang di depan aplikasi web. Pengunjung biasa diteruskan ke backend tanpa perubahan yang terlihat. Klien yang berperilaku seperti fuzzer, crawler siluman, atau agen AI otonom tidak diblokir, melainkan dialihkan diam-diam ke lingkungan palsu yang konsisten, lambat, dan tidak ada ujungnya. Kredensial palsu di dalamnya dapat dilacak kembali ke pencurinya.

Prinsip rancangannya:

| Prinsip | Wujud di implementasi |
| --- | --- |
| Biaya asimetris | Konten palsu dibangkitkan dari seed HMAC tanpa disimpan. Halaman 10 MB dikompresi sekali per proses, lalu hanya disambung per respons. |
| Tidak ada blokir yang terlihat | Labirin tidak mengirim halaman "akses ditolak". Header `Server` dan bentuk error JSON meniru backend asli. |
| Tidak percaya header klien | `X-Forwarded-For` dan sejenisnya dibuang. Klaim sebagai crawler resmi diverifikasi lewat rentang IP atau FCrDNS. |
| Memori terbatas | Semua state per aktor berada di cache berkapasitas tetap dengan masa berlaku. |
| Pengunjung sah didahulukan | Bukti lemah hanya menaikkan skor. Skor meluruh, dan zona tengah memberi tantangan yang dapat diselesaikan browser. |

Teknologi utama: Rust edition 2021, Tokio, Hyper 1, rustls (aws-lc-rs), `lol_html`, `moka`, `aya` (eBPF), dan WebAssembly `no_std`. Lisensi yang dinyatakan di manifest: Apache-2.0.

## 2. Arsitektur

```text
 Klien
   │
   ▼
┌─ PLANE 1 · kernel ─────────────────────────────────────────────┐
│ XDP: buang SYN di atas batas per sumber, catat TTL/window/opsi │  opsional, Linux
└──────────────┬─────────────────────────────────────────────────┘
               ▼
┌─ PLANE 2 · daedalus-proxy ─────────────────────────────────────┐
│ TLS + JA4 → HTTP/1.1 atau HTTP/2 → bypass → verifikasi crawler │
└──────────────┬─────────────────────────────────────────────────┘
               ▼
┌─ PLANE 3 · daedalus-detect ────────────────────────────────────┐
│ 5 mesin deteksi → 8 sinyal → skor S(t) → keputusan             │
└───┬──────────────────────────┬──────────────────────────┬──────┘
    │ S ≤ 0,55                 │ 0,55 < S ≤ 0,75          │ S > 0,75
    ▼                          ▼                          ▼
 Backend asli            Proof-of-Work Wasm      ┌─ PLANE 4 · labyrinth ─┐
 (+ tripwire)            (lolos → backend)       │ konten palsu, lambat  │
                                                 └───────────┬───────────┘
               ┌─────────────────────────────────────────────┘ token dicuri
               ▼
┌─ PLANE 5 · daedalus-telemetry ─────────────────────────────────┐
│ log JSONL (ECS) · ekspor OTLP · canary catcher HTTP dan DNS    │
└────────────────────────────────────────────────────────────────┘
```

Ketergantungan antar-crate tidak bersiklus:

```text
daedalus-proxy ──► daedalus-detect ─────► daedalus-core
      ├──────────► daedalus-labyrinth ──► daedalus-core
      ├──────────► daedalus-telemetry ──► daedalus-core
      └──────────► daedalus-ebpf-common ◄── daedalus-ebpf   (hanya Linux)
daedalus-labyrinth ··(aset pow.wasm)··► daedalus-pow-wasm
daedalus-proxy ·····(aset daedalus.bpf.o)··► daedalus-ebpf
```

## 3. Struktur repositori

| Lokasi | Isi |
| --- | --- |
| `daedalus-core` | Tipe bersama, trait, konfigurasi TOML, rumus skor, kriptografi, `HoneyForge`, skema event. |
| `daedalus-ebpf-common` | `no_std`: struct peta eBPF, token bucket, dan parser SYN. Logikanya di sini agar dapat diuji di semua OS. |
| `daedalus-ebpf` | Program XDP. Di luar workspace karena butuh Rust nightly dan `bpf-linker`. |
| `daedalus-proxy` | Binary `daedalus`: ingress, TLS, JA4/JA4H, proxy upstream, tripwire, verifikasi crawler, pemuat eBPF. |
| `daedalus-detect` | `DetectionPipeline` dan mesin `cadence`, `rmc`, `state_graph`, `fuzzer`, `headless`. |
| `daedalus-labyrinth` | Generator konten palsu, `trickle`, dan `wasm_pow`. |
| `daedalus-pow-wasm` | Pemecah SHA-256 `no_std` untuk browser. Di luar workspace karena targetnya wasm32. |
| `daedalus-telemetry` | Penulis JSONL, ekspor OTLP, canary catcher HTTP dan DNS. |
| `config/daedalus.example.toml` | Contoh konfigurasi lengkap. |
| `deploy/` | Dockerfile, Compose, profil seccomp, unit systemd, aturan nftables, skrip uji XDP dan stress. |

Dua artefak hasil build ikut disimpan di repo, sehingga build biasa tidak membutuhkan toolchain khusus: `daedalus-labyrinth/assets/pow.wasm` dan `daedalus-proxy/assets/daedalus.bpf.o`. Keduanya harus di-build ulang secara manual bila sumbernya berubah.

## 4. Siklus hidup request

Urutan di `daedalus-proxy/src/ingress.rs`:

1. **Terima koneksi.** Permit semaphore (`max_connections`) diambil sebelum `accept`. Koneksi dari `trusted_proxies` harus diawali header PROXY protocol, yang menentukan alamat klien. Untuk koneksi langsung, metadata SYN dibaca sekali: dari peta eBPF, atau dari socket bila eBPF tidak aktif.
2. **TLS.** ClientHello diintip untuk menghitung JA4, lalu diputar ulang ke rustls. Batas waktu 10 detik.
3. **Protokol.** Preface HTTP/2 dideteksi dari byte pertama. h2 lewat ALPN dan h2c sama-sama didukung.
4. **`/robots.txt`.** Diambil dari backend lalu digabung dengan aturan jebakan. Tidak dinilai oleh mesin deteksi.
5. **Bypass.** Header bypass yang sah membuat request langsung diteruskan tanpa deteksi, tripwire, atau telemetri.
6. **Verifikasi crawler.** Hanya bila `User-Agent` mengaku sebagai Googlebot, Bingbot, atau Applebot.
7. **Baca body.** Hanya `POST/PUT/PATCH/DELETE` bertipe JSON atau form, dengan `Content-Length` maksimal 64 KiB dan tanpa `Content-Encoding`. Selain itu body dialirkan tanpa diperiksa.
8. **Klaim PoW.** `POST /_b/clear` ditangani di sini.
9. **Deteksi.** `DetectionPipeline::evaluate_request` memperbarui skor dan memilih tindakan.
10. **Clearance.** Bila tindakannya PoW dan cookie clearance sah, request diteruskan ke backend. Deteksi tetap berjalan.
11. **Respons.** Backend (dengan instrumentasi), halaman PoW, atau labirin.
12. **Telemetri.** Satu event per request dikirim ke antrean tanpa menunggu.

| Tindakan | Respons | Yang dipelajari mesin deteksi |
| --- | --- | --- |
| `ForwardToUpstream` | Backend, HTML diberi tripwire | Status, ID yang dikirim, tautan, kata dari error JSON |
| `ServeWasmPow` | Halaman tantangan | Dihitung sebagai 404, supaya scanner yang tertahan tetap naik skornya |
| `RouteToLabyrinth` | Konten palsu | Tidak ada |

URL beacon CSS yang sah selalu dijawab dengan stylesheet kosong, apa pun keputusannya.

## 5. Identitas aktor

Seluruh state terikat pada `ActorId`, bukan pada alamat IP:

| Bagian | Isi |
| --- | --- |
| `ip_prefix` | `/24` untuk IPv4, `/48` untuk IPv6 |
| `ja4_hash` | JA4 dari ClientHello, atau `plain_http` tanpa TLS |
| `ja4h_hash` | 12 digit hex SHA-256 dari urutan header stabil |
| `session_token` | Disediakan di tipe, saat ini selalu kosong |

Header stabil adalah `host`, `user-agent`, `accept`, `accept-encoding`, dan `accept-language`. Yang di-hash adalah **urutan nama header**, bukan nilainya. JA4H penuh berbeda antara halaman, stylesheet, dan panggilan API dari browser yang sama, sehingga akan memecah satu pengunjung menjadi banyak aktor. JA4H penuh tetap dihitung untuk telemetri.

Kunci kanonisnya: `ip_prefix|ja4|ja4h|session`. String inilah yang muncul di log dan menjadi bahan seed labirin.

Akibat praktisnya: pengguna dengan browser yang sama di satu `/24` berbagi skor. Lihat [Keterbatasan](#19-keterbatasan-yang-diketahui).

## 6. Plane 1: jalur cepat kernel

### 6.1 Program XDP

Sumber: `daedalus-ebpf/src/main.rs`. Program hanya menyentuh TCP SYN (SYN aktif, ACK tidak) yang menuju port DAEDALUS. Paket lain selalu `XDP_PASS`.

1. Parse Ethernet, dengan satu tag VLAN 802.1Q opsional.
2. Parse IPv4 (IHL variabel, fragmen lanjutan dilewati) atau IPv6 (hanya bila TCP langsung mengikuti header dasar).
3. Terapkan batas laju per sumber. Kelebihannya di-`XDP_DROP` sebelum kernel mengalokasikan state koneksi.
4. Catat TTL, window, dan hash opsi TCP ke `TCP_META`.

| Peta | Tipe | Kunci → nilai | Kapasitas |
| --- | --- | --- | --- |
| `TCP_META` | LRU hash | alamat + port klien → `TcpMetaRaw` | 131.072 |
| `SYN_RATE` | LRU hash | alamat sumber → `u64` | 131.072 |
| `SYN_DROPS` | per-CPU array | penghitung paket dibuang | 1 |

Tipe LRU dipakai agar banjir dari banyak alamat palsu tidak membuat tabel penuh dan menolak entri baru.

Pemuat mengisi dua variabel global sebelum program dimuat: `LISTEN_PORT` dan `SYN_COST_NS` (1 detik dibagi `syn_rate_per_ip`).

### 6.2 Pembatas laju

Token bucket disimpan sebagai satu angka 64-bit, yaitu waktu saat bucket akan penuh lagi (algoritma GCRA):

```text
mulai = max(penuh_pada, sekarang)
tolak bila  mulai - sekarang + biaya > 1 detik
bila lolos  penuh_pada = mulai + biaya
```

Dengan nilai bawaan 1.000 SYN/detik, satu sumber boleh mengirim ledakan 1.000 SYN lalu 1.000 per detik. Sumber adalah satu alamat IPv4 atau satu `/64` IPv6. Nilai 0 mematikan batas. Batas ini juga mati otomatis bila `trusted_proxies` diisi, karena load balancer membuka koneksi semua klien dari segelintir alamat. Balapan antar-CPU pada entri yang sama dapat meloloskan sedikit SYN tambahan; ini diterima karena tidak berpengaruh pada tujuannya.

### 6.3 Hash opsi TCP

FNV-1a 64-bit atas urutan jenis opsi ditambah nilai window scale. Timestamp dan MSS sengaja diabaikan karena berubah per koneksi atau per jalur jaringan. Parser menerima byte satu per satu, karena verifier kernel menolak lompatan yang bergantung pada isi paket.

### 6.4 Sisi user-space dan fallback

`daedalus-proxy/src/ebpf_bridge.rs` memilih sumber metadata:

| Kondisi | Sumber metadata | Batas SYN |
| --- | --- | --- |
| Linux, `--features ebpf`, `[ebpf] interface` diisi, kapabilitas cukup | Peta eBPF | Ya |
| Linux, selain itu | `TCP_SAVE_SYN` / `TCP_SAVED_SYN` pada socket, tanpa hak khusus | Tidak |
| Windows, macOS | Tidak ada | Tidak |

Program dipasang dalam mode native, lalu jatuh ke mode generic bila driver tidak mendukung. Kegagalan memuat hanya dicatat sebagai error; proxy tetap berjalan. Program terlepas otomatis ketika proses berakhir. Jumlah paket yang dibuang dilaporkan ke log paling sering tiap 10 detik.

Kapabilitas yang dibutuhkan: `CAP_BPF`, `CAP_NET_ADMIN`, dan `CAP_PERFMON` (verifier mensyaratkannya untuk aritmetika pointer paket).

## 7. Plane 2: ingress dan proxy

### 7.1 TLS dan JA4

TLS aktif bila `tls_cert_path` dan `tls_key_path` diisi keduanya; mengisi salah satu adalah error konfigurasi. ALPN menawarkan `h2` dan `http/1.1`. JA4 mengikuti spesifikasi FoxIO, contoh `t13d1516h2_<cipher>_<ekstensi>`: nilai GREASE dibuang, ClientHello yang terpecah menjadi beberapa record disusun ulang, dan buffer dibatasi 64 KiB. Satu penyimpangan disengaja: ekstensi `pre_shared_key` dan `early_data` diabaikan, supaya pengunjung yang melanjutkan sesi TLS tidak dianggap aktor baru. ClientHello yang rusak menghasilkan JA4 kosong dan ditolak oleh rustls.

Kedua berkas diperiksa setiap menit, dan sertifikat baru dipakai untuk koneksi berikutnya tanpa restart. Bila sertifikat dan kunci belum cocok, yang lama tetap dipakai dan ada peringatan di log. Di container, mount **direktorinya**, bukan berkasnya: mount berkas tunggal tetap menunjuk ke isi lama setelah berkas diganti. User `daedalus` harus boleh membaca berkas yang baru.

### 7.2 Penerusan ke backend

- Backend harus `http://`. Prefix path diperbolehkan.
- Koneksi ke backend memakai HTTP/1.1 dengan pool. Body dialirkan tanpa buffer.
- Batas waktu: koneksi 5 detik, header respons 60 detik, koneksi idle 30 detik. Kegagalan menjadi 502 atau 504.
- Header hop-by-hop dibuang di kedua arah. `Forwarded`, `X-Forwarded-*`, dan `X-Real-IP` dari klien dibuang, lalu `X-Forwarded-For`, `-Host`, dan `-Proto` diisi ulang.
- Header bypass dibuang supaya rahasianya tidak sampai ke backend.
- Cookie HTTP/2 yang terpecah digabung kembali.
- WebSocket dan upgrade lain diteruskan dua arah dan tetap dihitung dalam batas koneksi.
- `Accept-Encoding` dipersempit menjadi `gzip` atau `identity` untuk konten nonstatis agar respons bisa diinstrumentasi.

### 7.3 Tripwire

HTML diproses secara streaming dengan `lol_html`. Respons gzip dibuka, diproses, lalu dikompresi ulang.

| Tripwire | Bentuk | Fungsi |
| --- | --- | --- |
| Beacon CSS | `<link rel="stylesheet" href="/_b/{token}.css">` di awal `<head>` | Browser asli pasti memuatnya. |
| Honey-link | `<a href="/_s/{token}/audit-export" hidden …>` di akhir `<body>` | Tidak terlihat manusia; mengikutinya langsung mengaktifkan labirin. |
| `robots.txt` | `Disallow: /_s/` dan `Disallow: /api/internal-debug/` di setiap grup agent | Crawler patuh terlindungi, yang melanggar tertangkap. |

Token terdiri dari 48 digit hex: 16 identitas dan 32 tanda tangan. Token dapat diverifikasi tanpa mengetahui aktornya, sehingga halaman dari cache bersama tetap berfungsi. Beacon tidak disisipkan bila `Content-Security-Policy` halaman melarang stylesheet dari origin yang sama, karena browser asli pun tidak akan memuatnya.

Instrumentasi juga mengumpulkan fakta: ID dari JSON, tautan, form, atribut `value` dan `data-id`, serta `script[type=application/json]`. Fakta dicatat **sebelum** byte-nya dikirim, sehingga klien tidak mungkin memakai suatu ID sebelum asal-usulnya tercatat.

### 7.4 Verifikasi crawler

1. IP berada di rentang resmi yang tertanam (`crawler_ranges/*.json`) untuk bot yang diklaim → `VerifiedOfficial`.
2. Bila tidak, FCrDNS: maksimal 4 nama PTR, nama harus berakhiran salah satu `allowed_suffixes`, dan harus menunjuk balik ke IP yang sama. Batas waktu 3 detik.
3. Jawaban pasti disimpan di cache (`cache_ttl_secs`). Gangguan DNS menghasilkan `Unchecked` dan tidak disimpan, agar crawler asli tidak dicap palsu.

`VerifiedOfficial` melewati Plane 3 dan 4 sepenuhnya, tanpa tripwire. `Spoofed` langsung masuk labirin.

### 7.5 Kalibrasi mimicry

Saat startup, sampai 3 `GET` dikirim ke backend: `/`, lalu path yang tidak ada. Header `Server` dan satu contoh error JSON disimpan sebagai cetakan respons palsu. Backend yang mati tidak menghalangi startup, tetapi profilnya kosong sampai proses dijalankan ulang.

### 7.6 Shutdown

SIGTERM atau Ctrl-C menghentikan `accept`, meminta koneksi HTTP/1.1 dan HTTP/2 selesai secara tertib, dan menunggu maksimal 8 detik. Setelah itu log yang tertunda ditulis dengan batas 1 detik. Totalnya di bawah tenggat 10 detik milik Docker.

### 7.7 PROXY protocol

Load balancer TCP menyembunyikan alamat klien. PROXY protocol mengembalikannya lewat header pendek sebelum data koneksi (sebelum ClientHello bila memakai TLS). Implementasinya di `daedalus-proxy/src/proxy_protocol.rs`; versi 1 (teks) dan 2 (biner) dikenali otomatis.

| Koneksi dari | Perilaku |
| --- | --- |
| Alamat di `trusted_proxies` | Header **wajib** ada dalam 10 detik. Tanpa header yang sah, koneksi ditutup dan dicatat sebagai peringatan. |
| Alamat lain | Dianggap klien langsung. Header PROXY tidak dibaca dan request-nya ditolak sebagai HTTP atau TLS yang rusak. |

- Alamat di header dipakai untuk identitas aktor, skor, verifikasi crawler, log, dan `X-Forwarded-For`.
- `LOCAL` (v2) dan `UNKNOWN` (v1), yang lazim untuk health check, memakai alamat load balancer itu sendiri.
- Metadata SYN dikosongkan, karena paket SYN berasal dari load balancer, bukan klien.
- Ekstensi TLV versi 2 dilewati. Payload versi 2 dibatasi 4 KiB dan baris versi 1 dibatasi 107 byte.
- Siapa pun yang terdaftar dapat mengaku sebagai alamat mana saja. Daftarkan sesempit mungkin dan pastikan klien tidak bisa menghubungi DAEDALUS dari rentang itu.
- Canary listener tidak membaca PROXY protocol.

Load balancer sebaiknya meneruskan TLS apa adanya (mode TCP). Bila TLS diakhiri di load balancer, JA4 tidak tersedia, `X-Forwarded-Proto` berisi `http`, dan cookie clearance tidak ditandai `Secure`.

```text
# HAProxy
backend daedalus
    mode tcp
    server d1 10.0.0.20:8443 send-proxy-v2 check

# nginx (modul stream)
server { listen 443; proxy_pass 10.0.0.20:8443; proxy_protocol on; }
```

Untuk AWS Network Load Balancer, aktifkan atribut target group `proxy_protocol_v2.enabled`.

## 8. Plane 3: deteksi dan skor

### 8.1 Rumus

```text
S(t) = clamp( S(t-Δt) · e^(-λ·Δt) + Σ wᵢ·Fᵢ , 0, 1 )        λ = 0,0015 per detik
```

Tanpa bukti baru, skor menjadi separuhnya dalam sekitar 7,7 menit. Untuk satu request, sinyal dari beberapa mesin digabung dengan nilai maksimum per sinyal. Pembaruan skor bersifat atomik per aktor.

| Sinyal | Bobot | Mesin |
| --- | --- | --- |
| `f_ja4_mismatch` | 0,25 | `headless` |
| `f_cadence` | 0,30 | `cadence` |
| `f_rmc` | 0,35 | `rmc` |
| `f_bola` | 0,55 | `state_graph` |
| `f_fuzzer` | 0,45 | `fuzzer` |
| `f_headless` | 0,30 | `headless` |
| `f_dom_trap` | 0,85 | `headless` |
| `f_spoof_bot` | 0,90 | verifikasi crawler |

`f_dom_trap` dan `f_spoof_bot` memaksa skor minimal 0,85.

| Mode | Skor | Tindakan |
| --- | --- | --- |
| `TransparentPass` | S ≤ 0,30 | Teruskan |
| `ShadowObservation` | 0,30 < S ≤ 0,55 | Teruskan, tingkat log naik |
| `SoftFriction` | 0,55 < S ≤ 0,75 | Proof-of-Work |
| `CognitiveLabyrinth` | S > 0,75 | Labirin |

Dari skor maksimum 1,0, aktor butuh sekitar 3,2 menit tanpa pelanggaran untuk turun ke zona PoW; dari 0,85 sekitar 1,4 menit.

### 8.2 Mesin deteksi

**`fuzzer`** menilai 404 dari path yang bukan aset statis:

| Pola | Ambang | Kontribusi |
| --- | --- | --- |
| Probe kalibrasi: segmen pertama atau terakhir tampak acak | entropi > 3,8 bit, atau entropi relatif ≥ 0,7 dengan ≥ 3 pergantian jenis karakter | 0,5 |
| Urutan leksikografis | suburutan naik ≥ 6 dari 8 path 404 dalam 10 detik | 1,0 |
| Ledakan 404 | 20 path berbeda dalam 10 detik | 1,0 |
| Permutasi ekstensi | ≥ 4 ekstensi pada nama yang sama dalam 15 detik, tidak semuanya aset | 1,0 |

Suburutan, bukan deret berurutan, dipakai karena worker paralel mengacak urutan kedatangan. Bukti dari respons dilaporkan bersama request berikutnya dari aktor itu, dibatasi maksimal 1,0.

**`cadence`** mencari ritme agen LLM pada 20 waktu request terakhir: rentetan cepat (< 600 ms) yang dipisah jeda 2–12 detik, minimal 3 siklus. Jeda dengan koefisien variasi di bawah 5% dianggap timer polling dan diabaikan. Aktor yang pernah memuat aset statis dikecualikan.

**`rmc`** (Response-to-Mutation Correlation) menyimpan kata dari 3 error JSON terakhir, masing-masing maksimal 64 kata. Bila minimal separuh kata baru dalam sebuah request berasal dari error itu, nilainya sama dengan rasio tersebut. Navigasi HTML yang sukses mengosongkan memori ini.

**`state_graph`** (anti-BOLA/IDOR) mencatat hash 64-bit setiap ID yang dikirim server ke aktor, lalu menandai request yang memakai ID yang tidak pernah diberikan. Agar pengguna sah tidak terkena: tidak ada penilaian sebelum server mengirim ID pertama (bookmark, tautan langsung), tidak ada penilaian setelah himpunan ID penuh, dan setiap ID asing hanya dihitung sekali.

**`headless`** menggabungkan tiga hal:

- mengikuti tautan dari halaman ber-beacon tanpa pernah memuat beacon → `f_headless` (halaman error untuk aset statis yang hilang tidak dihitung);
- mengunjungi honey-link, path terlarang, atau URL labirin → `f_dom_trap`, kecuali `Sec-Fetch-Site: cross-site`, supaya situs lain tidak bisa menjebak pengunjung kita;
- ketidakcocokan transport, dinilai paling sering tiap 10 menit → `f_ja4_mismatch`: `Windows NT` dengan TTL ≤ 64, atau `Chrome/` di atas TLS tanpa TLS 1.3, tanpa h2, atau tanpa header `Sec-Fetch-Mode`. `HeadlessChrome` yang mengaku terus terang menghasilkan `f_headless`.

Ekstraksi ID dan kata memakai pemindai JSON inkremental yang menerima potongan di posisi mana pun, menyimpan hanya kunci dan nilai saat ini (maksimal 512 byte), dan menoleransi JSON rusak.

### 8.3 Tingkat penindakan

`server.enforcement` menentukan apa yang dilakukan terhadap aktor mencurigakan. Penilaian dan log sama di semua tingkat.

| Tingkat | Skor zona PoW | Skor zona labirin | Batas SYN di kernel |
| --- | --- | --- | --- |
| `monitor` | Diteruskan | Diteruskan | Nonaktif |
| `challenge` | Proof-of-Work | Proof-of-Work | Aktif |
| `full` (bawaan) | Proof-of-Work | Labirin | Aktif |

Urutan yang disarankan: `monitor` sampai laporan bersih dari salah tuduh, lalu `challenge`, lalu `full`. Pada `challenge`, pengunjung yang salah dinilai cukup menunggu browser menyelesaikan proof-of-work; klien tanpa JavaScript tetap tertahan.

- Tripwire (beacon CSS dan honey-link) tetap disisipkan ke HTML, `robots.txt` tetap ditambah, dan URL beacon tetap dijawab proxy pada semua tingkat. Tanpa itu, sinyal `f_headless` dan `f_dom_trap` tidak terukur.
- Angka pada `monitor` tidak persis sama dengan `full`: scanner yang tidak dihentikan terus mengumpulkan skor.

### 8.4 Laporan dan simulasi

```bash
daedalus report                       # log dari konfigurasi, termasuk berkas yang sudah dirotasi
daedalus report --top 50 salinan.jsonl
daedalus report --actor '192.0.2.0/24|t13d…|…|-'   # semua request satu aktor
```

Laporan membaca konfigurasi dari `DAEDALUS_CONFIG` dan tidak membutuhkan rahasia. Isinya:

- **Actors to act on:** jumlah aktor yang mencapai zona PoW atau labirin menurut log, lalu hasil simulasi dengan konfigurasi saat ini dan dengan ambang yang digeser ±0,05 dan ±0,10. Untuk mencoba bobot lain, ubah konfigurasi (atau salinannya) lalu jalankan laporan lagi; proxy tidak perlu dijalankan ulang.
- **Signals:** sinyal mana yang paling sering muncul, dan pada berapa aktor.
- **Review:** aktor yang kena tindakan, diurutkan dari yang paling banyak request sebelum tindakan pertama. Aktor yang lama berperilaku wajar paling mungkin salah tuduh.

Simulasi memakai sinyal yang tercatat, jadi tidak menangkap perubahan di mesin deteksi. Log dari versi sebelum fitur ini dilewati, karena belum memuat status respons.

### 8.5 Pengecualian

`[exemptions]` meneruskan request tanpa penilaian, tripwire, atau log, untuk klien yang tidak bisa mengirim header bypass, misalnya webhook dan pemantau.

- `ips`: alamat atau CIDR klien.
- `paths`: path beserta semua di bawahnya (`/hook` mencakup `/hook/1`, bukan `/hook-admin`). Path yang memuat `..`, `//`, `%`, `;`, atau `\` tidak pernah dikecualikan, supaya `/hook/../admin` tidak lolos.

Siapa pun bisa mengakses path yang dikecualikan, jadi pilih sesempit mungkin dan pastikan backend memverifikasi pengirimnya. Jumlahnya terlihat di `daedalus_exempt_requests_total`.

### 8.6 Konsol admin

UI web bawaan untuk memantau dan bertindak, nonaktif secara bawaan. Cara mengaktifkan:

1. Isi `[admin] listen_addr = "127.0.0.1:9200"`.
2. Isi `DAEDALUS_ADMIN_TOKEN` di `.env` dengan hasil `openssl rand -hex 32`. Jangan pakai nilai yang sama dengan rahasia HMAC.
3. Dari laptop: `ssh -L 9200:127.0.0.1:9200 server`, lalu buka `http://127.0.0.1:9200`.

Isinya: laju request, jumlah aktor, error backend, daftar aktor mencurigakan dengan skor dan bukti, sinyal, dan token umpan yang dipakai.

| Tindakan | Akibat |
| --- | --- |
| Bebaskan (1 jam, 24 jam, 7 hari) | Request aktor diteruskan. Penilaian dan log tetap berjalan. |
| Kirim ke labirin (sda.) | Berlaku di semua tingkat, termasuk `monitor`. Crawler terverifikasi tidak pernah dijebak. |
| Reset skor | Skor kembali ke nol. Perilaku yang sama akan menaikkannya lagi. |
| Ubah penindakan | Langsung berlaku. Batas SYN di kernel tetap mengikuti konfigurasi saat start. |

Semua tindakan hilang saat restart. Aturan berlaku untuk satu kunci aktor (jaringan, sidik jari, dan sesi), jadi penyerang yang mengganti sidik jari atau jaringan dinilai sebagai aktor baru. `[exemptions]` dan header bypass lebih diutamakan.

**Pembatasan akses**

- Listener terpisah dari port publik dan hanya di loopback. Alamat lain ditolak saat start kecuali `allow_non_loopback = true`, yang hanya untuk container dengan port dipublikasikan ke `127.0.0.1`.
- Satu sesi dalam satu waktu. Login kedua ditolak walaupun tokennya benar. Kursi bebas saat keluar, 3 menit setelah tab ditutup, setelah 15 menit tanpa aktivitas, atau paling lama 8 jam.
- Token yang salah dijawab setelah 1 detik. Tidak ada penguncian akun, supaya penyerang tidak bisa mengunci operator.
- `Host` dan `Origin` harus loopback (menangkal DNS rebinding), dan sesi dikirim lewat header, bukan cookie (menangkal CSRF).
- Sebelum login hanya ada formulir "Masuk" tanpa nama produk. Kode konsol hanya tersedia di path acak milik sesi.
- Path, user agent, dan data lain dari penyerang ditampilkan sebagai teks, dengan Content Security Policy ketat sebagai lapis kedua.
- Login, penolakan, dan setiap tindakan dicatat sebagai event `admin-console`.

**Beban:** konsol berjalan di thread sendiri. Jalur request hanya membaca dua nilai atomik dan, untuk request mencurigakan, menaruh ringkasan di antrean 1.024 yang membuang isi bila penuh. Yang disimpan paling banyak 300 aktor dengan 12 bukti; saat penuh, aktor yang paling tidak mencurigakan dibuang.

Konsol memakai HTTP biasa, jadi akses dari luar host harus lewat SSH atau VPN yang berakhir di host itu.

## 9. Plane 4: labirin dan kontramedis

### 9.1 Determinisme

```text
seed = HMAC-SHA256(rahasia, "seed:" + kunci_aktor + ":" + path[?query])   →   ChaCha8Rng
```

URL yang sama selalu menghasilkan jawaban yang sama untuk aktor yang sama, tanpa penyimpanan. `world.rs` menurunkan satu dunia fiktif per aktor (basis API, scope, penerbit JWT, buku besar, 30–50 endpoint), sehingga OpenAPI, bundle JavaScript, GraphQL, dan pesan error saling cocok.

Setiap tautan labirin membawa slug 16 digit hex: 8 acak dan 8 tanda tangan. Siapa pun yang meminta URL seperti itu terbukti pernah berada di labirin, sekalipun IP-nya sudah berganti.

### 9.2 Pemilihan profil

Profil dipilih dari sinyal dominan saat aktor masuk, lalu dipertahankan sampai ia keluar. Path yang dikenali mengalahkan profil:

| Path | Generator |
| --- | --- |
| `.js`, `.mjs`, `.js.map` | `PoisonedJsExtractor` |
| `/openapi.json`, `/swagger.json`, `/api-docs`, `/graphql` | `AiAgentApiLabyrinth` |
| `/.env`, `/.git/`, `/.aws/`, `/actuator`, `/wp-`, `/phpinfo` | `TechStackChimera` |
| `/api/…` (kecuali profil fuzzer) | `AiAgentApiLabyrinth` |

### 9.3 Generator

| Generator | Perilaku |
| --- | --- |
| `anti_calibration` | Status acak dari 200/301/302/401/403/405, dengan jumlah baris, kata, dan byte yang berubah sendiri-sendiri. Tidak ada satu filter `ffuf` yang cocok untuk semuanya. |
| `api_labyrinth` | OpenAPI 3.0.3 dan introspeksi GraphQL palsu. Setiap error menyebut persis apa yang kurang: header scope, nilai scope, lalu JWT. Sesudahnya muncul data parsial yang menunjuk satu tingkat lebih dalam, dan mulai kedalaman 3 ada `audit_trace` 18–62 KB untuk membanjiri jendela konteks. |
| `chimera` | Header, cookie, dan markup dari 3–4 framework yang saling bertentangan, serta berkas bocor palsu berisi honey-token. |
| `html_labyrinth` | Halaman Markov dengan 15–25 tautan anak, dibangkitkan per paragraf saat dikirim. |
| `browser_drain` | Sekitar 10 MB markup CSS Grid bersarang dalam gzip kecil. Hanya untuk klien yang meminta URL labirin **dan** menerima gzip, sehingga pengunjung yang salah tertuduh di URL biasa tidak pernah menerimanya. |
| `js_poison` | Bundle dan source map palsu berisi rute internal, JWT, kunci AWS dan Stripe, serta alamat canary. |

### 9.4 Trickle

Respons labirin dikirim dalam potongan sekitar 32–64 byte dengan jeda Gaussian (rata-rata `default_trickle_delay_ms`, simpangan 25%). Body besar memakai potongan lebih besar supaya selesai dalam 60 detik. Bila klien memutus lebih awal (setelah ≥ 1 detik), waktu itu dicatat dan respons berikutnya menargetkan 85% darinya, sehingga klien selalu hampir, tetapi tidak sampai, kehabisan waktu.

Slot dibatasi secara global (`max_concurrent_trickles`) dan per `ip_prefix` (`max_trickles_per_subnet`). Tanpa slot kosong, body dikirim dengan kecepatan penuh; proxy tidak pernah menahan memori demi memperlambat lawan.

### 9.5 Proof-of-Work

```text
tantangan  = {kedaluwarsa}.{bit}.{HMAC}                 berlaku 5 menit
solusi     = {tantangan}:{nonce, 8 digit hex}
syarat     = SHA-256(solusi) diawali ≥ bit nol
kesulitan  = clamp( floor(14 + 12·(S − 0,55)), 14, 24 )
cookie _cv = {kedaluwarsa}.{HMAC}                       berlaku 15 menit
```

- Tidak ada state di server. Tantangan dan cookie terikat pada aktor lewat HMAC.
- Dengan ambang bawaan, zona PoW hanya mencakup S 0,55–0,75, jadi kesulitan nyatanya 14–16 bit.
- Masa berlaku cookie dihitung dari waktu tantangan, sehingga mengirim ulang solusi tidak memperpanjangnya.
- Navigasi halaman mendapat status 200; request skrip mendapat 503 dengan `Retry-After: 60`, karena tidak bisa menjalankan tantangan.
- Halaman berhenti mencoba setelah 3 kali gagal beruntun, untuk mencegah muat ulang tanpa akhir bila cookie dinonaktifkan.
- CSP backend tidak berlaku pada halaman ini karena halaman tidak berasal dari backend.

## 10. Plane 5: honey-token, canary, dan telemetri

### 10.1 Honey-token

| Jenis | Bentuk | Cara mengenali aktor |
| --- | --- | --- |
| `aws_access_key` | `AKIA` + 12 ID + 4 tag (Base32) | Registri memori |
| `stripe_key` | prefix live Stripe + 18 ID + 6 tag (Base62) | Registri memori |
| `dns_name` | 15 ID + 6 tag, label di bawah `dns_zone` | Registri memori |
| `jwt` | JWT HS256, `jti` berisi canary | Terbaca langsung dari token |
| `webhook_url` | `{public_url}/hooks/{canary}` | Terbaca langsung dari token |

Tag adalah HMAC, jadi token asli dapat dibedakan dari string acak. Registri menampung 50.000 token selama 7 hari.

Bila `canary.registry_path` diisi, registri juga disimpan ke berkas (satu JSON per baris) dan dimuat ulang saat start, sehingga token yang dicuri sebelum restart tetap mengarah ke aktornya. Berkas ditulis oleh thread tersendiri lewat antrean 8.192 token, terpisah dari antrean log. Saat start dan setiap mencapai 100.000 baris, berkas ditulis ulang tanpa token kedaluwarsa atau berulang. Baris yang terpotong karena crash dilewati. Satu berkas hanya untuk satu proses. Bila berkas tidak bisa dibuka, proxy tetap berjalan dengan registri di memori.

Token yang sudah terlupakan tetap dikenali sebagai asli, tetapi tanpa aktor; pasangannya dapat dicari pada event `honey-token-issued` di log. Kunci rahasia AWS tidak pernah dikirim klien AWS lewat jaringan, sehingga tidak dilacak.

Token canary (`jwt`, `webhook_url`) **hanya ditandatangani, tidak dienkripsi**: isinya Base64 dari jenis dan kunci aktor. Penyerang yang membongkarnya dapat melihat prefix IP dan fingerprint miliknya sendiri.

### 10.2 Canary catcher

- **HTTP** di `canary_listen_addr`: memeriksa URL, semua header, dan body (maksimal 64 KiB), termasuk token di dalam Base64, JWT, dan HTTP Basic. Selalu menjawab 404. Maksimal 1.024 koneksi, batas baca 10 detik.
- **DNS** di `canary.dns_listen_addr` (UDP): server otoritatif minimal. Menjawab record A bila `dns_answer` diisi, `REFUSED` di luar zona, dan tidak lebih besar secara berarti dari pertanyaannya, sehingga tidak berguna untuk amplifikasi.

Tanpa `public_url` dan `dns_zone`, tidak ada alamat callback yang disisipkan ke token. Gunakan domain yang tidak terkait dengan situs utama.

### 10.3 Format log

Satu dokumen JSON per baris, mengikuti Elastic Common Schema 8.11:

```json
{
  "@timestamp": "2026-01-01T00:00:00.000000Z",
  "ecs": {"version": "8.11.0"},
  "event": {"kind": "alert", "category": ["intrusion_detection"], "action": "http-request", "severity": 17},
  "log": {"level": "high"},
  "source": {"ip": "192.0.2.10"},
  "http": {"request": {"method": "GET"}, "response": {"status_code": 200}},
  "url": {"path": "/admin"},
  "user_agent": {"original": "…"},
  "daedalus": {
    "actor": "192.0.2.0/24|t13d…|…|-",
    "ja4h": "ge11nn04…",
    "tcp": {"ttl": 64, "window": 64240, "options_hash": "558c49f8bd11d949", "from_ebpf": true},
    "mode": "CognitiveLabyrinth",
    "score": 0.85,
    "signals": {"f_dom_trap": 1.0, "…": 0.0},
    "action": {"RouteToLabyrinth": {"profile": "InfiniteHtmlCrawler", "trickle_ms": 450}},
    "sample_rate": 1,
    "profile": "InfiniteHtmlCrawler"
  }
}
```

| `event.action` | Kapan | Severity |
| --- | --- | --- |
| `http-request` | Setiap request yang dinilai | 9 Info, 10 Low, 13 Medium, 17 High, sesuai mode |
| `honey-token-issued` | Token pertama kali diberikan ke aktor | 10 Low |
| `honey-token-used` | Token muncul di canary catcher | 21 Critical |
| `admin-console` | Login dan tindakan di [konsol admin](#86-konsol-admin); rinciannya di `daedalus.admin` | 13 Medium |

`mode` adalah penilaian, sedangkan `action` adalah yang benar-benar dilakukan. Keduanya berbeda bila [tingkat penindakan](#83-tingkat-penindakan) di bawah `full`, atau bila pengunjung sudah menyelesaikan proof-of-work. `rule` berisi `allow` atau `trap` bila operator yang memutuskan lewat konsol.

Dengan `normal_sample_rate = N`, request wajar hanya dicatat untuk satu dari N aktor dan diberi `sample_rate: N`; request yang memicu sinyal atau berasal dari aktor dengan skor di atas `TransparentPass` selalu dicatat. Pemilihannya per aktor, sehingga kunjungan yang tercatat tetap utuh.

`options_hash` ditulis sebagai teks karena banyak pembaca JSON membulatkan angka 64-bit. Query string tidak dicatat.

Event masuk antrean 8.192; bila penuh, event dibuang dan jumlahnya dilaporkan, sehingga disk yang lambat tidak menahan request. Penulisan per kelompok maksimal 256 event. Bila berkas tidak bisa dibuka, event ditulis ke log proses. Berkas dirotasi saat mencapai `max_file_mb` menjadi `ttp_events.jsonl.1`, `.2`, dan seterusnya sampai `max_files`; yang tertua ditimpa. Satu event berukuran sekitar 850 byte: pada 100 request per detik, itu sekitar 7 GB per hari tanpa sampling.

### 10.4 OpenTelemetry

Bila `otlp_endpoint` diisi (contoh `http://127.0.0.1:4318`), event juga dikirim sebagai log OTLP/HTTP JSON ke `{endpoint}/v1/logs`. Hanya `http://`. Kegagalan pengiriman dicatat dan tidak diulang.

### 10.5 Metrik

Bila `metrics.listen_addr` diisi (contoh `127.0.0.1:9100`), `GET /metrics` menyajikan metrik format teks Prometheus. Endpoint ini **tanpa autentikasi**, jadi jangan dibuka ke internet. Di container, pakai `0.0.0.0:9100` tanpa mempublikasikan port-nya.

| Metrik | Isi |
| --- | --- |
| `daedalus_enforcement{level}` | 1 untuk tingkat penindakan yang aktif |
| `daedalus_requests_total{mode,action}` | Request yang dinilai, menurut mode dan tindakan yang dilakukan |
| `daedalus_exempt_requests_total` | Request yang diteruskan karena `[exemptions]` |
| `daedalus_signals_total{signal}` | Request yang memicu tiap sinyal |
| `daedalus_actors{mode}` | Aktor terlacak menurut mode saat ini |
| `daedalus_pow_solutions_total{result}` | Jawaban proof-of-work: `solved` atau `rejected` |
| `daedalus_honey_tokens_total{event}` | Token `issued` dan `used` |
| `daedalus_upstream_responses_total{class}` | Respons backend, `1xx` sampai `5xx` |
| `daedalus_upstream_errors_total{kind}` | Backend tidak menjawab: `failed` atau `timeout` |
| `daedalus_upstream_seconds` | Histogram waktu sampai header respons backend |
| `daedalus_forward_seconds` | Sama, termasuk deteksi di proxy |
| `daedalus_connections`, `daedalus_connections_max` | Koneksi klien terbuka dan batasnya |
| `daedalus_telemetry_dropped_total` | Event log yang dibuang karena antrean penuh |

Request dengan header bypass tidak masuk `daedalus_requests_total`. Tanda awal salah tuduh: `solved` yang naik (scanner jarang menyelesaikan proof-of-work) atau porsi `action` selain `forward` yang tiba-tiba melonjak.

## 11. Kriptografi

Satu rahasia (`DAEDALUS_HMAC_SECRET`, minimal 32 karakter; nilai contoh ditolak) menjadi kunci HMAC-SHA256 untuk semua keperluan. Pemisahan domain dilakukan lewat awalan pesan:

| Keperluan | Awalan |
| --- | --- |
| Seed konten | `seed:` |
| Slug labirin | `slug:` |
| Token tripwire | `tripwire-id:`, `tripwire:` |
| Tantangan dan clearance PoW | `pow:`, `clearance:` |
| Honey-token | `honey:{jenis}:` |
| Canary | `{jenis}\n{aktor}` |
| Bypass | string tetap `daedalus-internal-bypass` |

Tanda tangan PoW dan bypass dibandingkan dalam waktu konstan. Slug labirin (32 bit) dan tag honey-token (20–36 bit) sengaja pendek: fungsinya mengenali, bukan memberi akses. Tag tripwire 128 bit.

Mengganti rahasia membatalkan semuanya sekaligus: cookie clearance, tautan labirin, pengenalan honey-token lama, dan header bypass.

Membuat nilai header bypass:

```bash
printf 'daedalus-internal-bypass' | openssl dgst -sha256 -hmac "$DAEDALUS_HMAC_SECRET" | awk '{print $NF}'
```

Nilai ini statis dan tidak kedaluwarsa, jadi perlakukan seperti kata sandi.

## 12. URL dan cookie yang dipesan

Backend tidak boleh memakai path berikut:

| Path | Fungsi |
| --- | --- |
| `/_b/{token}.css` | Beacon CSS |
| `/_b/clear` | Penukaran solusi PoW (`POST`) |
| `/_s/…` | Honey-link |
| `/api/internal-debug`, `/api/internal-debug/…` | Jebakan `robots.txt` |

Nama yang tersimpan di browser: cookie `_cv` (`HttpOnly`, `SameSite=Lax`, `Secure` di atas TLS) dan `_cvn` di `sessionStorage`.

## 13. Konfigurasi

| Variabel lingkungan | Arti |
| --- | --- |
| `DAEDALUS_CONFIG` | Path TOML. Bawaan `config/daedalus.example.toml`. |
| `DAEDALUS_HMAC_SECRET` | Rahasia. Namanya bisa diganti lewat `secret_key_env`. |
| `DAEDALUS_ADMIN_TOKEN` | Token masuk konsol admin, minimal 32 karakter. Wajib bila konsol aktif. |
| `RUST_LOG` | Filter log. Bawaan `info`. |

Berkas `.env` di direktori kerja dimuat otomatis; variabel yang sudah ada di lingkungan lebih diutamakan. Contoh lengkap: [`config/daedalus.example.toml`](../config/daedalus.example.toml).

Kunci yang tidak dikenal dan nilai yang tidak masuk akal ditolak saat start, supaya salah ketik tidak diam-diam mengubah perlindungan.

| Kunci | Bawaan | Arti |
| --- | --- | --- |
| **`[server]`** | | |
| `listen_addr` | `0.0.0.0:8443` | Alamat ingress. `[::]:8443` untuk IPv4 dan IPv6 di Linux. |
| `upstream_addr` | `http://127.0.0.1:8080` | Backend, hanya `http://`. |
| `canary_listen_addr` | `0.0.0.0:9090` | Canary HTTP. |
| `secret_key_env` | `DAEDALUS_HMAC_SECRET` | Nama variabel rahasia. |
| `tls_cert_path`, `tls_key_path` | kosong | PEM. Keduanya atau tidak sama sekali. Perubahan dipakai dalam 1 menit tanpa restart. |
| `trusted_proxies` | `[]` | Alamat atau CIDR load balancer yang mengirim PROXY protocol. |
| `enforcement` | `full` | `monitor`, `challenge`, atau `full`. |
| **`[limits]`** | | |
| `max_tracked_actors` | 100.000 | Kapasitas setiap cache per aktor. |
| `actor_ttl_secs` | 900 | Aktor dilupakan setelah idle selama ini. |
| `max_concurrent_trickles` | 5.000 | Slot trickle global. |
| `max_trickles_per_subnet` | 50 | Slot trickle per `ip_prefix`. |
| `max_state_graph_ids_per_session` | 2.048 | ID yang diingat per aktor. |
| `max_connections` | 20.000 | Koneksi klien bersamaan. |
| **`[scoring]`** | | |
| `decay_lambda` | 0,0015 | Peluruhan per detik. |
| `threshold_shadow` | 0,30 | Batas atas `TransparentPass`. |
| `threshold_friction` | 0,55 | Batas atas `ShadowObservation`. |
| `threshold_labyrinth` | 0,75 | Batas atas `SoftFriction`. |
| `[scoring.weights]` | lihat 8.1 | Bobot tiap sinyal, 0 sampai 1. Nilai 0 mematikan sinyal. |
| **`[labyrinth]`** | | |
| `enable_anti_calibration`, `enable_tech_chimera`, `enable_html_markov_stream`, `enable_headless_gzip_drain` | `true` | Sakelar generator. |
| `default_trickle_chunk_bytes` | 48 | Ukuran potongan rata-rata. |
| `default_trickle_delay_ms` | 450 | Jeda rata-rata; 0 mematikan trickle. |
| **`[verified_bots]`** | | |
| `enable_fcrdns` | `true` | Verifikasi DNS untuk IP di luar rentang tertanam. |
| `cache_ttl_secs` | 86.400 | Masa berlaku hasil. |
| `allowed_suffixes` | Google, Bing, Apple | Akhiran nama PTR yang sah. |
| **`[telemetry]`** | | |
| `jsonl_path` | `/var/log/daedalus/ttp_events.jsonl` | Berkas log. |
| `otlp_endpoint` | kosong | URL dasar kolektor. |
| `max_file_mb`, `max_files` | 100, 10 | Ukuran rotasi (0 = tidak pernah) dan jumlah berkas lama yang disimpan. |
| `normal_sample_rate` | 1 | Catat request wajar dari satu dari N aktor. |
| **`[exemptions]`** (opsional) | | |
| `ips`, `paths` | `[]` | Diteruskan tanpa penilaian. |
| **`[metrics]`** (opsional) | | |
| `listen_addr` | kosong | Alamat internal untuk `/metrics`; kosong berarti nonaktif. |
| **`[admin]`** (opsional) | | |
| `listen_addr` | kosong | Alamat loopback [konsol admin](#86-konsol-admin); kosong berarti nonaktif. |
| `allow_non_loopback` | `false` | Izinkan alamat lain, hanya untuk container. |
| `token_env` | `DAEDALUS_ADMIN_TOKEN` | Nama variabel token. |
| **`[canary]`** (opsional) | | |
| `public_url` | kosong | URL publik canary HTTP. |
| `dns_listen_addr`, `dns_zone`, `dns_answer` | kosong | Canary DNS. |
| `registry_path` | kosong | Berkas registri honey-token; kosong berarti hanya di memori. Contoh konfigurasi mengisinya. |
| **`[ebpf]`** (opsional) | | |
| `interface` | kosong | Antarmuka yang menghadap klien; kosong berarti nonaktif. |
| `syn_rate_per_ip` | 1.000 | SYN per detik per IPv4 atau `/64` IPv6; 0 tanpa batas. |
| **`[hardening]`** | | |
| `enable_backend_mimicry`, `mimicry_probe_count` | `true`, 3 | Kalibrasi saat startup. |
| `enable_bypass_header`, `bypass_header` | `true`, `X-Daedalus-Bypass` | Header bypass. |

## 14. Build dan deployment

### 14.1 Lokal

```bash
cp .env.example .env                                   # isi DAEDALUS_HMAC_SECRET: openssl rand -hex 32
cp config/daedalus.example.toml config/daedalus.toml   # sesuaikan upstream_addr
cargo run --release --bin daedalus
```

Dengan eBPF, di Linux: `cargo build --release -p daedalus-proxy --features ebpf`. Toolchain stable cukup, karena objek BPF sudah ada di repo.

### 14.2 systemd (disarankan untuk eBPF)

[`deploy/daedalus.service`](../deploy/daedalus.service) menjalankan proxy sebagai user `daedalus` dengan empat kapabilitas saja, filter syscall, dan sistem berkas read-only. Langkah pemasangannya ada di awal berkas. Tanpa eBPF, hapus `CAP_BPF`, `CAP_PERFMON`, dan `CAP_NET_ADMIN`.

### 14.3 Container

```bash
docker compose -f deploy/docker-compose.yml up --build
```

Image multi-stage berbasis distroless, berjalan sebagai `nonroot`. Compose menambahkan root filesystem read-only, `cap_drop: ALL`, `no-new-privileges`, [`deploy/seccomp.json`](../deploy/seccomp.json), dan jaringan backend `internal`.

eBPF di container membutuhkan jaringan host dan hak lebih:

```bash
docker run --network host --user 0 --read-only --cap-drop ALL \
  --cap-add BPF --cap-add PERFMON --cap-add NET_ADMIN \
  --security-opt no-new-privileges --security-opt seccomp=deploy/seccomp.json …
```

`--user 0` diperlukan karena Docker tidak memberikan kapabilitas tambahan kepada user nonroot. Karena itu systemd lebih disarankan untuk mode ini.

Untuk memakai konsol admin di container, isi `listen_addr = "0.0.0.0:9200"` dan `allow_non_loopback = true`, lalu publikasikan `127.0.0.1:9200:9200`. Tanpa awalan `127.0.0.1:`, Docker membukanya ke semua jaringan. Container lain di jaringan yang sama juga bisa mencapai halaman masuknya.

### 14.4 Membangun ulang artefak

```bash
# Proof-of-Work
rustup target add wasm32-unknown-unknown
(cd daedalus-pow-wasm && cargo build --release --target wasm32-unknown-unknown)
cp daedalus-pow-wasm/target/wasm32-unknown-unknown/release/daedalus_pow_wasm.wasm \
   daedalus-labyrinth/assets/pow.wasm

# XDP (Linux, nightly dengan rust-src, bpf-linker)
(cd daedalus-ebpf && cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core)
cp daedalus-ebpf/target/bpfel-unknown-none/release/daedalus-ebpf daedalus-proxy/assets/daedalus.bpf.o
sudo deploy/test-xdp.sh target/release/daedalus
```

Uji XDP wajib dijalankan setelah mengubah program BPF: kompilasi yang berhasil tidak berarti verifier kernel menerimanya.

### 14.5 Daftar periksa produksi

- [ ] Mulai dengan `enforcement = "monitor"`; naikkan ke `challenge` lalu `full` setelah `daedalus report` bersih dari salah tuduh.
- [ ] Webhook dan pemantau pihak ketiga terdaftar di `[exemptions]`.
- [ ] Rahasia acak, tidak dipakai di lingkungan lain.
- [ ] `metrics.listen_addr` hanya bisa dicapai dari jaringan internal.
- [ ] Konsol admin, bila aktif, hanya dibuka lewat SSH atau VPN; tokennya berbeda dari rahasia HMAC.
- [ ] Klien terhubung langsung ke DAEDALUS, atau lewat load balancer TCP dengan PROXY protocol yang terdaftar di `trusted_proxies`.
- [ ] Backend hanya bisa dicapai lewat DAEDALUS.
- [ ] TLS diaktifkan; tanpa itu JA4 tidak tersedia.
- [ ] Backend sudah hidup sebelum DAEDALUS dijalankan, agar kalibrasi mimicry berhasil.
- [ ] Batas file descriptor minimal dua kali jumlah koneksi yang diharapkan.
- [ ] `max_file_mb` × (`max_files` + 1) muat di disk. Rotasi eksternal tidak diperlukan; bila tetap dipakai, gunakan `copytruncate` dan jangan sertakan berkas `registry_path`.
- [ ] `robots.txt` diperiksa lewat proxy.
- [ ] Pemindai internal dan pemantau memakai header bypass.

## 15. Hardening

| Lapisan | Mekanisme |
| --- | --- |
| Hak proses | Nonroot di systemd dan container; `no-new-privileges`; kapabilitas minimum |
| Syscall | `SystemCallFilter` di systemd; daftar izin `seccomp.json` di container (`bpf` hanya bila `CAP_BPF` diberikan) |
| Sistem berkas | Read-only, kecuali direktori log |
| Egress | [`deploy/egress.nft`](../deploy/egress.nft): user `daedalus` hanya boleh membuka koneksi ke backend dan resolver DNS |
| Koneksi | Batas jumlah, batas waktu handshake 10 detik, header 30 detik, body 30 detik |
| Banjir SYN | XDP per sumber |
| Kebocoran rahasia | Header bypass dibuang sebelum backend; path honey-token tidak menyebut produk |

`egress.nft` harus disesuaikan bila memakai kolektor OTLP di host lain.

## 16. Pengujian dan hasil

### 16.1 Cara menjalankan

| Perintah | Cakupan |
| --- | --- |
| `cargo test --workspace` | Unit dan end-to-end, semua OS |
| `cargo test --release -p daedalus-proxy --test proxy -- --ignored --nocapture` | Tambahan latensi < 2 ms |
| `cargo test --release -p daedalus-proxy --test stress -- --ignored --nocapture` | Beban 10.000 req/detik, Linux, setelah `ulimit -n 65536` |
| `deploy/stress-no-bind.sh` | Uji beban yang sama untuk WSL dengan jaringan mirrored |
| `sudo deploy/test-xdp.sh target/release/daedalus` | XDP di network namespace sementara |

Uji beban menjalankan binary sesungguhnya dengan 4.200 pengunjung, masing-masing dari `/24` sendiri. Setiap pengunjung membuka koneksi baru, memuat halaman, beacon, dan 8 aset, lalu berhenti 2–6 detik. Bersamaan dengan itu 50 scanner mengirim path yang tidak ada. Uji ini gagal bila ada satu saja request pengunjung yang gagal atau dialihkan. `STRESS_SECS=300` memperpanjangnya untuk mencari kebocoran memori.

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) menjalankan format, clippy, dan `cargo test` di Windows dan Linux, `test-xdp.sh` di Linux, pemasangan lengkap lewat `docker-compose.yml`, dan `cargo audit`, untuk setiap push ke `main`, pull request, dan sekali seminggu. Uji latensi dan beban tetap manual, karena hasilnya tidak stabil di runner bersama.

### 16.2 Hasil

Diukur 29 Desember 2026 di satu laptop (8 CPU logis, 16 GB) dengan WSL2, kernel 6.18. Generator beban, backend, dan proxy berbagi CPU yang sama, jadi angka di server terpisah akan berbeda.

| Uji | Target | Hasil |
| --- | --- | --- |
| Unit dan end-to-end | Semua lolos | 105 di Windows, 106 di Linux |
| Laju pengunjung (240 detik) | ≥ 10.000 req/detik | 10.476 req/detik |
| Request pengunjung gagal atau salah tuduh | 0 | 0 |
| Latensi halaman saat beban, p50 / p99 | – | 0,9 ms / 3,7 ms |
| Jawaban asli yang didapat tiap scanner | ≤ 20 | 16, lalu tidak ada lagi |
| RSS proxy saat beban | Tidak terus naik | Berhenti di sekitar 53–55 MB |
| Heap terpakai, 5 sampel dalam 200 detik | Datar | 32,5–36 MB, tanpa tren naik |
| Tambahan latensi p99, HTML / polos (Linux) | < 2 ms | 1,4 ms / 1,9 ms |
| Banjir SYN dari satu IP | Klien lain tetap dilayani | 1,8–2,3 juta paket dibuang di kernel, klien lain normal |
| Halaman PoW di Edge dan Chrome | Selesai otomatis | Sekitar 0,25 detik |
| `ffuf -ac` lewat proxy | Kalibrasi gagal | 110 hasil palsu dari 150 kata |
| RSS dengan 300 crawler | < 50 MB | 39 MB |

Tiga baris terakhir diukur pada Phase 4. Setelah mode pantau, metrik, dan registri ditambahkan, tambahan latensi p99 HTML di WSL berkisar 1,6–4,4 ms dalam empat putaran, dua di antaranya di atas 2 ms. Versi sebelumnya, diuji bergantian di mesin yang sama, mencatat 1,2–1,8 ms dalam tiga putaran dengan p50 setara. Dengan konsol admin aktif dan terus dibuka, empat putaran mencatat p99 HTML 1,7–2,1 ms dan p50 0,7–0,9 ms; versi tanpa konsol yang diuji bergantian mencatat 1,9–2,5 ms dan 1,1–1,2 ms (dua putaran lengkap), jadi konsol tidak menambah latensi yang terukur. Uji beban 40 detik dengan konsol aktif: 10.502 req/detik, 0 gagal, 0 salah tuduh, RSS 55 MB. Ukur ulang di server sungguhan sebelum mengandalkan angka ini. Tambahan latensi untuk respons polos dekat dengan batas 2 ms di WSL; di Windows pada mesin yang sama hasilnya 0,6–0,7 ms.

Yang juga dijalankan sungguhan: image container dengan semua pembatasannya (mode biasa dan mode eBPF), unit systemd dengan eBPF sebagai user nonroot, dan `egress.nft`. Container diuji dengan Podman, bukan Docker.

`docker-compose.yml` dan XDP juga diuji di CI, dengan Docker dan kernel milik runner GitHub.

**Belum diuji:** XDP pada kartu jaringan fisik, ARM64, delegasi DNS canary di internet, dan kolektor OpenTelemetry sungguhan.

## 17. Batas sumber daya

| Sumber daya | Batas |
| --- | --- |
| Koneksi | `max_connections`; sisanya menunggu di backlog kernel |
| State per aktor | 100.000 aktor per cache, masing-masing dengan isi berbatas |
| Body request yang diperiksa | 64 KiB |
| `robots.txt` backend | 512 KiB |
| Honey-token yang diingat | 50.000 |
| Hasil verifikasi crawler | 50.000 |
| Konsol admin | 1 sesi, 8 koneksi, 300 aktor, 1.000 aturan manual, antrean 1.024 |
| Antrean telemetri | 8.192 event; OTLP 64 kelompok |

Pemakaian memori mengikuti jumlah aktor aktif, bukan jumlah request. Sebagian besar state berukuran kecil, tetapi himpunan ID `state_graph` dapat mencapai 2.048 entri per aktor; turunkan `max_tracked_actors` pada host dengan memori kecil.

## 18. Penyimpangan dari blueprint

| Blueprint | Implementasi | Alasan |
| --- | --- | --- |
| Pingora atau Hyper | Hyper | Berjalan juga di Windows dan memberi kendali penuh atas body streaming. |
| Peta XDP berkunci IP | Berkunci IP + port | Dua pengguna di balik satu NAT akan saling menimpa metadata. |
| `HashMap` eBPF | LRU hash | Tabel biasa menolak entri baru saat penuh oleh banjir alamat palsu. |
| Entropi > 3,8 untuk probe kalibrasi | Ditambah entropi relatif | String 9 karakter mustahil melebihi log₂9 ≈ 3,17 bit. |
| JA4H sebagai identitas | Urutan header stabil | JA4H berubah antar-jenis request dari browser yang sama. |
| OTLP port 4317 | OTLP/HTTP port 4318 | Tidak perlu menambah gRPC. |
| Bypass lewat mTLS atau header | Header HMAC saja | mTLS belum diimplementasikan. |

## 19. Keterbatasan yang diketahui

1. **CDN dan load balancer yang hanya mengirim alamat klien lewat header HTTP** (misalnya `CF-Connecting-IP` atau `X-Forwarded-For`) tidak didukung. Semua pengunjung akan terlihat sebagai satu alamat. Load balancer TCP didukung lewat [PROXY protocol](#77-proxy-protocol), tetapi batas SYN di kernel ikut nonaktif.
2. **Skor dipakai bersama** oleh pengguna dengan browser yang sama di satu `/24` (kantor, NAT operator). Satu pelaku dapat memengaruhi tetangganya sampai skornya turun.
3. **State hanya milik satu proses.** Tidak ada sinkronisasi antar-instance, dan restart menghapus skor. Registri honey-token bertahan bila `registry_path` diisi.
4. **Kunci AWS dan Stripe palsu** hanya terdeteksi bila dikirim ke canary listener. Pemakaiannya langsung ke AWS atau Stripe tidak terlihat.
5. **Batas SYN bersifat per sumber.** Banjir dari banyak alamat palsu tetap membutuhkan SYN cookie kernel dan perlindungan di sisi jaringan.
6. **Header ekstensi IPv6 dan VLAN bertumpuk** dilewatkan tanpa batas laju.
7. **Rentang IP crawler adalah cuplikan** yang menua; FCrDNS menutup selisihnya selama DNS tersedia.
8. **Hanya gzip dan identity** yang diinstrumentasi. Backend yang tetap mengirim Brotli tidak mendapat tripwire.
9. **Sekitar belasan jawaban asli** masih diterima scanner sebelum terdeteksi.
10. **Pengguna tanpa JavaScript atau cookie** tidak bisa melewati zona PoW dan harus menunggu skornya turun.
11. **Aktor yang diam dapat keluar dari labirin.** Dari skor 0,85 cukup 1,4 menit, dan respons labirin yang lambat ikut menghabiskan waktu itu. Operator dapat menahannya lewat konsol, atau menurunkan `decay_lambda`.
12. **Log memuat alamat IP dan user agent.** Sesuaikan masa simpan dengan aturan privasi yang berlaku.

## 20. Panduan pengembangan lanjutan

**Mesin deteksi baru:** implementasikan `DetectionEngine` di `daedalus-detect`, simpan state di `ActorMap`, lalu daftarkan di `AppState::from_config`. Sinyal baru membutuhkan field di `SignalVector` (termasuk `merge`) dan bobot di `ScoringWeights`.

**Generator baru:** implementasikan `LabyrinthGenerator`, tambahkan varian `LabyrinthProfile`, daftarkan di `LabyrinthEngine::new`, dan atur kapan dipilih di `resolve_profile` atau `select_profile`. Pakai hanya `rng_seed` sebagai sumber acak dan `issue_slug` untuk setiap tautan.

**Trait utama** (`daedalus-core/src/traits.rs`): `DetectionEngine`, `LabyrinthGenerator`, `BotVerifier`, `TcpMetaProvider`, `TelemetrySink`.

Aturan yang dijaga di kode ini:

- State per aktor selalu berbatas, baik jumlah aktor maupun isinya.
- Jalur request tidak menunggu disk atau kolektor.
- Setiap ambang deteksi baru disertai test untuk perilaku pengguna sah yang mirip.
- Contoh kredensial di test tidak ditulis utuh, karena GitHub menolak push yang memuat pola kunci Stripe.

## 21. Pemecahan masalah

| Gejala | Penyebab dan tindakan |
| --- | --- |
| Berhenti saat start: `must be a random secret` | Rahasia kosong, terlalu pendek, atau masih nilai contoh. |
| `backend mimicry probe failed` | Backend belum hidup saat startup. Jalankan ulang setelah backend siap. |
| `XDP program not attached` | Kapabilitas kurang atau nama antarmuka salah. Proxy tetap berjalan tanpa Plane 1. |
| `[ebpf] needs Linux and a build with --features ebpf` | Binary dibangun tanpa fitur `ebpf`. |
| `unable to open telemetry JSONL file` | Direktori log tidak dapat ditulis. Event dialihkan ke log proses. |
| Berhenti saat start: `configuring the admin console` | Token konsol kosong, terlalu pendek, atau sama dengan rahasia HMAC, atau alamatnya bukan loopback. |
| Konsol menolak dengan "Sesi lain masih aktif" | Keluar dari sesi itu, atau tunggu 3 menit setelah tab ditutup. Restart juga mengosongkannya. |
| Konsol hanya menjawab `{}` | Dibuka dengan nama host selain `127.0.0.1` atau `localhost`. |
| `honey-tokens will be forgotten on restart` | Berkas `registry_path` atau direktorinya tidak dapat ditulis. |
| Tidak ada request yang ditindak | `enforcement = "monitor"` (ada peringatan saat start). |
| Berhenti saat start: `unknown field` | Kunci salah ketik atau sudah dihapus. `monitor_only` diganti `enforcement`. |
| `new TLS certificate unusable` | Sertifikat dan kunci tidak cocok atau tidak terbaca. Yang lama masih dipakai. |
| `telemetry overloaded; events dropped` | Disk terlalu lambat untuk laju event. |
| Semua pengunjung mendapat tantangan | Hampir pasti ada proxy lain di depan DAEDALUS yang tidak mengirim PROXY protocol. |
| `no client address` | Load balancer di `trusted_proxies` tidak mengirim header PROXY, atau ada klien biasa di rentang itu. |
| Semua request lewat load balancer gagal dengan 400 atau error TLS | Load balancer mengirim header PROXY tetapi belum terdaftar di `trusted_proxies`. |
| Pemantau internal atau webhook masuk labirin | Beri header bypass, atau daftarkan di `[exemptions]`. |
| Uji beban macet di WSL | Jaringan mirrored mencegat `bind`. Gunakan `deploy/stress-no-bind.sh`. |
