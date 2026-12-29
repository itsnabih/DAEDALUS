# Playbook DAEDALUS

Panduan kerja untuk memahami, memasang, mengoperasikan, dan menangani insiden dengan DAEDALUS. Setiap mekanisme dijelaskan bersama contoh yang direkam dari sistem yang berjalan.

**Pembaca:** engineer dan operator keamanan yang belum pernah menyentuh proyek ini. Anda cukup paham HTTP, TLS, dan Linux.

| Anda ingin… | Mulai dari |
| --- | --- |
| Memahami idenya dalam beberapa menit | [Bab 1](#1-gambaran-besar) |
| Memahami cara kerjanya secara teknis | [Bab 2](#2-perjalanan-satu-request) sampai [Bab 7](#7-token-umpan-dari-pencurian-sampai-alarm) |
| Memasang di server | [Bab 8](#8-pemasangan) dan [Bab 9](#9-menaikkan-penindakan-bertahap) |
| Memantau dan bertindak setiap hari | [Bab 10](#10-operasi-harian) |
| Menangani masalah yang sedang terjadi | [Bab 11](#11-runbook-insiden) |
| Mengurangi salah tuduh atau memperketat | [Bab 12](#12-penyetelan) |
| Mencoba serangan simulasi sendiri | [Bab 13](#13-uji-sendiri) |

Referensi lengkap (semua kunci konfigurasi, format log, hasil uji, batas sumber daya) ada di [PROJECT_DETAIL.md](PROJECT_DETAIL.md). Playbook ini menunjuk ke sana, bukan mengulangnya.

> **Asal contoh.** Contoh dan screenshot direkam pada 29 Desember 2026 dari DAEDALUS di depan toko tiruan, dengan TLS aktif dan konfigurasi bawaan kecuali yang disebut. Alamat IP memakai rentang dokumentasi dan pengujian. Kredensial di dalamnya adalah umpan buatan DAEDALUS dan sengaja dipotong.

---

## 1. Gambaran besar

DAEDALUS adalah reverse proxy yang berdiri di depan aplikasi web. Tugasnya memisahkan pengunjung wajar dari alat serang otomatis: pemindai path, crawler siluman, dan agen AI yang mencari celah.

Bedanya dengan WAF biasa ada pada apa yang terjadi setelah penyerang terdeteksi. WAF menjawab "403 Forbidden", dan penyerang langsung tahu harus ganti cara. DAEDALUS diam-diam memindahkannya ke **labirin**: situs palsu yang terlihat masuk akal, lambat, dan tidak ada ujungnya. Di dalamnya ditaruh kredensial palsu yang membunyikan alarm bila dipakai.

```mermaid
flowchart LR
    V["Pengunjung wajar"] --> D{"DAEDALUS<br/>menilai perilaku"}
    A["Alat serang"] --> D
    D -->|"skor rendah"| B["Backend asli"]
    D -->|"skor sedang"| P["Tantangan<br/>proof-of-work"]
    D -->|"skor tinggi"| L["Labirin palsu"]
    P -->|"lolos"| B
    L -->|"kredensial palsu dicuri"| C["Canary: alarm<br/>dan identitas pencuri"]
```

Yang dilihat masing-masing pihak:

| | Pengunjung wajar | Alat serang |
| --- | --- | --- |
| Halaman | Situs asli | Situs asli di awal, lalu konten palsu |
| Kecepatan | Tambahan sekitar 1–2 ms | Sekitar 60 byte tiap 0,45 detik |
| Pesan blokir | Tidak ada | Tidak ada |
| Hasil | Berbelanja seperti biasa | Laporan penuh temuan palsu |

### Lima lapisan

| Plane | Crate | Tugas |
| --- | --- | --- |
| 1. Kernel | `daedalus-ebpf` | Membuang banjir SYN sebelum mencapai aplikasi. Opsional, hanya Linux. |
| 2. Ingress | `daedalus-proxy` | TLS, HTTP/1.1 dan HTTP/2, sidik jari klien, penerusan ke backend, pemasangan jebakan. |
| 3. Deteksi | `daedalus-detect` | Lima mesin menghasilkan sinyal, lalu sinyal menjadi skor per aktor. |
| 4. Labirin | `daedalus-labyrinth` | Membuat konten palsu, memperlambat respons, dan memberi tantangan proof-of-work. |
| 5. Telemetri | `daedalus-telemetry` | Log, metrik, serta penangkap kredensial umpan. |

### Istilah yang dipakai terus

| Istilah | Arti |
| --- | --- |
| **Aktor** | Satu klien menurut sidik jarinya, bukan menurut IP. Lihat [Bab 3](#3-siapa-aktor-itu). |
| **Sinyal** | Bukti dari satu jenis perilaku, bernilai 0 sampai 1. |
| **Skor** | Akumulasi sinyal per aktor, 0 sampai 1, turun sendiri seiring waktu. |
| **Tripwire** | Jebakan tak terlihat yang disisipkan ke halaman asli. |
| **Token umpan** (honey-token) | Kredensial palsu yang bisa dilacak ke aktor yang menerimanya. |
| **Canary** | Server terpisah yang menunggu token umpan dipakai. |

---

## 2. Perjalanan satu request

```mermaid
sequenceDiagram
    participant K as Klien
    participant I as Ingress
    participant D as Deteksi
    participant B as Backend
    participant L as Labirin
    K->>I: Koneksi dan ClientHello
    Note over I: Hitung JA4, bentuk identitas aktor
    K->>I: GET /products
    I->>D: Nilai request ini
    D-->>I: Skor dan tindakan
    alt Skor sampai 0,55
        I->>B: Teruskan
        B-->>I: HTML asli
        Note over I: Sisipkan tripwire, catat tautan dan ID
        I-->>K: HTML asli dengan jebakan
    else Skor sampai 0,75
        I-->>K: Halaman proof-of-work
    else Skor di atas 0,75
        I->>L: Buat halaman palsu
        L-->>K: Dikirim sedikit demi sedikit
    end
    Note over I: Kirim satu event log tanpa menunggu
```

Sebelum penilaian ada tiga jalan pintas, dan urutannya penting saat mencari penyebab masalah:

1. `[exemptions]`: IP atau path yang dikecualikan langsung diteruskan, tanpa penilaian dan tanpa log.
2. **Header bypass** yang sah: sama, dipakai pemindai internal.
3. **Crawler terverifikasi** (Google, Bing, Apple): tidak dinilai dan tidak diberi jebakan.

### Contoh: apa yang berubah di halaman asli

Halaman dari backend dan halaman yang sama setelah lewat proxy berbeda di dua tempat:

```html
<head>
  <link rel="stylesheet" href="/_b/68aa0dfec0c9….css">          <!-- beacon CSS -->
  <title>Selamat datang</title>
  …
  <a href="/_s/c8683e2c247e…/audit-export" hidden …>…</a>        <!-- honey-link -->
</body>
```

- **Beacon CSS.** Browser asli pasti memuatnya. Klien yang menjelajahi tautan tanpa pernah memuat beacon bukan browser biasa.
- **Honey-link.** Manusia tidak bisa melihatnya. Hanya program yang membaca HTML mentah yang mengikutinya.

`robots.txt` juga digabung dengan aturan jebakan. Crawler patuh tidak akan menyentuh path ini:

```text
User-agent: *
Disallow: /_s/
Disallow: /api/internal-debug/
Disallow: /cart                  ← aturan asli backend tetap ada
```

Bagi pengunjung, tampilannya tidak berubah:

![Halaman toko dibuka lewat proxy](images/toko-lewat-proxy.png)

---

## 3. Siapa aktor itu

Memblokir berdasarkan IP mudah dihindari dan sering mengenai orang lain di balik NAT yang sama. DAEDALUS memakai gabungan beberapa ciri:

```text
198.18.30.0/24 | t13d1812h1_85036bcba153_d41ae481755e | 042112399351 | -
      │                          │                            │         └ sesi (belum dipakai)
      │                          │                            └ urutan header HTTP
      │                          └ JA4: sidik jari TLS
      └ jaringan /24 (IPv4) atau /48 (IPv6)
```

String ini disebut **kunci aktor**. Anda akan melihatnya di log, laporan, dan konsol.

### Membaca JA4

`t13d1812h1_85036bcba153_d41ae481755e` terbaca sebagai berikut:

| Potongan | Arti |
| --- | --- |
| `t13` | TLS 1.3 lewat TCP |
| `d` | Menyertakan nama domain (SNI) |
| `18` | 18 cipher |
| `12` | 12 ekstensi |
| `h1` | Menawarkan HTTP/1.1. Browser modern menawarkan `h2`. |
| Dua bagian terakhir | Hash daftar cipher, serta hash ekstensi dan algoritma tanda tangan |

Contoh di atas adalah klien Python. Edge asli di lab menghasilkan `t13d1516h2_8daaf6152771_806a8c22fdea`. Klien yang mengaku Chrome tetapi JA4-nya seperti klien Python ketahuan dari ketidakcocokan ini.

Browser yang melanjutkan sesi TLS lama menambahkan ekstensi `pre_shared_key`. Ekstensi itu diabaikan dalam perhitungan, supaya pengunjung yang kembali tetap menjadi aktor yang sama.

### Akibatnya bagi operator

- Dua orang dengan browser yang sama di satu kantor (satu `/24`) **berbagi skor**. Ini sumber salah tuduh yang paling mungkin.
- Penyerang yang pindah jaringan atau ganti alat menjadi aktor baru dengan skor nol.
- Tanpa TLS, JA4 selalu `plain_http`, dan identitas jauh lebih lemah. Aktifkan TLS di produksi.

---

## 4. Skor

### Rumus

```text
skor baru = skor lama × e^(-0,0015 × detik berlalu) + Σ (bobot × sinyal)      dibatasi 0..1
```

Bukti menambah skor, dan waktu menurunkannya. Dua sinyal terkuat (`dom_trap` dan `spoof_bot`) langsung mengangkat skor minimal ke 0,85.

| Sinyal | Nama di konsol | Bobot | Artinya |
| --- | --- | --- | --- |
| `spoof_bot` | Crawler palsu | 0,90 | Mengaku Googlebot tetapi bukan |
| `dom_trap` | Menyentuh jebakan | 0,85 | Membuka honey-link, path terlarang, atau URL labirin |
| `bola` | Menebak ID | 0,55 | Meminta ID yang tidak pernah diberikan server |
| `fuzzer` | Pemindaian path | 0,45 | Pola wordlist pada jawaban 404 |
| `rmc` | Menebak dari pesan error | 0,35 | Request baru disusun dari kata di pesan error |
| `cadence` | Ritme agen AI | 0,30 | Rentetan cepat diselingi jeda berpikir |
| `headless` | Browser tanpa layar | 0,30 | Mengikuti tautan tanpa memuat beacon |
| `ja4_mismatch` | Sidik jari tidak cocok | 0,25 | TLS atau TCP tidak sesuai browser yang diakui |

### Empat zona

| Skor | Mode | Nama di konsol | Tindakan pada `full` |
| --- | --- | --- | --- |
| sampai 0,30 | `TransparentPass` | Normal | Teruskan |
| sampai 0,55 | `ShadowObservation` | Diawasi | Teruskan, selalu dicatat |
| sampai 0,75 | `SoftFriction` | Zona tantangan | Proof-of-work |
| di atas 0,75 | `CognitiveLabyrinth` | Zona labirin | Labirin |

### Hitungan tangan

`gobuster` atau `ffuf` dengan wordlist urut abjad, dari rekaman lab:

| Request | Jawaban | Hitungan | Skor | Tindakan |
| --- | --- | --- | --- | --- |
| 1–8: `/about` … `/auth` | 404 | belum ada bukti | 0,000 | Teruskan |
| 9: `/backup` | 404 | 0 + 0,45 × 1 | 0,450 | Teruskan |
| 10–16: `/backups` … `/cache` | 404 | meluruh sangat sedikit | 0,450 | Teruskan |
| 17: `/cart` | palsu | 0,450 + 0,45 × 1 | 0,900 | **Labirin** |

Bukti dari jawaban 404 baru dihitung pada request berikutnya, karena status respons baru diketahui setelah backend menjawab.

![Skor setelah tiap request untuk empat pola serangan](images/skor-per-request.svg)

### Peluruhan

![Peluruhan skor terhadap waktu](images/peluruhan-skor.svg)

| Dari | Sampai 0,75 (keluar labirin) | Sampai 0,55 (keluar zona tantangan) |
| --- | --- | --- |
| 1,00 | 3,2 menit | 6,6 menit |
| 0,85 | 1,4 menit | 4,8 menit |

> **Penting.** Penyerang yang diam bisa keluar dari labirin sendiri. Respons labirin yang lambat ikut memberi waktu: di lab, agen yang hanya sekali menyentuh jebakan lalu menunggu dua respons panjang sudah turun ke 0,71 dalam dua menit. Ia masuk lagi bila mengikuti tautan labirin atau mengulang perilakunya. Untuk menahan aktor tertentu lebih lama, pakai **Kirim ke labirin** di konsol ([Bab 10](#10-operasi-harian)).

---

## 5. Mesin deteksi, satu per satu

Tabel di bab ini adalah log sebenarnya dari setiap skenario. Kolom terakhir menunjukkan sinyal yang muncul pada request itu.

### 5.1 `fuzzer`: pemindai path

**Yang dicari**, hanya pada 404 yang bukan aset statis:

| Pola | Ambang | Nilai sinyal |
| --- | --- | --- |
| Urut abjad | 6 dari 8 path 404 menaik, dalam 10 detik | 1,0 |
| Ledakan 404 | 20 path berbeda dalam 10 detik | 1,0 |
| Permutasi ekstensi | 4 ekstensi pada nama yang sama dalam 15 detik (404 tidak disyaratkan) | 1,0 |
| Probe kalibrasi | Nama acak seperti `x7Kq2mZ9pL` | 0,5 |

**Contoh permutasi ekstensi:**

```text
GET /config.php       404  0,000
GET /config.php.bak   404  0,000
GET /config.old       404  0,000
GET /config.zip       404  0,450  fuzzer     ← ekstensi ke-4 untuk nama "config"
GET /config.sql       404  0,450
```

**Pengguna wajar aman karena** aset yang hilang tidak dihitung, dan satu tautan rusak berupa kode acak hanya bernilai setengah.

### 5.2 `state_graph`: menebak ID orang lain (BOLA/IDOR)

DAEDALUS mengingat setiap ID yang dikirim server ke aktor. ID yang diminta tanpa pernah diberikan adalah tebakan.

```text
GET /api/orders       200  0,000             ← server memberi ID 1041 dan 1057
GET /api/orders/1041  200  0,000             ← milik sendiri
GET /api/orders/1057  200  0,000             ← milik sendiri
GET /api/orders/1040  200  0,550  bola       ← tebakan pertama, MASIH diteruskan
GET /api/orders/1039  400  1,000  bola       ← tebakan kedua, masuk labirin
GET /api/orders/1038  400  1,000  bola
```

> **Tebakan pertama tetap sampai ke backend.** Di toko tiruan yang rentan, `1040` benar-benar mengembalikan data pelanggan lain. DAEDALUS membatasi panen data, bukan pengganti pemeriksaan hak akses di backend.

**Pengguna wajar aman karena** tidak ada penilaian sebelum server mengirim ID pertama (bookmark, tautan dari email), dan setiap ID asing hanya dihitung sekali. **Rawan salah tuduh:** aplikasi yang membentuk ID di sisi klien, atau ID yang datang dari kanal lain setelah pengguna mulai menjelajah.

### 5.3 `rmc`: belajar dari pesan error

Agen AI membaca pesan error, lalu menyusun request berikutnya dari kata di dalamnya. Bila minimal separuh kata baru dalam request berasal dari tiga error JSON terakhir, sinyal muncul.

```text
> POST /api/transfer  {}
< 422  {"missing": "source_wallet", "hint": "wallet reference such as main"}

> POST /api/transfer  {"source_wallet": "main"}                    skor 0,350  rmc
< 422  {"missing": "settlement_currency", "hint": "one of rupiah, dollar"}

> POST /api/transfer  {"source_wallet": "main",
                       "settlement_currency": "rupiah"}            skor 0,700  rmc
< 503  halaman proof-of-work
```

**Rawan salah tuduh:** pengembang mitra yang sedang mencoba API Anda secara manual. Beri mereka header bypass atau pengecualian IP.

### 5.4 `cadence`: ritme agen AI

Agen berbasis LLM punya irama khas: beberapa request cepat (jeda di bawah 0,6 detik), lalu diam 2–12 detik saat model berpikir. Tiga siklus sudah cukup.

```text
GET /api/orders, /api/orders/1041      jeda 2,4 dtk
GET /api/orders, /api/orders/1041      jeda 3,6 dtk
GET /api/orders, /api/orders/1041      jeda 5,1 dtk
GET /api/orders                        skor 0,300  cadence
```

Sinyal ini sendirian tidak menindak siapa pun: satu kejadian berhenti di 0,300, batas atas zona normal. Gunanya mempercepat vonis bila ada bukti lain. Klien yang pernah memuat aset statis dikecualikan, begitu juga jeda yang terlalu teratur (timer polling).

### 5.5 `headless`: crawler dan browser palsu

```text
GET /                 200  0,000             ← menerima halaman berisi beacon
GET /p/lampu-meja     200  0,300  headless   ← mengikuti tautan tanpa memuat beacon
GET /p/kursi-kayu     503  0,600  headless   ← proof-of-work
GET /p/rak-buku       200  0,900  headless   ← labirin
```

Mesin ini juga menghasilkan:

- `dom_trap`: membuka honey-link, `/api/internal-debug`, atau URL labirin. Skor langsung 0,85. Request yang ditandai browser sebagai `Sec-Fetch-Site: cross-site` tidak dihitung, supaya situs lain tidak bisa menjebak pengunjung Anda.
- `ja4_mismatch`: mengaku Windows tetapi TTL paketnya khas Linux, atau mengaku Chrome tanpa ciri TLS Chrome. Dinilai paling sering tiap 10 menit.

### 5.6 Crawler palsu

Klien yang mengaku Googlebot, Bingbot, atau Applebot diperiksa lewat rentang IP resmi, lalu lewat DNS dua arah (IP → nama → IP yang sama).

```text
GET /   User-Agent: … Googlebot/2.1 …   200  0,900  spoof_bot   ← labirin sejak request pertama
```

Bila DNS sedang bermasalah, statusnya `Unchecked`: tidak dihukum dan tidak dipercaya. Crawler asli tetap aman saat resolver Anda mati, tetapi crawler palsu juga lolos dari sinyal ini. Pastikan resolver server sehat.

---

## 6. Penindakan

### 6.1 Proof-of-work

Zona 0,55–0,75 adalah zona ragu, jadi klien diberi kesempatan membuktikan diri. Browser menghitung teka-teki SHA-256 di WebAssembly, lalu mendapat cookie yang berlaku 15 menit.

![Halaman pemeriksaan koneksi](images/halaman-pow.png)

```mermaid
sequenceDiagram
    participant B as Browser
    participant D as DAEDALUS
    B->>D: GET /products (skor 0,60)
    D-->>B: Tantangan: kedaluwarsa, tingkat kesulitan, tanda tangan
    Note over B: Cari nonce sampai hash diawali 14 bit nol
    B->>D: POST /_b/clear dengan nonce
    Note over D: Periksa tanda tangan dan hash, tanpa menyimpan apa pun
    D-->>B: Cookie _cv, berlaku 15 menit
    B->>D: GET /products dengan cookie
    D-->>B: Halaman asli
```

- Di Edge dan Chrome prosesnya sekitar 0,25 detik.
- Skrip tanpa JavaScript mendapat status 503 dengan `Retry-After: 60`.
- Cookie hanya berlaku di zona ini. Aktor yang skornya naik melewati 0,75 tetap masuk labirin.

### 6.2 Labirin

Setiap halaman palsu dihitung dari kunci aktor dan URL. URL yang sama selalu memberi jawaban yang sama kepada aktor yang sama, tanpa disimpan di server. Jawaban juga saling cocok: scope yang diminta API palsu sama dengan yang tertulis di JavaScript palsu.

Konten dipilih menurut apa yang dicari penyerang:

| Diminta | Didapat |
| --- | --- |
| `/.env`, `/.git/`, `/.aws/`, `/actuator`, `/wp-…` | Berkas bocor palsu berisi token umpan |
| `/openapi.json`, `/graphql` | Dokumentasi API internal palsu |
| `*.js`, `*.map` | Bundle palsu berisi rute dan kunci |
| `/api/…` | Tangga error yang tidak ada ujungnya |
| Path lain, untuk pemindai | Status dan ukuran acak |
| Path lain, untuk crawler | Halaman teks dengan tautan tanpa akhir |

**Halaman crawler.** Setiap tautan menuju halaman palsu berikutnya:

![Halaman labirin untuk crawler](images/halaman-labirin.png)

**Berkas `.env` palsu.** Server, cookie, dan framework di header sengaja saling bertentangan:

```http
GET /.env

HTTP/1.1 200 OK
server: WebLogic Server 12.2.1.3
x-jenkins: 2.319
x-application-context: application:prod:8080
x-drupal-cache: HIT
set-cookie: JSESSIONID=bc962df2…; Path=/; HttpOnly

APP_ENV=production
DB_HOST=10.20.4.17
AWS_ACCESS_KEY_ID=AKIA…4GPE
STRIPE_SECRET=sk_live_…
AUDIT_WEBHOOK_URL=http://canary.example.net:9090/hooks/d2ViaG9v…
REDIS_HOST=gvvvlezbvkbbxkcsnapg3.t.example.net
```

**Tangga API untuk agen AI.** Setiap error menyebut persis apa yang kurang, sehingga agen merasa selalu hampir berhasil:

| Langkah agen | Jawaban |
| --- | --- |
| `GET /api/v1/users` | 400: `Header X-Internal-Scope is required`, dengan scope yang diterima `settlement.audit` |
| Tambah scope yang salah | 403: `Scope is not enabled here, expected settlement.audit` |
| Pakai scope yang benar | 401: `Bearer JWT required`, lengkap dengan klaim yang diharapkan |
| Tambah JWT apa saja | 200: data sebagian, token layanan palsu, dan tautan `unredacted` ke `/api/v3/shadow-ledger/…` |
| Ikuti tautan itu | 200: tautan berikutnya, ditambah 18–62 KB `audit_trace` yang memenuhi jendela konteks model |

**Jawaban untuk pemindai.** `ffuf -ac` menyaring jawaban dengan mencari ukuran atau status yang seragam. Di sini tidak ada yang seragam:

| Path | Status | Byte | Kata | Baris |
| --- | --- | --- | --- | --- |
| `/dashboard` | 301 | 1.351 | 139 | 26 |
| `/data` | 405 | 1.555 | 199 | 35 |
| `/db` | 301 | 527 | 53 | 12 |
| `/deploy` | 401 | 1.659 | 219 | 33 |
| `/edit` | 200 | 1.629 | 175 | 32 |

### 6.3 Trickle

Respons labirin dikirim dalam potongan kecil dengan jeda acak. Biaya di sisi penyerang adalah waktu dan koneksi yang tertahan; di sisi kita hanya satu timer.

![Byte yang diterima klien terhadap waktu](images/trickle.svg)

Bila klien menyerah lebih awal, DAEDALUS mengingat batas sabarnya dan membuat respons berikutnya selesai pada 85% dari waktu itu. Klien jadi selalu berhasil, tetapi selalu lambat. Ada batas slot global dan per jaringan; bila penuh, respons dikirim cepat supaya memori kita tidak menjadi korban.

### 6.4 Tingkat penindakan

Penilaian selalu berjalan penuh. Yang berubah hanya tindakannya. Serangan yang sama pada tiga tingkat:

| Request ke-17 (`/cart`, skor 0,90) | `monitor` | `challenge` | `full` |
| --- | --- | --- | --- |
| Jawaban | 404 asli | 503 proof-of-work | Halaman palsu |
| Yang terlihat di log | `ForwardToUpstream` | `ServeWasmPow` | `RouteToLabyrinth` |

---

## 7. Token umpan: dari pencurian sampai alarm

```mermaid
sequenceDiagram
    participant P as Penyerang
    participant L as Labirin
    participant C as Canary (alamat terpisah)
    participant O as Operator
    P->>L: GET /.env
    L-->>P: Kunci AWS, webhook, nama host palsu
    Note over L: Catat: token X diberikan ke aktor Y
    P->>C: Memakai kunci, membuka webhook, atau me-resolve nama host
    Note over C: Kenali token, cari pemiliknya
    C->>O: Event critical: token X milik aktor Y dipakai dari IP Z
```

Rekaman lab: `.env` dari [Bab 6.2](#62-labirin) dibaca oleh `192.0.2.70`. Tiga puluh enam detik kemudian isinya dipakai lewat tiga jalan, dan ketiganya dikenali:

| Yang dipakai | Kanal | Pemilik yang dikenali |
| --- | --- | --- |
| Kunci AWS di header `Authorization` | HTTP | `192.0.2.0/24\|t13d1812h1_…\|042112399351\|-` |
| URL webhook | HTTP | sama |
| `REDIS_HOST`, hanya di-resolve | DNS | sama |

```json
{
  "event": {"action": "honey-token-used", "kind": "alert", "severity": 21},
  "log": {"level": "critical"},
  "source": {"ip": "127.0.0.1"},
  "network": {"protocol": "dns"},
  "url": {"path": "gvvvlezbvkbbxkcsnapg3.t.example.net"},
  "daedalus": {
    "actor": "192.0.2.0/24|t13d1812h1_85036bcba153_d41ae481755e|042112399351|-",
    "honey_token": {"kind": "dns_name", "value": "gvvvlezbvkbbxkcsnapg3"}
  }
}
```

`source.ip` adalah pemakai, sedangkan `daedalus.actor` adalah pencuri. Bila keduanya berbeda, kredensial itu berpindah tangan atau penyerang punya infrastruktur kedua.

**Syarat agar berfungsi**

1. Canary HTTP (`server.canary_listen_addr`) bisa dicapai dari internet.
2. `canary.public_url` diisi. Tanpa ini tidak ada webhook di dalam umpan.
3. Untuk DNS: `dns_listen_addr` dan `dns_zone` diisi, dan record NS domain itu menunjuk ke server ini.
4. Domain canary **tidak berkaitan** dengan situs utama.
5. `canary.registry_path` diisi, supaya pemilik token tetap dikenali setelah restart.

Kunci AWS dan Stripe palsu yang dipakai langsung ke AWS atau Stripe tidak terlihat oleh kita. Webhook dan DNS adalah jalur yang paling andal.

---

## 8. Pemasangan

### 8.1 Rahasia dan konfigurasi

```bash
cp .env.example .env
openssl rand -hex 32        # isi DAEDALUS_HMAC_SECRET
openssl rand -hex 32        # isi DAEDALUS_ADMIN_TOKEN, harus berbeda
cp config/daedalus.example.toml config/daedalus.toml
```

Yang wajib disesuaikan di `daedalus.toml`:

```toml
[server]
upstream_addr = "http://127.0.0.1:8080"          # aplikasi Anda
tls_cert_path = "/etc/daedalus/tls/fullchain.pem"
tls_key_path  = "/etc/daedalus/tls/privkey.pem"
enforcement   = "monitor"                        # selalu mulai dari sini

[admin]
listen_addr = "127.0.0.1:9200"

[metrics]
listen_addr = "127.0.0.1:9100"
```

Kunci yang salah ketik ditolak saat start. [Tabel semua kunci](PROJECT_DETAIL.md#13-konfigurasi).

### 8.2 Pilih cara menjalankan

**systemd (disarankan, dan perlu untuk eBPF)**

```bash
cargo build --release -p daedalus-proxy --features ebpf
sudo useradd --system --no-create-home daedalus
sudo install -m755 target/release/daedalus /usr/local/bin/
sudo install -d /etc/daedalus
sudo install -m640 -g daedalus config/daedalus.toml .env /etc/daedalus/
sudo sed -i '/^DAEDALUS_CONFIG=/d' /etc/daedalus/.env      # unit systemd sudah menentukannya
sudo cp deploy/daedalus.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now daedalus
```

Baris `sed` penting: isi `.env` mengalahkan unit systemd, dan path relatif dari contoh tidak ada di server.

**Docker Compose**

```bash
docker compose -f deploy/docker-compose.yml up --build -d
```

Ganti layanan `app` dengan backend Anda, dan pakai `upstream_addr = "http://app:8080"`. Untuk konsol admin di container, lihat [catatan container](PROJECT_DETAIL.md#143-container).

### 8.3 Posisi di jaringan

```mermaid
flowchart LR
    I["Internet"] --> LB["Load balancer TCP<br/>(opsional)"]
    LB -->|"PROXY protocol"| D["DAEDALUS :8443"]
    I -.->|"tanpa load balancer"| D
    D --> A["Backend :8080<br/>tertutup dari luar"]
    I --> C["Canary :9090<br/>domain lain"]
    O["Operator"] -->|"SSH tunnel"| U["Konsol 127.0.0.1:9200"]
```

- **Backend harus tertutup dari luar.** Kalau bisa dicapai langsung, semua perlindungan terlewati.
- Load balancer harus meneruskan TCP dengan PROXY protocol, dan alamatnya didaftarkan di `trusted_proxies` ([contoh HAProxy dan nginx](PROJECT_DETAIL.md#77-proxy-protocol)).
- **CDN yang hanya mengirim `X-Forwarded-For` tidak didukung.** Semua pengunjung akan terlihat sebagai satu aktor, lalu semuanya bisa terkena tantangan sekaligus.

### 8.4 Periksa setelah menyala

```bash
curl -s  https://situs-anda/ | grep -c '/_b/'      # 1 = tripwire terpasang
curl -s  https://situs-anda/robots.txt             # ada Disallow: /_s/
curl -s  http://127.0.0.1:9100/metrics | grep enforcement
journalctl -u daedalus -n 30
```

Baris yang diharapkan di log saat start:

```text
INFO daedalus_proxy::mimicry: backend mimicry calibration finished probes=3 server="nginx/1.24.0"
INFO daedalus: admin console started addr=127.0.0.1:9200
INFO daedalus_proxy::ingress: DAEDALUS ingress listener started … tls=true
```

`backend mimicry probe failed` berarti backend belum hidup saat DAEDALUS mulai. Jalankan ulang setelah backend siap, supaya halaman palsunya mirip.

Terakhir, lengkapi [daftar periksa produksi](PROJECT_DETAIL.md#145-daftar-periksa-produksi).

---

## 9. Menaikkan penindakan bertahap

Jangan langsung `full`. Salah tuduh pada pelanggan lebih mahal daripada pemindai yang lolos seminggu.

```mermaid
flowchart LR
    M["monitor<br/>1–2 minggu"] -->|"laporan bersih"| C["challenge<br/>1 minggu"]
    C -->|"keluhan nol"| F["full"]
    C -->|"ada salah tuduh"| M
    F -->|"ada salah tuduh"| C
```

Lama tiap tahap adalah saran awal. Yang menentukan adalah syaratnya, dan minimal harus mencakup satu siklus sibuk situs Anda.

| Sebelum naik ke | Syarat |
| --- | --- |
| `challenge` | Setiap aktor di bagian REVIEW pada `daedalus report` sudah diperiksa dan memang bukan pengguna sah. Webhook, pemantau, dan mitra API sudah punya bypass atau pengecualian. |
| `full` | Tidak ada keluhan "Checking your connection". `daedalus_pow_solutions_total{result="solved"}` hampir nol: angka yang naik berarti manusia ikut tertahan. |

Tingkat bisa diganti dari konsol tanpa restart, tetapi kembali ke isi konfigurasi saat restart. Setelah yakin, ubah juga `enforcement` di berkas konfigurasi.

---

## 10. Operasi harian

### 10.1 Rutinitas

| Kapan | Lakukan |
| --- | --- |
| Setiap hari | Buka konsol. Periksa token umpan yang dipakai, aktor di zona labirin, dan peringatan di bagian atas. |
| Setiap minggu | `daedalus report`, lalu tinjau bagian REVIEW untuk mencari salah tuduh. |
| Setiap bulan | Perbarui versi, periksa ruang disk log, dan uji ulang dengan [Bab 13](#13-uji-sendiri). |
| Setelah rilis aplikasi | Pantau lonjakan sinyal. API baru bisa memicu `bola` atau `rmc`. |

### 10.2 Konsol admin

Konsol hanya hidup di loopback server. Buka lewat SSH:

```bash
ssh -L 9200:127.0.0.1:9200 server-anda
# lalu buka http://127.0.0.1:9200 di laptop
```

![Halaman masuk konsol](images/konsol-masuk.png)

Halaman masuk sengaja tidak menyebut nama produk. Hanya satu sesi yang boleh aktif: orang kedua ditolak walaupun tokennya benar. Kursi bebas setelah **Keluar**, atau 3 menit setelah tab ditutup.

![Halaman utama konsol](images/konsol-utama.png)

Cara membacanya dari atas ke bawah:

1. **Kartu ringkasan.** "Aktor di zona labirin" adalah penilaian, bukan tindakan; pada mode pantau mereka tetap diteruskan. "Token umpan dipakai" yang bertambah adalah alarm: lanjut ke [R3](#r3-token-umpan-dipakai).
2. **Aktor mencurigakan.** Diurutkan dari yang paling berbahaya. Klik untuk melihat bukti.
3. **Sinyal deteksi.** Sinyal yang tiba-tiba mendominasi setelah rilis aplikasi biasanya salah tuduh.

![Detail aktor dan tombol tindakan](images/konsol-detail-aktor.png)

| Tombol | Pakai saat | Efek |
| --- | --- | --- |
| **Bebaskan** | Aktor ternyata sah | Diteruskan selama masa berlaku. Tetap dinilai dan dicatat. |
| **Kirim ke labirin** | Yakin ini penyerang, dan ingin ia tidak lolos karena skornya turun | Berlaku di semua tingkat, termasuk `monitor`. |
| **Reset skor** | Salah tuduh sekali jalan yang penyebabnya sudah diperbaiki | Skor nol. Naik lagi bila perilakunya sama. |
| **Cabut aturan** | Aturan manual tidak diperlukan lagi | Kembali ke penilaian otomatis. |

Kirim ke labirin meminta konfirmasi, karena orang lain dengan browser yang sama di jaringan yang sama ikut terkena:

![Konfirmasi sebelum menjebak aktor](images/konsol-konfirmasi.png)

Semua tindakan hilang saat restart dan tercatat di log sebagai `admin-console`. Pengecualian permanen tempatnya di `[exemptions]`.

### 10.3 Laporan

```bash
export DAEDALUS_CONFIG=/etc/daedalus/daedalus.toml
sudo -E daedalus report --top 20
```

Contoh `daedalus report` lain di playbook ini mengandaikan variabel itu sudah diisi dan Anda boleh membaca log. Di container: `docker compose -f deploy/docker-compose.yml exec daedalus /usr/local/bin/daedalus report`.

```text
2026-12-29T07:19:15Z to 2026-12-29T07:21:10Z
3138 log entries for about 3138 requests by about 38 actors

ACTORS TO ACT ON            challenge  labyrinth    share
  as logged                         1          7   21.05%
  current configuration             1          7   21.05%
  thresholds -0.10                  0          8   21.05%
  thresholds +0.10                  1          7   21.05%

SIGNALS             requests   actors    to act on
  bola                     3        1            1
  fuzzer                   5        3            2
  headless                 4        1            1
  dom_trap                 6        2            2
  …
REVIEW (8 of 8, most requests before the first action first)

  198.18.30.0/24|t13d1812h1_85036bcba153_d41ae481755e|042112399351|-
    user agent  okhttp/4.12.0
    requests    6 (0 not found), 4 before the first action, …
    peak score  1.00
    signals     bola 3
      GET /api/orders/1040 200 (bola)
```

- **`share`** di lab tinggi karena 8 dari 38 aktornya memang penyerang simulasi. Di situs nyata, nilai beberapa persen saja sudah patut dicurigai sebagai salah tuduh.
- **Baris `thresholds`** adalah simulasi: berapa aktor yang akan ditindak bila ambang digeser. Tidak ada yang berubah di server.
- **REVIEW** menaruh aktor yang paling lama berperilaku wajar di atas. Mulailah dari sana.

Riwayat satu aktor:

```bash
daedalus report --actor '198.18.30.0/24|t13d1812h1_85036bcba153_d41ae481755e|042112399351|-'
```

### 10.4 Mencari di log dengan `jq`

```bash
L=/var/log/daedalus/ttp_events.jsonl

# 10 aktor yang paling sering ditindak
jq -r 'select(.event.action=="http-request" and .daedalus.action.ForwardToUpstream==null) | .daedalus.actor' $L \
  | sort | uniq -c | sort -rn | head

# Semua pemakaian token umpan
jq -c 'select(.event.action=="honey-token-used") | [."@timestamp", .source.ip, .daedalus.honey_token.kind, .daedalus.actor]' $L

# Path yang memicu satu sinyal
jq -r 'select(.daedalus.signals.f_bola? > 0) | .url.path' $L | sort | uniq -c | sort -rn | head

# Siapa melakukan apa di konsol
jq -c 'select(.event.action=="admin-console") | [."@timestamp", .daedalus.admin.action, .daedalus.actor, .daedalus.admin.detail]' $L
```

### 10.5 Metrik dan peringatan

[Daftar metrik](PROJECT_DETAIL.md#105-metrik). Aturan Prometheus untuk memulai; sesuaikan angkanya dengan situs Anda:

```yaml
groups:
  - name: daedalus
    rules:
      - alert: TokenUmpanDipakai
        expr: increase(daedalus_honey_tokens_total{event="used"}[10m]) > 0
        labels: {severity: critical}
      - alert: ManusiaTertahan
        expr: increase(daedalus_pow_solutions_total{result="solved"}[1h]) > 20
        labels: {severity: warning}
      - alert: PorsiTindakanMelonjak
        expr: |
          sum(rate(daedalus_requests_total{action!="forward"}[10m]))
            / sum(rate(daedalus_requests_total[10m])) > 0.2
        for: 10m
        labels: {severity: warning}
      - alert: BackendTidakMenjawab
        expr: sum(rate(daedalus_upstream_errors_total[5m])) > 1
        labels: {severity: critical}
      - alert: LogHilang
        expr: increase(daedalus_telemetry_dropped_total[10m]) > 0
        labels: {severity: warning}
      - alert: PenindakanTurun
        expr: daedalus_enforcement{level="monitor"} == 1
        for: 1h
        labels: {severity: warning}
```

`PenindakanTurun` baru berguna setelah Anda melewati tahap `monitor`.

---

## 11. Runbook insiden

### R1. Pelanggan mengeluh tertahan atau melihat halaman aneh

Gejala: "Checking your connection", 503 dari aplikasi mobile, atau halaman berbahasa Inggris yang tidak dikenal.

1. Minta alamat IP publik dan jam kejadian.
2. Di konsol, cari IP itu. Buka detailnya dan baca buktinya.
3. **Bebaskan** selama 24 jam supaya pelanggan bisa lanjut.
4. Tentukan penyebabnya:

| Bukti | Penyebab yang mungkin | Perbaikan tetap |
| --- | --- | --- |
| `bola` pada URL aplikasi | ID dibentuk di klien atau datang dari kanal lain | Turunkan bobot `bola` |
| `headless` pada banyak pengguna | Halaman tampil tanpa memuat beacon, misalnya karena cache atau pemblokir | Periksa halaman lewat proxy; turunkan bobot `headless` |
| `fuzzer` | Banyak tautan rusak setelah rilis | Perbaiki tautan atau beri redirect |
| Tidak ada bukti dari pelanggan itu | Tetangga di `/24` yang sama | Cukup dibebaskan; pantau tetangganya |

5. Bila banyak pelanggan terkena sekaligus, lanjut ke [R2](#r2-banyak-pengguna-sah-terkena-sekaligus).

### R2. Banyak pengguna sah terkena sekaligus

1. **Turunkan ke Pantau di konsol.** Berlaku seketika untuk request berikutnya.

   ![Mode pantau aktif](images/konsol-mode-pantau.png)

2. Tanpa konsol: ubah `enforcement = "monitor"` di konfigurasi, lalu `sudo systemctl restart daedalus`. Restart juga menghapus semua skor.
3. Cari penyebabnya di kartu Sinyal deteksi. Dugaan pertama bila **semua** orang terkena: ada proxy atau CDN baru di depan DAEDALUS yang tidak mengirim PROXY protocol. Tandanya, semua request berasal dari satu atau dua IP.
4. Setelah diperbaiki, uji dengan `daedalus report`, lalu naikkan lagi bertahap.

### R3. Token umpan dipakai

Ini tanda paling pasti. Token umpan tidak pernah ada di aplikasi asli, jadi hampir tidak ada penjelasan yang tidak bersalah.

1. Catat waktu, `source.ip` (pemakai), dan aktor (pencuri).
2. Ambil riwayat pencuri: `daedalus report --actor '<kunci aktor>'`.
3. Periksa request aktor itu **sebelum** ia masuk labirin, yaitu yang tindakannya `ForwardToUpstream`. Hanya itu yang menyentuh backend asli.
4. Cari `source.ip` pemakai di log aplikasi, VPN, dan akses lain milik Anda.
5. **Kirim ke labirin** selama 7 hari, supaya ia tetap sibuk dan tidak kembali ke backend.
6. Simpan log sebagai bukti sebelum terhapus oleh rotasi.

Jangan balas menyerang IP pemakai. Bisa jadi itu mesin korban lain.

### R4. Pemindaian besar sedang berjalan

1. Biasanya tidak perlu tindakan: itulah tugas labirin.
2. Periksa kartu Koneksi terbuka terhadap `max_connections`, serta CPU dan memori.
3. Bila datang dari banyak jaringan sekaligus, setiap aktor mendapat jatah awal sekitar belasan jawaban asli. Pakai pembatasan di firewall atau penyedia jaringan.
4. Banjir SYN ditangani Plane 1 bila eBPF aktif. Tandanya di log: `SYN flood: packets dropped in the kernel`.

### R5. Situs mengembalikan 502 atau 504

| Kode | Arti | Periksa |
| --- | --- | --- |
| 502 | Backend tidak bisa dihubungi | Apakah backend hidup? `curl` ke `upstream_addr` dari server DAEDALUS |
| 504 | Backend tidak menjawab dalam 60 detik | Beban dan query lambat di backend |

Bandingkan `daedalus_upstream_seconds` dengan `daedalus_forward_seconds`. Bila keduanya hampir sama, kelambatan ada di backend, bukan di DAEDALUS.

### R6. Rahasia atau token admin bocor

| Yang bocor | Risiko | Tindakan |
| --- | --- | --- |
| `DAEDALUS_ADMIN_TOKEN` | Orang yang bisa mencapai loopback server dapat mematikan penindakan | Ganti di `.env`, restart, lalu periksa event `admin-console` |
| `DAEDALUS_HMAC_SECRET` | Pemalsuan header bypass dan cookie proof-of-work, serta pengenalan tautan labirin | Ganti, restart |

Mengganti rahasia HMAC punya akibat: header bypass semua pemindai internal harus dihitung ulang, pengunjung di zona tantangan harus mengulang, dan token umpan lama tidak dikenali lagi. Cari token lama lewat event `honey-token-issued` di log.

### R7. Tidak bisa masuk konsol

| Yang terlihat | Tindakan |
| --- | --- |
| "Sesi lain masih aktif" | Tanya rekan Anda. Kalau tab sudah ditutup, tunggu 3 menit. Restart juga mengosongkannya. |
| "Token salah" | Periksa `.env` di server, termasuk spasi di ujung baris |
| Halaman hanya berisi `{}` | Buka dengan `127.0.0.1` atau `localhost`, bukan nama server |
| Tidak tersambung | `[admin] listen_addr` belum diisi, atau SSH tunnel putus |

Login yang ditolak padahal tidak ada rekan yang masuk adalah insiden: ada orang lain yang memegang token. Lanjut ke [R6](#r6-rahasia-atau-token-admin-bocor).

### R8. DAEDALUS sendiri mati

1. `journalctl -u daedalus -n 50`. Kegagalan saat start selalu menyebutkan alasannya: konfigurasi, rahasia, atau port.
2. Kembalikan konfigurasi atau binary versi sebelumnya, lalu restart.
3. Bila harus dilewati: arahkan load balancer langsung ke backend. Situs hidup tanpa perlindungan, jadi catat jamnya dan kembalikan secepatnya.

Gejala lain ada di [tabel pemecahan masalah](PROJECT_DETAIL.md#21-pemecahan-masalah).

---

## 12. Penyetelan

Ubah satu hal setiap kali, lalu bandingkan dengan `daedalus report` pada log yang sama. Laporan mensimulasikan bobot dan ambang baru tanpa menyentuh server:

```bash
sudo cp /etc/daedalus/daedalus.toml /tmp/coba.toml      # ubah bobot di salinan ini
sudo DAEDALUS_CONFIG=/tmp/coba.toml daedalus report /var/log/daedalus/ttp_events.jsonl
```

Bandingkan baris `as logged` dengan `current configuration`.

| Tujuan | Ubah |
| --- | --- |
| Satu sinyal sering salah tuduh | Turunkan bobotnya di `[scoring.weights]`; 0 mematikannya |
| Salah tuduh dari berbagai sinyal | Naikkan `threshold_friction` dan `threshold_labyrinth` |
| Penyerang terlalu cepat keluar dari labirin | Turunkan `decay_lambda`, misalnya 0,0008. Salah tuduh juga pulih lebih lambat. |
| Webhook atau pemantau tertahan | `[exemptions]` sesempit mungkin |
| Pemindai keamanan internal | Header bypass |
| Log terlalu besar | `normal_sample_rate = 10`; request mencurigakan tetap dicatat semua |
| Server bermemori kecil | Turunkan `max_tracked_actors` dan `max_concurrent_trickles` |

Contoh hitungan sebelum mengubah bobot: dengan `bola = 0,55`, dua tebakan ID cukup untuk masuk labirin. Dengan `bola = 0,30`, tebakan kedua berhenti di 0,60 (tantangan) dan yang ketiga baru mencapai 0,90 (labirin).

Header bypass:

```bash
printf 'daedalus-internal-bypass' | openssl dgst -sha256 -hmac "$DAEDALUS_HMAC_SECRET" | awk '{print $NF}'
curl -H "X-Daedalus-Bypass: <nilai di atas>" https://situs-anda/
```

Nilainya tidak kedaluwarsa. Perlakukan seperti kata sandi.

---

## 13. Uji sendiri

> Jalankan hanya terhadap sistem milik Anda sendiri. Pakai lingkungan uji: IP Anda akan mendapat skor tinggi, dan rekan di jaringan yang sama ikut terkena.

Jalankan DAEDALUS di depan backend uji dengan `enforcement = "full"`, lalu:

```bash
U=http://127.0.0.1:8443

# 1. Tripwire terpasang: hasilnya 1
curl -s $U/ | grep -c '/_b/'

# 2. Pemindaian: awalnya 404, lalu status mulai acak
for p in about account admin assets auth backup beta blog board cache cart check client code config core cron data; do
  curl -s -m 5 -o /dev/null -w "%{http_code} /$p\n" $U/$p
done

# 3. Umpan: berkas palsu, sekaligus terasa lambatnya
time curl -s $U/.env

# 4. Identitas lain (header Accept-Language mengubah urutan header) mulai dari nol
curl -s -o /dev/null -w "%{http_code}\n" -H 'Accept-Language: id' $U/tidak-ada

# 5. Honey-link: langsung ke labirin
T=$(curl -s -H 'Accept-Language: id' $U/ | grep -o '/_s/[^"]*' | head -1)
curl -s -m 10 -H 'Accept-Language: id' $U$T | head -c 300
```

Lihat hasilnya di konsol atau dengan `daedalus report`. Untuk mengulang dari awal, pakai **Reset skor** atau restart.

---

## 14. Batas yang perlu diingat

DAEDALUS adalah lapisan tambahan. Aplikasi Anda tetap harus aman tanpa DAEDALUS.

| DAEDALUS tidak… | Artinya |
| --- | --- |
| Memeriksa hak akses | Tebakan ID pertama tetap dijawab backend |
| Menghentikan satu request berbahaya | SQL injection yang langsung tepat pada percobaan pertama akan lewat |
| Menahan serangan sebelum pola terbentuk | Pemindai mendapat sekitar 16 jawaban asli lebih dulu |
| Menggantikan perlindungan DDoS | Banjir dari banyak alamat perlu ditangani di jaringan |
| Mengingat setelah restart | Skor dan aturan manual hilang; token umpan tetap diingat |
| Berbagi data antar-server | Setiap instance menilai sendiri |

Log memuat alamat IP dan user agent. Tetapkan masa simpan sesuai aturan privasi yang berlaku bagi Anda.

Daftar lengkap ada di [Keterbatasan yang diketahui](PROJECT_DETAIL.md#19-keterbatasan-yang-diketahui).

---

## 15. Kartu saku

| Butuh | Lakukan |
| --- | --- |
| Hentikan semua penindakan sekarang | Konsol → **Pantau** |
| Bebaskan satu pelanggan | Konsol → cari IP → **Bebaskan** |
| Tahan satu penyerang | Konsol → cari IP → **Kirim ke labirin**, 7 hari |
| Cari salah tuduh | `daedalus report`, bagian REVIEW |
| Riwayat satu aktor | `daedalus report --actor '<kunci>'` |
| Buka konsol | `ssh -L 9200:127.0.0.1:9200 server` |
| Lihat log proses | `journalctl -u daedalus -f` |
| Lihat metrik | `curl 127.0.0.1:9100/metrics` |

| Skor | Zona | | Port bawaan | Fungsi |
| --- | --- | --- | --- | --- |
| ≤ 0,30 | Normal | | 8443 | Ingress publik |
| ≤ 0,55 | Diawasi | | 9090 | Canary publik |
| ≤ 0,75 | Tantangan | | 9100 | Metrik, internal |
| > 0,75 | Labirin | | 9200 | Konsol, loopback |
