# DAEDALUS

**Deterministic Active-Defense & Adversarial Labyrinth Utility System**

Kerangka kerja (*Cargo multi-crate workspace*) berbasis Rust untuk reverse proxy aktif & *deception gateway* 5-plane sesuai spesifikasi pada [daedalus_full_system_architecture_agent_implementation_blueprint.md](daedalus_full_system_architecture_agent_implementation_blueprint.md).

Mulai dari **[docs/PLAYBOOK.md](docs/PLAYBOOK.md)**: cara kerja dengan contoh dan gambar, pemasangan, operasi harian, dan runbook insiden. Referensi teknis lengkap (algoritma, konfigurasi, hasil uji, keterbatasan): **[docs/PROJECT_DETAIL.md](docs/PROJECT_DETAIL.md)**.

## Arsitektur 5-Plane & Peta Crate

| Plane | Crate | Tanggung Jawab Utama |
| --- | --- | --- |
| Shared | `daedalus-core` | Kontrak data (`ActorId`, `SignalVector`, `DefenseAction`), trait framework, konfigurasi TOML, *exponential decay scoring* `S(t)`, kriptografi HMAC/ChaCha8 & codec canary, serta skema event telemetri. |
| Plane 1 | `daedalus-ebpf-common` | Struct `#[repr(C)]` `#![no_std]` bersama untuk pertukaran metadata TCP & rate-limit antara kernel eBPF dan user-space. |
| Plane 1 | `daedalus-ebpf` | Program XDP/eBPF Linux (`aya-ebpf`). **Di-exclude** dari root workspace agar build lintas-platform (Windows/macOS/Linux non-BPF) tetap lancar. |
| Plane 2 | `daedalus-proxy` | Binary utama `daedalus`, ingress Hyper/Tokio, ekstraksi JA4/JA4H + fusi metadata TCP, verifikasi FCrDNS/ASN crawler resmi, proxy upstream, injeksi tripwire `lol_html`, kalibrasi mimicry backend, dan validator bypass HMAC/mTLS. |
| Plane 3 | `daedalus-detect` | Orkestrator `DetectionPipeline` (bounded `moka` cache) dan 4+ mesin deteksi: `cadence`, `rmc`, `state_graph` (Anti-BOLA), `fuzzer`, dan `headless`. |
| Plane 4 | `daedalus-labyrinth` | Orkestrator `LabyrinthEngine` dan seluruh generator kontramedis deterministik: `api_labyrinth`, `anti_calibration`, `chimera`, `js_poison`, `html_labyrinth`, `browser_drain`, `trickle`, dan `wasm_pow`. |
| Plane 5 | `daedalus-telemetry` | Async non-blocking JSONL logger (`mpsc`) + listener OOB `canary_catcher` untuk atribusi honey-token ke `actor_id`. |

## Dependency Graph (DAG Bebas Siklus)

```text
daedalus-ebpf-common  <── daedalus-ebpf (standalone Linux BPF target)
         ▲
         │
   daedalus-proxy ──► daedalus-detect    ──► daedalus-core
         ├──────────► daedalus-labyrinth ──► daedalus-core
         └──────────► daedalus-telemetry ──► daedalus-core
```

## Perintah Pengembangan Lokal

```bash
# 1. Verifikasi kompilasi semua crate user-space
cargo check --workspace

# 2. Jalankan unit test workspace
cargo test --workspace

# 3. Salin env & konfigurasi
cp .env.example .env   # lalu isi DAEDALUS_HMAC_SECRET dengan hasil: openssl rand -hex 32
cp config/daedalus.example.toml config/daedalus.toml

# 4. Jalankan binary proxy (.env dimuat otomatis; tanpa sertifikat TLS = HTTP cleartext)
cargo run --bin daedalus

# 5. Uji overhead latency proxy (< 2 ms)
cargo test --release -p daedalus-proxy --test proxy -- --ignored --nocapture
```

### Plane 1 eBPF (Linux)

Objek BPF siap pakai ada di `daedalus-proxy/assets/daedalus.bpf.o`, jadi toolchain stable sudah cukup:

```bash
cargo build --release -p daedalus-proxy --features ebpf
sudo deploy/test-xdp.sh target/release/daedalus   # uji di network namespace sementara
```

Aktifkan dengan mengisi `interface` di bagian `[ebpf]`. Proses butuh `CAP_BPF`, `CAP_PERFMON`, dan `CAP_NET_ADMIN`; tanpa itu proxy tetap berjalan dan membaca metadata TCP dari socket.

Hanya jika `daedalus-ebpf` atau `daedalus-ebpf-common` berubah (butuh nightly + `rust-src` dan `bpf-linker`):

```bash
(cd daedalus-ebpf && cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core)
cp daedalus-ebpf/target/bpfel-unknown-none/release/daedalus-ebpf daedalus-proxy/assets/daedalus.bpf.o
```

### Stress Test (Linux)

```bash
ulimit -n 65536
cargo test --release -p daedalus-proxy --test stress -- --ignored --nocapture
# WSL dengan jaringan mirrored: deploy/stress-no-bind.sh
```

### Deployment Produksi

| Berkas | Fungsi |
| --- | --- |
| `deploy/daedalus.service` | Unit systemd ter-hardening; disarankan untuk mode eBPF |
| `deploy/Dockerfile`, `deploy/docker-compose.yml` | Image distroless nonroot, root filesystem read-only |
| `deploy/seccomp.json` | Daftar izin syscall untuk container |
| `deploy/egress.nft` | Membatasi koneksi keluar ke backend dan DNS |

Untuk pemasangan pertama, pakai `enforcement = "monitor"`: semua dinilai dan dicatat, tetapi tidak ada request yang ditindak. Baca hasilnya dengan `daedalus report`, lalu naikkan ke `challenge` dan `full` ([detail](docs/PROJECT_DETAIL.md#83-tingkat-penindakan)). Metrik Prometheus tersedia lewat `[metrics] listen_addr` ([daftar](docs/PROJECT_DETAIL.md#105-metrik)).

UI web untuk memantau dan menindak aktor tersedia lewat `[admin] listen_addr`: nonaktif secara bawaan, hanya di loopback, dan hanya untuk satu sesi dalam satu waktu ([detail](docs/PROJECT_DETAIL.md#86-konsol-admin)).

Load balancer TCP di depan DAEDALUS harus mengirim PROXY protocol dan alamatnya didaftarkan di `trusted_proxies` ([detail](docs/PROJECT_DETAIL.md#77-proxy-protocol)). CDN dan load balancer yang hanya mengirim alamat klien lewat header HTTP belum didukung: semua pengunjung akan terlihat sebagai satu alamat.

### Rebuild Modul PoW WebAssembly

Modul siap pakai sudah ada di `daedalus-labyrinth/assets/pow.wasm`. Hanya perlu di-build ulang jika `daedalus-pow-wasm` berubah:

```bash
rustup target add wasm32-unknown-unknown
cd daedalus-pow-wasm
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/daedalus_pow_wasm.wasm ../daedalus-labyrinth/assets/pow.wasm
```

## Roadmap Implementasi

- [x] **Scaffold Awal**: Struktur multi-crate workspace, kontrak trait, math `S(t)`, codec kriptografi/canary, konfigurasi TOML, dan Dockerfile.
- [x] **Phase 1**: Transparent HTTP/1.1 & HTTP/2 reverse proxy di `daedalus-proxy` (TLS opsional + JA4, WebSocket, kalibrasi mimicry) + verifikasi latency `< 2 ms`.
- [x] **Phase 2**: Mesin deteksi `fuzzer`, `cadence`, `rmc`, `state_graph`, `headless`, `lol_html` tripwire, dan FCrDNS `verified_bots`.
- [x] **Phase 3**: Seluruh generator labirin aktif (`api_labyrinth`, `anti_calibration`, `chimera`, `js_poison`, `html_labyrinth`, `browser_drain`, `trickle`).
- [x] **Phase 4**: Dynamic Wasm PoW (`wasm_pow`), `AsyncJsonlLogger`, dan `CanaryCatcherServer`.
- [x] **Phase 5**: Program XDP `daedalus-ebpf` (`--features ebpf`), hardening seccomp/non-root, dan stress test 10k req/s.
