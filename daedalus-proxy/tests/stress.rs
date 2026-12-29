//! Load test of the real binary: 10 000 requests/s from thousands of simulated visitors
//! while scanners attack. Every client has its own loopback address, hence Linux only.
//!
//! ```sh
//! ulimit -n 65536
//! cargo test --release -p daedalus-proxy --test stress -- --ignored --nocapture
//! ```
//!
//! WSL with mirrored networking intercepts `bind`, which then takes milliseconds. There, use
//! `deploy/stress-no-bind.sh` instead.
#![cfg(target_os = "linux")]

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::{handshake, SendRequest};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rand::Rng;
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::{sleep, timeout};

const REQUIRED_RPS: u64 = 10_000;
const OFFERED_RPS: u64 = 10_500;
const ASSETS: u64 = 8;
const REQUESTS_PER_VIEW: u64 = ASSETS + 2; // page, tripwire stylesheet, assets
const MEAN_PAUSE_MS: u64 = 4000;
const VISITORS: u64 = OFFERED_RPS * MEAN_PAUSE_MS / 1000 / REQUESTS_PER_VIEW;
const SCANNERS: u64 = 50;
const WARM_UP: Duration = Duration::from_secs(20);

#[derive(Default)]
struct Stats {
    requests: AtomicU64,
    failures: AtomicU64,
    misjudged: AtomicU64,
    scanned: AtomicU64,
    trapped: AtomicU64,
    measuring: AtomicBool,
    latencies: Mutex<Vec<Duration>>,
}

struct Proxy(Child, std::path::PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

impl Proxy {
    fn start(upstream: SocketAddr, port: u16) -> Self {
        let dir = std::env::temp_dir().join(format!("daedalus-stress-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/daedalus.example.toml"
        );
        let config = std::fs::read_to_string(example)
            .unwrap()
            .replace("0.0.0.0:8443", &format!("0.0.0.0:{port}"))
            .replace("127.0.0.1:8080", &upstream.to_string())
            .replace("0.0.0.0:9090", "127.0.0.1:0")
            .replace(
                "# listen_addr = \"127.0.0.1:9200\"",
                "listen_addr = \"127.0.0.1:0\"",
            )
            .replace("/var/log/daedalus", dir.to_str().unwrap());
        std::fs::write(dir.join("config.toml"), config).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_daedalus"))
            .current_dir(&dir)
            .env("DAEDALUS_CONFIG", dir.join("config.toml"))
            .env("DAEDALUS_HMAC_SECRET", "5a".repeat(32))
            .env("DAEDALUS_ADMIN_TOKEN", "a5".repeat(32))
            .env("RUST_LOG", "warn")
            .spawn()
            .unwrap();
        Self(child, dir)
    }

    fn rss_mb(&self) -> f64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.0.id())).unwrap();
        let line = status.lines().find(|l| l.starts_with("VmRSS")).unwrap();
        let kb: f64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        kb / 1024.0
    }
}

async fn backend(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let builder = Response::builder().header("x-backend", "1");
    let path = req.uri().path();
    let response = if path.starts_with("/page/") {
        let assets: String = (0..ASSETS)
            .map(|i| format!("<img src=\"/asset/{i}\"><a href=\"/page/{i}\">p{i}</a>"))
            .collect();
        let html = format!("<html><head></head><body>{assets}</body></html>");
        builder
            .header("content-type", "text/html")
            .body(html.into())
    } else if path.starts_with("/asset/") {
        builder
            .header("content-type", "image/png")
            .body(vec![7u8; 4096].into())
    } else {
        builder.status(404).body("no".into())
    };
    Ok(response.unwrap())
}

async fn connect(from: Ipv4Addr, port: u16) -> std::io::Result<SendRequest<Empty<Bytes>>> {
    let socket = TcpSocket::new_v4()?;
    if std::env::var_os("STRESS_NO_BIND").is_none() {
        socket.bind((from, 0).into())?;
    }
    // A client reaches the proxy at its own address, which makes that the source address
    // even without `bind`, provided that it is assigned to an interface.
    let stream = socket.connect((from, port).into()).await?;
    stream.set_nodelay(true)?;
    let (sender, conn) = handshake(TokioIo::new(stream))
        .await
        .map_err(std::io::Error::other)?;
    tokio::spawn(conn);
    Ok(sender)
}

/// Returns whether the backend answered, and the body.
async fn get(
    sender: &mut SendRequest<Empty<Bytes>>,
    path: &str,
    user_agent: &str,
) -> hyper::Result<(bool, Bytes)> {
    let req = Request::get(path)
        .header("host", "shop.example")
        .header("user-agent", user_agent)
        .header("accept", "*/*")
        .header("accept-language", "id-ID")
        .body(Empty::new())
        .unwrap();
    sender.ready().await?;
    let resp = sender.send_request(req).await?;
    let genuine = resp.headers().contains_key("x-backend");
    Ok((genuine, resp.into_body().collect().await?.to_bytes()))
}

async fn view_page(from: Ipv4Addr, port: u16, stats: &Stats) -> Result<(), String> {
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
    // A new connection per view exercises connection setup and cleanup as well.
    let mut sender = connect(from, port).await.map_err(|e| e.to_string())?;
    let mut paths = vec![format!("/page/{}", rand::thread_rng().gen_range(0..ASSETS))];
    paths.extend((0..ASSETS).map(|i| format!("/asset/{i}")));
    let mut next = 0;
    while let Some(path) = paths.get(next).cloned() {
        let start = Instant::now();
        let (genuine, body) = get(&mut sender, &path, FIREFOX)
            .await
            .map_err(|e| format!("{path}: {e:?}"))?;
        stats.requests.fetch_add(1, Relaxed);
        if stats.measuring.load(Relaxed) && next.is_multiple_of(10) {
            stats.latencies.lock().unwrap().push(start.elapsed());
        }
        let is_beacon = path.starts_with("/_b/");
        if !genuine && !is_beacon {
            stats.misjudged.fetch_add(1, Relaxed);
            return Ok(());
        }
        if next == 0 {
            let html = String::from_utf8_lossy(&body);
            let at = html.find("/_b/").ok_or("page without tripwires")?;
            paths.push(html[at..].split('"').next().unwrap().to_string());
        }
        next += 1;
    }
    Ok(())
}

async fn visitor(id: u64, port: u16, stats: Arc<Stats>) {
    // One /24 each, as detection groups clients by network.
    let from = Ipv4Addr::new(127, 1 + (id / 250) as u8, (id % 250) as u8, 1);
    sleep(Duration::from_millis(id * MEAN_PAUSE_MS / VISITORS)).await;
    loop {
        // Pages take no time to speak of, so the pause alone sets the rate.
        let pause = rand::thread_rng().gen_range(MEAN_PAUSE_MS / 2..MEAN_PAUSE_MS * 3 / 2);
        let result = timeout(Duration::from_secs(10), view_page(from, port, &stats)).await;
        if let Err(err) = result.unwrap_or_else(|_| Err("timeout".to_string())) {
            if stats.failures.fetch_add(1, Relaxed) < 5 {
                eprintln!("visitor {from}: {err}");
            }
        }
        sleep(Duration::from_millis(pause)).await;
    }
}

async fn scanner(id: u64, port: u16, stats: Arc<Stats>) {
    let from = Ipv4Addr::new(127, 200, id as u8, 1);
    for word in 0..u64::MAX {
        let attempt = async {
            let mut sender = connect(from, port).await.ok()?;
            get(&mut sender, &format!("/admin{word}"), "ffuf/2.1")
                .await
                .ok()
        };
        // Tarpitted responses are abandoned, as scanners do.
        let answer = timeout(Duration::from_secs(2), attempt).await;
        stats.scanned.fetch_add(1, Relaxed);
        if !matches!(answer, Ok(Some((true, _)))) {
            stats.trapped.fetch_add(1, Relaxed);
        }
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "load test; run in release mode"]
async fn visitors_are_served_at_10k_requests_per_second_during_attacks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(backend)),
            );
        }
    });
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let proxy = Proxy::start(upstream, port);
    for _ in 0..100 {
        if connect(Ipv4Addr::LOCALHOST, port).await.is_ok() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    let stats = Arc::new(Stats::default());
    for id in 0..VISITORS {
        tokio::spawn(visitor(id, port, Arc::clone(&stats)));
    }
    for id in 0..SCANNERS {
        tokio::spawn(scanner(id, port, Arc::clone(&stats)));
    }
    sleep(WARM_UP).await;
    stats.measuring.store(true, Relaxed);
    let (before, start) = (stats.requests.load(Relaxed), Instant::now());
    // Set e.g. STRESS_SECS=300 to look for slow leaks.
    let seconds = std::env::var("STRESS_SECS").map_or(40, |s| s.parse().unwrap());
    let measured = Duration::from_secs(seconds);
    let mut memory = vec![proxy.rss_mb()];
    while start.elapsed() < measured {
        sleep(measured / 8).await;
        memory.push(proxy.rss_mb());
    }
    let served = stats.requests.load(Relaxed) - before;
    let rps = served as f64 / start.elapsed().as_secs_f64();

    let mut latencies = std::mem::take(&mut *stats.latencies.lock().unwrap());
    latencies.sort();
    let percentile = |p: usize| latencies[latencies.len() * p / 100];
    let failures = stats.failures.load(Relaxed);
    let misjudged = stats.misjudged.load(Relaxed);
    let (scanned, trapped) = (stats.scanned.load(Relaxed), stats.trapped.load(Relaxed));
    println!("visitors: {VISITORS}, {rps:.0} req/s, {failures} failures, {misjudged} misjudged");
    println!(
        "page latency: p50 {:?}, p99 {:?}",
        percentile(50),
        percentile(99)
    );
    println!("scanners: {trapped} of {scanned} requests kept from the backend");
    println!("proxy memory (MB): {memory:.0?}");

    assert!(rps >= REQUIRED_RPS as f64, "{rps} req/s");
    assert_eq!((failures, misjudged), (0, 0));
    // Detection needs a few misses; afterwards nothing may get through.
    let leaked = scanned - trapped;
    assert!(
        leaked <= SCANNERS * 20,
        "{leaked} scanner requests reached the backend"
    );
    // The allocator's own pools keep filling up during the first half.
    let (middle, end) = (memory[memory.len() / 2], memory[memory.len() - 1]);
    assert!(end < middle * 1.1, "memory keeps growing: {memory:?}");
}
