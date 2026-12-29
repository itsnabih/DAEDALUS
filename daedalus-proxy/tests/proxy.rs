//! End-to-end checks of the proxy against a dummy upstream.

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use daedalus_core::config::{DaedalusConfig, Enforcement};
use daedalus_core::crypto::CryptoContext;
use daedalus_proxy::ingress::IngressServer;
use daedalus_proxy::report::Report;
use daedalus_proxy::{admin, metrics, AppState};
use daedalus_telemetry::CanaryCatcherServer;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Version};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

type Body = http_body_util::combinators::BoxBody<Bytes, Infallible>;

async fn upstream(mut req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let builder = Response::builder()
        .header("server", "dummy/1.0")
        .header("x-backend", "1");
    Ok(match req.uri().path() {
        "/pause" => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            builder.body(Full::from("done").boxed())
        }
        "/fast" => builder.body(Full::from("ok").boxed()),
        "/echo" => {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            builder.body(Full::new(body).boxed())
        }
        // First chunk now, second far later: only a streaming proxy delivers the first.
        "/slow" => {
            let stream = futures_util::stream::iter([0u64, 30]).then(|wait| async move {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                Ok(Frame::data(Bytes::from("chunk")))
            });
            builder.body(BodyExt::boxed(StreamBody::new(stream)))
        }
        "/ws" => {
            let upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let mut io = TokioIo::new(upgrade.await.unwrap());
                let mut buf = [0u8; 4];
                io.read_exact(&mut buf).await.unwrap();
                io.write_all(&buf).await.unwrap();
            });
            builder
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "upgrade")
                .header("upgrade", "echo")
                .body(Full::default().boxed())
        }
        "/headers" => {
            let mut dump = format!("{} {}\n", req.method(), req.uri());
            for (k, v) in req.headers() {
                dump.push_str(&format!("{k}: {}\n", v.to_str().unwrap()));
            }
            builder.body(Full::from(dump).boxed())
        }
        "/shop" => {
            let page = "<html><head><title>s</title></head><body><a href=\"/p/1\">1</a>\
                <a href=\"/p/2\">2</a><a href=\"/p/3\">3</a></body></html>";
            let builder = builder.header("content-type", "text/html");
            compressed(&req, builder, page)
        }
        "/api/orders" => {
            let builder = builder.header("content-type", "application/json");
            compressed(&req, builder, r#"[{"id":1},{"id":2}]"#)
        }
        "/robots.txt" => builder.body(Full::from("User-agent: X\nDisallow: /x\n").boxed()),
        path if path.starts_with("/p/") || path.starts_with("/orders/") => {
            builder.body(Full::from("item").boxed())
        }
        _ => builder
            .status(404)
            .header("content-type", "application/json")
            .body(Full::from(r#"{"error":"nope"}"#).boxed()),
    }
    .unwrap())
}

/// Compress `text` whenever the proxy still offers gzip.
fn compressed(
    req: &Request<Incoming>,
    builder: hyper::http::response::Builder,
    text: &'static str,
) -> hyper::http::Result<Response<Body>> {
    let accepts = req.headers().get("accept-encoding");
    if accepts.is_none_or(|v| v != "gzip") {
        return builder.body(Full::from(text).boxed());
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(text.as_bytes()).unwrap();
    builder
        .header("content-encoding", "gzip")
        .body(Full::from(gz.finish().unwrap()).boxed())
}

async fn start_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(upstream))
                    .with_upgrades(),
            );
        }
    });
    addr
}

struct Proxy {
    addr: SocketAddr,
    state: Arc<AppState>,
    _dir: TempDir,
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("daedalus-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start_proxy(upstream: SocketAddr, tls: Option<(String, String)>) -> Proxy {
    start_custom_proxy(upstream, tls, |_| {}).await
}

async fn start_custom_proxy(
    upstream: SocketAddr,
    tls: Option<(String, String)>,
    customize: impl FnOnce(&mut DaedalusConfig),
) -> Proxy {
    let dir = TempDir::new();
    let mut config = DaedalusConfig::default();
    config.server.upstream_addr = format!("http://{upstream}");
    config.labyrinth.default_trickle_delay_ms = 1;
    config.telemetry.jsonl_path = dir.file("events.jsonl");
    if let Some((cert, key)) = tls {
        std::fs::write(dir.file("cert.pem"), cert).unwrap();
        std::fs::write(dir.file("key.pem"), key).unwrap();
        config.server.tls_cert_path = Some(dir.file("cert.pem"));
        config.server.tls_key_path = Some(dir.file("key.pem"));
    }
    customize(&mut config);
    let state = Arc::new(AppState::from_config(config, CryptoContext::new(vec![7; 32])).await);
    let server = IngressServer::new(Arc::clone(&state)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(server.serve(listener, std::future::pending()));
    Proxy {
        addr,
        state,
        _dir: dir,
    }
}

fn client(h2: bool) -> Client<HttpConnector, Full<Bytes>> {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    Client::builder(TokioExecutor::new())
        .http2_only(h2)
        .build(connector)
}

async fn text(resp: Response<Incoming>) -> String {
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn forwards_over_http1_and_http2() {
    let proxy = start_proxy(start_upstream().await, None).await;
    for h2 in [false, true] {
        let payload = Bytes::from(vec![b'x'; 1 << 20]);
        let req = Request::post(format!("http://{}/echo", proxy.addr))
            .body(Full::new(payload.clone()))
            .unwrap();
        let resp = client(h2).request(req).await.unwrap();
        let version = if h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        assert_eq!(resp.version(), version);
        assert_eq!(resp.headers()["server"], "dummy/1.0");
        assert_eq!(
            resp.into_body().collect().await.unwrap().to_bytes(),
            payload
        );

        let uri = format!("http://{}/missing", proxy.addr).parse().unwrap();
        let resp = client(h2).get(uri).await.unwrap();
        assert_eq!(resp.status(), 404);
        assert_eq!(text(resp).await, r#"{"error":"nope"}"#);
    }
}

#[tokio::test]
async fn sanitizes_request_headers() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let secret = proxy.state.crypto.sign_token(b"daedalus-internal-bypass");
    for h2 in [false, true] {
        let req = Request::get(format!("http://{}/headers?a=1&b=%20", proxy.addr))
            .header("x-forwarded-for", "6.6.6.6")
            .header("x-real-ip", "6.6.6.6")
            .header("x-daedalus-bypass", &secret)
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(Full::default())
            .unwrap();
        let dump = text(client(h2).request(req).await.unwrap()).await;
        assert!(dump.starts_with("GET /headers?a=1&b=%20\n"), "{dump}");
        assert!(
            dump.contains(&format!("\nhost: {}\n", proxy.addr)),
            "{dump}"
        );
        assert!(dump.contains("x-forwarded-for: 127.0.0.1\n"), "{dump}");
        assert!(dump.contains("cookie: a=1; b=2\n"), "{dump}");
        assert!(
            !dump.contains("6.6.6.6") && !dump.contains(&secret),
            "{dump}"
        );
    }
}

#[tokio::test]
async fn streams_without_buffering() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let uri = format!("http://{}/slow", proxy.addr).parse().unwrap();
    let mut resp = client(false).get(uri).await.unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), resp.frame())
        .await
        .expect("first chunk must arrive before the response completes");
    assert_eq!(frame.unwrap().unwrap().into_data().unwrap(), "chunk");
}

#[tokio::test]
async fn tunnels_protocol_upgrades() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(b"GET /ws HTTP/1.1\r\nhost: x\r\nconnection: Upgrade\r\nupgrade: echo\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn unreachable_upstream_is_bad_gateway() {
    let unused = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let proxy = start_proxy(unused, None).await;
    let uri = format!("http://{}/", proxy.addr).parse().unwrap();
    let resp = client(false).get(uri).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn mimicry_learns_backend_conventions() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let profile = &proxy.state.mimicry;
    assert_eq!(profile.sampled_probes, 3);
    assert_eq!(profile.server_header.as_deref(), Some("dummy/1.0"));
    assert_eq!(
        profile.json_error_envelope.as_deref(),
        Some(r#"{"error":"nope"}"#)
    );
}

#[tokio::test]
async fn terminates_tls_with_http2_and_records_ja4() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let pem = (cert.cert.pem(), cert.key_pair.serialize_pem());
    let proxy = start_proxy(start_upstream().await, Some(pem)).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(proxy.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::get("https://localhost/headers")
        .body(Full::<Bytes>::default())
        .unwrap();
    let dump = text(sender.send_request(req).await.unwrap()).await;
    assert!(dump.contains("host: localhost\n"), "{dump}");
    assert!(dump.contains("x-forwarded-proto: https\n"), "{dump}");

    // Telemetry is written asynchronously.
    let path = proxy._dir.file("events.jsonl");
    for _ in 0..100 {
        if std::fs::read_to_string(&path).is_ok_and(|log| log.contains("|t13d")) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("JA4 missing from telemetry");
}

impl Proxy {
    async fn get(&self, path: &str) -> Response<Incoming> {
        let uri = format!("http://{}{path}", self.addr).parse().unwrap();
        client(false).get(uri).await.unwrap()
    }

    /// Whether `path` is still answered by the real backend.
    async fn reaches_backend(&self, path: &str) -> bool {
        let resp = self.get(path).await;
        resp.headers().contains_key("x-backend")
    }
}

/// The URL starting with `prefix` inside `html`.
fn find_url(html: &str, prefix: &str) -> String {
    let start = html.find(prefix).expect("tripwire must be injected");
    html[start..].split('"').next().unwrap().to_string()
}

#[tokio::test]
async fn honey_link_flips_the_session_silently() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let html = text(proxy.get("/shop").await).await;
    assert!(proxy.reaches_backend("/fast").await);
    let trap = proxy.get(&find_url(&html, "/_s/")).await;
    assert_eq!(trap.status(), 200);
    assert_eq!(trap.headers()["server"], "dummy/1.0", "backend is imitated");
    assert_eq!(trap.headers()["cache-control"], "no-store");
    assert!(!trap.headers().contains_key("x-backend"));
    assert!(!proxy.reaches_backend("/fast").await);
}

#[tokio::test]
async fn browsers_pass_while_beaconless_crawlers_are_caught() {
    let upstream = start_upstream().await;
    let browser = start_proxy(upstream, None).await;
    let html = text(browser.get("/shop").await).await;
    let beacon = browser.get(&find_url(&html, "/_b/")).await;
    assert_eq!(beacon.headers()["content-type"], "text/css");
    for page in ["/p/1", "/p/2", "/p/3", "/shop"] {
        assert!(browser.reaches_backend(page).await, "{page}");
    }

    let crawler = start_proxy(upstream, None).await;
    text(crawler.get("/shop").await).await;
    for page in ["/p/1", "/p/2", "/p/3"] {
        crawler.get(page).await;
    }
    assert!(!crawler.reaches_backend("/shop").await);
}

#[tokio::test]
async fn crawlers_never_leave_the_maze() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let mut path = find_url(&text(proxy.get("/shop").await).await, "/_s/");
    let mut seen = std::collections::HashSet::new();
    for _ in 0..30 {
        let resp = proxy.get(&path).await;
        assert!(!resp.headers().contains_key("x-backend"), "{path}");
        let html = text(resp).await;
        path = find_url(&html[html.find("<a href").unwrap()..], "/");
        assert!(seen.insert(path.clone()), "loop at {path}");
    }
    // A maze URL identifies its visitor even on a machine never seen before.
    let other = start_proxy(start_upstream().await, None).await;
    assert!(!other.reaches_backend(&path).await);
}

#[tokio::test]
async fn concurrent_wordlist_scan_is_caught() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let client = client(false);
    let requests = (0..200).map(|i| {
        let uri = format!("http://{}/word{:04}", proxy.addr, i * 77 % 200)
            .parse()
            .unwrap();
        client.get(uri)
    });
    let responses: Vec<_> = futures_util::stream::iter(requests)
        .buffered(20)
        .collect()
        .await;
    let real = responses
        .iter()
        .filter(|r| r.as_ref().unwrap().headers().contains_key("x-backend"))
        .count();
    assert!(real < 100, "{real} of 200 probes reached the backend");
    assert!(!proxy.reaches_backend("/fast").await);
}

#[tokio::test]
async fn enumerating_unissued_ids_is_caught() {
    let proxy = start_proxy(start_upstream().await, None).await;
    text(proxy.get("/api/orders").await).await;
    for id in [1, 2, 1, 2] {
        assert!(proxy.reaches_backend(&format!("/orders/{id}")).await);
    }
    for id in [900, 901] {
        proxy.get(&format!("/orders/{id}")).await;
    }
    assert!(!proxy.reaches_backend("/orders/1").await);
}

#[tokio::test]
async fn instruments_compressed_responses() {
    let proxy = start_proxy(start_upstream().await, None).await;
    for (path, marker) in [("/shop", "/_b/"), ("/api/orders", r#"{"id":2}]"#)] {
        let req = Request::get(format!("http://{}{path}", proxy.addr))
            .header("accept-encoding", "br, gzip;q=0.8")
            .body(Full::default())
            .unwrap();
        let resp = client(false).request(req).await.unwrap();
        assert_eq!(resp.headers()["content-encoding"], "gzip");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let mut plain = String::new();
        GzDecoder::new(&body[..])
            .read_to_string(&mut plain)
            .unwrap();
        assert!(plain.contains(marker), "{plain}");
    }
    // IDs inside the compressed JSON were harvested: unknown ones now stand out.
    for (id, real) in [("1", true), ("900", true), ("901", false)] {
        let req = Request::get(format!("http://{}/orders/{id}", proxy.addr))
            .header("accept-encoding", "gzip")
            .body(Full::default())
            .unwrap();
        let resp = client(false).request(req).await.unwrap();
        assert_eq!(resp.headers().contains_key("x-backend"), real, "{id}");
    }
}

#[tokio::test]
async fn keeps_the_sites_robots_txt() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let robots = text(proxy.get("/robots.txt").await).await;
    assert!(
        robots.starts_with("User-agent: X\nDisallow: /_s/\n"),
        "{robots}"
    );
    assert!(robots.contains("Disallow: /x\n"));
    assert!(robots.contains("User-agent: *\nDisallow: /_s/\n"));
}

#[tokio::test]
async fn inspected_request_bodies_arrive_intact() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let json = r#"{"name":"x","note":"\u00e9"}"#;
    let req = Request::post(format!("http://{}/echo", proxy.addr))
        .header("content-type", "application/json")
        .body(Full::from(json))
        .unwrap();
    assert_eq!(text(client(false).request(req).await.unwrap()).await, json);
}

#[tokio::test]
async fn bypass_header_exempts_authorized_testers() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let secret = proxy.state.crypto.sign_token(b"daedalus-internal-bypass");
    for _ in 0..3 {
        let req = Request::get(format!("http://{}/_s/x", proxy.addr))
            .header("x-daedalus-bypass", &secret)
            .body(Full::default())
            .unwrap();
        let resp = client(false).request(req).await.unwrap();
        assert!(resp.headers().contains_key("x-backend"));
    }
    assert!(proxy.reaches_backend("/fast").await);
}

impl Proxy {
    /// Telemetry documents, once one satisfies `wanted`.
    async fn telemetry_with(&self, wanted: impl Fn(&Value) -> bool) -> Vec<Value> {
        for _ in 0..100 {
            let log = std::fs::read_to_string(self._dir.file("events.jsonl")).unwrap_or_default();
            let events: Vec<Value> = log
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect();
            if events.iter().any(&wanted) {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("expected telemetry event never appeared");
    }
}

/// Solve the challenge on `page` like a browser and return the clearance cookie.
async fn solve(proxy: &Proxy, page: &str) -> String {
    let start = page.split("c=\"").nth(1).unwrap();
    let challenge = start.split('"').next().unwrap();
    let bits: u32 = challenge.split('.').nth(1).unwrap().parse().unwrap();
    let solution = (0u32..)
        .map(|nonce| format!("{challenge}:{nonce:08x}"))
        .find(|s| {
            let digest = Sha256::digest(s.as_bytes());
            u32::from_be_bytes(digest[..4].try_into().unwrap()).leading_zeros() >= bits
        })
        .unwrap();
    let req = Request::post(format!("http://{}/_b/clear", proxy.addr))
        .header("accept", "*/*")
        .body(Full::from(solution))
        .unwrap();
    let cleared = client(false).request(req).await.unwrap();
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);
    let cookie = cleared.headers()["set-cookie"].to_str().unwrap();
    cookie.split(';').next().unwrap().to_string()
}

#[tokio::test]
async fn solving_the_challenge_restores_access() {
    // Thresholds below zero put every fresh actor into SoftFriction.
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.scoring.threshold_shadow = -0.2;
        config.scoring.threshold_friction = -0.1;
    })
    .await;
    let get = |accept: &'static str, cookie: String| {
        let req = Request::get(format!("http://{}/fast", proxy.addr))
            .header("accept", accept)
            .header("cookie", cookie)
            .body(Full::default())
            .unwrap();
        client(false).request(req)
    };
    let script = get("*/*", String::new()).await.unwrap();
    assert_eq!(script.status(), StatusCode::SERVICE_UNAVAILABLE);
    let page = get("text/html", String::new()).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = text(page).await;
    let submit = |solution: &'static str| {
        let req = Request::post(format!("http://{}/_b/clear", proxy.addr))
            .header("accept", "*/*")
            .body(Full::from(solution))
            .unwrap();
        client(false).request(req)
    };
    let wrong = submit("1.0.00:00000000").await.unwrap();
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    let pair = solve(&proxy, &html).await;
    let resp = get("*/*", pair).await.unwrap();
    assert!(resp.headers().contains_key("x-backend"));
}

/// Phase 4 acceptance: tokens lifted from the poisoned bundle identify their recipient.
#[tokio::test]
async fn stolen_honey_tokens_are_attributed() {
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.canary.public_url = Some("http://canary.test".into());
        config.canary.dns_zone = Some("t.canary.test".into());
        config.canary.dns_answer = Some([192, 0, 2, 1].into());
    })
    .await;
    let catcher = CanaryCatcherServer::new(
        String::new(),
        proxy.state.config.canary.clone(),
        Arc::clone(&proxy.state.honey),
        Arc::clone(&proxy.state.telemetry),
    );
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (http_addr, dns_addr) = (http.local_addr().unwrap(), dns.local_addr().unwrap());
    tokio::spawn(catcher.serve(http, Some(dns)));

    proxy.get("/_s/x").await;
    let js = text(proxy.get("/static/app.js").await).await;
    let quoted = |before: &str| {
        let rest = js
            .split(before)
            .nth(1)
            .unwrap_or_else(|| panic!("{before}"));
        rest.split('"').next().unwrap().to_string()
    };

    // Use every stolen credential the way its real counterpart would be used.
    let requests = [
        ("/x", format!("Bearer {}", quoted("token:\""))),
        (
            "/x",
            format!(
                "AWS4-HMAC-SHA256 Credential={}/20260101/s3",
                quoted("accessKeyId:\"")
            ),
        ),
        ("/v1/charges", format!("Bearer {}", quoted("n=\""))),
        (
            quoted("e.hook=\"http://canary.test").as_str(),
            "none".to_string(),
        ),
    ]
    .map(|(path, authorization)| {
        Request::get(format!("http://{http_addr}{path}"))
            .header("authorization", authorization)
            .body(Full::default())
            .unwrap()
    });
    for request in requests {
        client(false).request(request).await.unwrap();
    }
    let host = quoted("e.cdn=\"https://");
    let mut packet = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.trim_end_matches('/').split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.extend([0, 0, 1, 0, 1]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&packet, dns_addr).await.unwrap();
    let mut reply = [0u8; 512];
    let len = socket.recv(&mut reply).await.unwrap();
    assert!(reply[..len].ends_with(&[192, 0, 2, 1]));

    let events = proxy
        .telemetry_with(|e| {
            e["daedalus"]["honey_token"]["kind"] == "dns_name"
                && e["event"]["action"] == "honey-token-used"
        })
        .await;
    let thief = events
        .iter()
        .find(|e| e["url"]["path"] == "/static/app.js")
        .unwrap()["daedalus"]["actor"]
        .clone();
    let hits: Vec<&Value> = events
        .iter()
        .filter(|e| e["event"]["action"] == "honey-token-used")
        .collect();
    let mut kinds: Vec<&str> = hits
        .iter()
        .map(|e| e["daedalus"]["honey_token"]["kind"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        [
            "aws_access_key",
            "dns_name",
            "jwt",
            "stripe_key",
            "webhook_url"
        ]
    );
    assert!(thief.is_string());
    assert!(hits.iter().all(|e| e["daedalus"]["actor"] == thief));
}

#[tokio::test]
async fn telemetry_reaches_an_otlp_collector() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            let service = service_fn(move |req: Request<Incoming>| {
                let tx = tx.clone();
                async move {
                    let path = req.uri().path().to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    tx.send((path, body)).unwrap();
                    Ok::<_, Infallible>(Response::new(Full::<Bytes>::default()))
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service),
            );
        }
    });
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.telemetry.otlp_endpoint = format!("http://{addr}");
    })
    .await;
    proxy.get("/fast").await;
    let (path, body) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(path, "/v1/logs");
    let body: Value = serde_json::from_slice(&body).unwrap();
    let log = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert_eq!(log["severityNumber"], 9);
    assert!(log["body"]["stringValue"]
        .as_str()
        .unwrap()
        .contains("/fast"));
}

/// Phase 1 acceptance: added latency below 2 ms.
/// Send `header` and one request on a raw connection; returns the whole response.
async fn raw_get(addr: SocketAddr, header: &[u8], path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n");
    let message = [header, request.as_bytes()].concat();
    let mut response = Vec::new();
    // Rejected connections may be reset before everything is written or read.
    let _ = stream.write_all(&message).await;
    let _ = stream.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn clients_behind_a_trusted_proxy_are_told_apart() {
    let upstream = start_upstream().await;
    let trust = |c: &mut DaedalusConfig| c.server.trusted_proxies = vec!["127.0.0.1".into()];
    let proxy = start_custom_proxy(upstream, None, trust).await;
    let v1 = |ip: &str| format!("PROXY TCP4 {ip} 10.0.0.1 4000 443\r\n").into_bytes();
    let mut v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    v2.extend([198, 51, 100, 9, 10, 0, 0, 1, 1, 1, 1, 1]);

    for (header, ip) in [(v1("203.0.113.7"), "203.0.113.7"), (v2, "198.51.100.9")] {
        let dump = raw_get(proxy.addr, &header, "/headers").await;
        assert!(dump.contains(&format!("x-forwarded-for: {ip}\n")), "{dump}");
    }
    // One client walks into the trap; the other one behind the same proxy is unaffected.
    raw_get(proxy.addr, &v1("203.0.113.7"), "/_s/x").await;
    let trapped = raw_get(proxy.addr, &v1("203.0.113.7"), "/fast").await;
    assert!(trapped.starts_with("HTTP/1.1") && !trapped.contains("x-backend"));
    let other = raw_get(proxy.addr, &v1("192.0.2.1"), "/fast").await;
    assert!(other.contains("x-backend"));

    assert_eq!(
        raw_get(proxy.addr, b"", "/fast").await,
        "",
        "header is mandatory"
    );
}

#[tokio::test]
async fn untrusted_peers_cannot_forge_their_address() {
    let upstream = start_upstream().await;
    let trust = |c: &mut DaedalusConfig| c.server.trusted_proxies = vec!["10.0.0.0/8".into()];
    let proxy = start_custom_proxy(upstream, None, trust).await;
    let forged = b"PROXY TCP4 203.0.113.7 10.0.0.1 4000 443\r\n";
    let response = raw_get(proxy.addr, forged, "/headers").await;
    assert!(!response.contains("x-backend"), "{response}");
    let direct = raw_get(proxy.addr, b"", "/headers").await;
    assert!(direct.contains("x-forwarded-for: 127.0.0.1\n"), "{direct}");
}

#[tokio::test]
async fn monitoring_judges_but_never_interferes() {
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.server.enforcement = Enforcement::Monitor;
    })
    .await;
    let html = text(proxy.get("/shop").await).await;
    // The trap would send an enforcing proxy's client to the labyrinth for good.
    let trap = proxy.get(&find_url(&html, "/_s/")).await;
    assert_eq!(trap.status(), 404);
    assert!(trap.headers().contains_key("x-backend"));
    for i in 0..30 {
        let resp = proxy.get(&format!("/missing{i}")).await;
        assert!(resp.headers().contains_key("x-backend"), "{i}");
    }
    assert!(proxy.reaches_backend("/fast").await);

    proxy.state.telemetry.flush().await;
    let log = std::fs::read_to_string(&proxy.state.config.telemetry.jsonl_path).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    let verdict = &last["daedalus"];
    assert_eq!(verdict["mode"], "CognitiveLabyrinth");
    assert!(verdict["action"]["ForwardToUpstream"].is_object());
    assert!(verdict["profile"].is_string());
    assert_eq!(last["http"]["response"]["status_code"], 200);
    let page = metrics::render(&proxy.state);
    assert!(
        page.contains("daedalus_enforcement{level=\"monitor\"} 1\n"),
        "{page}"
    );
}

#[tokio::test]
async fn challenge_level_lets_solvers_out_of_the_labyrinth() {
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.server.enforcement = Enforcement::Challenge;
    })
    .await;
    let get = |path: &str, cookie: String| {
        let req = Request::get(format!("http://{}{path}", proxy.addr))
            .header("accept", "*/*")
            .header("cookie", cookie)
            .body(Full::default())
            .unwrap();
        client(false).request(req)
    };
    let html = text(get("/shop", String::new()).await.unwrap()).await;
    let trap = get(&find_url(&html, "/_s/"), String::new()).await.unwrap();
    let trap = text(trap).await;
    assert!(trap.contains("WebAssembly"), "not a challenge: {trap}");
    let resp = get("/fast", String::new()).await.unwrap();
    assert!(!resp.headers().contains_key("x-backend"));
    let cookie = solve(&proxy, &trap).await;
    let resp = get("/fast", cookie).await.unwrap();
    assert!(resp.headers().contains_key("x-backend"));
}

#[tokio::test]
async fn exempt_traffic_is_never_judged() {
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.exemptions.paths = vec!["/hooks/".to_string()];
    })
    .await;
    let html = text(proxy.get("/shop").await).await;
    proxy.get(&find_url(&html, "/_s/")).await;
    assert!(!proxy.reaches_backend("/fast").await);
    assert!(proxy.reaches_backend("/hooks/pay").await);
    assert!(!proxy.reaches_backend("/hooks/%2e%2e/fast").await);

    let monitor = start_custom_proxy(start_upstream().await, None, |config| {
        config.exemptions.ips = vec!["127.0.0.0/8".to_string()];
    })
    .await;
    let html = text(monitor.get("/shop").await).await;
    assert!(!html.contains("/_s/"), "exempt pages stay untouched");
    for i in 0..30 {
        monitor.get(&format!("/missing{i}")).await;
    }
    assert!(monitor.reaches_backend("/fast").await);
}

#[tokio::test]
async fn sampling_keeps_everything_suspicious() {
    let proxy = start_custom_proxy(start_upstream().await, None, |config| {
        config.telemetry.normal_sample_rate = u32::MAX;
    })
    .await;
    let html = text(proxy.get("/shop").await).await;
    proxy.get(&find_url(&html, "/_s/")).await;
    proxy.state.telemetry.flush().await;
    let log = std::fs::read(&proxy.state.config.telemetry.jsonl_path).unwrap();
    let mut report = Report::new(&proxy.state.config);
    for line in log.split(|b| *b == b'\n') {
        report.add_line(line);
    }
    let report = report.render(5);
    assert!(
        report.contains("1 log entries for about 1 requests"),
        "{report}"
    );
    assert!(report.contains("signals     dom_trap 1"), "{report}");
}

const ADMIN_TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct AdminClient {
    addr: SocketAddr,
    session: String,
}

impl AdminClient {
    async fn start(proxy: &Proxy) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        admin::spawn(Arc::clone(&proxy.state), listener, ADMIN_TOKEN).unwrap();
        Self {
            addr,
            session: String::new(),
        }
    }

    async fn send(&self, method: &str, path: &str, body: Value) -> (StatusCode, String) {
        let req = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.addr))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", self.session))
            .body(Full::from(body.to_string()))
            .unwrap();
        let resp = client(false).request(req).await.unwrap();
        (resp.status(), text(resp).await)
    }

    async fn login(&mut self, token: &str) -> StatusCode {
        let (status, body) = self
            .send("POST", "/api/login", serde_json::json!({"token": token}))
            .await;
        if status == StatusCode::OK {
            let body: Value = serde_json::from_str(&body).unwrap();
            self.session = body["token"].as_str().unwrap().to_string();
        }
        status
    }

    async fn act(&self, path: &str, body: Value) {
        assert_eq!(self.send("POST", path, body).await.0, StatusCode::OK);
    }

    async fn state(&self) -> Value {
        let (status, body) = self.send("GET", "/api/state", Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_str(&body).unwrap()
    }
}

fn with_admin(config: &mut DaedalusConfig) {
    config.admin.listen_addr = Some("127.0.0.1:0".to_string());
}

#[tokio::test]
async fn admin_console_has_one_seat_and_reveals_nothing() {
    let proxy = start_custom_proxy(start_upstream().await, None, with_admin).await;
    let mut admin = AdminClient::start(&proxy).await;
    let mut outsider = AdminClient {
        addr: admin.addr,
        session: String::new(),
    };
    for path in ["/", "/s.js", "/s.css", "/a/x/app.js", "/api/state", "/nope"] {
        let (_, body) = outsider.send("GET", path, Value::Null).await;
        let body = body.to_lowercase();
        for word in ["daedalus", "labirin", "labyrinth", "honey"] {
            assert!(!body.contains(word), "{path} reveals {word}");
        }
    }
    for (method, path) in [
        ("GET", "/api/state"),
        ("POST", "/api/level"),
        ("POST", "/api/rule"),
    ] {
        let (status, _) = outsider.send(method, path, Value::Null).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(outsider.login("wrong").await, StatusCode::UNAUTHORIZED);
    assert_eq!(admin.login(ADMIN_TOKEN).await, StatusCode::OK);
    assert_eq!(outsider.login(ADMIN_TOKEN).await, StatusCode::CONFLICT);
    admin.state().await;
    admin.act("/api/logout", serde_json::json!({})).await;
    let (status, _) = admin.send("GET", "/api/state", Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(outsider.login(ADMIN_TOKEN).await, StatusCode::OK);

    // The public listener knows nothing of it.
    for path in ["/api/login", "/api/state", "/s.js"] {
        assert!(proxy.reaches_backend(path).await, "{path}");
    }
    proxy.state.telemetry.flush().await;
    let log = std::fs::read_to_string(&proxy.state.config.telemetry.jsonl_path).unwrap();
    for action in ["login-failed", "login-refused", "login", "logout"] {
        assert!(
            log.contains(&format!("\"action\":\"{action}\"")),
            "{action}"
        );
    }
    assert!(!log.contains(ADMIN_TOKEN) && !log.contains(&outsider.session));
}

#[tokio::test]
async fn unsafe_admin_settings_are_refused() {
    let start = |listen_addr: &'static str, remote, token_env: &'static str| async move {
        let proxy = start_custom_proxy(start_upstream().await, None, move |config| {
            config.admin.listen_addr = Some(listen_addr.to_string());
            config.admin.allow_non_loopback = remote;
            config.admin.token_env = token_env.to_string();
        })
        .await;
        admin::check(&proxy.state).map(|console| console.is_some())
    };
    std::env::set_var("ADMIN_TEST_GOOD", ADMIN_TOKEN);
    std::env::set_var("ADMIN_TEST_SHORT", "short");
    std::env::set_var(
        "ADMIN_TEST_PLACEHOLDER",
        format!("replace-with-{ADMIN_TOKEN}"),
    );
    let local = "127.0.0.1:9200";
    assert!(start(local, false, "ADMIN_TEST_GOOD").await.unwrap());
    assert!(start("0.0.0.0:9200", true, "ADMIN_TEST_GOOD")
        .await
        .unwrap());
    assert!(start("0.0.0.0:9200", false, "ADMIN_TEST_GOOD")
        .await
        .is_err());
    assert!(start("nonsense", false, "ADMIN_TEST_GOOD").await.is_err());
    for name in [
        "ADMIN_TEST_SHORT",
        "ADMIN_TEST_PLACEHOLDER",
        "ADMIN_TEST_UNSET",
    ] {
        assert!(start(local, false, name).await.is_err(), "{name}");
    }
}

#[tokio::test]
async fn admin_actions_take_effect_immediately() {
    let proxy = start_custom_proxy(start_upstream().await, None, with_admin).await;
    let mut admin = AdminClient::start(&proxy).await;
    assert_eq!(admin.login(ADMIN_TOKEN).await, StatusCode::OK);
    let html = text(proxy.get("/shop").await).await;
    proxy.get(&find_url(&html, "/_s/")).await;
    assert!(!proxy.reaches_backend("/fast").await);

    let state = admin.state().await;
    let suspect = &state["suspects"][0];
    assert_eq!(suspect["mode"], 3, "{state}");
    assert_eq!(suspect["signals"]["dom_trap"], 1);
    let actor = suspect["actor"].clone();
    let rule = |rule: Value| serde_json::json!({"actor": actor, "rule": rule, "minutes": 60});

    admin.act("/api/rule", rule("allow".into())).await;
    assert!(proxy.reaches_backend("/fast").await);
    admin.act("/api/rule", rule(Value::Null)).await;
    assert!(!proxy.reaches_backend("/fast").await);
    admin
        .act("/api/level", serde_json::json!({"level": "monitor"}))
        .await;
    assert!(proxy.reaches_backend("/fast").await);
    admin.act("/api/rule", rule("trap".into())).await;
    assert!(
        !proxy.reaches_backend("/fast").await,
        "explicit even when monitoring"
    );
    admin.act("/api/rule", rule(Value::Null)).await;
    admin
        .act("/api/level", serde_json::json!({"level": "full"}))
        .await;
    assert!(!proxy.reaches_backend("/fast").await);
    admin
        .act("/api/reset", serde_json::json!({"actor": actor}))
        .await;
    assert!(proxy.reaches_backend("/fast").await);

    for (path, body) in [
        ("/api/level", serde_json::json!({"level": "off"})),
        (
            "/api/rule",
            serde_json::json!({"actor": "x", "rule": "allow", "minutes": 5}),
        ),
        (
            "/api/rule",
            serde_json::json!({"actor": actor, "rule": "allow", "minutes": 0}),
        ),
        (
            "/api/rule",
            serde_json::json!({"actor": actor, "rule": "allow", "minutes": 99999}),
        ),
        ("/api/reset", serde_json::json!({"actor": "x".repeat(5000)})),
    ] {
        assert_eq!(admin.send("POST", path, body).await.0, 400, "{path}");
    }
}

#[tokio::test]
async fn metrics_reflect_traffic() {
    let proxy = start_proxy(start_upstream().await, None).await;
    let html = text(proxy.get("/shop").await).await;
    proxy.get(&find_url(&html, "/_s/")).await;
    proxy.get("/.env").await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(metrics::serve(Arc::clone(&proxy.state), listener));
    let get = |path: &str| client(false).get(format!("http://{addr}{path}").parse().unwrap());
    assert_eq!(get("/").await.unwrap().status(), 404);
    let page = text(get("/metrics").await.unwrap()).await;
    for line in [
        "daedalus_enforcement{level=\"full\"} 1",
        "daedalus_requests_total{mode=\"transparent\",action=\"forward\"} 1",
        "daedalus_requests_total{mode=\"labyrinth\",action=\"labyrinth\"} 2",
        "daedalus_signals_total{signal=\"dom_trap\"} 1",
        "daedalus_actors{mode=\"labyrinth\"} 1",
        "daedalus_upstream_responses_total{class=\"2xx\"} 1",
        "daedalus_upstream_errors_total{kind=\"failed\"} 0",
        "daedalus_forward_seconds_count 1",
        "daedalus_telemetry_dropped_total 0",
    ] {
        assert!(page.lines().any(|l| l == line), "{line}\n{page}");
    }
    let issued = page.lines().find_map(|l| {
        let count = l.strip_prefix("daedalus_honey_tokens_total{event=\"issued\"} ")?;
        count.parse::<u32>().ok()
    });
    assert!(issued.unwrap() > 0, "{page}");
}

#[tokio::test]
async fn honey_tokens_lead_to_their_actor_after_a_restart() {
    let dir = TempDir::new();
    let path = dir.file("tokens.db");
    let upstream = start_upstream().await;
    let start = || {
        start_custom_proxy(upstream, None, |config| {
            config.canary.registry_path = Some(path.clone());
        })
    };
    let proxy = start().await;
    let html = text(proxy.get("/shop").await).await;
    proxy.get(&find_url(&html, "/_s/")).await;
    let env = text(proxy.get("/.env").await).await;
    let known = proxy.state.honey.identify(&env);
    assert!(!known.is_empty() && known.iter().all(|t| t.actor_key.is_some()));
    proxy.state.telemetry.flush().await;

    let restarted = start().await;
    assert_eq!(restarted.state.honey.identify(&env), known);
}

#[tokio::test]
async fn shutdown_finishes_open_requests() {
    let dir = TempDir::new();
    let mut config = DaedalusConfig::default();
    config.server.upstream_addr = format!("http://{}", start_upstream().await);
    config.telemetry.jsonl_path = dir.file("events.jsonl");
    let state = Arc::new(AppState::from_config(config, CryptoContext::new(vec![7; 32])).await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = IngressServer::new(Arc::clone(&state)).unwrap();
    let server = tokio::spawn(server.serve(listener, async { stopped.await.unwrap() }));

    let get = |path: &str, h2| {
        let uri = format!("http://{addr}{path}").parse().unwrap();
        let client = client(h2);
        async move { (text(client.get(uri).await.unwrap()).await, client) }
    };
    // Idle connections, with and without a request so far, must not delay the shutdown.
    let _idle = get("/fast", false).await;
    let _silent = TcpStream::connect(addr).await.unwrap();
    let busy = [false, true].map(|h2| tokio::spawn(get("/pause", h2)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.send(()).unwrap();
    for request in busy {
        assert_eq!(request.await.unwrap().0, "done");
    }
    let finished = tokio::time::timeout(Duration::from_secs(2), server).await;
    finished.expect("server must stop").unwrap();

    state.telemetry.flush().await;
    let log = std::fs::read_to_string(dir.file("events.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 3);
}

/// Run with `cargo test --release -p daedalus-proxy -- --ignored`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timing-sensitive; run in release mode"]
async fn latency_overhead_below_2ms() {
    async fn sample(addr: SocketAddr, path: &str) -> Vec<Duration> {
        let client = client(false);
        let mut times = Vec::new();
        for i in 0..5500 {
            let uri = format!("http://{addr}{path}").parse().unwrap();
            let start = Instant::now();
            text(client.get(uri).await.unwrap()).await;
            if i >= 500 {
                times.push(start.elapsed());
            }
        }
        times.sort();
        times
    }
    let upstream = start_upstream().await;
    let proxy = start_custom_proxy(upstream, None, with_admin).await;
    // An operator is watching all the while.
    let mut admin = AdminClient::start(&proxy).await;
    assert_eq!(admin.login(ADMIN_TOKEN).await, StatusCode::OK);
    tokio::spawn(async move {
        loop {
            admin.state().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    for (path, name, pct) in [
        ("/fast", "plain p50", 50),
        ("/fast", "plain p99", 99),
        ("/shop", "html p50", 50),
        ("/shop", "html p99", 99),
    ] {
        let direct = sample(upstream, path).await;
        let proxied = sample(proxy.addr, path).await;
        let at = |v: &[Duration]| v[v.len() * pct / 100];
        let overhead = at(&proxied).saturating_sub(at(&direct));
        println!(
            "{name}: direct {:?}, proxied {:?}, overhead {overhead:?}",
            at(&direct),
            at(&proxied)
        );
        assert!(overhead < Duration::from_millis(2), "{name} {overhead:?}");
    }
}
