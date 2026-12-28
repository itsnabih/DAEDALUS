//! End-to-end checks of the Phase 1 transparent proxy against a dummy upstream.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use daedalus_core::config::DaedalusConfig;
use daedalus_core::crypto::CryptoContext;
use daedalus_proxy::ingress::IngressServer;
use daedalus_proxy::AppState;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Version};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Body = http_body_util::combinators::BoxBody<Bytes, Infallible>;

async fn upstream(mut req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let builder = Response::builder().header("server", "dummy/1.0");
    Ok(match req.uri().path() {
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
        _ => builder
            .status(404)
            .header("content-type", "application/json")
            .body(Full::from(r#"{"error":"nope"}"#).boxed()),
    }
    .unwrap())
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
    let dir = TempDir::new();
    let mut config = DaedalusConfig::default();
    config.server.upstream_addr = format!("http://{upstream}");
    config.telemetry.jsonl_path = dir.file("events.jsonl");
    if let Some((cert, key)) = tls {
        std::fs::write(dir.file("cert.pem"), cert).unwrap();
        std::fs::write(dir.file("key.pem"), key).unwrap();
        config.server.tls_cert_path = Some(dir.file("cert.pem"));
        config.server.tls_key_path = Some(dir.file("key.pem"));
    }
    let state = Arc::new(AppState::from_config(config, CryptoContext::new(vec![7; 32])).await);
    let server = IngressServer::new(Arc::clone(&state)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(server.serve(listener));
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

/// Phase 1 acceptance: added latency below 2 ms.
/// Run with `cargo test --release -p daedalus-proxy -- --ignored`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timing-sensitive; run in release mode"]
async fn latency_overhead_below_2ms() {
    async fn sample(addr: SocketAddr) -> Vec<Duration> {
        let client = client(false);
        let mut times = Vec::new();
        for i in 0..5500 {
            let uri = format!("http://{addr}/fast").parse().unwrap();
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
    let proxy = start_proxy(upstream, None).await;
    let direct = sample(upstream).await;
    let proxied = sample(proxy.addr).await;
    for (name, pct) in [("p50", 50), ("p99", 99)] {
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
