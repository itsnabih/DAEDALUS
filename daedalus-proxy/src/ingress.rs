use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use daedalus_core::config::Enforcement;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::events::{EventSeverity, TtpEvent};
use daedalus_core::types::{
    DefenseAction, DefenseMode, LabyrinthProfile, LabyrinthResponse, ManualRule, RequestContext,
    ResponseSummary, TcpMeta,
};
use daedalus_labyrinth::wasm_pow::CLEARANCE_PATH;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderMap, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::ebpf_bridge;
use crate::exemptions::{AddressRanges, Exemptions};
use crate::fingerprint::FingerprintExtractor;
use crate::html_injector::{is_issued_beacon, issue_token, merge_robots_txt};
use crate::proxy_protocol;
use crate::response_tap;
use crate::tls::{self, Certificate};
use crate::upstream::{full_body, BodyError, ConnectionInfo, ProxyBody, UpstreamProxy};
use crate::AppState;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Time allowed for the TLS handshake and protocol detection (slowloris guard).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Larger request bodies are streamed without inspection.
const MAX_INSPECTED_BODY: usize = 64 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SOLUTION: usize = 512;
const MAX_ROBOTS_TXT: usize = 512 * 1024;
/// Time open requests get to finish on shutdown; container runtimes kill after 10 s.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(8);
const CERTIFICATE_CHECK: Duration = Duration::from_secs(60);
const H2_KEEP_ALIVE: Duration = Duration::from_secs(30);

const FORWARD: DefenseAction = DefenseAction::ForwardToUpstream {
    inject_tripwires: true,
    harvest_ids: true,
};

/// Plane 2 ingress server orchestrating the full 5-plane pipeline per request:
/// `TCP/TLS -> Bypass -> VerifiedBot -> JA4/JA4H + eBPF meta -> DetectionPipeline -> Action -> Telemetry`.
pub struct IngressServer {
    state: Arc<AppState>,
    upstream: Arc<UpstreamProxy>,
    tls: Option<Arc<Certificate>>,
    trusted_proxies: AddressRanges,
    exemptions: Arc<Exemptions>,
    /// Tells connections to finish; each one holds a receiver until it is closed.
    closing: watch::Sender<bool>,
}

impl IngressServer {
    pub fn new(state: Arc<AppState>) -> Result<Self> {
        let server = &state.config.server;
        let upstream = Arc::new(UpstreamProxy::new(
            &server.upstream_addr,
            &state.config.hardening.bypass_header,
            Arc::clone(&state.metrics),
        )?);
        let tls = match (&server.tls_cert_path, &server.tls_key_path) {
            (Some(cert), Some(key)) => Some(Arc::new(Certificate::load(cert, key)?)),
            (None, None) => None,
            _ => {
                return Err(DaedalusError::Config(
                    "tls_cert_path and tls_key_path must be set together".to_string(),
                ))
            }
        };
        let trusted_proxies = AddressRanges::parse("trusted_proxies", &server.trusted_proxies)?;
        let exemptions = Arc::new(Exemptions::new(&state.config.exemptions)?);
        Ok(Self {
            state,
            exemptions,
            upstream,
            tls,
            trusted_proxies,
            closing: watch::Sender::new(false),
        })
    }

    /// Serve on the configured address until `shutdown` completes.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let server = &self.state.config.server;
        let addr: SocketAddr = server.listen_addr.parse().map_err(|err| {
            DaedalusError::Config(format!(
                "invalid listen_addr `{}`: {}",
                server.listen_addr, err
            ))
        })?;
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, upstream = %server.upstream_addr, tls = self.tls.is_some(), "DAEDALUS ingress listener started");
        self.serve(listener, shutdown).await;
        Ok(())
    }

    /// Accept connections from an already bound listener until `shutdown` completes, then
    /// let open requests finish.
    pub async fn serve(self, listener: TcpListener, shutdown: impl Future<Output = ()>) {
        ebpf_bridge::enable_saved_syn(&listener);
        let server = Arc::new(self);
        tokio::select! {
            () = Arc::clone(&server).accept(listener) => {}
            () = server.renew_certificate() => {}
            () = shutdown => {}
        }
        tracing::info!("shutting down");
        server.closing.send_replace(true);
        if timeout(DRAIN_TIMEOUT, server.closing.closed())
            .await
            .is_err()
        {
            tracing::warn!("closing connections that are still busy");
        }
    }

    /// Pick up a renewed certificate without a restart, which would forget all scores.
    async fn renew_certificate(&self) {
        let Some(tls) = &self.tls else {
            return std::future::pending().await;
        };
        loop {
            tokio::time::sleep(CERTIFICATE_CHECK).await;
            let tls = Arc::clone(tls);
            let renewed = tokio::task::spawn_blocking(move || tls.renew()).await;
            match renewed {
                Ok(Ok(true)) => tracing::info!("TLS certificate renewed"),
                Ok(Ok(false)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "new TLS certificate unusable; keeping the old one");
                }
                Err(err) => tracing::error!(error = %err, "TLS certificate check failed"),
            }
        }
    }

    async fn accept(self: Arc<Self>, listener: TcpListener) {
        let slots = &self.state.connection_slots;
        loop {
            let permit = Arc::clone(slots)
                .acquire_owned()
                .await
                .expect("connection semaphore is never closed");
            let (stream, peer_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    // Transient (aborted connection, fd exhaustion): keep serving.
                    tracing::warn!(error = %err, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let conn = ConnectionInfo {
                client_ip: peer_addr.ip().to_canonical(),
                is_tls: self.tls.is_some(),
                permit: Arc::new(permit),
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(err) = server.serve_connection(stream, peer_addr, conn).await {
                    tracing::debug!(error = %err, "ingress connection closed");
                }
            });
        }
    }

    async fn serve_connection(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        mut conn: ConnectionInfo,
    ) -> std::result::Result<(), BoxError> {
        stream.set_nodelay(true)?;
        if !self.trusted_proxies.contains(peer.ip()) {
            let tcp_meta = self.state.tcp_meta.lookup(peer);
            let tcp_meta = tcp_meta.or_else(|| ebpf_bridge::saved_syn(&stream));
            return self.serve_transport(stream, conn, tcp_meta).await;
        }
        let header = timeout(HANDSHAKE_TIMEOUT, proxy_protocol::read_header(stream)).await;
        let (stream, client) = header
            .map_err(BoxError::from)
            .and_then(|header| header.map_err(BoxError::from))
            .inspect_err(|err| tracing::warn!(%peer, error = %err, "no client address"))?;
        if let Some(client) = client {
            conn.client_ip = client.ip().to_canonical();
        }
        // The SYN came from the proxy and says nothing about the client.
        self.serve_transport(stream, conn, None).await
    }

    async fn serve_transport<S>(
        &self,
        stream: S,
        conn: ConnectionInfo,
        tcp_meta: Option<TcpMeta>,
    ) -> std::result::Result<(), BoxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(certificate) = &self.tls else {
            return self.serve_http(stream, conn, None, tcp_meta).await;
        };
        let (stream, ja4) = timeout(HANDSHAKE_TIMEOUT, async {
            let (stream, ja4) = tls::sniff_ja4(stream).await?;
            let stream = certificate.acceptor().accept(stream).await?;
            Ok::<_, std::io::Error>((stream, ja4))
        })
        .await??;
        self.serve_http(stream, conn, ja4, tcp_meta).await
    }

    async fn serve_http<S>(
        &self,
        stream: S,
        conn: ConnectionInfo,
        ja4: Option<String>,
        tcp_meta: Option<TcpMeta>,
    ) -> std::result::Result<(), BoxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut closing = self.closing.subscribe();
        let (stream, is_h2) = tokio::select! {
            sniffed = timeout(HANDSHAKE_TIMEOUT, tls::sniff_http2(stream)) => sniffed??,
            // Nothing was requested yet.
            () = closed(&mut closing) => return Ok(()),
        };
        let io = TokioIo::new(stream);
        let state = Arc::clone(&self.state);
        let upstream = Arc::clone(&self.upstream);
        let exemptions = Arc::clone(&self.exemptions);
        let svc = service_fn(move |req: Request<Incoming>| {
            let (state, upstream) = (Arc::clone(&state), Arc::clone(&upstream));
            let (conn, ja4) = (conn.clone(), ja4.clone());
            let exempt = exemptions.cover(conn.client_ip, req.uri().path());
            async move {
                if exempt {
                    state.metrics.exempt.inc();
                    let req = req.map(|body| body.map_err(BodyError::from).boxed_unsync());
                    return Ok(upstream.forward(req, &conn, false).await);
                }
                handle_request(req, conn, ja4, tcp_meta, state, upstream).await
            }
        });

        // hyper-util's GracefulShutdown does not support connections with upgrades.
        macro_rules! drive {
            ($conn:expr) => {{
                let mut conn = pin!($conn);
                tokio::select! {
                    done = conn.as_mut() => done?,
                    () = closed(&mut closing) => {
                        conn.as_mut().graceful_shutdown();
                        conn.await?;
                    }
                }
            }};
        }
        if is_h2 {
            drive!(http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .keep_alive_interval(H2_KEEP_ALIVE)
                .serve_connection(io, svc));
        } else {
            drive!(http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(io, svc)
                .with_upgrades());
        }
        Ok(())
    }
}

/// Completes once the server is shutting down.
async fn closed(closing: &mut watch::Receiver<bool>) {
    let _ = closing.wait_for(|closing| *closing).await;
}

async fn handle_request(
    req: Request<Incoming>,
    conn: ConnectionInfo,
    ja4: Option<String>,
    tcp_meta: Option<TcpMeta>,
    state: Arc<AppState>,
    upstream: Arc<UpstreamProxy>,
) -> std::result::Result<Response<ProxyBody>, std::convert::Infallible> {
    let path = req.uri().path().to_string();

    if path == "/robots.txt" && matches!(*req.method(), Method::GET | Method::HEAD) {
        return Ok(serve_robots_txt(req, &conn, &upstream).await);
    }

    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    let user_agent = req
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let bypass_authenticated = state.bypass.is_authorized(&headers);
    let actor_id = FingerprintExtractor::build_actor_id(conn.client_ip, ja4, &headers, None);
    let ja4h = FingerprintExtractor::compute_ja4h(req.method().as_str(), req.version(), &headers);

    let bot_status = if bypass_authenticated {
        daedalus_core::BotVerificationStatus::NotBot
    } else {
        state
            .bot_verifier
            .verify(conn.client_ip, user_agent.as_deref())
            .await
    };

    let (parts, body) = req.into_parts();
    let (body, inspected) =
        if bypass_authenticated || !is_inspectable(&parts.method, &parts.headers) {
            let streamed = body.map_err(BodyError::from).boxed_unsync();
            (streamed, Bytes::new())
        } else {
            match timeout(BODY_READ_TIMEOUT, body.collect()).await {
                Ok(Ok(collected)) => {
                    let bytes = collected.to_bytes();
                    (full_body(bytes.clone()), bytes)
                }
                _ => return Ok(build_bytes_response(400, Vec::new(), Vec::new())),
            }
        };
    let req = Request::from_parts(parts, body);

    let ctx = Arc::new(RequestContext {
        client_ip: conn.client_ip,
        actor_id,
        method: req.method().as_str().to_string(),
        beacon_verified: is_issued_beacon(&state.crypto, &path),
        labyrinth_url: state.crypto.contains_issued_slug(&path),
        path,
        query: req.uri().query().map(ToOwned::to_owned),
        user_agent,
        headers,
        body: inspected,
        tcp_meta,
        bot_status,
        bypass_authenticated,
        received_at: Instant::now(),
    });

    if bypass_authenticated {
        return Ok(upstream.forward(req, &conn, false).await);
    }

    let enforcement = state.controls.level();
    let now_unix = Utc::now().timestamp().unsigned_abs();
    if enforcement != Enforcement::Monitor
        && ctx.path == CLEARANCE_PATH
        && req.method() == Method::POST
    {
        return Ok(redeem_clearance(req, &ctx, &state, conn.is_tls, now_unix).await);
    }

    let decision = state.detection.evaluate_request(&ctx).await;
    let is_crawler = ctx.bot_status.is_verified_official();
    let rule = state.controls.rule(&ctx.actor_id).filter(|_| !is_crawler);
    let (enforcement, proposal) = match (rule, decision.action) {
        (None, proposal) => (enforcement, proposal),
        (Some(ManualRule::Allow), proposal) => (Enforcement::Monitor, proposal),
        (Some(ManualRule::Trap), proposal @ DefenseAction::RouteToLabyrinth { .. }) => {
            (Enforcement::Full, proposal)
        }
        (Some(ManualRule::Trap), _) => {
            let proposal = DefenseAction::RouteToLabyrinth {
                profile: LabyrinthProfile::InfiniteHtmlCrawler,
                trickle_ms: state.config.labyrinth.default_trickle_delay_ms,
            };
            (Enforcement::Full, proposal)
        }
    };
    let profile = match proposal {
        DefenseAction::RouteToLabyrinth { profile, .. } => {
            Some(state.labyrinth.resolve_profile(profile, &ctx))
        }
        _ => None,
    };
    let action = match (enforcement, proposal) {
        (_, action @ DefenseAction::ForwardToUpstream { .. }) => action,
        (Enforcement::Monitor, _) => FORWARD,
        (Enforcement::Full, action @ DefenseAction::RouteToLabyrinth { .. }) => action,
        // Solving the challenge buys access for a while. Detection continues, so at full
        // enforcement an actor that keeps misbehaving still ends up in the labyrinth.
        _ if state.labyrinth.wasm_pow.is_cleared(&ctx, now_unix) => FORWARD,
        (_, action @ DefenseAction::ServeWasmPow { .. }) => action,
        (Enforcement::Challenge, DefenseAction::RouteToLabyrinth { .. }) => {
            DefenseAction::ServeWasmPow {
                difficulty_bits: state.detection.pow_difficulty_bits(decision.score),
            }
        }
    };

    let response = match action.clone() {
        // The stylesheet itself is irrelevant; it must be refetched with every page.
        _ if ctx.beacon_verified => {
            let headers = [("content-type", "text/css"), ("cache-control", "no-store")]
                .map(|(k, v)| (k.to_string(), v.to_string()));
            build_bytes_response(200, headers.into(), Vec::new())
        }
        DefenseAction::ForwardToUpstream {
            inject_tripwires: false,
            ..
        } => {
            let resp = upstream.forward(req, &conn, false).await;
            let elapsed = ctx.received_at.elapsed();
            state.metrics.forward_seconds.observe(elapsed);
            resp
        }
        DefenseAction::ForwardToUpstream { .. } => {
            let resp = upstream.forward(req, &conn, true).await;
            let elapsed = ctx.received_at.elapsed();
            state.metrics.forward_seconds.observe(elapsed);
            let content_type = resp.headers().get(CONTENT_TYPE);
            let summary = ResponseSummary {
                status: resp.status().as_u16(),
                content_type: content_type
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_ascii_lowercase),
            };
            state.detection.observe_response(&ctx, &summary);
            let token = issue_token(&state.crypto, &ctx.actor_id.canonical_key());
            let detection = Arc::clone(&state.detection);
            response_tap::instrument(resp, Arc::clone(&ctx), detection, &token)
        }
        DefenseAction::ServeWasmPow { difficulty_bits } => {
            // A challenged scanner receives no more backend 404s. Count its misses here so
            // that it moves on to the labyrinth instead of filtering out one uniform page.
            let miss = ResponseSummary {
                status: 404,
                content_type: None,
            };
            state.detection.observe_response(&ctx, &miss);
            let pow = state
                .labyrinth
                .wasm_pow
                .render_challenge(&ctx, difficulty_bits, now_unix);
            labyrinth_response(pow, &ctx, &state, 0)
        }
        DefenseAction::RouteToLabyrinth {
            profile,
            trickle_ms,
        } => {
            let profile = state.labyrinth.resolve_profile(profile, &ctx);
            match state.labyrinth.dispatch(profile, &ctx).await {
                Ok(resp) => labyrinth_response(resp, &ctx, &state, trickle_ms),
                Err(err) => {
                    tracing::error!(error = %err, "labyrinth generation failed");
                    build_bytes_response(500, Vec::new(), b"internal error".to_vec())
                }
            }
        }
    };

    let severity = match decision.mode {
        DefenseMode::TransparentPass => EventSeverity::Info,
        DefenseMode::ShadowObservation => EventSeverity::Low,
        DefenseMode::SoftFriction => EventSeverity::Medium,
        DefenseMode::CognitiveLabyrinth => EventSeverity::High,
    };
    state.telemetry.emit_ttp(TtpEvent {
        timestamp: Utc::now(),
        severity,
        actor_key: ctx.actor_id.canonical_key(),
        client_ip: ctx.client_ip.to_string(),
        ja4h,
        tcp: ctx.tcp_meta,
        user_agent: ctx.user_agent.clone(),
        method: ctx.method.clone(),
        path: ctx.path.clone(),
        mode: decision.mode,
        score: decision.score,
        signals: decision.signals,
        action,
        rule,
        status: response.status().as_u16(),
        sample_rate: 1,
        profile,
    });

    Ok(response)
}

/// Exchange a solved Proof-of-Work challenge for the clearance cookie.
async fn redeem_clearance(
    req: Request<ProxyBody>,
    ctx: &RequestContext,
    state: &AppState,
    secure: bool,
    now_unix: u64,
) -> Response<ProxyBody> {
    let body = Limited::new(req.into_body(), MAX_SOLUTION).collect();
    let solution = match timeout(BODY_READ_TIMEOUT, body).await {
        Ok(Ok(body)) => body.to_bytes(),
        _ => Bytes::new(),
    };
    let cookie = std::str::from_utf8(&solution).ok().and_then(|solution| {
        let pow = &state.labyrinth.wasm_pow;
        pow.redeem(&ctx.actor_id, solution, now_unix, secure)
    });
    let result = if cookie.is_some() {
        &state.metrics.pow_solved
    } else {
        &state.metrics.pow_rejected
    };
    result.inc();
    let mut headers = vec![("cache-control".to_string(), "no-store".to_string())];
    let status = if cookie.is_some() { 204 } else { 400 };
    headers.extend(cookie.map(|cookie| ("set-cookie".to_string(), cookie)));
    build_bytes_response(status, headers, Vec::new())
}

/// Turn a synthetic response into a paced HTTP response that resembles the backend.
fn labyrinth_response(
    resp: LabyrinthResponse,
    ctx: &RequestContext,
    state: &AppState,
    trickle_ms: u64,
) -> Response<ProxyBody> {
    let mut headers = resp.headers;
    if let Some(encoding) = resp.content_encoding {
        headers.push(("content-encoding".to_string(), encoding));
    }
    // Keep fakes out of every cache: they must not outlive the actor's score.
    headers.push(("cache-control".to_string(), "no-store".to_string()));
    if !headers.iter().any(|(name, _)| name == "server") {
        let server = state.mimicry.server_header.clone();
        headers.extend(server.map(|value| ("server".to_string(), value)));
    }
    let stream = state
        .labyrinth
        .trickle
        .stream(&ctx.actor_id, resp.body, trickle_ms)
        .map(|chunk| Ok(Frame::data(chunk)));
    build_bytes_response(resp.status, headers, Vec::new())
        .map(|_| StreamBody::new(stream).boxed_unsync())
}

/// Whether a request body is small and structured enough to buffer for detection.
fn is_inspectable(method: &Method, headers: &HeaderMap) -> bool {
    let text = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let is_structured = text(CONTENT_TYPE)
        .is_some_and(|c| c.contains("json") || c.starts_with("application/x-www-form-urlencoded"));
    let is_small = text(CONTENT_LENGTH)
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|len| len <= MAX_INSPECTED_BODY);
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && is_structured
        && is_small
        && !headers.contains_key(CONTENT_ENCODING)
}

/// The site's own `robots.txt` extended with the trap rules.
async fn serve_robots_txt(
    req: Request<Incoming>,
    conn: &ConnectionInfo,
    upstream: &UpstreamProxy,
) -> Response<ProxyBody> {
    let mut plain = Request::new(full_body(""));
    *plain.uri_mut() = req.uri().clone();
    for name in [hyper::header::HOST, hyper::header::USER_AGENT] {
        if let Some(value) = req.headers().get(&name) {
            plain.headers_mut().insert(name, value.clone());
        }
    }
    let resp = upstream.forward(plain, conn, true).await;
    let original = if resp.status() == StatusCode::OK {
        let body = Limited::new(resp.into_body(), MAX_ROBOTS_TXT).collect();
        let bytes = body.await.map(|b| b.to_bytes()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        String::new()
    };
    let content_type = "text/plain; charset=utf-8".to_string();
    build_bytes_response(
        200,
        vec![("content-type".to_string(), content_type)],
        merge_robots_txt(&original).into_bytes(),
    )
}

fn build_bytes_response(
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> Response<ProxyBody> {
    let mut builder =
        Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    builder.body(full_body(body)).unwrap_or_else(|_| {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(full_body(""))
            .expect("fallback response")
    })
}
