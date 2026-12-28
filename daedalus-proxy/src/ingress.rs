use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::events::{EventSeverity, TtpEvent};
use daedalus_core::types::{DefenseAction, DefenseMode, RequestContext};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::fingerprint::FingerprintExtractor;
use crate::html_injector::HtmlTripwireInjector;
use crate::tls;
use crate::upstream::{full_body, ConnectionInfo, ProxyBody, UpstreamProxy};
use crate::AppState;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Time allowed for the TLS handshake and protocol detection (slowloris guard).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const H2_KEEP_ALIVE: Duration = Duration::from_secs(30);

/// Plane 2 ingress server orchestrating the full 5-plane pipeline per request:
/// `TCP/TLS -> Bypass -> VerifiedBot -> JA4/JA4H + eBPF meta -> DetectionPipeline -> Action -> Telemetry`.
pub struct IngressServer {
    state: Arc<AppState>,
    upstream: Arc<UpstreamProxy>,
    tls: Option<TlsAcceptor>,
}

impl IngressServer {
    pub fn new(state: Arc<AppState>) -> Result<Self> {
        let server = &state.config.server;
        let upstream = Arc::new(UpstreamProxy::new(
            &server.upstream_addr,
            &state.config.hardening.bypass_header,
        )?);
        let tls = match (&server.tls_cert_path, &server.tls_key_path) {
            (Some(cert), Some(key)) => Some(tls::load_acceptor(cert, key)?),
            (None, None) => None,
            _ => {
                return Err(DaedalusError::Config(
                    "tls_cert_path and tls_key_path must be set together".to_string(),
                ))
            }
        };
        Ok(Self {
            state,
            upstream,
            tls,
        })
    }

    pub async fn run(self) -> Result<()> {
        let server = &self.state.config.server;
        let addr: SocketAddr = server.listen_addr.parse().map_err(|err| {
            DaedalusError::Config(format!(
                "invalid listen_addr `{}`: {}",
                server.listen_addr, err
            ))
        })?;
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, upstream = %server.upstream_addr, tls = self.tls.is_some(), "DAEDALUS ingress listener started");
        self.serve(listener).await
    }

    /// Accept connections from an already bound listener.
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let slots = Arc::new(Semaphore::new(self.state.config.limits.max_connections));
        let server = Arc::new(self);

        loop {
            let permit = Arc::clone(&slots)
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
                is_tls: server.tls.is_some(),
                permit: Arc::new(permit),
            };
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                if let Err(err) = server.serve_connection(stream, conn).await {
                    tracing::debug!(error = %err, "ingress connection closed");
                }
            });
        }
    }

    async fn serve_connection(
        &self,
        stream: TcpStream,
        conn: ConnectionInfo,
    ) -> std::result::Result<(), BoxError> {
        stream.set_nodelay(true)?;
        let Some(acceptor) = &self.tls else {
            return self.serve_http(stream, conn, None).await;
        };
        let (stream, ja4) = timeout(HANDSHAKE_TIMEOUT, async {
            let (stream, ja4) = tls::sniff_ja4(stream).await?;
            Ok::<_, std::io::Error>((acceptor.accept(stream).await?, ja4))
        })
        .await??;
        self.serve_http(stream, conn, ja4).await
    }

    async fn serve_http<S>(
        &self,
        stream: S,
        conn: ConnectionInfo,
        ja4: Option<String>,
    ) -> std::result::Result<(), BoxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (stream, is_h2) = timeout(HANDSHAKE_TIMEOUT, tls::sniff_http2(stream)).await??;
        let io = TokioIo::new(stream);
        let state = Arc::clone(&self.state);
        let upstream = Arc::clone(&self.upstream);
        let svc = service_fn(move |req: Request<Incoming>| {
            let (state, upstream) = (Arc::clone(&state), Arc::clone(&upstream));
            let (conn, ja4) = (conn.clone(), ja4.clone());
            async move { handle_request(req, conn, ja4, state, upstream).await }
        });

        if is_h2 {
            http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .keep_alive_interval(H2_KEEP_ALIVE)
                .serve_connection(io, svc)
                .await?;
        } else {
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(io, svc)
                .with_upgrades()
                .await?;
        }
        Ok(())
    }
}

async fn handle_request(
    req: Request<Incoming>,
    conn: ConnectionInfo,
    ja4: Option<String>,
    state: Arc<AppState>,
    upstream: Arc<UpstreamProxy>,
) -> std::result::Result<Response<ProxyBody>, std::convert::Infallible> {
    let path = req.uri().path().to_string();

    if path == "/robots.txt" {
        return Ok(build_bytes_response(
            200,
            vec![(
                "content-type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            HtmlTripwireInjector::robots_txt().into_bytes(),
        ));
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
    let tcp_meta = state.tcp_meta.lookup(conn.client_ip);
    let actor_id = FingerprintExtractor::build_actor_id(conn.client_ip, ja4, &headers, None);

    let bot_status = if bypass_authenticated {
        daedalus_core::BotVerificationStatus::NotBot
    } else {
        state
            .bot_verifier
            .verify(conn.client_ip, user_agent.as_deref())
            .await
    };

    let ctx = RequestContext {
        client_ip: conn.client_ip,
        actor_id,
        method: req.method().as_str().to_string(),
        path: path.clone(),
        query: req.uri().query().map(ToOwned::to_owned),
        user_agent,
        headers,
        tcp_meta,
        bot_status,
        bypass_authenticated,
        received_at: Instant::now(),
    };

    if bypass_authenticated {
        return Ok(upstream.forward(req, &conn).await);
    }

    let decision = state.detection.evaluate_request(&ctx).await;

    let (response, profile) = match decision.action.clone() {
        DefenseAction::ForwardToUpstream { .. } => (upstream.forward(req, &conn).await, None),
        DefenseAction::ServeWasmPow { difficulty_bits } => {
            let pow = state
                .labyrinth
                .wasm_pow
                .render_challenge(&ctx.actor_id, difficulty_bits);
            (
                build_bytes_response(pow.status, pow.headers, pow.body),
                None,
            )
        }
        DefenseAction::RouteToLabyrinth { profile, .. } => {
            match state.labyrinth.dispatch(profile, &ctx).await {
                Ok(lab_resp) => (
                    build_bytes_response(lab_resp.status, lab_resp.headers, lab_resp.body),
                    Some(profile),
                ),
                Err(err) => {
                    tracing::error!(error = %err, "labyrinth generation failed");
                    (
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(full_body("internal error"))
                            .expect("static response"),
                        Some(profile),
                    )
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
    state
        .telemetry
        .emit_ttp(TtpEvent {
            timestamp: Utc::now(),
            severity,
            actor_key: ctx.actor_id.canonical_key(),
            client_ip: ctx.client_ip.to_string(),
            method: ctx.method,
            path: ctx.path,
            mode: decision.mode,
            score: decision.score,
            signals: decision.signals,
            action: decision.action,
            profile,
        })
        .await;

    Ok(response)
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
