use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::events::CanaryHitEvent;
use daedalus_core::traits::TelemetrySink;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

/// Standalone HTTP listener capturing external use of honey-tokens and webhook
/// URLs embedded by `daedalus-labyrinth::js_poison`, correlating hits back to
/// the originating `actor_id` via `CryptoContext::decode_and_verify_canary`.
pub struct CanaryCatcherServer {
    listen_addr: String,
    crypto: Arc<CryptoContext>,
    telemetry: Arc<dyn TelemetrySink>,
}

impl CanaryCatcherServer {
    pub fn new(
        listen_addr: String,
        crypto: Arc<CryptoContext>,
        telemetry: Arc<dyn TelemetrySink>,
    ) -> Self {
        Self {
            listen_addr,
            crypto,
            telemetry,
        }
    }

    pub async fn run(self) -> Result<()> {
        let addr: SocketAddr = self.listen_addr.parse().map_err(|err| {
            DaedalusError::Config(format!(
                "invalid canary_listen_addr `{}`: {}",
                self.listen_addr, err
            ))
        })?;
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, "canary catcher listener started");

        loop {
            let (stream, peer_addr) = listener.accept().await?;
            let crypto = Arc::clone(&self.crypto);
            let telemetry = Arc::clone(&self.telemetry);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let crypto = Arc::clone(&crypto);
                    let telemetry = Arc::clone(&telemetry);
                    async move { handle_canary_request(req, peer_addr, crypto, telemetry).await }
                });
                if let Err(err) = http1::Builder::new().serve_connection(io, svc).await {
                    tracing::debug!(error = %err, "canary connection closed with error");
                }
            });
        }
    }
}

async fn handle_canary_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    crypto: Arc<CryptoContext>,
    telemetry: Arc<dyn TelemetrySink>,
) -> std::result::Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    let user_agent = req
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    // Extract candidate token from final path segment or `token` header.
    let candidate = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty());

    if let Some(token) = candidate {
        if let Some((actor_key, canary_kind)) = crypto.decode_and_verify_canary(token) {
            telemetry
                .emit_canary_hit(CanaryHitEvent {
                    timestamp: Utc::now(),
                    canary_kind,
                    attributed_actor_key: actor_key,
                    source_ip: peer_addr.ip().to_string(),
                    request_path: path,
                    user_agent,
                })
                .await;
        }
    }

    // TODO (Phase 4): Also decode Authorization/query-param honey-tokens and add DNS listener.
    let resp = Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from_static(b"not found")))
        .expect("static response must build");
    Ok(resp)
}
