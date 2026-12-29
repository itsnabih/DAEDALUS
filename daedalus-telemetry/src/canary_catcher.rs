use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use daedalus_core::config::CanaryConfig;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::events::CanaryHitEvent;
use daedalus_core::honey::HoneyForge;
use daedalus_core::traits::TelemetrySink;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;

use crate::dns;

const MAX_CONNECTIONS: usize = 1024;
const MAX_BODY: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Tolerate failing sockets without spinning.
const ERROR_PAUSE: Duration = Duration::from_millis(50);

/// Out-of-band listeners noticing honey-tokens used from anywhere: an HTTP endpoint and,
/// if configured, an authoritative DNS server for the canary zone.
pub struct CanaryCatcherServer {
    listen_addr: String,
    config: CanaryConfig,
    honey: Arc<HoneyForge>,
    telemetry: Arc<dyn TelemetrySink>,
}

impl CanaryCatcherServer {
    pub fn new(
        listen_addr: String,
        config: CanaryConfig,
        honey: Arc<HoneyForge>,
        telemetry: Arc<dyn TelemetrySink>,
    ) -> Self {
        Self {
            listen_addr,
            config,
            honey,
            telemetry,
        }
    }

    pub async fn run(self) -> Result<()> {
        let listener = TcpListener::bind(parse_addr("canary_listen_addr", &self.listen_addr)?);
        let listener = listener.await?;
        tracing::info!(addr = %self.listen_addr, "canary HTTP listener started");
        let dns = match &self.config.dns_listen_addr {
            Some(addr) => {
                let socket = UdpSocket::bind(parse_addr("canary.dns_listen_addr", addr)?).await?;
                tracing::info!(%addr, "canary DNS listener started");
                Some(socket)
            }
            None => None,
        };
        self.serve(listener, dns).await;
        Ok(())
    }

    /// Serve already bound sockets forever.
    pub async fn serve(self, http: TcpListener, dns: Option<UdpSocket>) {
        let server = Arc::new(self);
        let dns_server = Arc::clone(&server);
        let dns = async move {
            match dns {
                Some(socket) => dns_server.serve_dns(socket).await,
                None => std::future::pending().await,
            }
        };
        tokio::join!(server.serve_http(http), dns);
    }

    async fn serve_http(self: Arc<Self>, listener: TcpListener) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let permit = Arc::clone(&slots)
                .acquire_owned()
                .await
                .expect("connection semaphore is never closed");
            let (stream, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(error = %err, "canary accept failed");
                    tokio::time::sleep(ERROR_PAUSE).await;
                    continue;
                }
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                let service = service_fn(move |req: Request<Incoming>| {
                    let server = Arc::clone(&server);
                    async move { Ok::<_, std::convert::Infallible>(server.answer(req, peer).await) }
                });
                let conn = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(READ_TIMEOUT)
                    .serve_connection(TokioIo::new(stream), service);
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "canary connection closed with error");
                }
            });
        }
    }

    async fn answer(&self, req: Request<Incoming>, peer: SocketAddr) -> Response<Full<Bytes>> {
        let (parts, body) = req.into_parts();
        // Tokens may be anywhere: URL, any header, or the body.
        let mut text = parts.uri.to_string();
        for value in parts.headers.values() {
            text.push(' ');
            text.push_str(&String::from_utf8_lossy(value.as_bytes()));
        }
        let body = tokio::time::timeout(READ_TIMEOUT, Limited::new(body, MAX_BODY).collect());
        if let Ok(Ok(body)) = body.await {
            text.push(' ');
            text.push_str(&String::from_utf8_lossy(&body.to_bytes()));
        }
        let user_agent = parts.headers.get(hyper::header::USER_AGENT);
        let user_agent = user_agent.and_then(|v| v.to_str().ok()).map(str::to_owned);
        self.report(&text, "http", peer.ip(), parts.uri.path(), user_agent);

        let mut response = Response::new(Full::new(Bytes::from_static(b"not found")));
        *response.status_mut() = StatusCode::NOT_FOUND;
        response
    }

    async fn serve_dns(&self, socket: UdpSocket) {
        let zone = self.config.dns_zone.as_deref().unwrap_or_default();
        let mut buf = [0u8; 512];
        loop {
            let (len, peer) = match socket.recv_from(&mut buf).await {
                Ok(received) => received,
                Err(err) => {
                    tracing::debug!(error = %err, "canary DNS receive failed");
                    tokio::time::sleep(ERROR_PAUSE).await;
                    continue;
                }
            };
            let Some(query) = dns::Query::parse(&buf[..len]) else {
                continue;
            };
            let in_zone = query.is_within(zone);
            if in_zone {
                self.report(&query.name, "dns", peer.ip(), &query.name, None);
            }
            let reply = query.reply(in_zone, self.config.dns_answer);
            if let Err(err) = socket.send_to(&reply, peer).await {
                tracing::debug!(error = %err, "canary DNS reply failed");
            }
        }
    }

    fn report(
        &self,
        text: &str,
        channel: &str,
        source: IpAddr,
        path: &str,
        user_agent: Option<String>,
    ) {
        for found in self.honey.identify(text) {
            tracing::warn!(
                kind = %found.kind,
                source = %source,
                actor = found.actor_key.as_deref().unwrap_or("unknown"),
                "honey-token used"
            );
            self.telemetry.emit_canary_hit(CanaryHitEvent {
                timestamp: Utc::now(),
                canary_kind: found.kind,
                token: found.token,
                attributed_actor_key: found.actor_key,
                channel: channel.to_string(),
                source_ip: source.to_string(),
                request_path: path.to_string(),
                user_agent: user_agent.clone(),
            });
        }
    }
}

fn parse_addr(name: &str, value: &str) -> Result<SocketAddr> {
    value
        .parse()
        .map_err(|err| DaedalusError::Config(format!("invalid {name} `{value}`: {err}")))
}
