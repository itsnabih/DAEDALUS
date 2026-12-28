use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use daedalus_core::error::{DaedalusError, Result};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, COOKIE, HOST, UPGRADE};
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::sync::OwnedSemaphorePermit;

/// Streaming body returned to clients (either piped from upstream or synthesized).
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Headers that only apply to a single connection (RFC 9110 §7.6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Client-supplied address headers, never trusted (Blueprint §1, Zero-Trust on Headers).
const UNTRUSTED_FORWARDING: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

pub fn full_body(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn plain_response(status: StatusCode) -> Response<ProxyBody> {
    let mut resp = Response::new(full_body(status.canonical_reason().unwrap_or("error")));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// Facts about the downstream connection carried alongside each request.
#[derive(Clone)]
pub struct ConnectionInfo {
    pub client_ip: IpAddr,
    pub is_tls: bool,
    /// Held by upgraded tunnels so they keep counting towards the connection cap.
    pub permit: Arc<OwnedSemaphorePermit>,
}

/// Streaming reverse proxy to `upstream_addr`. Accepts HTTP/1.1 and HTTP/2 requests and
/// forwards them over a pooled HTTP/1.1 client without buffering bodies.
///
/// TODO (Phase 2): Hook `HtmlTripwireInjector` (`lol_html`) for `text/html` responses
/// and outbound JSON ID harvesting for `StateGraphEngine` (`application/json`).
pub struct UpstreamProxy {
    base: String,
    /// Bypass credential header; removed so the secret never reaches the backend.
    bypass_header: Option<HeaderName>,
    client: Client<HttpConnector, Incoming>,
}

impl UpstreamProxy {
    pub fn new(upstream_addr: &str, bypass_header: &str) -> Result<Self> {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(POOL_IDLE_TIMEOUT)
            .pool_timer(TokioTimer::new())
            .build(connector);

        Ok(Self {
            base: parse_base(upstream_addr)?,
            bypass_header: HeaderName::from_bytes(bypass_header.as_bytes()).ok(),
            client,
        })
    }

    /// Forward `req` upstream and stream the response back. Failures become 502/504.
    pub async fn forward(
        &self,
        mut req: Request<Incoming>,
        conn: &ConnectionInfo,
    ) -> Response<ProxyBody> {
        if req.method() == Method::CONNECT {
            return plain_response(StatusCode::METHOD_NOT_ALLOWED);
        }

        let upgrade = requested_upgrade(&req);
        let client_upgrade = upgrade.is_some().then(|| hyper::upgrade::on(&mut req));

        let path = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        let Ok(uri) = format!("{}{}", self.base, path).parse::<Uri>() else {
            return plain_response(StatusCode::BAD_REQUEST);
        };
        self.prepare_request_headers(&mut req, conn, upgrade.as_ref());
        *req.uri_mut() = uri;
        *req.version_mut() = Version::HTTP_11;

        let result = tokio::time::timeout(RESPONSE_HEAD_TIMEOUT, self.client.request(req)).await;
        let mut resp = match result {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                tracing::warn!(error = ?err, "upstream request failed");
                return plain_response(StatusCode::BAD_GATEWAY);
            }
            Err(_) => {
                tracing::warn!("upstream response timed out");
                return plain_response(StatusCode::GATEWAY_TIMEOUT);
            }
        };

        let switched = resp.headers().get(UPGRADE).cloned();
        strip_hop_by_hop(resp.headers_mut());

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(client_upgrade) = client_upgrade else {
                return plain_response(StatusCode::BAD_GATEWAY);
            };
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let permit = Arc::clone(&conn.permit);
            tokio::spawn(async move {
                let _permit = permit;
                match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok((down, up)) => {
                        let (mut down, mut up) = (TokioIo::new(down), TokioIo::new(up));
                        let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
                    }
                    Err(err) => tracing::debug!(error = %err, "protocol upgrade failed"),
                }
            });
            if let Some(protocol) = switched {
                set_upgrade(resp.headers_mut(), protocol);
            }
        }

        // hyper picks the wire version from the downstream connection.
        *resp.version_mut() = Version::HTTP_11;
        resp.map(|body| body.boxed())
    }

    fn prepare_request_headers(
        &self,
        req: &mut Request<Incoming>,
        conn: &ConnectionInfo,
        upgrade: Option<&HeaderValue>,
    ) {
        // HTTP/2 (and absolute-form HTTP/1.1) carry the host in the URI.
        let authority = req
            .uri()
            .authority()
            .and_then(|a| HeaderValue::from_str(a.as_str()).ok());
        let headers = req.headers_mut();

        strip_hop_by_hop(headers);
        for name in UNTRUSTED_FORWARDING {
            headers.remove(*name);
        }
        if let Some(name) = &self.bypass_header {
            headers.remove(name);
        }
        if let Some(host) = authority {
            headers.insert(HOST, host);
        }
        merge_cookies(headers);

        if let Some(host) = headers.get(HOST).cloned() {
            headers.insert("x-forwarded-host", host);
        }
        if let Ok(ip) = HeaderValue::from_str(&conn.client_ip.to_string()) {
            headers.insert("x-forwarded-for", ip);
        }
        let proto = if conn.is_tls { "https" } else { "http" };
        headers.insert("x-forwarded-proto", HeaderValue::from_static(proto));

        if let Some(protocol) = upgrade {
            set_upgrade(headers, protocol.clone());
        }
    }
}

/// Validate `upstream_addr` and normalize it to `http://authority[/prefix]`.
pub(crate) fn parse_base(upstream_addr: &str) -> Result<String> {
    let invalid = |why: &str| {
        DaedalusError::Config(format!("invalid upstream_addr `{upstream_addr}`: {why}"))
    };
    let uri: Uri = upstream_addr
        .parse()
        .map_err(|_| invalid("not a valid URI"))?;
    if uri.scheme_str() != Some("http") {
        return Err(invalid("only http:// upstreams are supported"));
    }
    let authority = uri.authority().ok_or_else(|| invalid("missing host"))?;
    Ok(format!(
        "http://{}{}",
        authority,
        uri.path().trim_end_matches('/')
    ))
}

fn set_upgrade(headers: &mut HeaderMap, protocol: HeaderValue) {
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, protocol);
}

fn connection_tokens(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
}

fn requested_upgrade<B>(req: &Request<B>) -> Option<HeaderValue> {
    let wants_upgrade = req.version() == Version::HTTP_11
        && connection_tokens(req.headers()).any(|t| t.eq_ignore_ascii_case("upgrade"));
    wants_upgrade
        .then(|| req.headers().get(UPGRADE).cloned())
        .flatten()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = connection_tokens(headers)
        .filter_map(|t| t.parse().ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}

/// HTTP/2 may split `Cookie` into several fields; HTTP/1.1 needs one (RFC 9113 §8.2.3).
fn merge_cookies(headers: &mut HeaderMap) {
    let values: Vec<&[u8]> = headers
        .get_all(COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    if values.len() < 2 {
        return;
    }
    if let Ok(merged) = HeaderValue::from_bytes(&values.join(&b"; "[..])) {
        headers.insert(COOKIE, merged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_is_validated_and_normalized() {
        assert_eq!(parse_base("http://a:80/").unwrap(), "http://a:80");
        assert_eq!(parse_base("http://a/x/").unwrap(), "http://a/x");
        assert!(parse_base("https://a").is_err());
        assert!(parse_base("127.0.0.1:8080").is_err());
    }

    #[test]
    fn connection_nominated_headers_are_stripped() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("close, X-Secret"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("x-keep", HeaderValue::from_static("1"));
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("x-keep"));
    }
}
