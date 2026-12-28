//! Streams upstream responses through the tripwire injector and ID harvester.

use std::io::Write;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::Bytes;
use daedalus_core::types::{BodyFacts, RequestContext};
use daedalus_detect::extract::{emitted_id, words, JsonEvent, JsonScanner};
use daedalus_detect::DetectionPipeline;
use flate2::write::{GzEncoder, MultiGzDecoder};
use flate2::Compression;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
};
use hyper::{Response, StatusCode};

use crate::html_injector::{csp_allows_beacon, HtmlTripwireInjector};
use crate::upstream::{BodyError, ProxyBody};

/// Instrument HTML and JSON responses. Anything else passes through untouched.
///
/// Facts are recorded before the bytes that reveal them are released, so a client can
/// never use an ID ahead of its provenance record.
pub fn instrument(
    resp: Response<ProxyBody>,
    ctx: Arc<RequestContext>,
    detection: Arc<DetectionPipeline>,
    token: &str,
) -> Response<ProxyBody> {
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_html = content_type.starts_with("text/html") && !content_type.contains("utf-16");
    let is_json = content_type.contains("json");
    let gzip = match resp.headers().get(CONTENT_ENCODING).map(|v| v.as_bytes()) {
        None | Some(b"identity") => false,
        Some(b"gzip") => true,
        Some(_) => return resp,
    };
    let partial = matches!(
        resp.status(),
        StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED | StatusCode::SWITCHING_PROTOCOLS
    );
    if partial || !(is_html || is_json) {
        return resp;
    }

    let (mut parts, body) = resp.into_parts();
    let kind = if is_html {
        parts.headers.remove(CONTENT_LENGTH);
        parts.headers.remove(ACCEPT_RANGES);
        if ctx.method == "HEAD" {
            return Response::from_parts(parts, body);
        }
        let beacon = parts
            .headers
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .all(|v| v.to_str().is_ok_and(csp_allows_beacon));
        Kind::Html {
            injector: Some(Box::new(HtmlTripwireInjector::new(
                token, &ctx.path, beacon,
            ))),
            encoder: gzip.then(|| GzEncoder::new(Vec::new(), Compression::fast())),
        }
    } else {
        Kind::Json {
            scanner: JsonScanner::default(),
            is_error: parts.status.as_u16() >= 400,
        }
    };
    let tap = TapBody {
        inner: body,
        decoder: gzip.then(|| MultiGzDecoder::new(Vec::new())),
        kind,
        trailers: None,
        ctx,
        detection,
    };
    Response::from_parts(parts, tap.boxed_unsync())
}

enum Kind {
    Html {
        /// `None` once the document has been completed.
        injector: Option<Box<HtmlTripwireInjector>>,
        encoder: Option<GzEncoder<Vec<u8>>>,
    },
    Json {
        scanner: JsonScanner,
        is_error: bool,
    },
}

struct TapBody {
    inner: ProxyBody,
    decoder: Option<MultiGzDecoder<Vec<u8>>>,
    kind: Kind,
    trailers: Option<Frame<Bytes>>,
    ctx: Arc<RequestContext>,
    detection: Arc<DetectionPipeline>,
}

impl TapBody {
    fn on_data(&mut self, data: Bytes) -> Result<Bytes, BodyError> {
        let plain = match &mut self.decoder {
            Some(decoder) => {
                let decoded = decoder.write_all(&data).and_then(|()| decoder.flush());
                match (decoded, &self.kind) {
                    (Ok(()), _) => Bytes::from(std::mem::take(decoder.get_mut())),
                    // JSON is only observed: never break a response we cannot read.
                    (Err(_), Kind::Json { .. }) => return Ok(data),
                    (Err(err), Kind::Html { .. }) => return Err(err.into()),
                }
            }
            None => data.clone(),
        };
        let (output, facts) = match &mut self.kind {
            Kind::Html { injector, encoder } => {
                let Some(injector) = injector else {
                    return Ok(Bytes::new());
                };
                let (html, facts) = injector.write(&plain)?;
                (encode(encoder, html)?, facts)
            }
            Kind::Json { scanner, is_error } => (data, scan_json(scanner, &plain, *is_error)),
        };
        self.detection.observe_body(&self.ctx, &facts);
        Ok(output)
    }

    /// Bytes still owed to the client once the upstream body is complete.
    fn finish(&mut self) -> Result<Bytes, BodyError> {
        let Kind::Html { injector, encoder } = &mut self.kind else {
            return Ok(Bytes::new());
        };
        let Some(injector) = injector.take() else {
            return Ok(Bytes::new());
        };
        let (html, facts) = injector.end()?;
        let output = match encoder.take() {
            Some(mut gz) => {
                gz.write_all(&html)?;
                gz.finish()?.into()
            }
            None => html.into(),
        };
        self.detection.observe_body(&self.ctx, &facts);
        Ok(output)
    }
}

fn encode(encoder: &mut Option<GzEncoder<Vec<u8>>>, html: Vec<u8>) -> std::io::Result<Bytes> {
    let Some(gz) = encoder else {
        return Ok(html.into());
    };
    if html.is_empty() {
        return Ok(Bytes::new());
    }
    gz.write_all(&html)?;
    // Flush per chunk so progressively rendered pages stay progressive.
    gz.flush()?;
    Ok(std::mem::take(gz.get_mut()).into())
}

fn scan_json(scanner: &mut JsonScanner, data: &[u8], is_error: bool) -> BodyFacts {
    let mut facts = BodyFacts::default();
    scanner.push(data, |event| match event {
        JsonEvent::Key(key) if is_error => facts.error_tokens.extend(words(key)),
        JsonEvent::Key(_) => {}
        JsonEvent::Value {
            key,
            value,
            is_string,
        } => {
            facts.id_hashes.extend(emitted_id(key, value));
            if is_error && is_string {
                facts.error_tokens.extend(words(value));
            }
        }
    });
    facts
}

impl Body for TapBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        loop {
            if let Some(trailers) = self.trailers.take() {
                return Poll::Ready(Some(Ok(trailers)));
            }
            let output = match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => self.on_data(data),
                    Err(trailers) => {
                        self.trailers = Some(trailers);
                        self.finish()
                    }
                },
                Some(Err(err)) => return Poll::Ready(Some(Err(err))),
                None => match self.finish() {
                    Ok(rest) if rest.is_empty() => return Poll::Ready(None),
                    other => other,
                },
            };
            match output {
                Ok(bytes) if bytes.is_empty() => continue,
                Ok(bytes) => return Poll::Ready(Some(Ok(Frame::data(bytes)))),
                Err(err) => {
                    tracing::warn!(error = %err, "response instrumentation failed");
                    return Poll::Ready(Some(Err(err)));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self.kind {
            Kind::Json { .. } => self.trailers.is_none() && self.inner.is_end_stream(),
            Kind::Html { .. } => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self.kind {
            Kind::Json { .. } => self.inner.size_hint(),
            Kind::Html { .. } => SizeHint::default(),
        }
    }
}
