//! TLS termination and JA4 ClientHello fingerprinting.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use daedalus_core::error::{DaedalusError, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_rustls::TlsAcceptor;

use crate::fingerprint::hash12;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Upper bound on bytes buffered while waiting for a complete ClientHello.
const MAX_CLIENT_HELLO: usize = 64 * 1024;

/// The server certificate, replaceable while connections are served.
pub struct Certificate {
    cert_path: String,
    key_path: String,
    active: RwLock<Active>,
}

struct Active {
    /// Contents of both files.
    pem: (Vec<u8>, Vec<u8>),
    acceptor: TlsAcceptor,
}

impl Certificate {
    /// Load a PEM certificate chain and its private key.
    pub fn load(cert_path: &str, key_path: &str) -> Result<Self> {
        let pem = (read(cert_path)?, read(key_path)?);
        let acceptor = acceptor(&pem.0, &pem.1)?;
        Ok(Self {
            cert_path: cert_path.to_string(),
            key_path: key_path.to_string(),
            active: RwLock::new(Active { pem, acceptor }),
        })
    }

    /// Use the files again if they changed. Until both fit together, for example halfway
    /// through a renewal, the previous certificate stays in use.
    pub fn renew(&self) -> Result<bool> {
        let pem = (read(&self.cert_path)?, read(&self.key_path)?);
        if self.active().pem == pem {
            return Ok(false);
        }
        let acceptor = acceptor(&pem.0, &pem.1)?;
        *self.active.write().unwrap_or_else(PoisonError::into_inner) = Active { pem, acceptor };
        Ok(true)
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.active().acceptor.clone()
    }

    fn active(&self) -> RwLockReadGuard<'_, Active> {
        self.active.read().unwrap_or_else(PoisonError::into_inner)
    }
}

fn read(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path)
        .map_err(|err| DaedalusError::Config(format!("reading TLS material from {path}: {err}")))
}

/// An acceptor offering `h2` and `http/1.1`.
fn acceptor(cert: &[u8], key: &[u8]) -> Result<TlsAcceptor> {
    let fail = |what: &str, err: &dyn std::fmt::Display| {
        DaedalusError::Config(format!("unusable TLS {what}: {err}"))
    };
    let certs = CertificateDer::pem_slice_iter(cert)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| fail("certificate", &err))?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|err| fail("private key", &err))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key))
        .map_err(|err| fail("certificate", &err))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Stream that replays bytes consumed while sniffing before reading from `inner`.
pub struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Detect an HTTP/2 connection preface without consuming it.
pub async fn sniff_http2<S: AsyncRead + Unpin>(
    mut inner: S,
) -> io::Result<(PrefixedStream<S>, bool)> {
    let mut buf = BytesMut::with_capacity(1024);
    let is_h2 = loop {
        if buf.starts_with(H2_PREFACE) {
            break true;
        }
        if !H2_PREFACE.starts_with(&buf) || inner.read_buf(&mut buf).await? == 0 {
            break false;
        }
    };
    let prefix = buf.freeze();
    Ok((PrefixedStream { prefix, inner }, is_h2))
}

/// Compute the JA4 of the pending ClientHello without consuming it.
/// Malformed input yields `None` and is left for rustls to reject.
pub async fn sniff_ja4<S: AsyncRead + Unpin>(
    mut inner: S,
) -> io::Result<(PrefixedStream<S>, Option<String>)> {
    let mut buf = BytesMut::with_capacity(4096);
    let ja4 = loop {
        match extract_client_hello(&buf) {
            Hello::Complete(body) => break ja4(&body),
            Hello::Invalid => break None,
            Hello::Incomplete if buf.len() >= MAX_CLIENT_HELLO => break None,
            Hello::Incomplete => {
                if inner.read_buf(&mut buf).await? == 0 {
                    break None;
                }
            }
        }
    };
    let prefix = buf.freeze();
    Ok((PrefixedStream { prefix, inner }, ja4))
}

enum Hello {
    Complete(Vec<u8>),
    Incomplete,
    Invalid,
}

/// Reassemble the ClientHello body from one or more TLS handshake records.
fn extract_client_hello(mut data: &[u8]) -> Hello {
    let mut handshake = Vec::new();
    loop {
        if handshake.first().is_some_and(|&t| t != 1) {
            return Hello::Invalid;
        }
        if handshake.len() >= 4 {
            let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if let Some(body) = handshake.get(4..4 + len) {
                return Hello::Complete(body.to_vec());
            }
        }
        if data.first().is_some_and(|&t| t != 22) {
            return Hello::Invalid;
        }
        if data.len() < 5 {
            return Hello::Incomplete;
        }
        let len = usize::from(u16::from_be_bytes([data[3], data[4]]));
        if len == 0 {
            return Hello::Invalid;
        }
        let end = data.len().min(5 + len);
        handshake.extend_from_slice(&data[5..end]);
        data = &data[end..];
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// Decode a list of 16-bit values, skipping GREASE.
fn u16_list(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_be_bytes(*b))
        .filter(|v| !is_grease(*v))
        .collect()
}

fn hex_list(values: &[u16]) -> String {
    let parts: Vec<String> = values.iter().map(|v| format!("{v:04x}")).collect();
    parts.join(",")
}

/// Extensions that a client adds only when it resumes a session: `pre_shared_key` and
/// `early_data`.
const RESUMPTION: [u16; 2] = [0x0029, 0x002a];

/// JA4 TLS client fingerprint of a ClientHello body (FoxIO specification).
///
/// Deviates in one point: a resumed session yields the fingerprint of the client's first
/// connection. Otherwise every returning visitor would become a second, unknown actor.
fn ja4(body: &[u8]) -> Option<String> {
    let mut r = Reader(body);
    let mut version = r.u16()?;
    r.take(32)?; // random
    let session_len = r.u8()?;
    r.take(session_len)?;
    let ciphers_len = r.u16()?;
    let mut ciphers = u16_list(r.take(ciphers_len.into())?);
    let compression_len = r.u8()?;
    r.take(compression_len)?;

    let mut extensions = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut alpn = "00".to_string();
    if !r.0.is_empty() {
        let total = r.u16()?;
        let mut exts = Reader(r.take(total.into())?);
        while !exts.0.is_empty() {
            let kind = exts.u16()?;
            let len = exts.u16()?;
            let data = exts.take(len.into())?;
            if is_grease(kind) || RESUMPTION.contains(&kind) {
                continue;
            }
            extensions.push(kind);
            match kind {
                0x000d => signature_algorithms = u16_list(data.get(2..)?),
                0x002b => {
                    if let Some(max) = u16_list(data.get(1..)?).into_iter().max() {
                        version = max;
                    }
                }
                0x0010 => {
                    let mut list = Reader(data.get(2..)?);
                    let len = list.u8()?;
                    alpn = alpn_code(list.take(len)?);
                }
                _ => {}
            }
        }
    }

    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    };
    let sni = if extensions.contains(&0) { 'd' } else { 'i' };
    let prefix = format!(
        "t{version}{sni}{:02}{:02}{alpn}",
        ciphers.len().min(99),
        extensions.len().min(99),
    );

    ciphers.sort_unstable();
    extensions.retain(|e| !matches!(e, 0x0000 | 0x0010));
    extensions.sort_unstable();
    let mut ext_part = hex_list(&extensions);
    if !signature_algorithms.is_empty() {
        ext_part = format!("{ext_part}_{}", hex_list(&signature_algorithms));
    }
    Some(format!(
        "{prefix}_{}_{}",
        hash12(&hex_list(&ciphers)),
        hash12(&ext_part)
    ))
}

/// First and last character of the first ALPN value (hex digits if not alphanumeric).
fn alpn_code(value: &[u8]) -> String {
    let (Some(&first), Some(&last)) = (value.first(), value.last()) else {
        return "00".to_string();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        return format!("{}{}", char::from(first), char::from(last));
    }
    format!("{:x}{:x}", first >> 4, last & 0x0f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_is_renewed_once_both_files_match() {
        let dir = std::env::temp_dir().join(format!("daedalus-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let issue = || rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (old, new) = (issue(), issue());
        std::fs::write(path("cert"), old.cert.pem()).unwrap();
        std::fs::write(path("key"), old.key_pair.serialize_pem()).unwrap();
        let certificate = Certificate::load(&path("cert"), &path("key")).unwrap();
        assert!(!certificate.renew().unwrap());
        std::fs::write(path("cert"), new.cert.pem()).unwrap();
        assert!(certificate.renew().is_err(), "the key is still the old one");
        std::fs::write(path("key"), new.key_pair.serialize_pem()).unwrap();
        assert!(certificate.renew().unwrap());
        assert!(!certificate.renew().unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn be(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    fn with_len(data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(data);
        out
    }

    /// Chrome example from the FoxIO JA4 specification, with GREASE added.
    fn chrome_hello() -> Vec<u8> {
        chrome_hello_with(&[])
    }

    fn chrome_hello_with(extra: &[u16]) -> Vec<u8> {
        let ciphers = be(&[
            0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]);
        let sigs = be(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]);
        let mut exts = Vec::new();
        let usual = [
            0x2a2au16, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005,
            0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ];
        for kind in usual.iter().chain(extra).copied() {
            let data = match kind {
                0x0010 => with_len(b"\x02h2\x08http/1.1"),
                0x000d => with_len(&sigs),
                0x002b => vec![6, 0x3a, 0x3a, 3, 4, 3, 3],
                _ => vec![],
            };
            exts.extend(kind.to_be_bytes());
            exts.extend(with_len(&data));
        }
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend(with_len(&ciphers));
        body.extend([1, 0]);
        body.extend(with_len(&exts));
        body
    }

    #[test]
    fn ja4_matches_specification_example() {
        assert_eq!(
            ja4(&chrome_hello()).unwrap(),
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
    }

    #[test]
    fn resuming_a_session_keeps_the_identity() {
        assert_eq!(ja4(&chrome_hello_with(&RESUMPTION)), ja4(&chrome_hello()));
    }

    #[test]
    fn truncated_hello_never_panics() {
        let hello = chrome_hello();
        for n in 0..hello.len() {
            let _ = ja4(&hello[..n]);
        }
    }

    #[tokio::test]
    async fn fragmented_hello_is_reassembled_and_replayed() {
        let body = chrome_hello();
        let mut message = vec![1, 0];
        message.extend(with_len(&body));
        let mut wire = Vec::new();
        for part in message.chunks(100) {
            wire.extend([22, 3, 1]);
            wire.extend(with_len(part));
        }
        let (mut stream, ja4) = sniff_ja4(&wire[..]).await.unwrap();
        assert!(ja4.unwrap().starts_with("t13d1516h2_"));
        let mut replayed = Vec::new();
        stream.read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, wire);
    }
}
