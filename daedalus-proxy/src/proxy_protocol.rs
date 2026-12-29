//! PROXY protocol (versions 1 and 2): the original client address, announced by a load
//! balancer in front of the connection's payload.
//!
//! Whoever may send this header chooses the address we see, so it is only read from the
//! configured `trusted_proxies`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{Buf, BytesMut};
use daedalus_core::error::{DaedalusError, Result};
use ip_network::IpNetwork;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::tls::PrefixedStream;

const V1_START: &[u8] = b"PROXY ";
/// Longest version 1 header, including CRLF.
const V1_MAX: usize = 107;
const V2_SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const V2_FIXED: usize = 16;
/// Addresses need at most 36 bytes; the rest is room for extensions such as TLS details.
const V2_MAX_PAYLOAD: usize = 4096;

/// Peers that must announce the client address of each connection.
#[derive(Debug, Default)]
pub struct TrustedProxies(Vec<IpNetwork>);

impl TrustedProxies {
    /// Parse CIDR ranges or single addresses.
    pub fn parse(entries: &[String]) -> Result<Self> {
        let parse = |entry: &String| {
            let single = entry.parse::<IpAddr>().map(IpNetwork::from);
            single
                .or_else(|_| entry.parse::<IpNetwork>())
                .map_err(|err| {
                    DaedalusError::Config(format!("invalid trusted_proxies entry `{entry}`: {err}"))
                })
        };
        entries.iter().map(parse).collect::<Result<_>>().map(Self)
    }

    pub fn contains(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.0.iter().any(|network| network.contains(peer))
    }
}

/// Consume the header `inner` must start with. The address is `None` if the proxy speaks
/// for itself, as in health checks.
pub async fn read_header<S: AsyncRead + Unpin>(
    mut inner: S,
) -> io::Result<(PrefixedStream<S>, Option<SocketAddr>)> {
    let mut buf = BytesMut::with_capacity(1024);
    loop {
        match parse(&buf) {
            Header::Complete { len, client } => {
                buf.advance(len);
                return Ok((PrefixedStream::new(buf.freeze(), inner), client));
            }
            Header::Invalid => {
                let err = "expected a PROXY protocol header from this trusted proxy";
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            Header::Incomplete => {
                if inner.read_buf(&mut buf).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Header {
    Complete {
        len: usize,
        client: Option<SocketAddr>,
    },
    Incomplete,
    Invalid,
}

fn parse(data: &[u8]) -> Header {
    let starts_like = |magic: &[u8]| {
        let len = data.len().min(magic.len());
        data[..len] == magic[..len]
    };
    let parsed = if starts_like(V2_SIGNATURE) {
        parse_v2(data)
    } else if starts_like(V1_START) {
        parse_v1(data)
    } else {
        None
    };
    parsed.unwrap_or(Header::Invalid)
}

/// `PROXY TCP4 <client> <server> <client port> <server port>\r\n`; `None` if malformed.
fn parse_v1(data: &[u8]) -> Option<Header> {
    let line = &data[..data.len().min(V1_MAX)];
    let Some(end) = line.windows(2).position(|w| w == b"\r\n") else {
        return (data.len() < V1_MAX).then_some(Header::Incomplete);
    };
    let mut fields = std::str::from_utf8(&line[V1_START.len()..end])
        .ok()?
        .split(' ');
    let client = match fields.next()? {
        // The rest of the line must be ignored.
        "UNKNOWN" => None,
        family @ ("TCP4" | "TCP6") => {
            let ip: IpAddr = fields.next()?.parse().ok()?;
            let server: IpAddr = fields.next()?.parse().ok()?;
            let port: u16 = fields.next()?.parse().ok()?;
            let _: u16 = fields.next()?.parse().ok()?;
            let is_v4 = family == "TCP4";
            if ip.is_ipv4() != is_v4 || server.is_ipv4() != is_v4 || fields.next().is_some() {
                return None;
            }
            Some(SocketAddr::new(ip, port))
        }
        _ => return None,
    };
    Some(Header::Complete {
        len: end + 2,
        client,
    })
}

/// Binary header; `None` if malformed.
fn parse_v2(data: &[u8]) -> Option<Header> {
    let Some(fixed) = data.first_chunk::<V2_FIXED>() else {
        return Some(Header::Incomplete);
    };
    let payload_len = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    let is_local = match fixed[12] {
        0x20 => true,
        0x21 => false,
        _ => return None,
    };
    if payload_len > V2_MAX_PAYLOAD {
        return None;
    }
    let len = V2_FIXED + payload_len;
    let Some(payload) = data.get(V2_FIXED..len) else {
        return Some(Header::Incomplete);
    };
    let port = |at: usize| {
        Some(u16::from_be_bytes([
            *payload.get(at)?,
            *payload.get(at + 1)?,
        ]))
    };
    let client = match fixed[13] {
        _ if is_local => None,
        0x11 => {
            let ip = Ipv4Addr::from(*payload.first_chunk::<4>()?);
            Some(SocketAddr::new(ip.into(), port(8)?))
        }
        0x21 => {
            let ip = Ipv6Addr::from(*payload.first_chunk::<16>()?);
            Some(SocketAddr::new(ip.into(), port(32)?))
        }
        // Unspecified, UDP and Unix sockets carry nothing usable.
        _ => None,
    };
    Some(Header::Complete { len, client })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(command: u8, family: u8, payload: &[u8]) -> Vec<u8> {
        let mut header = V2_SIGNATURE.to_vec();
        header.extend([command, family]);
        header.extend((payload.len() as u16).to_be_bytes());
        header.extend(payload);
        header
    }

    fn client(data: &[u8]) -> Option<String> {
        match parse(data) {
            Header::Complete { len, client } if len == data.len() => {
                Some(client.map_or("none".to_string(), |c| c.to_string()))
            }
            Header::Complete { .. } | Header::Incomplete => panic!("wrong length"),
            Header::Invalid => None,
        }
    }

    #[test]
    fn reads_both_versions_in_any_fragmentation() {
        let v4 = [203, 0, 113, 7, 10, 0, 0, 1, 0x30, 0x39, 0x01, 0xbb];
        let mut v6 = [0u8; 36];
        v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        v6[15] = 1;
        v6[32..34].copy_from_slice(&12345u16.to_be_bytes());
        let with_extension = [&v4[..], &[4, 0, 2, 9, 9]].concat();
        for (header, expected) in [
            (
                b"PROXY TCP4 203.0.113.7 10.0.0.1 12345 443\r\n".to_vec(),
                "203.0.113.7:12345",
            ),
            (
                b"PROXY TCP6 2001:db8::1 ::1 12345 443\r\n".to_vec(),
                "[2001:db8::1]:12345",
            ),
            (b"PROXY UNKNOWN whatever\r\n".to_vec(), "none"),
            (v2(0x21, 0x11, &v4), "203.0.113.7:12345"),
            (v2(0x21, 0x11, &with_extension), "203.0.113.7:12345"),
            (v2(0x21, 0x21, &v6), "[2001:db8::1]:12345"),
            (v2(0x20, 0x00, &[]), "none"),
            (v2(0x20, 0x11, &v4), "none"),
            (v2(0x21, 0x00, &[]), "none"),
        ] {
            assert_eq!(client(&header).as_deref(), Some(expected));
            for cut in 0..header.len() {
                assert_eq!(parse(&header[..cut]), Header::Incomplete, "{cut}");
            }
        }
    }

    #[test]
    fn rejects_anything_else() {
        let long = format!("PROXY TCP4 {}\r\n", "1".repeat(200));
        for bad in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"\x16\x03\x01\x02\x00",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 12345\r\n",
            b"PROXY TCP4 2001:db8::1 ::1 1 2\r\n",
            b"PROXY TCP4 203.0.113.7 10.0.0.1 99999 443\r\n",
            b"PROXY UDP4 203.0.113.7 10.0.0.1 1 2\r\n",
            long.as_bytes(),
            &v2(0x11, 0x11, &[0; 12]),
            &v2(0x22, 0x11, &[0; 12]),
            &v2(0x21, 0x11, &[0; 5]),
            &v2(0x21, 0x21, &[0; 12]),
            &v2(0x21, 0x11, &[0; 5000]),
        ] {
            assert_eq!(parse(bad), Header::Invalid, "{bad:?}");
        }
    }

    #[test]
    fn trusts_only_configured_ranges() {
        let entries = ["10.0.0.0/8", "192.0.2.5", "2001:db8::/32"].map(String::from);
        let trusted = TrustedProxies::parse(&entries).unwrap();
        for (ip, expected) in [
            ("10.1.2.3", true),
            ("::ffff:10.1.2.3", true),
            ("192.0.2.5", true),
            ("192.0.2.6", false),
            ("2001:db8::9", true),
            ("::1", false),
        ] {
            assert_eq!(trusted.contains(ip.parse().unwrap()), expected, "{ip}");
        }
        assert!(TrustedProxies::parse(&["10.0.0.1/8".into()]).is_err());
    }
}
