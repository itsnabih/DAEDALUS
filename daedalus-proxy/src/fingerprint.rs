use std::net::IpAddr;

use daedalus_core::types::{ActorId, TcpMeta};

/// Plane 2 JA4 / JA4H / HTTP/2 pseudo-header & TCP TTL fingerprint extractor.
pub struct FingerprintExtractor;

impl FingerprintExtractor {
    /// Normalize an IP address to `/24` (IPv4) or `/48` (IPv6).
    pub fn ip_prefix(ip: IpAddr) -> String {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
            }
        }
    }

    /// Compute a lightweight header-order fingerprint placeholder (JA4H).
    /// TODO (Phase 2): Implement full JA4H spec including HTTP/2 pseudo-header ordering.
    pub fn compute_ja4h(headers: &[(String, String)]) -> String {
        let mut h: u64 = 0xcbf29ce484222325;
        for (name, _) in headers {
            for b in name.to_ascii_lowercase().bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^= u64::from(b',');
        }
        format!("h{:016x}", h)
    }

    /// Build a composite `ActorId` from transport and HTTP metadata.
    pub fn build_actor_id(
        client_ip: IpAddr,
        ja4_hash: Option<String>,
        headers: &[(String, String)],
        session_token: Option<String>,
    ) -> ActorId {
        ActorId {
            ip_prefix: Self::ip_prefix(client_ip),
            ja4_hash: ja4_hash.unwrap_or_else(|| "plain_http".to_string()),
            ja4h_hash: Self::compute_ja4h(headers),
            session_token,
        }
    }

    /// Detect obvious OS/UA vs TCP TTL mismatches (e.g., Windows Chrome claiming
    /// `Windows NT 10.0` while originating with a Linux-like TTL around `64`).
    pub fn is_ttl_mismatch(user_agent: Option<&str>, tcp_meta: Option<TcpMeta>) -> bool {
        let (Some(ua), Some(meta)) = (user_agent, tcp_meta) else {
            return false;
        };
        ua.contains("Windows NT") && meta.ip_ttl > 0 && meta.ip_ttl <= 64
    }
}
