use std::net::IpAddr;

use daedalus_core::types::ActorId;
use hyper::Version;
use sha2::{Digest, Sha256};

/// Headers every request of a given client carries in a fixed relative order.
const STABLE_HEADERS: &[&str] = &[
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
];

/// First 12 hex digits of SHA-256, or zeros for empty input (JA4 convention).
pub fn hash12(input: &str) -> String {
    if input.is_empty() {
        return "0".repeat(12);
    }
    hex::encode(&Sha256::digest(input.as_bytes())[..6])
}

/// Plane 2 actor identity and JA4H fingerprint extractor.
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

    /// Per-request JA4H (FoxIO specification) for telemetry. Header names are lowercase
    /// because hyper normalizes them.
    pub fn compute_ja4h(method: &str, version: Version, headers: &[(String, String)]) -> String {
        let get = |name: &str| {
            let found = headers.iter().find(|(k, _)| k == name);
            found.map(|(_, v)| v.as_str())
        };
        let names: Vec<&str> = headers
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !matches!(*k, "cookie" | "referer"))
            .collect();
        let mut cookies: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k == "cookie")
            .flat_map(|(_, v)| v.split(';'))
            .map(str::trim)
            .collect();
        cookies.sort_unstable();
        let mut cookie_names: Vec<&str> =
            cookies.iter().filter_map(|c| c.split('=').next()).collect();
        cookie_names.sort_unstable();
        let language: String = get("accept-language")
            .and_then(|v| v.split([',', ';']).next())
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .chain("0000".chars())
            .take(4)
            .collect();

        format!(
            "{}{}{}{}{:02}{}_{}_{}_{}",
            method.chars().take(2).collect::<String>().to_lowercase(),
            if version == Version::HTTP_2 {
                "20"
            } else {
                "11"
            },
            if cookies.is_empty() { 'n' } else { 'c' },
            if get("referer").is_some() { 'r' } else { 'n' },
            names.len().min(99),
            language.to_lowercase(),
            hash12(&names.join(",")),
            hash12(&cookie_names.join(",")),
            hash12(&cookies.join(",")),
        )
    }

    /// Header-order fingerprint that stays constant across a client's requests.
    ///
    /// A full JA4H changes between a page, its stylesheets and API calls, which would split
    /// one browser into many actors and make every stateful detector blind.
    fn stable_header_order(headers: &[(String, String)]) -> String {
        let order: Vec<&str> = headers
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| STABLE_HEADERS.contains(k))
            .collect();
        hash12(&order.join(","))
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
            ja4h_hash: Self::stable_header_order(headers),
            session_token,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn one_browser_is_one_actor() {
        let id = |h| {
            FingerprintExtractor::build_actor_id([192, 0, 2, 1].into(), None, &headers(h), None)
        };
        let page = id(&[
            ("host", "x"),
            ("upgrade-insecure-requests", "1"),
            ("user-agent", "b"),
            ("accept", "text/html"),
            ("accept-encoding", "gzip"),
        ]);
        let style = id(&[
            ("host", "x"),
            ("user-agent", "b"),
            ("accept", "text/css"),
            ("referer", "/"),
            ("accept-encoding", "gzip"),
            ("cookie", "a=1"),
        ]);
        assert_eq!(page, style);
        assert_ne!(page, id(&[("user-agent", "b"), ("host", "x")]));
    }

    #[test]
    fn ja4h_prefix_describes_the_request() {
        let h = headers(&[
            ("host", "x"),
            ("accept-language", "en-US,en;q=0.9"),
            ("cookie", "b=2; a=1"),
        ]);
        let ja4h = FingerprintExtractor::compute_ja4h("GET", Version::HTTP_2, &h);
        assert!(ja4h.starts_with("ge20cn02enus_"), "{ja4h}");
        assert!(ja4h.ends_with(&format!("_{}_{}", hash12("a,b"), hash12("a=1,b=2"))));
    }
}
