use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use sha2::Sha256;

use crate::types::ActorId;

type HmacSha256 = Hmac<Sha256>;

const CANARY_TAG_BYTES: usize = 16;
const MIN_SECRET_BYTES: usize = 32;

/// HMAC-SHA256 cryptographic context shared across Plane 2, 4, and 5 for:
/// - deterministic labyrinth seeds (`ChaCha8Rng`),
/// - signed tripwire/PoW tokens,
/// - self-verifying canary tokens (`daedalus-labyrinth` <-> `daedalus-telemetry`),
/// - bypass header verification.
#[derive(Debug, Clone)]
pub struct CryptoContext {
    secret: Vec<u8>,
}

impl CryptoContext {
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret }
    }

    pub fn from_env(env_var: &str) -> crate::error::Result<Self> {
        let val = std::env::var(env_var).map_err(|_| {
            crate::error::DaedalusError::Crypto(format!(
                "missing required secret environment variable `{}`",
                env_var
            ))
        })?;
        if val.len() < MIN_SECRET_BYTES || val.starts_with("replace-with") {
            return Err(crate::error::DaedalusError::Crypto(format!(
                "`{}` must be a random secret of at least {} characters (openssl rand -hex 32)",
                env_var, MIN_SECRET_BYTES
            )));
        }
        Ok(Self::new(val.into_bytes()))
    }

    /// Raw HMAC-SHA256 of `payload`.
    pub fn mac(&self, payload: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts keys of any length");
        mac.update(payload);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }

    /// Derive a deterministic 32-byte seed from `(actor_id, url_path)`.
    pub fn derive_seed(&self, actor_id: &ActorId, url_path: &str) -> [u8; 32] {
        let material = format!("seed:{}:{}", actor_id.canonical_key(), url_path);
        self.mac(material.as_bytes())
    }

    /// Construct a deterministic `ChaCha8Rng` seeded from `(actor_id, url_path)`.
    pub fn deterministic_rng(&self, actor_id: &ActorId, url_path: &str) -> ChaCha8Rng {
        let seed = self.derive_seed(actor_id, url_path);
        ChaCha8Rng::from_seed(seed)
    }

    /// Compute a hex-encoded HMAC-SHA256 tag for an arbitrary payload.
    pub fn sign_token(&self, payload: &[u8]) -> String {
        hex::encode(self.mac(payload))
    }

    /// Constant-time verification of a hex-encoded HMAC-SHA256 tag.
    pub fn verify_token(&self, payload: &[u8], signature_hex: &str) -> bool {
        let Ok(sig_bytes) = hex::decode(signature_hex) else {
            return false;
        };
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts keys of any length");
        mac.update(payload);
        mac.verify_slice(&sig_bytes).is_ok()
    }

    /// 16 hex digits for labyrinth URLs: 8 chosen by the caller, 8 of signature. Whoever
    /// later requests such a URL has been inside the labyrinth.
    pub fn issue_slug(&self, random: u32) -> String {
        let id = format!("{random:08x}");
        let signature = self.sign_token(format!("slug:{id}").as_bytes());
        format!("{id}{}", &signature[..8])
    }

    pub fn contains_issued_slug(&self, path: &str) -> bool {
        path.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|part| part.len() == 16 && part.bytes().all(|b| b.is_ascii_hexdigit()))
            .any(|part| {
                u32::from_str_radix(&part[..8], 16).is_ok_and(|id| self.issue_slug(id) == part)
            })
    }

    /// Encode a signed canary token carrying `(actor_key, kind)` so Plane 5's
    /// `canary_catcher` can attribute external hits back to the originating actor.
    pub fn encode_canary(&self, actor_key: &str, kind: &str) -> String {
        let body = format!("{}\n{}", kind, actor_key);
        let tag = self.mac(body.as_bytes());
        let mut buf = Vec::with_capacity(body.len() + 1 + CANARY_TAG_BYTES);
        buf.extend_from_slice(body.as_bytes());
        buf.push(0u8);
        buf.extend_from_slice(&tag[..CANARY_TAG_BYTES]);
        URL_SAFE_NO_PAD.encode(&buf)
    }

    /// Decode and verify a canary token produced by `encode_canary`.
    /// Returns `Some((actor_key, kind))` only when the HMAC tag matches.
    pub fn decode_and_verify_canary(&self, token: &str) -> Option<(String, String)> {
        let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
        if raw.len() <= CANARY_TAG_BYTES + 1 {
            return None;
        }
        let split = raw.len() - CANARY_TAG_BYTES - 1;
        if raw[split] != 0u8 {
            return None;
        }
        let body = &raw[..split];
        let tag = &raw[split + 1..];

        let expected = self.mac(body);
        // Constant-time comparison over truncated tag bytes
        let mut diff = 0u8;
        for (a, b) in expected[..CANARY_TAG_BYTES].iter().zip(tag.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return None;
        }

        let body_str = std::str::from_utf8(body).ok()?;
        let (kind, actor_key) = body_str.split_once('\n')?;
        Some((actor_key.to_string(), kind.to_string()))
    }

    /// Verify the signed bypass header (`X-Daedalus-Bypass: <hmac>`) for internal
    /// CI/CD pipelines and authorized pentest teams (Blueprint §8.3).
    pub fn verify_bypass_header(&self, header_value: &str) -> bool {
        self.verify_token(b"daedalus-internal-bypass", header_value.trim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_actor() -> ActorId {
        ActorId {
            ip_prefix: "203.0.113.0/24".to_string(),
            ja4_hash: "t13d1516h2_abc_def".to_string(),
            ja4h_hash: "ge11nn08enus_012".to_string(),
            session_token: Some("sess-42".to_string()),
        }
    }

    #[test]
    fn seed_is_deterministic_per_actor_and_path() {
        let ctx = CryptoContext::new(b"test-secret".to_vec());
        let actor = sample_actor();
        assert_eq!(
            ctx.derive_seed(&actor, "/api/v1/users"),
            ctx.derive_seed(&actor, "/api/v1/users")
        );
        assert_ne!(
            ctx.derive_seed(&actor, "/api/v1/users"),
            ctx.derive_seed(&actor, "/api/v1/orders")
        );
    }

    #[test]
    fn canary_roundtrip_and_tamper_rejection() {
        let ctx = CryptoContext::new(b"test-secret".to_vec());
        let token = ctx.encode_canary("203.0.113.0/24|ja4|ja4h|-", "aws_key");
        let decoded = ctx.decode_and_verify_canary(&token);
        assert_eq!(
            decoded,
            Some((
                "203.0.113.0/24|ja4|ja4h|-".to_string(),
                "aws_key".to_string()
            ))
        );

        let mut tampered = token;
        let last = tampered.pop().unwrap_or('A');
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(ctx.decode_and_verify_canary(&tampered), None);
    }

    #[test]
    fn slugs_verify_inside_paths() {
        let ctx = CryptoContext::new(b"test-secret".to_vec());
        let slug = ctx.issue_slug(7);
        assert!(ctx.contains_issued_slug(&format!("/archive/annual-report-{slug}")));
        assert!(ctx.contains_issued_slug(&format!("/static/app.{slug}.js")));
        assert!(!ctx.contains_issued_slug("/archive/annual-report-0000000700000000"));
    }

    #[test]
    fn bypass_header_verification() {
        let ctx = CryptoContext::new(b"test-secret".to_vec());
        let sig = ctx.sign_token(b"daedalus-internal-bypass");
        assert!(ctx.verify_bypass_header(&sig));
        assert!(!ctx.verify_bypass_header("deadbeef"));
    }
}
