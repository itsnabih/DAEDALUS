use std::sync::Arc;

use daedalus_core::crypto::CryptoContext;
use daedalus_core::types::{ActorId, LabyrinthResponse};

pub const CLEARANCE_COOKIE_NAME: &str = "daedalus_pow";
pub const CLEARANCE_TTL_SECS: u64 = 900; // 15 minutes

/// Dynamic-difficulty WebAssembly SHA-256 Proof-of-Work interstitial served
/// during `DefenseMode::SoftFriction` (`0.55 < S(t) <= 0.75`).
pub struct WasmPowChallenge {
    crypto: Arc<CryptoContext>,
}

impl WasmPowChallenge {
    pub fn new(crypto: Arc<CryptoContext>) -> Self {
        Self { crypto }
    }

    /// Build the HTML challenge interstitial for a given leading-zero bit difficulty.
    pub fn render_challenge(&self, actor_id: &ActorId, difficulty_bits: u8) -> LabyrinthResponse {
        let nonce = self.crypto.sign_token(actor_id.canonical_key().as_bytes());
        // TODO (Phase 4): Embed compiled Wasm SHA-256 solver and POST verification endpoint.
        let html = format!(
            "<!DOCTYPE html><html><head><title>Verification</title></head>\
             <body><p>Verifying connection (difficulty={difficulty_bits} bits)...</p>\
             <script>window.__POW_NONCE=\"{nonce}\";window.__POW_BITS={difficulty_bits};</script>\
             </body></html>"
        );
        LabyrinthResponse::new(200, "text/html; charset=utf-8", html.into_bytes())
    }

    /// Verify an HMAC-signed clearance cookie payload `"{actor_key}:{expiry_unix}:{sig}"`.
    pub fn verify_clearance_cookie(
        &self,
        actor_id: &ActorId,
        cookie_value: &str,
        now_unix: u64,
    ) -> bool {
        let mut parts = cookie_value.rsplitn(2, ':');
        let Some(sig) = parts.next() else {
            return false;
        };
        let Some(payload) = parts.next() else {
            return false;
        };
        let Some((actor_key, exp_str)) = payload.rsplit_once(':') else {
            return false;
        };
        let Ok(expiry) = exp_str.parse::<u64>() else {
            return false;
        };
        if actor_key != actor_id.canonical_key() || expiry < now_unix {
            return false;
        }
        self.crypto.verify_token(payload.as_bytes(), sig)
    }

    /// Issue a signed clearance cookie value valid for 15 minutes.
    pub fn issue_clearance_cookie(&self, actor_id: &ActorId, now_unix: u64) -> String {
        let payload = format!(
            "{}:{}",
            actor_id.canonical_key(),
            now_unix + CLEARANCE_TTL_SECS
        );
        let sig = self.crypto.sign_token(payload.as_bytes());
        format!("{}:{}", payload, sig)
    }
}
