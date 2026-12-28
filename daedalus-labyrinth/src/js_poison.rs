use std::sync::Arc;

use async_trait::async_trait;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::Result;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};

/// Synthetic minified JavaScript & `.js.map` generator embedding HMAC-signed
/// honey-tokens encoded with the originating `actor_id` for Plane 5 attribution.
pub struct PoisonedJsGenerator {
    crypto: Arc<CryptoContext>,
}

impl PoisonedJsGenerator {
    pub fn new(crypto: Arc<CryptoContext>) -> Self {
        Self { crypto }
    }
}

#[async_trait]
impl LabyrinthGenerator for PoisonedJsGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::PoisonedJsExtractor
    }

    async fn generate(
        &self,
        ctx: &RequestContext,
        _rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        let canary = self
            .crypto
            .encode_canary(&ctx.actor_id.canonical_key(), "js_api_key");

        // TODO (Phase 3): Emit realistic minified bundles and matching `.js.map`
        // source maps containing fake internal routes, AWS/Stripe-shaped keys, and JWTs.
        let body = format!(
            "window.__APP_CFG={{api:\"/api/internal-debug/v2\",token:\"{}\"}};\n//# sourceMappingURL=app.bundle.js.map\n",
            canary
        );
        Ok(LabyrinthResponse::new(
            200,
            "application/javascript; charset=utf-8",
            body.into_bytes(),
        ))
    }
}
