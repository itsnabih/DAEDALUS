use std::sync::Arc;

use async_trait::async_trait;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::Result;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::prose;

const STATUS_POOL: &[u16] = &[200, 301, 302, 401, 403, 405];

/// Deterministic anti-auto-calibration breaker designed to defeat `ffuf -ac`
/// by varying HTTP status codes, byte lengths, word counts, and line counts per URL.
pub struct AntiCalibrationGenerator {
    crypto: Arc<CryptoContext>,
}

impl AntiCalibrationGenerator {
    pub fn new(crypto: Arc<CryptoContext>) -> Self {
        Self { crypto }
    }
}

#[async_trait]
impl LabyrinthGenerator for AntiCalibrationGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::AntiCalibrationFuzzer
    }

    async fn generate(
        &self,
        _ctx: &RequestContext,
        rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        let mut rng = ChaCha8Rng::from_seed(rng_seed);
        let status = STATUS_POOL[rng.gen_range(0..STATUS_POOL.len())];

        // Lines, words and bytes vary independently, so no single filter fits.
        let mut body = String::from("<!DOCTYPE html>\n<html><body>\n");
        for _ in 0..rng.gen_range(2..40) {
            let max_words = rng.gen_range(1..16);
            body.push_str(&format!(
                "<p>{}</p>\n",
                prose::sentence(&mut rng, max_words)
            ));
        }
        body.push_str(&format!(
            "<!-- {} -->\n</body></html>\n",
            "x".repeat(rng.gen_range(1..400))
        ));

        let mut resp = LabyrinthResponse::new(status, "text/html; charset=utf-8", body);
        let extra = match status {
            301 | 302 => Some((
                "location",
                format!("/portal/{}", self.crypto.issue_slug(rng.gen())),
            )),
            401 => Some(("www-authenticate", "Basic realm=\"internal\"".to_string())),
            405 => Some(("allow", "POST, PUT".to_string())),
            _ => None,
        };
        if let Some((name, value)) = extra {
            resp.headers.push((name.to_string(), value));
        }
        Ok(resp)
    }
}
