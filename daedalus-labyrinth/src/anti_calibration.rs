use async_trait::async_trait;
use daedalus_core::error::Result;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

const STATUS_POOL: &[u16] = &[200, 301, 302, 401, 403, 405];

/// Deterministic anti-auto-calibration breaker designed to defeat `ffuf -ac`
/// by varying HTTP status codes, byte lengths, word counts, and line counts per URL.
#[derive(Debug, Default)]
pub struct AntiCalibrationGenerator;

impl AntiCalibrationGenerator {
    pub fn new() -> Self {
        Self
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
        let lines = rng.gen_range(2..18);

        // TODO (Phase 3): Replace stub body with richer word/line/byte entropy templates.
        let mut body = String::new();
        for i in 0..lines {
            let token: u32 = rng.gen();
            body.push_str(&format!("entry_{} {:08x}\n", i, token));
        }

        Ok(LabyrinthResponse::new(
            status,
            "text/plain; charset=utf-8",
            body.into_bytes(),
        ))
    }
}
