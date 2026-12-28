use std::collections::HashMap;
use std::sync::Arc;

use daedalus_core::config::{LabyrinthConfig, LimitsConfig};
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};

use crate::anti_calibration::AntiCalibrationGenerator;
use crate::api_labyrinth::ApiLabyrinthGenerator;
use crate::chimera::TechStackChimeraGenerator;
use crate::html_labyrinth::HtmlLabyrinthGenerator;
use crate::js_poison::PoisonedJsGenerator;
use crate::trickle::TrickleController;
use crate::wasm_pow::WasmPowChallenge;

/// Plane 4 dispatcher combining deterministic HMAC-seeded generators,
/// bounded trickle streaming, and dynamic Wasm PoW challenges.
pub struct LabyrinthEngine {
    crypto: Arc<CryptoContext>,
    config: LabyrinthConfig,
    generators: HashMap<LabyrinthProfile, Arc<dyn LabyrinthGenerator>>,
    pub trickle: Arc<TrickleController>,
    pub wasm_pow: Arc<WasmPowChallenge>,
}

impl LabyrinthEngine {
    pub fn new(crypto: Arc<CryptoContext>, config: LabyrinthConfig, limits: &LimitsConfig) -> Self {
        let mut generators: HashMap<LabyrinthProfile, Arc<dyn LabyrinthGenerator>> = HashMap::new();
        generators.insert(
            LabyrinthProfile::AiAgentApiLabyrinth,
            Arc::new(ApiLabyrinthGenerator::new()),
        );
        generators.insert(
            LabyrinthProfile::AntiCalibrationFuzzer,
            Arc::new(AntiCalibrationGenerator::new()),
        );
        generators.insert(
            LabyrinthProfile::TechStackChimera,
            Arc::new(TechStackChimeraGenerator::new()),
        );
        generators.insert(
            LabyrinthProfile::InfiniteHtmlCrawler,
            Arc::new(HtmlLabyrinthGenerator::new()),
        );
        generators.insert(
            LabyrinthProfile::PoisonedJsExtractor,
            Arc::new(PoisonedJsGenerator::new(Arc::clone(&crypto))),
        );

        Self {
            trickle: Arc::new(TrickleController::new(limits, &config)),
            wasm_pow: Arc::new(WasmPowChallenge::new(Arc::clone(&crypto))),
            crypto,
            config,
            generators,
        }
    }

    pub fn config(&self) -> &LabyrinthConfig {
        &self.config
    }

    /// Derive a deterministic seed from `(actor_id, path)` and invoke the
    /// matching `LabyrinthGenerator`.
    pub async fn dispatch(
        &self,
        profile: LabyrinthProfile,
        ctx: &RequestContext,
    ) -> Result<LabyrinthResponse> {
        let generator = self.generators.get(&profile).ok_or_else(|| {
            DaedalusError::Labyrinth(format!("no generator registered for {:?}", profile))
        })?;
        let seed = self.crypto.derive_seed(&ctx.actor_id, &ctx.path);
        generator.generate(ctx, seed).await
    }
}
