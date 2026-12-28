use async_trait::async_trait;
use daedalus_core::error::Result;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// Tech-Stack Chimera injector emitting conflicting framework headers, cookies,
/// and CVE bait signatures to exhaust scanners such as `nuclei`.
#[derive(Debug, Default)]
pub struct TechStackChimeraGenerator;

impl TechStackChimeraGenerator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl LabyrinthGenerator for TechStackChimeraGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::TechStackChimera
    }

    async fn generate(
        &self,
        _ctx: &RequestContext,
        rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        let mut rng = ChaCha8Rng::from_seed(rng_seed);
        let session_id: u64 = rng.gen();

        // TODO (Phase 3): Rotate chimera header profiles and synthesize matching CVE bait bodies.
        let mut resp = LabyrinthResponse::new(
            200,
            "text/html; charset=utf-8",
            b"<html><body><h1>Service Status: Operational</h1></body></html>".to_vec(),
        );
        resp.headers
            .push(("x-powered-by".to_string(), "PHP/7.4.33".to_string()));
        resp.headers
            .push(("server".to_string(), "Apache-Coyote/1.1".to_string()));
        resp.headers.push((
            "set-cookie".to_string(),
            format!("JSESSIONID={:016x}; Path=/; HttpOnly", session_id),
        ));
        resp.headers
            .push(("x-nextjs-cache".to_string(), "MISS".to_string()));
        resp.use_trickle = true;
        Ok(resp)
    }
}
