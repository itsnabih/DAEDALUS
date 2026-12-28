use async_trait::async_trait;
use daedalus_core::error::Result;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// Zero-RAM infinite streaming Markov HTML labyrinth generating 15–25 deterministic
/// child links per page for stealth crawlers and RAG scrapers.
#[derive(Debug, Default)]
pub struct HtmlLabyrinthGenerator;

impl HtmlLabyrinthGenerator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl LabyrinthGenerator for HtmlLabyrinthGenerator {
    fn profile(&self) -> LabyrinthProfile {
        LabyrinthProfile::InfiniteHtmlCrawler
    }

    async fn generate(
        &self,
        ctx: &RequestContext,
        rng_seed: [u8; 32],
    ) -> Result<LabyrinthResponse> {
        let mut rng = ChaCha8Rng::from_seed(rng_seed);
        let link_count = rng.gen_range(15..=25);

        // TODO (Phase 3): Stream Markov prose directly onto the HTTP body channel
        // and route headless Accept-Encoding: gzip/br clients through `browser_drain`.
        let mut html = format!(
            "<!DOCTYPE html><html><head><title>Archive {}</title></head><body><h1>Index</h1><ul>",
            ctx.path
        );
        for _ in 0..link_count {
            let slug: u64 = rng.gen();
            html.push_str(&format!(
                "<li><a href=\"/archive/{:016x}\">Document {:08x}</a></li>",
                slug, slug as u32
            ));
        }
        html.push_str("</ul></body></html>");

        Ok(LabyrinthResponse::new(
            200,
            "text/html; charset=utf-8",
            html.into_bytes(),
        ))
    }
}
