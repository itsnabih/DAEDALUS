use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::Result;
use daedalus_core::traits::LabyrinthGenerator;
use daedalus_core::types::{LabyrinthBody, LabyrinthProfile, LabyrinthResponse, RequestContext};
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::browser_drain;
use crate::prose;

const SECTIONS: &[&str] = &["archive", "library", "records", "bulletin"];
const PARAGRAPH_ESTIMATE: usize = 420;

/// Endless HTML maze for stealth crawlers and RAG scrapers: every page has 15–25
/// deterministic child links and is generated paragraph by paragraph while it is sent.
pub struct HtmlLabyrinthGenerator {
    crypto: Arc<CryptoContext>,
    enable_drain: bool,
}

impl HtmlLabyrinthGenerator {
    pub fn new(crypto: Arc<CryptoContext>, enable_drain: bool) -> Self {
        Self {
            crypto,
            enable_drain,
        }
    }
}

fn accepts_gzip(ctx: &RequestContext) -> bool {
    ctx.header("accept-encoding").is_some_and(|v| {
        v.split(',').any(|coding| {
            let coding = coding.replace(' ', "");
            coding == "gzip" || coding.starts_with("gzip;") && !coding.ends_with("q=0")
        })
    })
}

fn head(crypto: &CryptoContext, rng: &mut ChaCha8Rng, style: &str) -> String {
    let title = prose::sentence(rng, 6);
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         {style}<script defer src=\"/static/js/app.{}.js\"></script></head><body><h1>{title}</h1>",
        crypto.issue_slug(rng.gen())
    )
}

fn link(crypto: &CryptoContext, rng: &mut ChaCha8Rng) -> String {
    format!(
        "<a href=\"/{}/{}-{}\">{}</a> ",
        SECTIONS[rng.gen_range(0..SECTIONS.len())],
        prose::slug_words(rng),
        crypto.issue_slug(rng.gen()),
        prose::sentence(rng, 5),
    )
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
        let links = rng.gen_range(15..=25);
        let content_type = "text/html; charset=utf-8";

        // Only clients that kept following maze links get the expensive page; someone
        // misjudged on an ordinary URL sees a harmless one.
        if self.enable_drain && ctx.labyrinth_url && accepts_gzip(ctx) {
            let mut page = head(&self.crypto, &mut rng, browser_drain::STYLE);
            for _ in 0..links {
                page.push_str(&link(&self.crypto, &mut rng));
            }
            let body = browser_drain::compressed_page(page.as_bytes());
            let mut resp = LabyrinthResponse::new(200, content_type, body);
            resp.content_encoding = Some("gzip".to_string());
            return Ok(resp);
        }

        let crypto = Arc::clone(&self.crypto);
        let start = head(&crypto, &mut rng, "");
        let paragraphs = (0..links).map(move |_| {
            let sentences: Vec<String> = (0..rng.gen_range(3..6))
                .map(|_| prose::sentence(&mut rng, 22))
                .collect();
            let link = link(&crypto, &mut rng);
            Bytes::from(format!("<p>{} {link}</p>\n", sentences.join(" ")))
        });
        let body = std::iter::once(Bytes::from(start))
            .chain(paragraphs)
            .chain(std::iter::once(Bytes::from_static(b"</body></html>")));
        let mut resp = LabyrinthResponse::new(200, content_type, "");
        resp.body = LabyrinthBody::Lazy {
            approx_len: links * PARAGRAPH_ESTIMATE,
            chunks: Box::new(body),
        };
        Ok(resp)
    }
}
