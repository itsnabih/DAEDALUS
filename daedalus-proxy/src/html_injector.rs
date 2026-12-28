use daedalus_core::error::{DaedalusError, Result};
use lol_html::{element, HtmlRewriter, Settings};

/// Streaming HTML tripwire & sub-resource beacon injector powered by `lol_html`.
///
/// Injects:
/// 1. `<link rel="stylesheet" href="/_b/{token}.css">` (headless detection beacon).
/// 2. One invisible honey-link `<a href="/_s/{token}/audit-export" ...>`.
pub struct HtmlTripwireInjector;

impl HtmlTripwireInjector {
    /// Static `/robots.txt` disallowing honey-link and debug trap routes.
    pub fn robots_txt() -> String {
        "User-agent: *\nDisallow: /_s/\nDisallow: /api/internal-debug/\n".to_string()
    }

    /// Rewrite a `text/html` buffer in a streaming fashion to inject tripwires.
    pub fn inject(html: &[u8], beacon_token: &str, honey_token: &str) -> Result<Vec<u8>> {
        let beacon_tag = format!(
            "<link rel=\"stylesheet\" href=\"/_b/{}.css\">",
            beacon_token
        );
        let honey_tag = format!(
            "<a href=\"/_s/{}/audit-export\" aria-hidden=\"true\" tabindex=\"-1\" \
             style=\"position:absolute;left:-9999px;opacity:0;pointer-events:none\">Internal Index</a>",
            honey_token
        );

        let mut output = Vec::with_capacity(html.len() + beacon_tag.len() + honey_tag.len());
        let mut rewriter = HtmlRewriter::new(
            Settings {
                element_content_handlers: vec![
                    element!("head", move |el| {
                        el.append(&beacon_tag, lol_html::html_content::ContentType::Html);
                        Ok(())
                    }),
                    element!("body", move |el| {
                        el.append(&honey_tag, lol_html::html_content::ContentType::Html);
                        Ok(())
                    }),
                ],
                ..Settings::default()
            },
            |chunk: &[u8]| output.extend_from_slice(chunk),
        );

        rewriter
            .write(html)
            .map_err(|err| DaedalusError::Proxy(format!("html rewrite write error: {}", err)))?;
        rewriter
            .end()
            .map_err(|err| DaedalusError::Proxy(format!("html rewrite end error: {}", err)))?;
        Ok(output)
    }
}
