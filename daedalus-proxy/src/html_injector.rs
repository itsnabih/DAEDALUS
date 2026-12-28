use std::sync::{Arc, Mutex, PoisonError};

use daedalus_core::crypto::CryptoContext;
use daedalus_core::error::{DaedalusError, Result};
use daedalus_core::types::BodyFacts;
use daedalus_detect::extract::{emitted_id, hash64, ids_in_url, JsonEvent, JsonScanner};
use lol_html::html_content::{ContentType, TextChunk};
use lol_html::send::{Element, HtmlRewriter, Settings};
use lol_html::{element, text};

const TRAP_RULES: &str = "Disallow: /_s/\nDisallow: /api/internal-debug/\n";
const TOKEN_ID_LEN: usize = 16;
const TOKEN_LEN: usize = 48;

/// Server-issued token for tripwire URLs. It verifies without naming the actor, so pages
/// replayed from a shared cache keep working.
pub fn issue_token(crypto: &CryptoContext, actor_key: &str) -> String {
    let mut token = crypto.sign_token(format!("tripwire-id:{actor_key}").as_bytes());
    token.truncate(TOKEN_ID_LEN);
    let signature = crypto.sign_token(format!("tripwire:{token}").as_bytes());
    token.push_str(&signature[..TOKEN_LEN - TOKEN_ID_LEN]);
    token
}

/// Whether `path` is a beacon URL carrying a token issued by this server.
pub fn is_issued_beacon(crypto: &CryptoContext, path: &str) -> bool {
    let token = path
        .strip_prefix("/_b/")
        .and_then(|rest| rest.strip_suffix(".css"));
    token
        .filter(|t| t.len() == TOKEN_LEN)
        .and_then(|t| t.split_at_checked(TOKEN_ID_LEN))
        .is_some_and(|(id, signature)| {
            crypto.sign_token(format!("tripwire:{id}").as_bytes())[..signature.len()] == *signature
        })
}

/// Add the trap rules to every group of the site's own `robots.txt`. Crawlers obey only
/// their most specific group, so a single `*` group would leave the others exposed.
pub fn merge_robots_txt(original: &str) -> String {
    let mut out = String::with_capacity(original.len() + 128);
    let mut in_agents = false;
    let mut has_wildcard = false;
    for line in original.trim_start_matches('\u{feff}').lines() {
        let rule = line.split('#').next().unwrap_or_default().trim();
        let agent = rule
            .split_once(':')
            .filter(|(field, _)| field.trim().eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.trim());
        if in_agents && agent.is_none() && !rule.is_empty() {
            out.push_str(TRAP_RULES);
            in_agents = false;
        }
        if let Some(agent) = agent {
            in_agents = true;
            has_wildcard |= agent == "*";
        }
        out.push_str(line);
        out.push('\n');
    }
    if in_agents {
        out.push_str(TRAP_RULES);
    }
    if !has_wildcard {
        out.push_str("\nUser-agent: *\n");
        out.push_str(TRAP_RULES);
    }
    out
}

/// Whether a `Content-Security-Policy` lets the page load a same-origin stylesheet.
/// If not, real browsers could never fetch the beacon.
pub fn csp_allows_beacon(policy: &str) -> bool {
    policy.split(',').all(|policy| {
        let directive = |wanted: &str| {
            policy.split(';').find_map(|d| {
                let mut parts = d.split_ascii_whitespace();
                let name = parts.next()?;
                name.eq_ignore_ascii_case(wanted)
                    .then(|| parts.collect::<Vec<_>>())
            })
        };
        directive("style-src-elem")
            .or_else(|| directive("style-src"))
            .or_else(|| directive("default-src"))
            .is_none_or(|sources| {
                sources
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("'self'") || *s == "*")
            })
    })
}

/// Absolute path and query of a same-site link, without its fragment.
fn resolve_link(base: &str, href: &str) -> Option<(String, Option<String>)> {
    let href = href.trim().replace("&amp;", "&");
    let href = href.split('#').next().filter(|h| !h.is_empty())?;
    let local = match href
        .strip_prefix("https://")
        .or_else(|| href.strip_prefix("http://"))
        .or_else(|| href.strip_prefix("//"))
    {
        Some(rest) => rest.find('/').map_or("/", |slash| &rest[slash..]),
        None => href,
    };
    let (path, query) = match local.split_once('?') {
        Some((path, query)) => (path, Some(query.to_string())),
        None => (local, None),
    };
    let path = if path.starts_with('/') {
        path.to_string()
    } else if path.is_empty() {
        base.to_string()
    } else if path.contains(':') || path.starts_with("..") {
        return None;
    } else {
        let dir = &base[..base.rfind('/').map_or(0, |i| i + 1)];
        format!("{dir}{}", path.trim_start_matches("./"))
    };
    Some((path, query))
}

#[derive(Default)]
struct Shared {
    output: Vec<u8>,
    facts: BodyFacts,
    beacon_injected: bool,
    scripts: JsonScanner,
}

type SharedRef = Arc<Mutex<Shared>>;
type Sink = Box<dyn FnMut(&[u8]) + Send>;

fn with<R>(shared: &SharedRef, f: impl FnOnce(&mut Shared) -> R) -> R {
    f(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Streaming HTML rewriter injecting the CSS beacon and one invisible honey-link while
/// collecting the links and resource IDs the page hands to the client.
pub struct HtmlTripwireInjector {
    rewriter: HtmlRewriter<'static, Sink>,
    shared: SharedRef,
}

impl HtmlTripwireInjector {
    pub fn new(token: &str, page_path: &str, inject_beacon: bool) -> Self {
        let shared = SharedRef::default();
        let beacon = format!("<link rel=\"stylesheet\" href=\"/_b/{token}.css\">");
        // `hidden` keeps the link invisible when a strict CSP drops the inline style.
        let honey = format!(
            "<a href=\"/_s/{token}/audit-export\" rel=\"nofollow\" hidden aria-hidden=\"true\" \
             tabindex=\"-1\" style=\"position:absolute;left:-9999px;opacity:0;\
             pointer-events:none\">Internal Index</a>"
        );

        let head = Arc::clone(&shared);
        let links = Arc::clone(&shared);
        let attributes = Arc::clone(&shared);
        let scripts = Arc::clone(&shared);
        let sink = Arc::clone(&shared);
        let base = page_path.to_string();

        let settings = Settings {
            element_content_handlers: vec![
                // Prepended because `</head>` is optional and often omitted by minifiers.
                element!("head", move |el: &mut Element<'_, '_>| {
                    let first = with(&head, |s| !std::mem::replace(&mut s.beacon_injected, true));
                    if inject_beacon && first {
                        el.prepend(&beacon, ContentType::Html);
                    }
                    Ok(())
                }),
                element!("body", move |el: &mut Element<'_, '_>| {
                    el.append(&honey, ContentType::Html);
                    Ok(())
                }),
                element!("a[href], form[action]", move |el: &mut Element<'_, '_>| {
                    let is_link = el.tag_name() == "a";
                    let url = el.get_attribute(if is_link { "href" } else { "action" });
                    if let Some((path, query)) = url.and_then(|u| resolve_link(&base, &u)) {
                        with(&links, |s| {
                            s.facts
                                .id_hashes
                                .extend(ids_in_url(&path, query.as_deref()));
                            // Without a beacon there is nothing to compare link visits to.
                            if is_link && inject_beacon && s.beacon_injected {
                                s.facts.link_hashes.push(hash64(&path));
                            }
                        });
                    }
                    Ok(())
                }),
                element!("[value], [data-id]", move |el: &mut Element<'_, '_>| {
                    for name in ["value", "data-id"] {
                        let id = el.get_attribute(name).and_then(|v| emitted_id("id", &v));
                        with(&attributes, |s| s.facts.id_hashes.extend(id));
                    }
                    Ok(())
                }),
                text!(
                    "script[type='application/json']",
                    move |chunk: &mut TextChunk<'_>| {
                        with(&scripts, |s| {
                            let Shared { scripts, facts, .. } = s;
                            scripts.push(chunk.as_str().as_bytes(), |event| {
                                if let JsonEvent::Value { key, value, .. } = event {
                                    facts.id_hashes.extend(emitted_id(key, value));
                                }
                            });
                        });
                        Ok(())
                    }
                ),
            ],
            strict: false,
            ..Settings::new_send()
        };
        let sink: Sink =
            Box::new(move |chunk: &[u8]| with(&sink, |s| s.output.extend_from_slice(chunk)));
        Self {
            rewriter: HtmlRewriter::new(settings, sink),
            shared,
        }
    }

    /// Rewrite one chunk, returning the bytes that are ready and the facts found in it.
    pub fn write(&mut self, chunk: &[u8]) -> Result<(Vec<u8>, BodyFacts)> {
        self.rewriter
            .write(chunk)
            .map_err(|err| DaedalusError::Proxy(format!("html rewrite write error: {err}")))?;
        Ok(self.take())
    }

    /// Flush whatever the rewriter still holds back.
    pub fn end(self) -> Result<(Vec<u8>, BodyFacts)> {
        let Self { rewriter, shared } = self;
        rewriter
            .end()
            .map_err(|err| DaedalusError::Proxy(format!("html rewrite end error: {err}")))?;
        Ok(with(&shared, |s| {
            (std::mem::take(&mut s.output), std::mem::take(&mut s.facts))
        }))
    }

    fn take(&self) -> (Vec<u8>, BodyFacts) {
        with(&self.shared, |s| {
            (std::mem::take(&mut s.output), std::mem::take(&mut s.facts))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_verify_only_when_issued() {
        let crypto = CryptoContext::new(vec![1; 32]);
        let token = issue_token(&crypto, "actor");
        assert!(is_issued_beacon(&crypto, &format!("/_b/{token}.css")));
        assert!(!is_issued_beacon(
            &crypto,
            &format!("/_b/{}.css", "0".repeat(48))
        ));
        assert!(!is_issued_beacon(&crypto, "/_b/x.css"));
    }

    #[test]
    fn injects_and_harvests_across_chunks() {
        let page = "<html><head><title>t</title><body><a href='/orders/7?user_id=3#x'>o</a>\
            <a href=next>n</a><option value=55></option>\
            <script type='application/json'>{\"id\":99}</script></body></html>";
        for size in [1, 7, page.len()] {
            let mut injector = HtmlTripwireInjector::new("tok", "/shop/list", true);
            let mut html = Vec::new();
            let mut facts = BodyFacts::default();
            let mut keep = |(out, new): (Vec<u8>, BodyFacts)| {
                html.extend(out);
                facts.id_hashes.extend(new.id_hashes);
                facts.link_hashes.extend(new.link_hashes);
            };
            for chunk in page.as_bytes().chunks(size) {
                keep(injector.write(chunk).unwrap());
            }
            keep(injector.end().unwrap());
            let html = String::from_utf8(html).unwrap();
            assert!(html.contains("<head><link rel=\"stylesheet\" href=\"/_b/tok.css\">"));
            assert_eq!(html.matches("/_s/tok/audit-export").count(), 1);
            assert_eq!(facts.id_hashes, ["7", "3", "55", "99"].map(hash64));
            assert_eq!(facts.link_hashes, ["/orders/7", "/shop/next"].map(hash64));
        }
    }

    #[test]
    fn robots_rules_reach_every_group() {
        assert_eq!(
            merge_robots_txt(""),
            format!("\nUser-agent: *\n{TRAP_RULES}")
        );
        let merged = merge_robots_txt(
            "User-agent: A\nUser-agent: B\nAllow: /\n\nUser-agent: *\nDisallow: /x\nSitemap: s\n",
        );
        assert_eq!(merged.matches("Disallow: /_s/").count(), 2);
        assert!(merged.contains(&format!("User-agent: B\n{TRAP_RULES}Allow: /\n")));
        assert!(merged.contains("Disallow: /x\nSitemap: s\n"));
    }

    #[test]
    fn csp_is_respected() {
        assert!(csp_allows_beacon("script-src 'none'"));
        assert!(csp_allows_beacon("default-src 'none'; style-src 'self'"));
        assert!(!csp_allows_beacon("default-src 'none'"));
        assert!(!csp_allows_beacon("style-src 'nonce-abc'"));
    }
}
