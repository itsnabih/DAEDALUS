use std::collections::HashSet;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{BodyFacts, RequestContext, SignalVector};

use crate::actor_map::ActorMap;
use crate::extract::{hash64, is_static_asset};

const MAX_LINKS: usize = 128;
/// Client properties do not change between requests, so they are scored only this often;
/// otherwise a mere TLS-inspecting office proxy would reach the labyrinth.
const PROPERTY_INTERVAL: Duration = Duration::from_secs(600);

/// 3E: Headless Browser, CSS Beacon & DOM Tripwire Monitor.
///
/// Raises `f_headless` when an actor follows links of an instrumented page without ever
/// fetching its CSS beacon, `f_dom_trap` on honey-link or disallowed trap paths, and
/// `f_ja4_mismatch` when the transport contradicts the declared `User-Agent`.
pub struct HeadlessEngine {
    actors: ActorMap<State>,
}

#[derive(Default)]
struct State {
    beacon_seen: bool,
    links: HashSet<u64>,
    properties_scored: Option<Instant>,
}

impl HeadlessEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self {
            actors: ActorMap::new(limits),
        }
    }

    pub fn is_honey_trap_path(path: &str) -> bool {
        path.starts_with("/_s/")
            || path == "/api/internal-debug"
            || path.starts_with("/api/internal-debug/")
    }
}

/// Whether TCP or TLS metadata contradicts the browser named in `User-Agent`.
fn is_transport_mismatch(ctx: &RequestContext) -> bool {
    let Some(ua) = ctx.user_agent.as_deref() else {
        return false;
    };
    // Windows starts at TTL 128; 64 or less means a Unix-like network stack.
    let ttl = ctx.tcp_meta.map_or(0, |meta| meta.ip_ttl);
    if ua.contains("Windows NT") && (1..=64).contains(&ttl) {
        return true;
    }

    // JA4 starts with e.g. `t13d1516h2`. WebSocket handshakes legitimately offer only h1.
    let ja4 = &ctx.actor_id.ja4_hash;
    if !ja4.starts_with('t') || !ua.contains("Chrome/") || ctx.header("upgrade").is_some() {
        return false;
    }
    let is_browser_tls = ja4.starts_with("t13") && ja4.get(8..10) == Some("h2");
    // Every current Chromium sends Fetch Metadata to HTTPS origins.
    !is_browser_tls || ctx.header("sec-fetch-mode").is_none()
}

#[async_trait]
impl DetectionEngine for HeadlessEngine {
    fn name(&self) -> &'static str {
        "headless"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let mut signals = SignalVector::default();
        // Browsers label requests triggered by other sites. Without this check anyone could
        // embed a trap URL in their own page to get our visitors flagged.
        let cross_site = ctx.header("sec-fetch-site") == Some("cross-site");
        if (Self::is_honey_trap_path(&ctx.path) || ctx.labyrinth_url) && !cross_site {
            signals.f_dom_trap = 1.0;
        }
        let mismatch = is_transport_mismatch(ctx);
        let declared = ctx
            .user_agent
            .as_deref()
            .is_some_and(|ua| ua.contains("HeadlessChrome"));

        self.actors.with(&ctx.actor_id, |state| {
            if ctx.beacon_verified {
                state.beacon_seen = true;
                state.links = HashSet::new();
            } else if !state.links.is_empty() && state.links.remove(&hash64(&ctx.path)) {
                signals.f_headless = 1.0;
            }
            let due = state.properties_scored.is_none_or(|at| {
                ctx.received_at.saturating_duration_since(at) >= PROPERTY_INTERVAL
            });
            if (mismatch || declared) && due {
                state.properties_scored = Some(ctx.received_at);
                signals.f_ja4_mismatch = f64::from(u8::from(mismatch));
                if declared {
                    signals.f_headless = 1.0;
                }
            }
        });
        signals
    }

    fn observe_body(&self, ctx: &RequestContext, facts: &BodyFacts) {
        // Browsers do not render the error page they get for a missing icon or image, so they
        // never fetch its beacon.
        if facts.link_hashes.is_empty() || is_static_asset(&ctx.path) {
            return;
        }
        // Reloading the same page (e.g. an uptime monitor) is not following a link.
        let own = hash64(&ctx.path);
        self.actors.with(&ctx.actor_id, |state| {
            if state.beacon_seen {
                return;
            }
            for link in facts.link_hashes.iter().filter(|l| **l != own) {
                if state.links.len() >= MAX_LINKS {
                    break;
                }
                state.links.insert(*link);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::request;

    fn page_with_links(engine: &HeadlessEngine) {
        links_on(engine, "/");
    }

    fn links_on(engine: &HeadlessEngine, path: &str) {
        let facts = BodyFacts {
            link_hashes: ["/", "/a", "/b"].map(hash64).to_vec(),
            ..Default::default()
        };
        engine.observe_body(&request("GET", path), &facts);
    }

    #[tokio::test]
    async fn error_page_for_a_missing_icon_is_not_a_page() {
        let engine = HeadlessEngine::new(&LimitsConfig::default());
        links_on(&engine, "/favicon.ico");
        let next = engine.inspect_request(&request("GET", "/a")).await;
        assert_eq!(next.f_headless, 0.0);
    }

    #[tokio::test]
    async fn following_links_without_beacon_is_headless() {
        let engine = HeadlessEngine::new(&LimitsConfig::default());
        page_with_links(&engine);
        let reload = engine.inspect_request(&request("GET", "/")).await;
        assert_eq!(reload.f_headless, 0.0);
        let child = engine.inspect_request(&request("GET", "/a")).await;
        assert_eq!(child.f_headless, 1.0);

        let mut beacon = request("GET", "/_b/x.css");
        beacon.beacon_verified = true;
        engine.inspect_request(&beacon).await;
        page_with_links(&engine);
        let child = engine.inspect_request(&request("GET", "/b")).await;
        assert_eq!(child.f_headless, 0.0);
    }

    #[tokio::test]
    async fn traps_embedded_by_other_sites_are_harmless() {
        let engine = HeadlessEngine::new(&LimitsConfig::default());
        let mut ctx = request("GET", "/_s/x");
        assert_eq!(engine.inspect_request(&ctx).await.f_dom_trap, 1.0);
        ctx.headers
            .push(("sec-fetch-site".into(), "cross-site".into()));
        assert_eq!(engine.inspect_request(&ctx).await.f_dom_trap, 0.0);
    }

    #[test]
    fn transport_must_match_claimed_browser() {
        let mut ctx = request("GET", "/");
        ctx.user_agent = Some("Mozilla/5.0 (X11; Linux) Chrome/130.0 Safari/537.36".into());
        assert!(!is_transport_mismatch(&ctx), "cleartext has no JA4");
        ctx.actor_id.ja4_hash = "t13d1516h2_8daaf6152771_e5627efa2ab1".into();
        assert!(is_transport_mismatch(&ctx), "no fetch metadata");
        ctx.headers
            .push(("sec-fetch-mode".into(), "navigate".into()));
        assert!(!is_transport_mismatch(&ctx));
        ctx.actor_id.ja4_hash = "t13d1811h1_aaaaaaaaaaaa_bbbbbbbbbbbb".into();
        assert!(is_transport_mismatch(&ctx));
    }
}
