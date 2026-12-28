use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{ActorId, RequestContext, SignalVector};
use moka::sync::Cache;

/// 3E: Headless Browser, CSS Beacon & DOM Tripwire Monitor.
///
/// Tracks whether actors fetch injected CSS beacon assets (`/_b/{token}.css`),
/// catches hits to invisible honey-links (`/_s/`) or disallowed `/robots.txt`
/// paths (`/api/internal-debug/`), and checks JA4/UA/TTL consistency.
pub struct HeadlessEngine {
    beacon_seen: Cache<ActorId, bool>,
}

impl HeadlessEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        let beacon_seen = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();
        Self { beacon_seen }
    }

    pub fn is_honey_trap_path(path: &str) -> bool {
        path.starts_with("/_s/") || path.starts_with("/api/internal-debug/")
    }

    pub fn is_beacon_path(path: &str) -> bool {
        path.starts_with("/_b/") && path.ends_with(".css")
    }
}

#[async_trait]
impl DetectionEngine for HeadlessEngine {
    fn name(&self) -> &'static str {
        "headless"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let mut signals = SignalVector::default();

        if Self::is_beacon_path(&ctx.path) {
            self.beacon_seen.insert(ctx.actor_id.clone(), true);
            return signals;
        }

        if Self::is_honey_trap_path(&ctx.path) {
            signals.f_dom_trap = 1.0;
        }

        // TODO (Phase 2):
        // - Raise `f_headless` when child links are crawled without fetching `/_b/*.css`.
        // - Raise `f_ja4_mismatch` when TCP TTL / JA4 contradicts declared `User-Agent`.
        signals
    }
}
