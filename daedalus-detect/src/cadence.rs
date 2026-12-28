use std::collections::VecDeque;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{ActorId, RequestContext, SignalVector};
use moka::sync::Cache;

const RING_CAPACITY: usize = 20;

/// 3A: AI Cadence & Inference-Heartbeat Detector.
///
/// Tracks the last 20 request timestamps per `ActorId` and detects bimodal
/// Inter-Arrival Time (IAT) distributions: fast bursts (< 600 ms) separated by
/// repeated LLM inference plateaus (2,000 ms – 12,000 ms, >= 3 cycles) without
/// static asset fetches (`.css`, `.woff2`, `.png`).
pub struct CadenceEngine {
    history: Cache<ActorId, VecDeque<Instant>>,
}

impl CadenceEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        let history = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();
        Self { history }
    }

    pub fn ring_capacity(&self) -> usize {
        RING_CAPACITY
    }
}

#[async_trait]
impl DetectionEngine for CadenceEngine {
    fn name(&self) -> &'static str {
        "cadence"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let mut ring = self
            .history
            .get(&ctx.actor_id)
            .unwrap_or_else(|| VecDeque::with_capacity(RING_CAPACITY));
        if ring.len() == RING_CAPACITY {
            ring.pop_front();
        }
        ring.push_back(ctx.received_at);
        self.history.insert(ctx.actor_id.clone(), ring);

        // TODO (Phase 2): Compute IAT deltas, detect bimodal burst (< 600ms)
        // + inference plateau (2000ms..=12000ms) over >= 3 cycles without static assets.
        SignalVector::default()
    }
}
