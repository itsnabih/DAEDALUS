use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{ActorId, RequestContext, ResponseSummary, SignalVector};
use moka::sync::Cache;

const RESPONSE_WINDOW: usize = 3;
const MAX_TOKENS_PER_RESPONSE: usize = 64;

/// 3B: Response-to-Mutation Correlation (RMC) Detector.
///
/// Retains the last 3 error/JSON token sets (max 64 tokens each) per `ActorId`.
/// When request `T_{n+1}` echoes tokens learned from response `T_n` in query,
/// body, or headers without normal HTML navigation, raises `f_rmc`.
pub struct RmcEngine {
    recent_tokens: Cache<ActorId, VecDeque<HashSet<String>>>,
}

impl RmcEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        let recent_tokens = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();
        Self { recent_tokens }
    }
}

#[async_trait]
impl DetectionEngine for RmcEngine {
    fn name(&self) -> &'static str {
        "rmc"
    }

    async fn inspect_request(&self, _ctx: &RequestContext) -> SignalVector {
        // TODO (Phase 2): Compare query/header/body tokens against `recent_tokens`
        // and compute adaptation ratio to populate `f_rmc`.
        SignalVector::default()
    }

    async fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        if resp.extracted_tokens.is_empty() {
            return;
        }
        let token_set: HashSet<String> = resp
            .extracted_tokens
            .iter()
            .take(MAX_TOKENS_PER_RESPONSE)
            .cloned()
            .collect();

        let mut window = self
            .recent_tokens
            .get(&ctx.actor_id)
            .unwrap_or_else(|| VecDeque::with_capacity(RESPONSE_WINDOW));
        if window.len() == RESPONSE_WINDOW {
            window.pop_front();
        }
        window.push_back(token_set);
        self.recent_tokens.insert(ctx.actor_id.clone(), window);
    }
}
