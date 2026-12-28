use std::collections::HashSet;
use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{RequestContext, ResponseSummary, SignalVector};
use moka::sync::Cache;

/// 3C: Semantic State-Graph / Anti-BOLA Provenance Engine.
///
/// Harvests 64-bit hashes of emitted resource IDs (`id`, `*_id`, `uuid`,
/// `account_*`, `doc_*`) from upstream JSON responses and verifies that inbound
/// mutations/ID lookups only reference IDs previously emitted to that session.
pub struct StateGraphEngine {
    provenance: Cache<String, HashSet<u64>>,
    max_ids_per_session: usize,
}

impl StateGraphEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        let provenance = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();
        Self {
            provenance,
            max_ids_per_session: limits.max_state_graph_ids_per_session,
        }
    }

    fn session_key(ctx: &RequestContext) -> String {
        ctx.actor_id
            .session_token
            .clone()
            .unwrap_or_else(|| ctx.actor_id.canonical_key())
    }
}

#[async_trait]
impl DetectionEngine for StateGraphEngine {
    fn name(&self) -> &'static str {
        "state_graph"
    }

    async fn inspect_request(&self, _ctx: &RequestContext) -> SignalVector {
        // TODO (Phase 2): Parse numeric/UUID/ID segments from path or mutation
        // payload, hash to u64, and emit `f_bola = 1.0` if absent from provenance set.
        SignalVector::default()
    }

    async fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        if resp.harvested_id_hashes.is_empty() {
            return;
        }
        let key = Self::session_key(ctx);
        let mut set = self.provenance.get(&key).unwrap_or_default();
        for id_hash in &resp.harvested_id_hashes {
            if set.len() >= self.max_ids_per_session {
                break;
            }
            set.insert(*id_hash);
        }
        self.provenance.insert(key, set);
    }
}
