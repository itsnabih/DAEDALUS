use std::collections::HashSet;

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{BodyFacts, RequestContext, SignalVector};

use crate::actor_map::ActorMap;
use crate::extract::{ids_in_body, ids_in_url};

/// 3C: Semantic State-Graph / Anti-BOLA Provenance Engine.
///
/// Records 64-bit hashes of resource IDs the server emitted to an actor and flags
/// requests that reference an ID the server never handed out.
///
/// To avoid punishing legitimate traffic, nothing is flagged before the server emitted a
/// first ID (bookmarks, deep links) or once the capped set overflowed (provenance is then
/// incomplete), and each unknown ID counts once (page reloads).
pub struct StateGraphEngine {
    actors: ActorMap<State>,
    max_ids: usize,
}

#[derive(Default)]
struct State {
    known: HashSet<u64>,
    overflowed: bool,
}

impl State {
    /// Returns whether `id` was new.
    fn learn(&mut self, id: u64, max: usize) -> bool {
        if self.known.contains(&id) {
            return false;
        }
        if self.known.len() < max {
            self.known.insert(id);
        } else {
            self.overflowed = true;
        }
        true
    }
}

impl StateGraphEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self {
            actors: ActorMap::new(limits),
            max_ids: limits.max_state_graph_ids_per_session,
        }
    }
}

#[async_trait]
impl DetectionEngine for StateGraphEngine {
    fn name(&self) -> &'static str {
        "state_graph"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let mut signals = SignalVector::default();
        let mut ids = ids_in_url(&ctx.path, ctx.query.as_deref());
        if !ctx.body.is_empty() {
            ids.extend(ids_in_body(ctx));
        }
        if ids.is_empty() {
            return signals;
        }
        let violation = self.actors.with(&ctx.actor_id, |state| {
            if state.known.is_empty() {
                return false;
            }
            let mut unseen = false;
            for id in ids {
                unseen |= state.learn(id, self.max_ids);
            }
            unseen && !state.overflowed
        });
        if violation {
            signals.f_bola = 1.0;
        }
        signals
    }

    fn observe_body(&self, ctx: &RequestContext, facts: &BodyFacts) {
        if facts.id_hashes.is_empty() {
            return;
        }
        self.actors.with(&ctx.actor_id, |state| {
            for id in &facts.id_hashes {
                state.learn(*id, self.max_ids);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::hash64;
    use crate::test_util::request;

    fn emit(engine: &StateGraphEngine, ids: impl Iterator<Item = u32>) {
        let facts = BodyFacts {
            id_hashes: ids.map(|i| hash64(&i.to_string())).collect(),
            ..Default::default()
        };
        engine.observe_body(&request("GET", "/"), &facts);
    }

    #[tokio::test]
    async fn flags_only_ids_never_emitted() {
        let engine = StateGraphEngine::new(&LimitsConfig::default());
        let bola = |ctx| {
            let engine = &engine;
            async move { engine.inspect_request(&ctx).await.f_bola }
        };
        assert_eq!(bola(request("GET", "/orders/9")).await, 0.0);
        emit(&engine, 1..3);
        assert_eq!(bola(request("GET", "/orders/1")).await, 0.0);
        assert_eq!(bola(request("DELETE", "/orders/3")).await, 1.0);
        assert_eq!(bola(request("DELETE", "/orders/3")).await, 0.0);

        let mut transfer = request("POST", "/transfer");
        transfer
            .headers
            .push(("content-type".into(), "application/json".into()));
        transfer.body = r#"{"account_id": 77}"#.into();
        assert_eq!(bola(transfer).await, 1.0);
    }

    #[tokio::test]
    async fn overflow_disables_the_signal() {
        let engine = StateGraphEngine::new(&LimitsConfig::default());
        emit(&engine, 0..5000);
        let ctx = request("GET", "/orders/4999");
        assert_eq!(engine.inspect_request(&ctx).await.f_bola, 0.0);
    }
}
