use std::sync::Arc;
use std::time::Duration;

use daedalus_core::config::{LimitsConfig, ScoringConfig};
use daedalus_core::scoring::{ScoringEngine, ThreatScoreState};
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{
    ActorId, DefenseAction, DefenseMode, RequestContext, ResponseSummary, SignalVector,
};
use moka::sync::Cache;

/// Decision produced by Plane 3 for a single inbound HTTP request.
#[derive(Debug, Clone)]
pub struct DetectionDecision {
    pub mode: DefenseMode,
    pub score: f64,
    pub signals: SignalVector,
    pub action: DefenseAction,
}

/// Coordinates all registered `DetectionEngine` implementations and updates the
/// bounded per-actor continuous threat score `S(t)`.
pub struct DetectionPipeline {
    engines: Vec<Arc<dyn DetectionEngine>>,
    scoring: ScoringEngine,
    actor_scores: Cache<ActorId, ThreatScoreState>,
    default_trickle_ms: u64,
}

impl DetectionPipeline {
    pub fn new(
        limits: &LimitsConfig,
        scoring_config: ScoringConfig,
        default_trickle_ms: u64,
        engines: Vec<Arc<dyn DetectionEngine>>,
    ) -> Self {
        let actor_scores = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();

        Self {
            engines,
            scoring: ScoringEngine::new(scoring_config),
            actor_scores,
            default_trickle_ms,
        }
    }

    /// Run all detection engines on `ctx`, update `S(t)`, and return the routing action.
    pub async fn evaluate_request(&self, ctx: &RequestContext) -> DetectionDecision {
        let mut combined = SignalVector::default();

        if matches!(
            ctx.bot_status,
            daedalus_core::BotVerificationStatus::Spoofed(_)
        ) {
            combined.f_spoof_bot = 1.0;
        }

        for engine in &self.engines {
            let signal = engine.inspect_request(ctx).await;
            combined.merge(&signal);
        }

        // Atomic per actor, so concurrent requests cannot overwrite each other's score.
        let state = self
            .actor_scores
            .entry(ctx.actor_id.clone())
            .and_upsert_with(|existing| {
                let mut state = existing
                    .map(|entry| entry.into_value())
                    .unwrap_or_else(|| ThreatScoreState::new(ctx.received_at));
                self.scoring.update(
                    &mut state,
                    &combined,
                    ctx.received_at,
                    ctx.bot_status.is_verified_official(),
                );
                state
            })
            .into_value();
        let (mode, score) = (state.mode, state.score);

        let action = self
            .scoring
            .select_action(score, mode, &combined, self.default_trickle_ms);

        DetectionDecision {
            mode,
            score,
            signals: combined,
            action,
        }
    }

    /// Feed an upstream response summary back into stateful detectors
    /// (`rmc`, `state_graph`, `fuzzer` 404 tracking).
    pub async fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        for engine in &self.engines {
            engine.observe_response(ctx, resp).await;
        }
    }
}
