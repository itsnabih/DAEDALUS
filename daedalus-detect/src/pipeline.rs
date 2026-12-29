use std::sync::Arc;
use std::time::{Duration, Instant};

use daedalus_core::config::{LimitsConfig, ScoringConfig};
use daedalus_core::scoring::{ScoringEngine, ThreatScoreState};
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{
    ActorId, BodyFacts, DefenseAction, DefenseMode, RequestContext, ResponseSummary, SignalVector,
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

        // Verified crawlers bypass Planes 3 and 4 entirely (Blueprint §5).
        if ctx.bot_status.is_verified_official() {
            return DetectionDecision {
                mode: DefenseMode::TransparentPass,
                score: 0.0,
                signals: combined,
                action: DefenseAction::ForwardToUpstream {
                    inject_tripwires: false,
                    harvest_ids: false,
                },
            };
        }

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
                self.scoring
                    .update(&mut state, &combined, ctx.received_at, false);
                state
            })
            .into_value();

        DetectionDecision {
            mode: state.mode,
            score: state.score,
            signals: combined,
            action: self.scoring.select_action(&state, self.default_trickle_ms),
        }
    }

    /// Difficulty of the challenge for an actor with this score.
    pub fn pow_difficulty_bits(&self, score: f64) -> u8 {
        self.scoring.pow_difficulty_bits(score)
    }

    /// Current score and mode of an actor, if it is tracked.
    pub fn standing(&self, actor: &ActorId) -> Option<(f64, DefenseMode)> {
        let state = self.actor_scores.get(actor)?;
        let score = self.scoring.decayed_score(&state, Instant::now());
        Some((score, self.scoring.classify_mode(score)))
    }

    /// Reset an actor's score to zero.
    pub fn forget(&self, actor: &ActorId) {
        self.actor_scores.invalidate(actor);
    }

    /// Tracked actors per `DefenseMode`, in the order of its variants. Visits all of them.
    pub fn actors_by_mode(&self) -> [u64; 4] {
        let now = Instant::now();
        let mut counts = [0; 4];
        for (_, state) in &self.actor_scores {
            let score = self.scoring.decayed_score(&state, now);
            counts[self.scoring.classify_mode(score) as usize] += 1;
        }
        counts
    }

    /// Feed an upstream response head back into the stateful detectors.
    pub fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        for engine in &self.engines {
            engine.observe_response(ctx, resp);
        }
    }

    /// Feed facts from a streamed response chunk back into the stateful detectors.
    pub fn observe_body(&self, ctx: &RequestContext, facts: &BodyFacts) {
        for engine in &self.engines {
            engine.observe_body(ctx, facts);
        }
    }
}
