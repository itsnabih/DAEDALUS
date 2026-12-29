use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::ScoringConfig;
use crate::types::{DefenseAction, DefenseMode, LabyrinthProfile, SignalVector};

/// Weights assigned to each signal in `S(t)` (Blueprint §5). A signal of weight 0 is ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringWeights {
    #[serde(rename = "ja4_mismatch")]
    pub w_ja4_mismatch: f64,
    #[serde(rename = "cadence")]
    pub w_cadence: f64,
    #[serde(rename = "rmc")]
    pub w_rmc: f64,
    #[serde(rename = "bola")]
    pub w_bola: f64,
    #[serde(rename = "fuzzer")]
    pub w_fuzzer: f64,
    #[serde(rename = "headless")]
    pub w_headless: f64,
    #[serde(rename = "dom_trap")]
    pub w_dom_trap: f64,
    #[serde(rename = "spoof_bot")]
    pub w_spoof_bot: f64,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            w_ja4_mismatch: 0.25,
            w_cadence: 0.30,
            w_rmc: 0.35,
            w_bola: 0.55,
            w_fuzzer: 0.45,
            w_headless: 0.30,
            w_dom_trap: 0.85,
            w_spoof_bot: 0.90,
        }
    }
}

impl ScoringWeights {
    /// In the order of [`SignalVector::NAMES`].
    pub fn values(&self) -> [f64; 8] {
        [
            self.w_ja4_mismatch,
            self.w_cadence,
            self.w_rmc,
            self.w_bola,
            self.w_fuzzer,
            self.w_headless,
            self.w_dom_trap,
            self.w_spoof_bot,
        ]
    }

    pub fn dot(&self, signals: &SignalVector) -> f64 {
        let pairs = self.values().into_iter().zip(signals.values());
        pairs.map(|(weight, signal)| weight * signal).sum()
    }

    /// Whether a signal is conclusive on its own.
    fn has_hard_override(&self, signals: &SignalVector) -> bool {
        self.w_dom_trap * signals.f_dom_trap > 0.0 || self.w_spoof_bot * signals.f_spoof_bot > 0.0
    }
}

/// Per-actor continuous threat score state stored in bounded `moka` cache.
#[derive(Debug, Clone)]
pub struct ThreatScoreState {
    pub score: f64,
    pub last_updated: Instant,
    pub mode: DefenseMode,
    /// Labyrinth assigned on entry and kept until the actor leaves, so that repeated
    /// requests see one consistent environment.
    pub profile: Option<LabyrinthProfile>,
}

impl ThreatScoreState {
    pub fn new(now: Instant) -> Self {
        Self {
            score: 0.0,
            last_updated: now,
            mode: DefenseMode::TransparentPass,
            profile: None,
        }
    }
}

/// Exponential-decay threat scoring engine:
/// `S(t) = min(1.0, S(t - dt) * exp(-lambda * dt) + sum(w_i * F_i))`
#[derive(Debug, Clone)]
pub struct ScoringEngine {
    pub config: ScoringConfig,
}

impl ScoringEngine {
    pub fn new(config: ScoringConfig) -> Self {
        Self { config }
    }

    /// Update an actor's score and return the resulting `DefenseMode`.
    pub fn update(
        &self,
        state: &mut ThreatScoreState,
        signals: &SignalVector,
        now: Instant,
        verified_bot: bool,
    ) -> DefenseMode {
        if verified_bot {
            state.score = 0.0;
            state.last_updated = now;
            state.mode = DefenseMode::TransparentPass;
            state.profile = None;
            return state.mode;
        }

        let mut next =
            (self.decayed_score(state, now) + self.config.weights.dot(signals)).clamp(0.0, 1.0);

        // Hard override rules from Blueprint §5
        if self.config.weights.has_hard_override(signals) {
            next = next.max(0.85);
        }

        state.score = next;
        state.last_updated = now;
        state.mode = self.classify_mode(next);
        state.profile = match state.mode {
            DefenseMode::CognitiveLabyrinth => Some(
                state
                    .profile
                    .unwrap_or_else(|| self.select_profile(signals)),
            ),
            _ => None,
        };
        state.mode
    }

    /// The actor's score at `now` without new evidence.
    pub fn decayed_score(&self, state: &ThreatScoreState, now: Instant) -> f64 {
        let dt_secs = now
            .saturating_duration_since(state.last_updated)
            .as_secs_f64();
        state.score * (-self.config.decay_lambda * dt_secs).exp()
    }

    pub fn classify_mode(&self, score: f64) -> DefenseMode {
        if score <= self.config.threshold_shadow {
            DefenseMode::TransparentPass
        } else if score <= self.config.threshold_friction {
            DefenseMode::ShadowObservation
        } else if score <= self.config.threshold_labyrinth {
            DefenseMode::SoftFriction
        } else {
            DefenseMode::CognitiveLabyrinth
        }
    }

    /// Dynamic Wasm PoW difficulty: `D = floor(14 + 12 * (S(t) - 0.55)).clamp(14, 24)`.
    pub fn pow_difficulty_bits(&self, score: f64) -> u8 {
        let raw = (14.0 + 12.0 * (score - self.config.threshold_friction)).floor();
        raw.clamp(14.0, 24.0) as u8
    }

    /// Choose the dominant countermeasure profile based on the active signal vector.
    pub fn select_profile(&self, signals: &SignalVector) -> LabyrinthProfile {
        let api_score = (self.config.weights.w_bola * signals.f_bola)
            .max(self.config.weights.w_rmc * signals.f_rmc)
            .max(self.config.weights.w_cadence * signals.f_cadence);
        let fuzzer_score = self.config.weights.w_fuzzer * signals.f_fuzzer;
        let crawler_score = (self.config.weights.w_headless * signals.f_headless)
            .max(self.config.weights.w_dom_trap * signals.f_dom_trap)
            .max(self.config.weights.w_spoof_bot * signals.f_spoof_bot);
        let ja4_score = self.config.weights.w_ja4_mismatch * signals.f_ja4_mismatch;

        if fuzzer_score >= api_score && fuzzer_score >= crawler_score && fuzzer_score > 0.0 {
            LabyrinthProfile::AntiCalibrationFuzzer
        } else if crawler_score >= api_score && crawler_score > 0.0 {
            LabyrinthProfile::InfiniteHtmlCrawler
        } else if api_score > 0.0 {
            LabyrinthProfile::AiAgentApiLabyrinth
        } else if ja4_score > 0.0 {
            LabyrinthProfile::TechStackChimera
        } else {
            LabyrinthProfile::PoisonedJsExtractor
        }
    }

    /// Translate an actor's updated state into a concrete `DefenseAction`.
    pub fn select_action(
        &self,
        state: &ThreatScoreState,
        default_trickle_ms: u64,
    ) -> DefenseAction {
        match state.mode {
            DefenseMode::TransparentPass | DefenseMode::ShadowObservation => {
                DefenseAction::ForwardToUpstream {
                    inject_tripwires: true,
                    harvest_ids: true,
                }
            }
            DefenseMode::SoftFriction => DefenseAction::ServeWasmPow {
                difficulty_bits: self.pow_difficulty_bits(state.score),
            },
            DefenseMode::CognitiveLabyrinth => DefenseAction::RouteToLabyrinth {
                profile: state
                    .profile
                    .unwrap_or(LabyrinthProfile::PoisonedJsExtractor),
                trickle_ms: default_trickle_ms,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn exponential_decay_half_life() {
        let engine = ScoringEngine::new(ScoringConfig::default());
        let t0 = Instant::now();
        let mut state = ThreatScoreState {
            score: 0.80,
            last_updated: t0,
            mode: DefenseMode::CognitiveLabyrinth,
            profile: None,
        };
        // half-life = ln(2) / 0.0015 ≈ 462.1 seconds
        let t1 = t0 + Duration::from_secs_f64(462.1);
        engine.update(&mut state, &SignalVector::default(), t1, false);
        assert!((state.score - 0.40).abs() < 0.01);
        assert_eq!(state.mode, DefenseMode::ShadowObservation);
    }

    #[test]
    fn hard_override_triggers_labyrinth() {
        let engine = ScoringEngine::new(ScoringConfig::default());
        let now = Instant::now();
        let mut state = ThreatScoreState::new(now);
        let signals = SignalVector {
            f_dom_trap: 1.0,
            ..Default::default()
        };
        let mode = engine.update(&mut state, &signals, now, false);
        assert_eq!(mode, DefenseMode::CognitiveLabyrinth);
        assert!(state.score >= 0.85);
        assert_eq!(state.profile, Some(LabyrinthProfile::InfiniteHtmlCrawler));

        // Later requests without signals stay in the same labyrinth.
        engine.update(&mut state, &SignalVector::default(), now, false);
        assert_eq!(state.profile, Some(LabyrinthProfile::InfiniteHtmlCrawler));
    }

    #[test]
    fn verified_bot_bypasses_scoring() {
        let engine = ScoringEngine::new(ScoringConfig::default());
        let now = Instant::now();
        let mut state = ThreatScoreState {
            score: 0.99,
            last_updated: now,
            mode: DefenseMode::CognitiveLabyrinth,
            profile: None,
        };
        let signals = SignalVector {
            f_dom_trap: 1.0,
            f_spoof_bot: 1.0,
            ..Default::default()
        };
        let mode = engine.update(&mut state, &signals, now, true);
        assert_eq!(mode, DefenseMode::TransparentPass);
        assert_eq!(state.score, 0.0);
    }

    #[test]
    fn pow_difficulty_scales_with_score() {
        let engine = ScoringEngine::new(ScoringConfig::default());
        assert_eq!(engine.pow_difficulty_bits(0.55), 14);
        assert_eq!(engine.pow_difficulty_bits(0.75), 16);
        assert_eq!(engine.pow_difficulty_bits(1.50), 24);
    }

    #[test]
    fn a_signal_without_weight_is_ignored() {
        let mut config = ScoringConfig::default();
        config.weights.w_dom_trap = 0.0;
        let engine = ScoringEngine::new(config);
        let now = Instant::now();
        let mut state = ThreatScoreState::new(now);
        let signals = SignalVector {
            f_dom_trap: 1.0,
            ..Default::default()
        };
        let mode = engine.update(&mut state, &signals, now, false);
        assert_eq!(mode, DefenseMode::TransparentPass);
    }
}
