use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{ActorId, RequestContext, ResponseSummary, SignalVector};
use moka::sync::Cache;

const NOT_FOUND_WINDOW: usize = 8;

/// 3D: Fuzzer & Auto-Calibration Probe Detector.
///
/// Detects:
/// 1. Calibration probes: high Shannon entropy (`H > 3.8`, `len >= 8`) on 404 paths.
/// 2. Lexicographic drift: >= 6 of 8 consecutive 404 paths monotonically ordered in 10s.
/// 3. Extension-permutation bursts: >= 4 distinct extensions on the same stem in 15s.
pub struct FuzzerEngine {
    recent_404s: Cache<ActorId, VecDeque<(Instant, String)>>,
}

impl FuzzerEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        let recent_404s = Cache::builder()
            .max_capacity(limits.max_tracked_actors)
            .time_to_idle(Duration::from_secs(limits.actor_ttl_secs))
            .build();
        Self { recent_404s }
    }

    /// Shannon entropy (bits per character) for calibration-probe detection.
    pub fn shannon_entropy(segment: &str) -> f64 {
        if segment.is_empty() {
            return 0.0;
        }
        let mut counts: HashMap<char, usize> = HashMap::new();
        let mut total = 0usize;
        for ch in segment.chars() {
            *counts.entry(ch).or_insert(0) += 1;
            total += 1;
        }
        let len = total as f64;
        counts
            .values()
            .map(|&c| {
                let p = c as f64 / len;
                -p * p.log2()
            })
            .sum()
    }
}

#[async_trait]
impl DetectionEngine for FuzzerEngine {
    fn name(&self) -> &'static str {
        "fuzzer"
    }

    async fn inspect_request(&self, _ctx: &RequestContext) -> SignalVector {
        // TODO (Phase 2): Evaluate entropy calibration probe, lexicographic drift
        // (>= 6 of 8 ascending 404s in 10s), and extension bursts (>= 4 exts in 15s).
        SignalVector::default()
    }

    async fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        if resp.status != 404 {
            return;
        }
        let mut window = self
            .recent_404s
            .get(&ctx.actor_id)
            .unwrap_or_else(|| VecDeque::with_capacity(NOT_FOUND_WINDOW));
        if window.len() == NOT_FOUND_WINDOW {
            window.pop_front();
        }
        window.push_back((ctx.received_at, ctx.path.clone()));
        self.recent_404s.insert(ctx.actor_id.clone(), window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_distinguishes_random_probe_from_word() {
        assert!(FuzzerEngine::shannon_entropy("k9x2m7q1p8z") > 3.2);
        assert!(FuzzerEngine::shannon_entropy("aaaaaaa") == 0.0);
    }
}
