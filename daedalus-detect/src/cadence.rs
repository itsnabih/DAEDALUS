use std::collections::VecDeque;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{RequestContext, SignalVector};

use crate::actor_map::ActorMap;
use crate::extract::is_static_asset;

const RING_CAPACITY: usize = 20;
const MIN_CYCLES: usize = 3;
const BURST_MAX: Duration = Duration::from_millis(600);
const PLATEAU: std::ops::RangeInclusive<Duration> =
    Duration::from_millis(2_000)..=Duration::from_millis(12_000);
/// Plateaus more regular than this come from a polling timer, not from inference.
const MIN_PLATEAU_VARIATION: f64 = 0.05;

/// 3A: AI Cadence & Inference-Heartbeat Detector.
///
/// Tracks the last 20 request timestamps per `ActorId` and detects bimodal
/// Inter-Arrival Time (IAT) distributions: fast bursts (< 600 ms) separated by
/// repeated LLM inference plateaus (2,000 ms – 12,000 ms, >= 3 cycles). Actors that
/// load static assets (including the CSS beacon) render pages and are exempt.
pub struct CadenceEngine {
    actors: ActorMap<State>,
}

#[derive(Default)]
struct State {
    ring: VecDeque<Instant>,
    loads_assets: bool,
}

impl CadenceEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self {
            actors: ActorMap::new(limits),
        }
    }
}

fn is_inference_cadence(ring: &VecDeque<Instant>) -> bool {
    let mut plateaus = Vec::new();
    let mut in_burst = false;
    for (prev, next) in ring.iter().zip(ring.iter().skip(1)) {
        let iat = next.saturating_duration_since(*prev);
        if iat < BURST_MAX {
            in_burst = true;
        } else {
            if in_burst && PLATEAU.contains(&iat) {
                plateaus.push(iat.as_secs_f64());
            }
            in_burst = false;
        }
    }
    if plateaus.len() < MIN_CYCLES {
        return false;
    }
    let n = plateaus.len() as f64;
    let mean = plateaus.iter().sum::<f64>() / n;
    let variance = plateaus.iter().map(|p| (p - mean).powi(2)).sum::<f64>() / n;
    variance.sqrt() / mean >= MIN_PLATEAU_VARIATION
}

#[async_trait]
impl DetectionEngine for CadenceEngine {
    fn name(&self) -> &'static str {
        "cadence"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let detected = self.actors.with(&ctx.actor_id, |state| {
            state.loads_assets |= is_static_asset(&ctx.path);
            if state.loads_assets {
                state.ring.clear();
                return false;
            }
            if state.ring.len() == RING_CAPACITY {
                state.ring.pop_front();
            }
            state.ring.push_back(ctx.received_at);
            let detected = is_inference_cadence(&state.ring);
            if detected {
                // Count each run of cycles once instead of on every later request.
                state.ring.clear();
            }
            detected
        });
        SignalVector {
            f_cadence: f64::from(u8::from(detected)),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::request;

    async fn max_signal(plateaus_ms: &[u64], asset: bool) -> f64 {
        let engine = CadenceEngine::new(&LimitsConfig::default());
        let mut now = Instant::now();
        let mut max = 0.0f64;
        if asset {
            engine.inspect_request(&request("GET", "/app.css")).await;
        }
        for plateau in plateaus_ms {
            for step in [100, 100, *plateau] {
                let mut ctx = request("GET", "/api/x");
                ctx.received_at = now;
                max = max.max(engine.inspect_request(&ctx).await.f_cadence);
                now += Duration::from_millis(step);
            }
        }
        max
    }

    #[tokio::test]
    async fn separates_agents_from_browsers_and_pollers() {
        let agent = [3000, 7000, 4500, 5000];
        assert_eq!(max_signal(&agent, false).await, 1.0);
        assert_eq!(max_signal(&agent, true).await, 0.0);
        assert_eq!(max_signal(&[5000; 6], false).await, 0.0);
        assert_eq!(
            max_signal(&[30_000, 40_000, 50_000, 60_000], false).await,
            0.0
        );
    }
}
