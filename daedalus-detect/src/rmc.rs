use std::collections::{HashSet, VecDeque};
use std::time::Instant;

use async_trait::async_trait;
use daedalus_core::config::LimitsConfig;
use daedalus_core::traits::DetectionEngine;
use daedalus_core::types::{BodyFacts, RequestContext, ResponseSummary, SignalVector};

use crate::actor_map::ActorMap;
use crate::extract::{for_each_body_field, form_pairs, words};

const RESPONSE_WINDOW: usize = 3;
const MAX_TOKENS_PER_RESPONSE: usize = 64;
const MAX_KNOWN_TOKENS: usize = 256;
const MIN_ADAPTATION: f64 = 0.5;

/// 3B: Response-to-Mutation Correlation (RMC) Detector.
///
/// Retains the token sets of the last 3 JSON error responses (max 64 tokens each) per
/// actor. When at least half of the tokens a request uses for the first time were taught
/// by those errors, raises `f_rmc`. Successful HTML navigation resets the window.
pub struct RmcEngine {
    actors: ActorMap<State>,
}

#[derive(Default)]
struct State {
    /// Token sets keyed by the arrival time of the request that produced them.
    errors: VecDeque<(Instant, HashSet<String>)>,
    known: HashSet<String>,
}

impl RmcEngine {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self {
            actors: ActorMap::new(limits),
        }
    }
}

fn request_tokens(ctx: &RequestContext) -> HashSet<String> {
    let mut tokens: HashSet<String> = words(&ctx.path).collect();
    for (key, value) in form_pairs(ctx.query.as_deref().unwrap_or_default()) {
        tokens.extend(words(&key));
        tokens.extend(words(&value));
    }
    for_each_body_field(ctx, |key, value| {
        tokens.extend(words(key));
        tokens.extend(words(value));
    });
    tokens.extend(ctx.headers.iter().flat_map(|(name, _)| words(name)));
    tokens
}

#[async_trait]
impl DetectionEngine for RmcEngine {
    fn name(&self) -> &'static str {
        "rmc"
    }

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector {
        let tokens = request_tokens(ctx);
        let f_rmc = self.actors.with(&ctx.actor_id, |state| {
            let fresh: Vec<&String> = tokens.difference(&state.known).collect();
            let learned = fresh
                .iter()
                .filter(|t| state.errors.iter().any(|(_, set)| set.contains(**t)))
                .count();
            let ratio = learned as f64 / fresh.len().max(1) as f64;

            if state.known.len() + fresh.len() > MAX_KNOWN_TOKENS {
                state.known.clear();
            }
            state
                .known
                .extend(tokens.into_iter().take(MAX_KNOWN_TOKENS));
            if ratio >= MIN_ADAPTATION {
                ratio
            } else {
                0.0
            }
        });
        SignalVector {
            f_rmc,
            ..Default::default()
        }
    }

    fn observe_response(&self, ctx: &RequestContext, resp: &ResponseSummary) {
        if resp.status < 400 && resp.is_html() {
            self.actors
                .with(&ctx.actor_id, |state| state.errors.clear());
        }
    }

    fn observe_body(&self, ctx: &RequestContext, facts: &BodyFacts) {
        if facts.error_tokens.is_empty() {
            return;
        }
        self.actors.with(&ctx.actor_id, |state| {
            // A body may arrive in several chunks; keep them in one set.
            if state.errors.back().map(|(at, _)| *at) != Some(ctx.received_at) {
                if state.errors.len() == RESPONSE_WINDOW {
                    state.errors.pop_front();
                }
                state
                    .errors
                    .push_back((ctx.received_at, HashSet::default()));
            }
            if let Some((_, set)) = state.errors.back_mut() {
                let room = MAX_TOKENS_PER_RESPONSE.saturating_sub(set.len());
                set.extend(facts.error_tokens.iter().take(room).cloned());
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::request;

    #[tokio::test]
    async fn detects_parameters_learned_from_errors() {
        let engine = RmcEngine::new(&LimitsConfig::default());
        let first = request("GET", "/api/report");
        assert_eq!(engine.inspect_request(&first).await.f_rmc, 0.0);
        let facts = BodyFacts {
            error_tokens: words("missing header X-Internal-Scope").collect(),
            ..Default::default()
        };
        engine.observe_body(&first, &facts);

        let mut retry = request("GET", "/api/report");
        assert_eq!(engine.inspect_request(&retry).await.f_rmc, 0.0);
        retry
            .headers
            .push(("x-internal-scope".into(), "admin".into()));
        assert_eq!(engine.inspect_request(&retry).await.f_rmc, 1.0);
        assert_eq!(engine.inspect_request(&retry).await.f_rmc, 0.0);
    }

    #[tokio::test]
    async fn resubmitting_a_rejected_form_is_normal() {
        let engine = RmcEngine::new(&LimitsConfig::default());
        let mut ctx = request("POST", "/signup");
        ctx.headers
            .push(("content-type".into(), "application/json".into()));
        ctx.body = r#"{"email":"wrong"}"#.into();
        engine.inspect_request(&ctx).await;
        let facts = BodyFacts {
            error_tokens: words("email invalid").collect(),
            ..Default::default()
        };
        engine.observe_body(&ctx, &facts);
        ctx.body = r#"{"email":"person@example.org"}"#.into();
        assert_eq!(engine.inspect_request(&ctx).await.f_rmc, 0.0);
    }
}
