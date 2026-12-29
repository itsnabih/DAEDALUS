use std::sync::Arc;
use std::time::Instant;

use daedalus_core::config::CanaryConfig;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::events::{CanaryHitEvent, HoneyTokenEvent, TtpEvent};
use daedalus_core::honey::HoneyForge;
use daedalus_core::traits::TelemetrySink;
use daedalus_core::types::{ActorId, BotVerificationStatus, RequestContext};

struct Discard;

impl TelemetrySink for Discard {
    fn emit_ttp(&self, _event: TtpEvent) {}
    fn emit_canary_hit(&self, _event: CanaryHitEvent) {}
    fn emit_honey_token(&self, _event: HoneyTokenEvent) {}
}

pub fn honey() -> Arc<HoneyForge> {
    let crypto = Arc::new(CryptoContext::new(vec![3; 32]));
    let config = CanaryConfig::default();
    Arc::new(HoneyForge::new(crypto, Arc::new(Discard), config))
}

pub fn request(path: &str) -> RequestContext {
    RequestContext {
        client_ip: [203, 0, 113, 7].into(),
        actor_id: ActorId {
            ip_prefix: "203.0.113.0/24".into(),
            ja4_hash: "plain_http".into(),
            ja4h_hash: "h".into(),
            session_token: None,
        },
        method: "GET".into(),
        path: path.into(),
        query: None,
        user_agent: None,
        headers: Vec::new(),
        body: Default::default(),
        tcp_meta: None,
        bot_status: BotVerificationStatus::NotBot,
        bypass_authenticated: false,
        beacon_verified: false,
        labyrinth_url: false,
        received_at: Instant::now(),
    }
}
