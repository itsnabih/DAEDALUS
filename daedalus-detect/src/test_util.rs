use std::time::Instant;

use daedalus_core::types::{ActorId, BotVerificationStatus, RequestContext};

pub fn request(method: &str, path: &str) -> RequestContext {
    RequestContext {
        client_ip: [203, 0, 113, 7].into(),
        actor_id: ActorId {
            ip_prefix: "203.0.113.0/24".into(),
            ja4_hash: "plain_http".into(),
            ja4h_hash: "h".into(),
            session_token: None,
        },
        method: method.into(),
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
