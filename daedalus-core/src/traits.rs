use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;

use crate::error::Result;
use crate::events::{AdminEvent, CanaryHitEvent, HoneyTokenEvent, TtpEvent};
use crate::types::{
    BodyFacts, BotVerificationStatus, LabyrinthProfile, LabyrinthResponse, RequestContext,
    ResponseSummary, SignalVector, TcpMeta,
};

/// Plane 3 extension point implemented by each detection engine
/// (`cadence`, `rmc`, `state_graph`, `fuzzer`, `headless`).
#[async_trait]
pub trait DetectionEngine: Send + Sync {
    fn name(&self) -> &'static str;

    async fn inspect_request(&self, ctx: &RequestContext) -> SignalVector;

    /// Called once per upstream response, before its head reaches the client.
    fn observe_response(&self, _ctx: &RequestContext, _resp: &ResponseSummary) {}

    /// Called for each body chunk, before that chunk reaches the client.
    fn observe_body(&self, _ctx: &RequestContext, _facts: &BodyFacts) {}
}

/// Plane 4 extension point implemented by each labyrinth/deception generator.
#[async_trait]
pub trait LabyrinthGenerator: Send + Sync {
    fn profile(&self) -> LabyrinthProfile;

    async fn generate(&self, ctx: &RequestContext, rng_seed: [u8; 32])
        -> Result<LabyrinthResponse>;
}

/// Plane 5 extension point for telemetry sinks. Called on the hot path: must not block.
#[async_trait]
pub trait TelemetrySink: Send + Sync {
    fn emit_ttp(&self, event: TtpEvent);

    fn emit_canary_hit(&self, event: CanaryHitEvent);

    fn emit_honey_token(&self, event: HoneyTokenEvent);

    fn emit_admin(&self, _event: AdminEvent) {}

    /// Events lost so far because they came faster than they could be stored.
    fn dropped(&self) -> u64 {
        0
    }

    /// Wait until the events emitted so far are stored.
    async fn flush(&self) {}
}

/// Plane 1 bridge implemented by the Linux eBPF map reader or a cross-platform fallback.
pub trait TcpMetaProvider: Send + Sync {
    /// SYN metadata of the connection opened from `peer`.
    fn lookup(&self, peer: SocketAddr) -> Option<TcpMeta>;
}

/// Plane 2 verified-crawler checker (ASN CIDR trie + async FCrDNS).
#[async_trait]
pub trait BotVerifier: Send + Sync {
    async fn verify(&self, ip: IpAddr, user_agent: Option<&str>) -> BotVerificationStatus;
}
