use std::net::IpAddr;
use std::time::Instant;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Composite identity to track actors across rotating IPs or shared NATs.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActorId {
    /// `/24` for IPv4, `/48` for IPv6.
    pub ip_prefix: String,
    /// TLS ClientHello fingerprint (JA4).
    pub ja4_hash: String,
    /// HTTP header / HTTP/2 pseudo-header ordering fingerprint (JA4H).
    pub ja4h_hash: String,
    /// Optional application session token or signed clearance token.
    pub session_token: Option<String>,
}

impl ActorId {
    /// Deterministic key string used for HMAC seed derivation and canary attribution.
    pub fn canonical_key(&self) -> String {
        let session = self.session_token.as_deref().unwrap_or("-");
        format!(
            "{}|{}|{}|{}",
            self.ip_prefix, self.ja4_hash, self.ja4h_hash, session
        )
    }

    /// Inverse of [`Self::canonical_key`].
    pub fn from_key(key: &str) -> Option<Self> {
        let parts: Vec<&str> = key.split('|').collect();
        let [ip_prefix, ja4, ja4h, session] = parts[..] else {
            return None;
        };
        Some(Self {
            ip_prefix: ip_prefix.to_string(),
            ja4_hash: ja4.to_string(),
            ja4h_hash: ja4h.to_string(),
            session_token: (session != "-").then(|| session.to_string()),
        })
    }
}

/// Decision of the operator about one actor, overriding its score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManualRule {
    /// Forward its requests.
    Allow,
    /// Send it to the labyrinth.
    Trap,
}

/// Transport-layer metadata extracted from Plane 1 (eBPF/XDP) or socket fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpMeta {
    pub ip_ttl: u8,
    pub tcp_window: u16,
    pub tcp_syn_options_hash: u64,
    pub from_ebpf: bool,
}

/// Result of official crawler ASN + async FCrDNS verification (Plane 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BotVerificationStatus {
    Unchecked,
    VerifiedOfficial(String),
    Spoofed(String),
    NotBot,
}

impl BotVerificationStatus {
    pub fn is_verified_official(&self) -> bool {
        matches!(self, Self::VerifiedOfficial(_))
    }
}

/// Normalized inbound request context passed across Planes 2, 3, and 4.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub client_ip: IpAddr,
    pub actor_id: ActorId,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub user_agent: Option<String>,
    pub headers: Vec<(String, String)>,
    /// Small JSON or form bodies only; empty when the body is streamed uninspected.
    pub body: Bytes,
    pub tcp_meta: Option<TcpMeta>,
    pub bot_status: BotVerificationStatus,
    pub bypass_authenticated: bool,
    /// The request fetches a CSS beacon URL issued by this server.
    pub beacon_verified: bool,
    /// The path contains a signed slug that only labyrinth pages hand out.
    pub labyrinth_url: bool,
    pub received_at: Instant,
}

impl RequestContext {
    /// First value of a header; `name` must be lowercase.
    pub fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers.iter().find(|(k, _)| k == name);
        found.map(|(_, v)| v.as_str())
    }
}

/// Head of an upstream response, fed back into Plane 3 observers before it is released.
#[derive(Debug, Clone, Default)]
pub struct ResponseSummary {
    pub status: u16,
    pub content_type: Option<String>,
}

impl ResponseSummary {
    pub fn is_html(&self) -> bool {
        let content_type = self.content_type.as_deref();
        content_type.is_some_and(|c| c.starts_with("text/html"))
    }
}

/// Facts extracted from one streamed chunk of an upstream response body.
#[derive(Debug, Clone, Default)]
pub struct BodyFacts {
    /// Hashes of resource IDs handed to the client (Anti-BOLA provenance).
    pub id_hashes: Vec<u64>,
    /// Hashes of same-site link paths on a page carrying the CSS beacon.
    pub link_hashes: Vec<u64>,
    /// Words from JSON error responses (Response-to-Mutation Correlation).
    pub error_tokens: Vec<String>,
}

/// Continuous threat-score defense tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DefenseMode {
    /// S(t) <= 0.30
    TransparentPass,
    /// 0.30 < S(t) <= 0.55
    ShadowObservation,
    /// 0.55 < S(t) <= 0.75
    SoftFriction,
    /// S(t) > 0.75
    CognitiveLabyrinth,
}

/// Eight normalized detection signals emitted by Plane 3 engines.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignalVector {
    /// Protocol / User-Agent / TCP TTL inconsistency.
    pub f_ja4_mismatch: f64,
    /// AI inference plateau (2–12s) + fast burst cadence.
    pub f_cadence: f64,
    /// Response-to-Mutation Correlation.
    pub f_rmc: f64,
    /// Unseen resource ID / invalid causal state transition (BOLA/IDOR).
    pub f_bola: f64,
    /// Calibration probe / lexicographic drift / extension-permutation burst.
    pub f_fuzzer: f64,
    /// Missing CSS/font sub-resource beacon / CDP artifacts.
    pub f_headless: f64,
    /// Hit invisible honey-link or disallowed robots.txt trap path.
    pub f_dom_trap: f64,
    /// Failed FCrDNS/ASN verification while claiming official crawler identity.
    pub f_spoof_bot: f64,
}

impl SignalVector {
    /// Element-wise max merge so independent detectors never dilute stronger signals.
    pub fn merge(&mut self, other: &SignalVector) {
        self.f_ja4_mismatch = self.f_ja4_mismatch.max(other.f_ja4_mismatch);
        self.f_cadence = self.f_cadence.max(other.f_cadence);
        self.f_rmc = self.f_rmc.max(other.f_rmc);
        self.f_bola = self.f_bola.max(other.f_bola);
        self.f_fuzzer = self.f_fuzzer.max(other.f_fuzzer);
        self.f_headless = self.f_headless.max(other.f_headless);
        self.f_dom_trap = self.f_dom_trap.max(other.f_dom_trap);
        self.f_spoof_bot = self.f_spoof_bot.max(other.f_spoof_bot);
    }

    /// Names of the signals in the order of [`Self::values`].
    pub const NAMES: [&'static str; 8] = [
        "ja4_mismatch",
        "cadence",
        "rmc",
        "bola",
        "fuzzer",
        "headless",
        "dom_trap",
        "spoof_bot",
    ];

    pub fn values(&self) -> [f64; 8] {
        [
            self.f_ja4_mismatch,
            self.f_cadence,
            self.f_rmc,
            self.f_bola,
            self.f_fuzzer,
            self.f_headless,
            self.f_dom_trap,
            self.f_spoof_bot,
        ]
    }
}

/// Active countermeasure profile selected for high-confidence adversarial traffic.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum LabyrinthProfile {
    /// Procedural OpenAPI/GraphQL + adversarial breadcrumbs + context inflation.
    AiAgentApiLabyrinth,
    /// Stochastic status/byte/word/line variance to break `ffuf -ac`.
    AntiCalibrationFuzzer,
    /// Conflicting framework headers, cookies, and CVE bait.
    TechStackChimera,
    /// Streaming Markov HTML + DOM/gzip drain.
    InfiniteHtmlCrawler,
    /// Synthetic minified JS + `.js.map` + actor-encoded honey-tokens.
    PoisonedJsExtractor,
}

/// Routing decision returned by Plane 3 to Plane 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefenseAction {
    ForwardToUpstream {
        inject_tripwires: bool,
        harvest_ids: bool,
    },
    ServeWasmPow {
        difficulty_bits: u8,
    },
    RouteToLabyrinth {
        profile: LabyrinthProfile,
        trickle_ms: u64,
    },
}

/// Body of a labyrinth response.
pub enum LabyrinthBody {
    Full(Bytes),
    /// Generated while it is being sent, so its size never occupies memory.
    Lazy {
        approx_len: usize,
        chunks: Box<dyn Iterator<Item = Bytes> + Send>,
    },
}

/// Synthetic HTTP response returned by a Plane 4 labyrinth generator.
pub struct LabyrinthResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: LabyrinthBody,
    pub content_encoding: Option<String>,
}

impl LabyrinthResponse {
    pub fn new(status: u16, content_type: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_string(), content_type.into())],
            body: LabyrinthBody::Full(body.into()),
            content_encoding: None,
        }
    }
}
