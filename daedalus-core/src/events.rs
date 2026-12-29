use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::types::{
    DefenseAction, DefenseMode, LabyrinthProfile, ManualRule, SignalVector, TcpMeta,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Structured TTP telemetry record emitted to JSONL / OTel by Plane 5.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TtpEvent {
    pub timestamp: DateTime<Utc>,
    pub severity: EventSeverity,
    pub actor_key: String,
    pub client_ip: String,
    pub ja4h: String,
    pub tcp: Option<TcpMeta>,
    pub user_agent: Option<String>,
    pub method: String,
    pub path: String,
    pub mode: DefenseMode,
    pub score: f64,
    pub signals: SignalVector,
    /// What was done. Milder than `mode` suggests below full enforcement and for visitors who
    /// solved the challenge.
    pub action: DefenseAction,
    /// The operator's rule that decided about `action`.
    pub rule: Option<ManualRule>,
    /// Status code sent to the client.
    pub status: u16,
    /// The event stands for so many like it.
    pub sample_rate: u32,
    /// Labyrinth chosen for the actor, entered or not.
    pub profile: Option<LabyrinthProfile>,
}

/// Audit record of the operator console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEvent {
    pub timestamp: DateTime<Utc>,
    pub source_ip: String,
    pub action: String,
    pub actor_key: Option<String>,
    pub detail: Option<String>,
}

/// Record of a honey-token handed to an actor, emitted once per token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyTokenEvent {
    pub timestamp: DateTime<Utc>,
    pub token: String,
    pub kind: String,
    pub actor_key: String,
}

/// Attribution record emitted when an external entity triggers a honey-token or
/// OOB webhook canary served by Plane 4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryHitEvent {
    pub timestamp: DateTime<Utc>,
    pub canary_kind: String,
    pub token: String,
    /// `None` for tokens issued before the last restart; join on `token` in the log.
    pub attributed_actor_key: Option<String>,
    /// `http` or `dns`.
    pub channel: String,
    pub source_ip: String,
    pub request_path: String,
    pub user_agent: Option<String>,
}
