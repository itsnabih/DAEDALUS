use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::types::{DefenseAction, DefenseMode, LabyrinthProfile, SignalVector};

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
    pub method: String,
    pub path: String,
    pub mode: DefenseMode,
    pub score: f64,
    pub signals: SignalVector,
    pub action: DefenseAction,
    pub profile: Option<LabyrinthProfile>,
}

/// Attribution record emitted when an external entity triggers a honey-token or
/// OOB webhook canary served by Plane 4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryHitEvent {
    pub timestamp: DateTime<Utc>,
    pub canary_kind: String,
    pub attributed_actor_key: String,
    pub source_ip: String,
    pub request_path: String,
    pub user_agent: Option<String>,
}
