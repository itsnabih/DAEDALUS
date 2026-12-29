//! Shared data contracts, configuration, scoring math, cryptographic helpers,
//! telemetry event schemas, and extension traits for the DAEDALUS workspace.

pub mod config;
pub mod crypto;
pub mod error;
pub mod events;
pub mod honey;
pub mod scoring;
pub mod traits;
pub mod types;

pub use config::DaedalusConfig;
pub use crypto::CryptoContext;
pub use error::{DaedalusError, Result};
pub use events::{CanaryHitEvent, EventSeverity, HoneyTokenEvent, TtpEvent};
pub use honey::HoneyForge;
pub use scoring::{ScoringEngine, ScoringWeights, ThreatScoreState};
pub use traits::{
    BotVerifier, DetectionEngine, LabyrinthGenerator, TcpMetaProvider, TelemetrySink,
};
pub use types::{
    ActorId, BodyFacts, BotVerificationStatus, DefenseAction, DefenseMode, LabyrinthBody,
    LabyrinthProfile, LabyrinthResponse, RequestContext, ResponseSummary, SignalVector, TcpMeta,
};
