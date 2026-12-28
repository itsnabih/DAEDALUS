//! Plane 5: Structured async telemetry & out-of-band canary catcher.

pub mod canary_catcher;
pub mod logger;

pub use canary_catcher::CanaryCatcherServer;
pub use logger::AsyncJsonlLogger;
