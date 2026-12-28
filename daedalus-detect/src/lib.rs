//! Plane 3: Multi-engine behavioral & protocol detection for DAEDALUS.

pub mod cadence;
pub mod fuzzer;
pub mod headless;
pub mod pipeline;
pub mod rmc;
pub mod state_graph;

pub use cadence::CadenceEngine;
pub use fuzzer::FuzzerEngine;
pub use headless::HeadlessEngine;
pub use pipeline::{DetectionDecision, DetectionPipeline};
pub use rmc::RmcEngine;
pub use state_graph::StateGraphEngine;
