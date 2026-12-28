//! Plane 4: Deterministic deception & asymmetric-cost countermeasure generators.

pub mod anti_calibration;
pub mod api_labyrinth;
pub mod browser_drain;
pub mod chimera;
pub mod html_labyrinth;
pub mod js_poison;
pub mod router;
pub mod trickle;
pub mod wasm_pow;

pub use anti_calibration::AntiCalibrationGenerator;
pub use api_labyrinth::ApiLabyrinthGenerator;
pub use browser_drain::BrowserDrainGenerator;
pub use chimera::TechStackChimeraGenerator;
pub use html_labyrinth::HtmlLabyrinthGenerator;
pub use js_poison::PoisonedJsGenerator;
pub use router::LabyrinthEngine;
pub use trickle::TrickleController;
pub use wasm_pow::WasmPowChallenge;
