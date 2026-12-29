//! Plane 2: Ingress gateway, transport fingerprinting, verified crawler fast-pass,
//! upstream reverse proxy, `lol_html` tripwire injection, and runtime wiring.

pub mod admin;
pub mod bypass;
pub mod controls;
pub mod ebpf_bridge;
pub mod exemptions;
pub mod fingerprint;
pub mod html_injector;
pub mod ingress;
pub mod metrics;
pub mod mimicry;
pub mod proxy_protocol;
pub mod report;
pub mod response_tap;
pub mod tls;
pub mod upstream;
pub mod verified_bots;

use std::sync::{Arc, Mutex};

use daedalus_core::config::DaedalusConfig;
use daedalus_core::crypto::CryptoContext;
use daedalus_core::events::HoneyTokenEvent;
use daedalus_core::honey::HoneyForge;
use daedalus_core::traits::{BotVerifier, DetectionEngine, TcpMetaProvider, TelemetrySink};
use daedalus_detect::{
    CadenceEngine, DetectionPipeline, FuzzerEngine, HeadlessEngine, RmcEngine, StateGraphEngine,
};
use daedalus_labyrinth::LabyrinthEngine;
use daedalus_telemetry::{AsyncJsonlLogger, TokenRegistry};
use tokio::sync::{mpsc, Semaphore};

use crate::admin::{Observer, Sighting};
use crate::bypass::BypassValidator;
use crate::controls::Controls;
use crate::metrics::{MeteredSink, Metrics};
use crate::mimicry::BackendMimicryProfile;
use crate::verified_bots::VerifiedBotChecker;

/// Shared immutable application state injected into every ingress connection.
pub struct AppState {
    pub config: DaedalusConfig,
    pub crypto: Arc<CryptoContext>,
    pub detection: Arc<DetectionPipeline>,
    pub labyrinth: Arc<LabyrinthEngine>,
    pub honey: Arc<HoneyForge>,
    pub telemetry: Arc<dyn TelemetrySink>,
    pub metrics: Arc<Metrics>,
    pub controls: Controls,
    /// Input of the operator console, which takes it when it starts.
    pub sightings: Mutex<Option<mpsc::Receiver<Sighting>>>,
    /// One permit per client connection.
    pub connection_slots: Arc<Semaphore>,
    pub bot_verifier: Arc<dyn BotVerifier>,
    pub tcp_meta: Arc<dyn TcpMetaProvider>,
    pub mimicry: BackendMimicryProfile,
    pub bypass: BypassValidator,
}

impl AppState {
    /// Wire every plane from configuration. Must run inside a Tokio runtime.
    pub async fn from_config(config: DaedalusConfig, crypto: CryptoContext) -> Self {
        let crypto = Arc::new(crypto);
        let limits = &config.limits;
        let metrics = Arc::new(Metrics::default());
        let (registry, issued) = open_registry(config.canary.registry_path.as_deref());
        let (observer, sightings) = match &config.admin.listen_addr {
            Some(_) => {
                let (observer, sightings) = Observer::new();
                (Some(observer), Some(sightings))
            }
            None => (None, None),
        };
        let telemetry: Arc<dyn TelemetrySink> = Arc::new(MeteredSink {
            inner: Arc::new(AsyncJsonlLogger::spawn(&config.telemetry)),
            metrics: Arc::clone(&metrics),
            normal_sample_rate: config.telemetry.normal_sample_rate,
            registry,
            observer,
        });
        let honey = Arc::new(HoneyForge::new(
            Arc::clone(&crypto),
            Arc::clone(&telemetry),
            config.canary.clone(),
        ));
        honey.restore(issued);
        let mimicry =
            BackendMimicryProfile::calibrate(&config.server.upstream_addr, &config.hardening).await;
        let engines: Vec<Arc<dyn DetectionEngine>> = vec![
            Arc::new(CadenceEngine::new(limits)),
            Arc::new(RmcEngine::new(limits)),
            Arc::new(StateGraphEngine::new(limits)),
            Arc::new(FuzzerEngine::new(limits)),
            Arc::new(HeadlessEngine::new(limits)),
        ];
        Self {
            detection: Arc::new(DetectionPipeline::new(
                limits,
                config.scoring.clone(),
                config.labyrinth.default_trickle_delay_ms,
                engines,
            )),
            labyrinth: Arc::new(LabyrinthEngine::new(
                Arc::clone(&honey),
                config.labyrinth.clone(),
                limits,
                mimicry.json_error_envelope.as_deref(),
            )),
            honey,
            telemetry,
            metrics,
            controls: Controls::new(config.server.enforcement),
            sightings: Mutex::new(sightings),
            connection_slots: Arc::new(Semaphore::new(limits.max_connections)),
            bot_verifier: Arc::new(VerifiedBotChecker::new(&config.verified_bots)),
            tcp_meta: ebpf_bridge::provider(&config),
            mimicry,
            bypass: BypassValidator::new(Arc::clone(&crypto), config.hardening.clone()),
            crypto,
            config,
        }
    }
}

/// A broken registry must not keep the site offline.
fn open_registry(path: Option<&str>) -> (Option<TokenRegistry>, Vec<HoneyTokenEvent>) {
    let Some(path) = path else {
        return (None, Vec::new());
    };
    match TokenRegistry::open(path) {
        Ok((registry, issued)) => {
            tracing::info!(%path, tokens = issued.len(), "honey-token registry loaded");
            (Some(registry), issued)
        }
        Err(err) => {
            tracing::error!(%path, error = %err, "honey-tokens will be forgotten on restart");
            (None, Vec::new())
        }
    }
}
