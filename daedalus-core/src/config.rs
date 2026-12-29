use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{DaedalusError, Result};
use crate::scoring::ScoringWeights;

/// Root TOML configuration for DAEDALUS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaedalusConfig {
    pub server: ServerConfig,
    pub limits: LimitsConfig,
    pub scoring: ScoringConfig,
    pub labyrinth: LabyrinthConfig,
    pub verified_bots: VerifiedBotsConfig,
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub exemptions: ExemptionsConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub canary: CanaryConfig,
    #[serde(default)]
    pub ebpf: EbpfConfig,
    #[serde(default)]
    pub hardening: HardeningConfig,
}

impl DaedalusConfig {
    /// Load and parse a TOML configuration file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path).map_err(|err| {
            DaedalusError::Config(format!("failed to read {}: {}", path.display(), err))
        })?;
        let config = toml::from_str::<Self>(&raw).map_err(|err| {
            DaedalusError::Config(format!("failed to parse {}: {}", path.display(), err))
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Reject values that would silently disable or distort the defense.
    fn validate(&self) -> Result<()> {
        let scoring = &self.scoring;
        let thresholds = [
            0.0,
            scoring.threshold_shadow,
            scoring.threshold_friction,
            scoring.threshold_labyrinth,
            1.0,
        ];
        let problem = if !thresholds.is_sorted() {
            "scoring thresholds must ascend from shadow to labyrinth within 0 and 1"
        } else if !(scoring.decay_lambda.is_finite() && scoring.decay_lambda >= 0.0) {
            "scoring.decay_lambda must not be negative"
        } else if !scoring
            .weights
            .values()
            .iter()
            .all(|w| (0.0..=1.0).contains(w))
        {
            "scoring.weights must be within 0 and 1"
        } else if self.telemetry.normal_sample_rate == 0 {
            "telemetry.normal_sample_rate must be at least 1"
        } else if self.telemetry.max_files == 0 {
            "telemetry.max_files must be at least 1"
        } else {
            return Ok(());
        };
        Err(DaedalusError::Config(problem.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub upstream_addr: String,
    pub canary_listen_addr: String,
    pub secret_key_env: String,
    /// PEM certificate chain and private key. Both unset means cleartext HTTP.
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
    /// Load balancers (CIDR ranges or addresses) in front of `listen_addr`. Connections from
    /// them must start with a PROXY protocol header; all others are direct clients.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub enforcement: Enforcement,
}

/// What is done about suspicious actors. Scoring and logging are the same at every level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    /// Forward every request whatever its score.
    Monitor,
    /// Proof-of-Work instead of the labyrinth: a misjudged visitor gets through.
    Challenge,
    #[default]
    Full,
}

impl Enforcement {
    pub fn name(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Challenge => "challenge",
            Self::Full => "full",
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8443".to_string(),
            upstream_addr: "http://127.0.0.1:8080".to_string(),
            canary_listen_addr: "0.0.0.0:9090".to_string(),
            secret_key_env: "DAEDALUS_HMAC_SECRET".to_string(),
            tls_cert_path: None,
            tls_key_path: None,
            trusted_proxies: Vec::new(),
            enforcement: Enforcement::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    pub max_tracked_actors: u64,
    pub actor_ttl_secs: u64,
    pub max_concurrent_trickles: usize,
    pub max_trickles_per_subnet: usize,
    pub max_state_graph_ids_per_session: usize,
    /// Concurrent client connections; further ones wait in the accept backlog.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

fn default_max_connections() -> usize {
    20_000
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_tracked_actors: 100_000,
            actor_ttl_secs: 900,
            max_concurrent_trickles: 5000,
            max_trickles_per_subnet: 50,
            max_state_graph_ids_per_session: 2048,
            max_connections: default_max_connections(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringConfig {
    pub decay_lambda: f64,
    pub threshold_shadow: f64,
    pub threshold_friction: f64,
    pub threshold_labyrinth: f64,
    #[serde(default)]
    pub weights: ScoringWeights,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            decay_lambda: 0.0015,
            threshold_shadow: 0.30,
            threshold_friction: 0.55,
            threshold_labyrinth: 0.75,
            weights: ScoringWeights::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabyrinthConfig {
    pub enable_anti_calibration: bool,
    pub enable_tech_chimera: bool,
    pub enable_html_markov_stream: bool,
    pub enable_headless_gzip_drain: bool,
    pub default_trickle_chunk_bytes: usize,
    pub default_trickle_delay_ms: u64,
}

impl Default for LabyrinthConfig {
    fn default() -> Self {
        Self {
            enable_anti_calibration: true,
            enable_tech_chimera: true,
            enable_html_markov_stream: true,
            enable_headless_gzip_drain: true,
            default_trickle_chunk_bytes: 48,
            default_trickle_delay_ms: 450,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedBotsConfig {
    pub enable_fcrdns: bool,
    pub cache_ttl_secs: u64,
    pub allowed_suffixes: Vec<String>,
}

impl Default for VerifiedBotsConfig {
    fn default() -> Self {
        Self {
            enable_fcrdns: true,
            cache_ttl_secs: 86400,
            allowed_suffixes: vec![
                ".googlebot.com".to_string(),
                ".search.msn.com".to_string(),
                ".applebot.apple.com".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    pub jsonl_path: String,
    pub otlp_endpoint: String,
    /// Rotate the log at this size; 0 never rotates it.
    #[serde(default = "default_max_file_mb")]
    pub max_file_mb: u64,
    /// Rotated files to keep next to the current one.
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    /// Log inconspicuous requests of one in so many actors. All others are always logged.
    #[serde(default = "default_sample_rate")]
    pub normal_sample_rate: u32,
}

fn default_max_file_mb() -> u64 {
    100
}

fn default_max_files() -> usize {
    10
}

fn default_sample_rate() -> u32 {
    1
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            jsonl_path: "/var/log/daedalus/ttp_events.jsonl".to_string(),
            otlp_endpoint: String::new(),
            max_file_mb: default_max_file_mb(),
            max_files: default_max_files(),
            normal_sample_rate: default_sample_rate(),
        }
    }
}

/// Requests to forward without judging them, for clients that cannot send the bypass header.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct ExemptionsConfig {
    /// Client addresses or CIDR ranges.
    pub ips: Vec<String>,
    /// Paths including everything below them.
    pub paths: Vec<String>,
}

/// Prometheus endpoint for operators.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Internal address serving `/metrics` without authentication. Unset disables it.
    pub listen_addr: Option<String>,
}

/// Web console for the operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    /// Loopback address of the console. Unset disables it.
    pub listen_addr: Option<String>,
    /// Permit another address, for containers whose port is published to loopback only.
    pub allow_non_loopback: bool,
    /// Environment variable holding the login token.
    pub token_env: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            listen_addr: None,
            allow_non_loopback: false,
            token_env: "DAEDALUS_ADMIN_TOKEN".to_string(),
        }
    }
}

/// How attackers reach the out-of-band canary listeners. Without `public_url` and
/// `dns_zone`, honey-tokens carry no callback address.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct CanaryConfig {
    /// Public base URL of `server.canary_listen_addr`.
    pub public_url: Option<String>,
    /// UDP address of the canary DNS server.
    pub dns_listen_addr: Option<String>,
    /// Zone delegated to the canary DNS server.
    pub dns_zone: Option<String>,
    /// A record returned for names in the zone.
    pub dns_answer: Option<Ipv4Addr>,
    /// File remembering who received which honey-token across restarts. Unset keeps this in
    /// memory only.
    pub registry_path: Option<String>,
}

/// Plane 1 kernel fast path (Linux builds with `--features ebpf`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct EbpfConfig {
    /// Ingress interface to attach the XDP program to. Unset disables Plane 1.
    pub interface: Option<String>,
    /// SYNs per second one IPv4 address or IPv6 /64 may send to the proxy; 0 = unlimited.
    pub syn_rate_per_ip: u32,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            interface: None,
            syn_rate_per_ip: 1000,
        }
    }
}

/// Hardening & anti-fingerprinting guardrails (Blueprint §8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardeningConfig {
    pub enable_backend_mimicry: bool,
    pub mimicry_probe_count: usize,
    pub enable_bypass_header: bool,
    pub bypass_header: String,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            enable_backend_mimicry: true,
            mimicry_probe_count: 3,
            enable_bypass_header: true,
            bypass_header: "X-Daedalus-Bypass".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/daedalus.example.toml"
        );
        let config = DaedalusConfig::from_file(path).unwrap();
        assert_eq!(config.limits.max_connections, 20_000);
        assert!(config.server.tls_cert_path.is_none());
        assert_eq!(config.server.enforcement, Enforcement::Full);
        // The example documents the defaults.
        let defaults = DaedalusConfig::default();
        assert_eq!(config.scoring.weights, defaults.scoring.weights);
        assert!(config.canary.registry_path.is_some());
    }

    #[test]
    fn mistakes_are_rejected() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config/daedalus.example.toml"
        );
        let example = fs::read_to_string(path).unwrap();
        let load = |from: &str, to: &str| {
            assert!(example.contains(from), "{from}");
            let config = toml::from_str::<DaedalusConfig>(&example.replacen(from, to, 1));
            config.is_ok_and(|config| config.validate().is_ok())
        };
        let level = "enforcement = \"full\"";
        assert!(load(level, "enforcement = \"monitor\""));
        assert!(!load(level, "enforcement = \"off\""));
        assert!(!load(level, "monitor_only = true"), "no longer supported");
        assert!(!load(
            "threshold_friction = 0.55",
            "threshold_friction = 0.8"
        ));
        assert!(!load("fuzzer = 0.45", "fuzzer = -1.0"));
        assert!(!load("fuzzer = 0.45", "fuzer = 0.45"));
    }
}
