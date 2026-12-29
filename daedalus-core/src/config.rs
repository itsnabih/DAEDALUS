use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{DaedalusError, Result};

/// Root TOML configuration for DAEDALUS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaedalusConfig {
    pub server: ServerConfig,
    pub limits: LimitsConfig,
    pub scoring: ScoringConfig,
    pub labyrinth: LabyrinthConfig,
    pub verified_bots: VerifiedBotsConfig,
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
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
        toml::from_str::<Self>(&raw).map_err(|err| {
            DaedalusError::Config(format!("failed to parse {}: {}", path.display(), err))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Score and log as usual, but forward every request whatever its score.
    #[serde(default)]
    pub monitor_only: bool,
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
            monitor_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct ScoringConfig {
    pub decay_lambda: f64,
    pub threshold_shadow: f64,
    pub threshold_friction: f64,
    pub threshold_labyrinth: f64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            decay_lambda: 0.0015,
            threshold_shadow: 0.30,
            threshold_friction: 0.55,
            threshold_labyrinth: 0.75,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct TelemetryConfig {
    pub jsonl_path: String,
    pub otlp_endpoint: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            jsonl_path: "/var/log/daedalus/ttp_events.jsonl".to_string(),
            otlp_endpoint: String::new(),
        }
    }
}

/// Prometheus endpoint for operators.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Internal address serving `/metrics` without authentication. Unset disables it.
    pub listen_addr: Option<String>,
}

/// How attackers reach the out-of-band canary listeners. Without `public_url` and
/// `dns_zone`, honey-tokens carry no callback address.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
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
        assert!(!config.server.monitor_only);
        assert!(config.canary.registry_path.is_some());
    }
}
