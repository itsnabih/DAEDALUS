use std::time::Duration;

use bytes::Bytes;
use daedalus_core::config::HardeningConfig;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::header::{ACCEPT, CONTENT_TYPE, SERVER};
use hyper::Request;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::upstream::parse_base;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ERROR_BODY: usize = 16 * 1024;

/// Backend mimicry fingerprint sampled passively from the real upstream at startup
/// (Blueprint §8.1) so labyrinth responses blend seamlessly with genuine traffic.
#[derive(Debug, Clone, Default)]
pub struct BackendMimicryProfile {
    pub server_header: Option<String>,
    pub json_error_envelope: Option<String>,
    pub sampled_probes: usize,
}

impl BackendMimicryProfile {
    /// Perform up to `mimicry_probe_count` (default 3) passive `GET` requests
    /// against `upstream_addr` to learn its header/error conventions.
    /// An unreachable upstream only leaves the profile empty; it never blocks startup.
    pub async fn calibrate(upstream_addr: &str, config: &HardeningConfig) -> Self {
        let mut profile = Self::default();
        if !config.enable_backend_mimicry {
            return profile;
        }
        let Ok(base) = parse_base(upstream_addr) else {
            return profile;
        };
        let client: Client<_, Empty<Bytes>> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());

        for i in 0..config.mimicry_probe_count {
            // The first probe samples a normal page, the rest sample error responses.
            let path = match i {
                0 => "/".to_string(),
                _ => format!("/api/not-found-{i}"),
            };
            let probe = profile.probe(&client, format!("{base}{path}"));
            match tokio::time::timeout(PROBE_TIMEOUT, probe).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "backend mimicry probe failed");
                    break;
                }
                Err(_) => {
                    tracing::warn!("backend mimicry probe timed out");
                    break;
                }
            }
        }
        tracing::info!(
            probes = profile.sampled_probes,
            server = profile.server_header.as_deref().unwrap_or("-"),
            "backend mimicry calibration finished"
        );
        profile
    }

    async fn probe(
        &mut self,
        client: &Client<HttpConnector, Empty<Bytes>>,
        uri: String,
    ) -> anyhow::Result<()> {
        let req = Request::get(uri)
            .header(ACCEPT, "application/json, */*;q=0.5")
            .body(Empty::new())?;
        let resp = client.request(req).await?;
        self.sampled_probes += 1;

        let header = |name| {
            let value = resp.headers().get(name)?;
            value.to_str().ok().map(str::to_owned)
        };
        if self.server_header.is_none() {
            self.server_header = header(SERVER);
        }
        let is_json = header(CONTENT_TYPE).is_some_and(|ct| ct.contains("json"));
        let is_error = resp.status().is_client_error() || resp.status().is_server_error();
        if is_json && is_error && self.json_error_envelope.is_none() {
            if let Ok(body) = Limited::new(resp.into_body(), MAX_ERROR_BODY)
                .collect()
                .await
            {
                self.json_error_envelope = String::from_utf8(body.to_bytes().to_vec()).ok();
            }
        }
        Ok(())
    }
}
