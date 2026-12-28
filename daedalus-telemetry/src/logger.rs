use std::path::PathBuf;

use async_trait::async_trait;
use daedalus_core::config::TelemetryConfig;
use daedalus_core::events::{CanaryHitEvent, TtpEvent};
use daedalus_core::traits::TelemetrySink;
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

const CHANNEL_CAPACITY: usize = 8192;

enum TelemetryMessage {
    Ttp(TtpEvent),
    Canary(CanaryHitEvent),
}

/// Non-blocking JSONL telemetry sink backed by a bounded `tokio::sync::mpsc` channel.
/// Drops excess events under extreme pressure rather than stalling the proxy hot path.
#[derive(Clone)]
pub struct AsyncJsonlLogger {
    tx: mpsc::Sender<TelemetryMessage>,
}

impl AsyncJsonlLogger {
    pub fn spawn(config: &TelemetryConfig) -> Self {
        let (tx, mut rx) = mpsc::channel::<TelemetryMessage>(CHANNEL_CAPACITY);
        let path = PathBuf::from(&config.jsonl_path);
        let _otlp_endpoint = config.otlp_endpoint.clone();

        tokio::spawn(async move {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
            }

            let mut file = match OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .await
            {
                Ok(f) => Some(f),
                Err(err) => {
                    tracing::warn!(error = %err, path = %path.display(), "unable to open telemetry JSONL file; logging to tracing only");
                    None
                }
            };

            while let Some(msg) = rx.recv().await {
                let line = match msg {
                    TelemetryMessage::Ttp(ev) => serde_json::to_string(&ev),
                    TelemetryMessage::Canary(ev) => serde_json::to_string(&ev),
                };
                match line {
                    Ok(mut serialized) => {
                        serialized.push('\n');
                        if let Some(ref mut f) = file {
                            if let Err(err) = f.write_all(serialized.as_bytes()).await {
                                tracing::warn!(error = %err, "failed to write telemetry line");
                            }
                        } else {
                            tracing::info!(target: "daedalus::telemetry", "{}", serialized.trim_end());
                        }
                        // TODO (Phase 4): Forward spans/events to `_otlp_endpoint` when configured.
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to serialize telemetry event");
                    }
                }
            }
        });

        Self { tx }
    }
}

#[async_trait]
impl TelemetrySink for AsyncJsonlLogger {
    async fn emit_ttp(&self, event: TtpEvent) {
        if self.tx.try_send(TelemetryMessage::Ttp(event)).is_err() {
            tracing::debug!("telemetry channel full; dropping TTP event");
        }
    }

    async fn emit_canary_hit(&self, event: CanaryHitEvent) {
        if self.tx.try_send(TelemetryMessage::Canary(event)).is_err() {
            tracing::warn!("telemetry channel full; dropping canary hit event");
        }
    }
}
