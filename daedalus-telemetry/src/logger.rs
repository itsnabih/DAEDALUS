use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use daedalus_core::config::TelemetryConfig;
use daedalus_core::events::{CanaryHitEvent, HoneyTokenEvent, TtpEvent};
use daedalus_core::traits::TelemetrySink;
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::otlp::OtlpExporter;
use crate::record::{Event, Record};

const CHANNEL_CAPACITY: usize = 8192;
const BATCH: usize = 256;

/// Non-blocking telemetry sink writing ECS-style JSON lines and optionally exporting them
/// as OpenTelemetry logs. Backed by a bounded channel: excess events are dropped (and
/// counted) rather than stalling the proxy hot path.
#[derive(Clone)]
pub struct AsyncJsonlLogger {
    tx: mpsc::Sender<Event>,
    dropped: Arc<AtomicU64>,
}

async fn open_log(path: &PathBuf) -> Option<File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        // A failure here resurfaces with a clearer message when opening the file.
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await;
    file.inspect_err(|err| {
        tracing::warn!(error = %err, path = %path.display(), "unable to open telemetry JSONL file; logging to tracing only")
    })
    .ok()
}

async fn append(file: &mut File, lines: &str) -> std::io::Result<()> {
    file.write_all(lines.as_bytes()).await?;
    file.flush().await
}

impl AsyncJsonlLogger {
    pub fn spawn(config: &TelemetryConfig) -> Self {
        let (tx, mut rx) = mpsc::channel::<Event>(CHANNEL_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let path = PathBuf::from(&config.jsonl_path);
        let otlp = OtlpExporter::spawn(&config.otlp_endpoint);

        let lost = Arc::clone(&dropped);
        tokio::spawn(async move {
            let mut file = open_log(&path).await;
            let mut events = Vec::with_capacity(BATCH);
            while rx.recv_many(&mut events, BATCH).await > 0 {
                let records: Vec<Record> = events.drain(..).map(Record::from).collect();
                match &mut file {
                    Some(file) => {
                        let lines: String =
                            records.iter().map(|r| format!("{}\n", r.json)).collect();
                        if let Err(err) = append(file, &lines).await {
                            tracing::warn!(error = %err, "failed to write telemetry");
                        }
                    }
                    None => {
                        for record in &records {
                            tracing::info!(target: "daedalus::telemetry", "{}", record.json);
                        }
                    }
                }
                if let Some(otlp) = &otlp {
                    otlp.export(records);
                }
                let lost = lost.swap(0, Ordering::Relaxed);
                if lost > 0 {
                    tracing::warn!(lost, "telemetry overloaded; events dropped");
                }
            }
        });
        Self { tx, dropped }
    }

    fn send(&self, event: Event) {
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl TelemetrySink for AsyncJsonlLogger {
    fn emit_ttp(&self, event: TtpEvent) {
        self.send(Event::Ttp(Box::new(event)));
    }

    fn emit_canary_hit(&self, event: CanaryHitEvent) {
        self.send(Event::Canary(event));
    }

    fn emit_honey_token(&self, event: HoneyTokenEvent) {
        self.send(Event::HoneyToken(event));
    }
}
