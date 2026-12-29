use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use daedalus_core::config::TelemetryConfig;
use daedalus_core::events::{AdminEvent, CanaryHitEvent, HoneyTokenEvent, TtpEvent};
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
    /// Events accepted but not yet written.
    pending: Arc<AtomicU64>,
}

/// Path of the `index`-th rotated log; 1 is the most recent one.
pub fn rotated_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// The log file, moved aside whenever it is full.
struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
    /// 0 = unlimited.
    max_size: u64,
    keep: usize,
}

impl LogFile {
    async fn open(path: PathBuf, max_size: u64, keep: usize) -> std::io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // A failure here resurfaces with a clearer message when opening the file.
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await?;
        let size = file.metadata().await?.len();
        Ok(Self {
            path,
            file,
            size,
            max_size,
            keep,
        })
    }

    async fn append(&mut self, lines: &str) -> std::io::Result<()> {
        let len = lines.len() as u64;
        if self.max_size > 0 && self.size > 0 && self.size + len > self.max_size {
            if let Err(err) = self.rotate().await {
                tracing::warn!(error = %err, "failed to rotate the telemetry log");
                // Try again after another full file rather than with every write.
                self.size = 0;
            }
        }
        self.size += len;
        self.file.write_all(lines.as_bytes()).await?;
        self.file.flush().await
    }

    async fn rotate(&mut self) -> std::io::Result<()> {
        for index in (1..self.keep).rev() {
            let from = rotated_path(&self.path, index);
            match tokio::fs::rename(from, rotated_path(&self.path, index + 1)).await {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
                _ => {}
            }
        }
        tokio::fs::rename(&self.path, rotated_path(&self.path, 1)).await?;
        *self = Self::open(self.path.clone(), self.max_size, self.keep).await?;
        Ok(())
    }
}

impl AsyncJsonlLogger {
    pub fn spawn(config: &TelemetryConfig) -> Self {
        let (tx, mut rx) = mpsc::channel::<Event>(CHANNEL_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(AtomicU64::new(0));
        let path = PathBuf::from(&config.jsonl_path);
        let max_size = config.max_file_mb.saturating_mul(1024 * 1024);
        let keep = config.max_files;
        let otlp = OtlpExporter::spawn(&config.otlp_endpoint);

        let lost = Arc::clone(&dropped);
        let unwritten = Arc::clone(&pending);
        tokio::spawn(async move {
            let mut log = LogFile::open(path.clone(), max_size, keep)
                .await
                .inspect_err(|err| {
                    tracing::warn!(error = %err, path = %path.display(), "unable to open telemetry JSONL file; logging to tracing only");
                })
                .ok();
            let mut events = Vec::with_capacity(BATCH);
            let mut reported = 0;
            while rx.recv_many(&mut events, BATCH).await > 0 {
                let count = events.len() as u64;
                let records: Vec<Record> = events.drain(..).map(Record::from).collect();
                match &mut log {
                    Some(log) => {
                        let lines: String =
                            records.iter().map(|r| format!("{}\n", r.json)).collect();
                        if let Err(err) = log.append(&lines).await {
                            tracing::warn!(error = %err, "failed to write telemetry");
                        }
                    }
                    None => {
                        for record in &records {
                            tracing::info!(target: "daedalus::telemetry", "{}", record.json);
                        }
                    }
                }
                unwritten.fetch_sub(count, Ordering::Release);
                if let Some(otlp) = &otlp {
                    otlp.export(records);
                }
                let lost = lost.load(Ordering::Relaxed);
                if lost > reported {
                    tracing::warn!(
                        lost = lost - reported,
                        "telemetry overloaded; events dropped"
                    );
                    reported = lost;
                }
            }
        });
        Self {
            tx,
            dropped,
            pending,
        }
    }

    fn send(&self, event: Event) {
        self.pending.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(event).is_err() {
            self.pending.fetch_sub(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[async_trait]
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

    fn emit_admin(&self, event: AdminEvent) {
        self.send(Event::Admin(event));
    }

    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    async fn flush(&self) {
        while self.pending.load(Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rotates_full_files_and_drops_the_oldest() {
        let dir = std::env::temp_dir().join(format!("daedalus-log-{}", std::process::id()));
        let path = dir.join("log");
        let mut log = LogFile::open(path.clone(), 10, 2).await.unwrap();
        for line in [
            "aaaa\n",
            "bbbb\n",
            "cccc\n",
            "a line longer than a file\n",
            "dd\n",
        ] {
            log.append(line).await.unwrap();
        }
        drop(log);
        // The size of an existing file counts.
        let mut log = LogFile::open(path.clone(), 10, 2).await.unwrap();
        log.append("ee\n").await.unwrap();
        log.append("ffffff\n").await.unwrap();
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap();
        assert_eq!(read(path.clone()), "ffffff\n");
        assert_eq!(read(rotated_path(&path, 1)), "dd\nee\n");
        assert_eq!(read(rotated_path(&path, 2)), "a line longer than a file\n");
        assert!(!rotated_path(&path, 3).exists());
        drop(log);
        let _ = std::fs::remove_dir_all(dir);
    }
}
