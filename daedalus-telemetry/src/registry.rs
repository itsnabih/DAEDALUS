//! Issued honey-tokens on disk, so that they lead back to their actor after a restart.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use daedalus_core::events::HoneyTokenEvent;
use daedalus_core::honey::{MAX_REMEMBERED, REMEMBER_FOR};

const QUEUE: usize = 8192;
/// Lines the file may hold before outdated ones are removed.
const MAX_LINES: usize = 2 * MAX_REMEMBERED as usize;

/// Append-only file of issued tokens, written by its own thread. Kept apart from the event
/// log, whose queue a scan can fill and whose file is rotated.
pub struct TokenRegistry {
    tx: SyncSender<HoneyTokenEvent>,
    /// Tokens accepted but not yet written.
    pending: Arc<AtomicU64>,
}

impl TokenRegistry {
    /// Open the registry and return the tokens that are still worth remembering.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<(Self, Vec<HoneyTokenEvent>)> {
        Self::open_with_limit(path.into(), MAX_LINES)
    }

    fn open_with_limit(path: PathBuf, limit: usize) -> io::Result<(Self, Vec<HoneyTokenEvent>)> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        // Also removes a line cut off by a crash, which would spoil the next one.
        let (file, tokens) = compact(&path)?;
        let (tx, rx) = sync_channel(QUEUE);
        let pending = Arc::new(AtomicU64::new(0));
        let writer = Writer {
            path,
            file,
            lines: tokens.len(),
            limit,
            pending: Arc::clone(&pending),
        };
        std::thread::Builder::new()
            .name("honey-registry".to_string())
            .spawn(move || writer.run(&rx))?;
        Ok((Self { tx, pending }, tokens))
    }

    /// Never blocks.
    pub fn record(&self, event: HoneyTokenEvent) {
        self.pending.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(event).is_err() {
            self.pending.fetch_sub(1, Ordering::Release);
            tracing::warn!("honey-token registry overloaded; token kept in memory only");
        }
    }

    /// Wait until the tokens recorded so far are written.
    pub async fn flush(&self) {
        while self.pending.load(Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

struct Writer {
    path: PathBuf,
    file: File,
    lines: usize,
    limit: usize,
    pending: Arc<AtomicU64>,
}

impl Writer {
    fn run(mut self, rx: &Receiver<HoneyTokenEvent>) {
        while let Ok(event) = rx.recv() {
            if let Err(err) = self.append(&event) {
                tracing::warn!(error = %err, "failed to write honey-token registry");
            }
            self.pending.fetch_sub(1, Ordering::Release);
        }
    }

    fn append(&mut self, event: &HoneyTokenEvent) -> io::Result<()> {
        // One write per line, so a crash can damage only the last one.
        self.file.write_all(line(event)?.as_bytes())?;
        self.lines += 1;
        if self.lines >= self.limit {
            // Counted anew even if this fails, to not retry with every token.
            self.lines = 0;
            let (file, tokens) = compact(&self.path)?;
            self.file = file;
            self.lines = tokens.len();
        }
        Ok(())
    }
}

fn line(event: &HoneyTokenEvent) -> io::Result<String> {
    Ok(format!("{}\n", serde_json::to_string(event)?))
}

/// Rewrite the file with its current tokens only and open it for appending.
fn compact(path: &Path) -> io::Result<(File, Vec<HoneyTokenEvent>)> {
    let tokens = load(path)?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let mut out = BufWriter::new(File::create(&temporary)?);
    for token in &tokens {
        out.write_all(line(token)?.as_bytes())?;
    }
    out.into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    fs::rename(&temporary, path)?;
    let file = OpenOptions::new().append(true).open(path)?;
    Ok((file, tokens))
}

/// The newest unexpired tokens, oldest first. Unreadable lines are skipped.
fn load(path: &Path) -> io::Result<Vec<HoneyTokenEvent>> {
    let file = match File::open(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        file => file?,
    };
    let oldest = Utc::now() - REMEMBER_FOR;
    let mut tokens = HashMap::new();
    for raw in BufReader::new(file).split(b'\n') {
        if let Ok(event) = serde_json::from_slice::<HoneyTokenEvent>(&raw?) {
            if event.timestamp >= oldest {
                tokens.insert(event.token.clone(), event);
            }
        }
    }
    let mut tokens: Vec<_> = tokens.into_values().collect();
    tokens.sort_by_key(|event| event.timestamp);
    let excess = tokens.len().saturating_sub(MAX_REMEMBERED as usize);
    tokens.drain(..excess);
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(token: &str, age: Duration) -> HoneyTokenEvent {
        HoneyTokenEvent {
            timestamp: Utc::now() - age,
            token: token.to_string(),
            kind: "k".to_string(),
            actor_key: format!("actor of {token}"),
        }
    }

    fn names(tokens: &[HoneyTokenEvent]) -> Vec<&str> {
        tokens.iter().map(|t| t.token.as_str()).collect()
    }

    #[tokio::test]
    async fn remembers_current_tokens_and_survives_damage() {
        let dir = std::env::temp_dir().join(format!("daedalus-registry-{}", std::process::id()));
        let path = dir.join("nested").join("tokens");
        let hour = Duration::from_secs(3600);

        let (registry, tokens) = TokenRegistry::open_with_limit(path.clone(), 6).unwrap();
        assert!(tokens.is_empty());
        registry.record(event("old", REMEMBER_FOR + hour));
        registry.record(event("a", 2 * hour));
        registry.record(event("b", hour));
        registry.flush().await;
        drop(registry);
        // A crash in the middle of a line.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"timestamp\":\"20").unwrap();
        drop(file);

        let (registry, tokens) = TokenRegistry::open_with_limit(path.clone(), 6).unwrap();
        assert_eq!(names(&tokens), ["a", "b"]);
        assert_eq!(tokens[0].actor_key, "actor of a");
        // The limit is reached with "c": repetitions are removed.
        for token in ["b", "b", "b", "c", "d"] {
            registry.record(event(token, Duration::ZERO));
        }
        registry.flush().await;
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 4);
        drop(registry);
        let (_registry, tokens) = TokenRegistry::open(path).unwrap();
        assert_eq!(names(&tokens), ["a", "b", "c", "d"]);
        let _ = fs::remove_dir_all(dir);
    }
}
