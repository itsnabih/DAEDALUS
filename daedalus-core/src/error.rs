use thiserror::Error;

/// Unified error type shared across DAEDALUS crates.
#[derive(Debug, Error)]
pub enum DaedalusError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("scoring error: {0}")]
    Scoring(String),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("labyrinth generation error: {0}")]
    Labyrinth(String),

    #[error("telemetry error: {0}")]
    Telemetry(String),

    #[error("rate limit exceeded: {0}")]
    RateLimitExceeded(String),
}

pub type Result<T> = std::result::Result<T, DaedalusError>;
