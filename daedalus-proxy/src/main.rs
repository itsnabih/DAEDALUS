use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use daedalus_core::config::DaedalusConfig;
use daedalus_core::crypto::CryptoContext;
use daedalus_proxy::ingress::IngressServer;
use daedalus_proxy::{metrics, AppState};
use daedalus_telemetry::CanaryCatcherServer;
use tracing_subscriber::EnvFilter;

const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Variables already set in the environment take precedence over `.env`.
    match dotenvy::dotenv() {
        Err(err) if !err.not_found() => return Err(err).context("loading .env"),
        _ => {}
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config_path = std::env::var("DAEDALUS_CONFIG")
        .unwrap_or_else(|_| "config/daedalus.example.toml".to_string());
    let config = DaedalusConfig::from_file(&config_path)
        .with_context(|| format!("loading config from {}", config_path))?;
    let crypto = CryptoContext::from_env(&config.server.secret_key_env)
        .context("initializing HMAC crypto context")?;

    let state = Arc::new(AppState::from_config(config, crypto).await);
    let ingress = IngressServer::new(Arc::clone(&state)).context("configuring ingress")?;

    let canary_server = CanaryCatcherServer::new(
        state.config.server.canary_listen_addr.clone(),
        state.config.canary.clone(),
        Arc::clone(&state.honey),
        Arc::clone(&state.telemetry),
    );
    tokio::spawn(async move {
        if let Err(err) = canary_server.run().await {
            tracing::error!(error = %err, "canary catcher exited");
        }
    });

    if let Some(addr) = state.config.metrics.listen_addr.clone() {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = metrics::run(state, &addr).await {
                tracing::error!(error = %err, "metrics listener exited");
            }
        });
    }
    if state.config.server.monitor_only {
        tracing::warn!("monitor-only mode: attacks are logged, not stopped");
    }

    ingress
        .run(shutdown_signal())
        .await
        .context("ingress server exited")?;
    let _ = tokio::time::timeout(FLUSH_TIMEOUT, state.telemetry.flush()).await;
    Ok(())
}

/// Completes on Ctrl-C or, on Unix, SIGTERM (which PID 1 in a container must handle itself).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
