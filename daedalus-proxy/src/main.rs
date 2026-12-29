use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use daedalus_core::config::{DaedalusConfig, Enforcement};
use daedalus_core::crypto::CryptoContext;
use daedalus_proxy::ingress::IngressServer;
use daedalus_proxy::{admin, metrics, report, AppState};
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

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None => {}
        Some("report") => return report::run(&load_config()?, args),
        Some(other) => anyhow::bail!("unknown command `{other}`; expected `report` or nothing"),
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = load_config()?;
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
    if let Some((addr, token)) = admin::check(&state).context("configuring the admin console")? {
        let started = std::net::TcpListener::bind(addr)
            .and_then(|listener| admin::spawn(Arc::clone(&state), listener, &token));
        match started {
            Ok(()) => tracing::info!(%addr, "admin console started"),
            Err(err) => tracing::error!(%addr, error = %err, "admin console not started"),
        }
    }
    match state.config.server.enforcement {
        Enforcement::Monitor => {
            tracing::warn!("enforcement is \"monitor\": attacks are logged, not stopped");
        }
        level => tracing::info!(level = level.name(), "enforcement active"),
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

fn load_config() -> anyhow::Result<DaedalusConfig> {
    let path = std::env::var("DAEDALUS_CONFIG")
        .unwrap_or_else(|_| "config/daedalus.example.toml".to_string());
    DaedalusConfig::from_file(&path).with_context(|| format!("loading config from {path}"))
}
