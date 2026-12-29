use std::sync::Arc;

use anyhow::Context;
use daedalus_core::config::DaedalusConfig;
use daedalus_core::crypto::CryptoContext;
use daedalus_proxy::ingress::IngressServer;
use daedalus_proxy::AppState;
use daedalus_telemetry::CanaryCatcherServer;
use tracing_subscriber::EnvFilter;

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

    ingress.run().await.context("ingress server exited")
}
