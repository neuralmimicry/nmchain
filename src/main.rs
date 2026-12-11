use anyhow::Context;
use nmchain::api::{ApiState, router};
use nmchain::chain::ChainRuntime;
use nmchain::config::Settings;
use std::time::Duration;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "nmchain=info,axum=info".to_string()),
        )
        .init();

    let settings = Settings::from_env()?;
    if !settings.auth_configured() {
        if settings.insecure_allow_unauthenticated {
            warn!(
                "INSECURE: NMCHAIN_INSECURE_ALLOW_UNAUTHENTICATED is set and no auth is configured; the API is open to anyone who can reach it (local development only)"
            );
        } else {
            error!(
                "NMCHAIN auth is not configured (no NMCHAIN_APP_TOKENS and no NMCHAIN_AUTH_SESSION_URL); every API route except /health answers 503 auth_not_configured"
            );
        }
    }
    if !settings.agent_action_writers.is_empty() {
        warn!(
            writers = ?settings.agent_action_writers,
            "agent_action events are enabled; once one is written, nmchain builds older than agent_action_v1 cannot replay this chain"
        );
    }
    let runtime = ChainRuntime::load(settings.clone())?;
    let status = runtime.status();
    let auth_client = reqwest::Client::builder()
        .timeout(Duration::from_millis(settings.auth_timeout_ms))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    info!(
        chain_id = %status.chain_id,
        validator_id = %status.validator_id,
        height = status.height,
        listen = %settings.listen,
        auth_mode = %settings.auth_mode(),
        "nmchain ready"
    );

    let state = ApiState::new(runtime, &settings, auth_client);

    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&settings.listen)
        .await
        .with_context(|| format!("failed to bind '{}'", settings.listen))?;
    axum::serve(listener, app)
        .await
        .context("nmchain server failed")?;
    Ok(())
}
