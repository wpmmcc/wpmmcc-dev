//! Executable entrypoint for the `wpmmcc-relay-server` commercial metered P2P relay daemon.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use wpmmcc_relay_server::{RelayState, build_router, validate_relay_production_readiness};

#[derive(Parser)]
#[command(name = "wpmmcc-relay-server", version)]
struct RelayCli {
    #[arg(long, env = "WPMMCC_RELAY_LISTEN", default_value = "127.0.0.1:8788")]
    listen: String,
    #[arg(long, env = "WPMMCC_RELAY_ID")]
    relay_id: Option<String>,
    #[arg(long, env = "WPMMCC_RELAY_DATA_DIR")]
    data_dir: Option<PathBuf>,
    #[arg(long, env = "WPMMCC_CLOUD_PUB_B64")]
    cloud_pub_b64: String,
    #[arg(long, env = "WPMMCC_CLOUD_API_URL")]
    cloud_api_url: Option<String>,
    #[arg(
        long,
        env = "WPMMCC_INTERNAL_HMAC_SECRET",
        default_value = "dev-internal-hmac-secret"
    )]
    internal_hmac_secret: String,
    #[arg(long, env = "WPMMCC_RELAY_OPS_TOKEN")]
    ops_token: Option<String>,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let cli = RelayCli::parse();

    validate_relay_production_readiness(
        &cli.listen,
        &cli.internal_hmac_secret,
        cli.relay_id.as_deref(),
    )
    .map_err(|e| format!("relay production readiness check failed: {e}"))?;

    let mut state = RelayState::new_with_config(
        cli.cloud_pub_b64,
        cli.cloud_api_url.clone(),
        cli.internal_hmac_secret.clone(),
        cli.data_dir.as_deref(),
        cli.relay_id.as_deref(),
    )?;
    if let Some(ref ops_tok) = cli.ops_token {
        state = state.with_ops_token(ops_tok);
    }

    // N-02: Reconcile any pending outbox metering records from a prior boot before serving traffic.
    if cli.cloud_api_url.is_some() {
        match state.reconcile_pending_outbox_on_boot().await {
            Ok((pending, flushed)) if pending > 0 => {
                tracing::info!(
                    "startup reconciled {flushed}/{pending} pending relay usage outbox rows (ledger_id={}, fencing_epoch={})",
                    state.ledger_id,
                    state.fencing_epoch
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    "startup outbox reconciliation deferred (will retry before reservation claims): {err}"
                );
            }
        }
    }

    let flush_task = if let Some(cloud_url) = cli.cloud_api_url.clone() {
        let meter = state.meter.clone();
        let secret = cli.internal_hmac_secret.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                if let Err(err) = meter.flush_pending_to_cloud(&cloud_url, &secret).await {
                    tracing::warn!("relay usage flush warning: {err}");
                }
            }
        }))
    } else {
        None
    };

    let listener = TcpListener::bind(&cli.listen).await?;
    tracing::info!("wpmmcc-relay-server listening on {}", cli.listen);
    axum::serve(listener, build_router(state.clone()))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    if let Some(handle) = flush_task {
        handle.abort();
    }

    // Final durable outbox flush before exiting so metered bytes are never dropped on shutdown.
    if let Some(cloud_url) = cli.cloud_api_url {
        match state
            .meter
            .flush_pending_to_cloud(&cloud_url, &cli.internal_hmac_secret)
            .await
        {
            Ok((pending, flushed)) => {
                tracing::info!(
                    "graceful shutdown flushed {flushed}/{pending} relay usage outbox rows"
                );
            }
            Err(err) => {
                tracing::warn!(
                    "graceful shutdown flush failed (rows retained in durable SQLite outbox): {err}"
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_cli_parses_relay_id_flag() {
        let cli = RelayCli::try_parse_from([
            "wpmmcc-relay-server",
            "--relay-id",
            "relay-edge-2",
            "--cloud-pub-b64",
            "dGVzdC1wdWJrZXk=",
        ])
        .expect("RelayCli should parse --relay-id cleanly");
        assert_eq!(cli.relay_id.as_deref(), Some("relay-edge-2"));
        assert_eq!(cli.cloud_pub_b64, "dGVzdC1wdWJrZXk=");
        assert_eq!(cli.listen, "127.0.0.1:8788");

        let cli_unset = RelayCli::try_parse_from([
            "wpmmcc-relay-server",
            "--cloud-pub-b64",
            "dGVzdC1wdWJrZXk=",
        ])
        .expect("RelayCli should allow omitting --relay-id in non-prod");
        assert_eq!(cli_unset.relay_id, None);
    }
}
