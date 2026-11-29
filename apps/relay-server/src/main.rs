//! Executable entrypoint for the `wpmmcc-relay-server` commercial metered P2P relay daemon.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use wpmmcc_relay_server::{RelayState, build_router, metering::flush_to_cloud};

#[derive(Parser)]
#[command(name = "wpmmcc-relay-server", version)]
struct RelayCli {
    #[arg(long, env = "WPMMCC_RELAY_LISTEN", default_value = "127.0.0.1:8788")]
    listen: String,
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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let cli = RelayCli::parse();

    let state = RelayState::new_with_data_dir(
        cli.cloud_pub_b64,
        cli.cloud_api_url.clone(),
        cli.internal_hmac_secret.clone(),
        cli.data_dir.as_deref(),
    )?;

    if let Some(cloud_url) = cli.cloud_api_url {
        let meter = state.meter.clone();
        let secret = cli.internal_hmac_secret;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                let batch = meter.drain_usage_batch();
                if !batch.is_empty()
                    && let Err(err) = flush_to_cloud(&cloud_url, &secret, batch).await
                {
                    tracing::warn!("relay usage flush warning: {err}");
                }
            }
        });
    }

    let listener = TcpListener::bind(&cli.listen).await?;
    tracing::info!("wpmmcc-relay-server listening on {}", cli.listen);
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
