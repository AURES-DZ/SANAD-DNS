//! API Server

use anyhow::{Context, Result};
use axum::serve;
use std::net::SocketAddr;
use tokio::signal;
use tracing::info;

use crate::models::ApiState;
use config_engine::HttpConfig;

/// API Server
pub struct ApiServer {
    config: HttpConfig,
    state: ApiState,
}

impl ApiServer {
    pub fn new(config: HttpConfig, state: ApiState) -> Self {
        Self { config, state }
    }

    pub async fn run(self) -> Result<()> {
        let addr = SocketAddr::new(
            self.config
                .listen_address
                .parse()
                .context("Invalid listen address")?,
            self.config.port,
        );

        let app = crate::create_router(self.state, &self.config);

        info!("Management API listening on {}", addr);

        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .context("Failed to bind management API listener")?;

        serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("Management API server error")?;

        Ok(())
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
