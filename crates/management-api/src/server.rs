//! API Server

use anyhow::{bail, Context, Result};
use axum::serve;
use std::net::SocketAddr;
use tokio::signal;
use tracing::info;

use crate::auth::AuthConfig;
use crate::models::ApiState;
use config_engine::HttpConfig;

/// API Server
pub struct ApiServer {
    config: HttpConfig,
    state: ApiState,
    token: String,
}

impl ApiServer {
    pub fn new(config: HttpConfig, state: ApiState, token: String) -> Self {
        Self {
            config,
            state,
            token,
        }
    }

    /// Refuse to start an unauthenticated management API.
    pub fn validate_bind(config: &HttpConfig, token: &str) -> Result<()> {
        if config.listen_address.is_empty() {
            bail!("management API listen address cannot be empty");
        }
        if token.trim().is_empty() {
            bail!(
                "refusing to start the management API without authentication; \
                 set SANAD_API_TOKEN or http.authToken"
            );
        }
        Ok(())
    }

    pub async fn run(self) -> Result<()> {
        Self::validate_bind(&self.config, &self.token)?;

        let addr = SocketAddr::new(
            self.config
                .listen_address
                .parse()
                .context("Invalid listen address")?,
            self.config.port,
        );

        let app = crate::create_router(
            self.state,
            &self.config,
            AuthConfig::new(self.token.clone()),
        );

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_without_token_is_rejected() {
        let config = HttpConfig {
            enabled: true,
            listen_address: "0.0.0.0".to_string(),
            ..HttpConfig::default()
        };
        assert!(ApiServer::validate_bind(&config, "").is_err());
    }

    #[test]
    fn non_loopback_with_token_is_allowed() {
        let config = HttpConfig {
            enabled: true,
            listen_address: "0.0.0.0".to_string(),
            ..HttpConfig::default()
        };
        assert!(ApiServer::validate_bind(&config, "secret").is_ok());
    }

    #[test]
    fn loopback_without_token_is_rejected() {
        let config = HttpConfig::default();
        assert!(ApiServer::validate_bind(&config, "   ").is_err());
    }
}
