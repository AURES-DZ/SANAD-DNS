//! SANAD-DNS Management API
//!
//! Provides REST API for:
//! - Configuration management
//! - Statistics and monitoring
//! - Filter list management
//! - Query log access
//! - Client policy management
//! - Prometheus metrics

pub mod handlers;
pub mod metrics;
pub mod middleware;
pub mod models;
pub mod routes;
pub mod server;

use anyhow::Result;
use axum::Router;
use config_engine::HttpConfig;
use tower_http::trace::TraceLayer;

pub use crate::models::ApiState;
use crate::server::ApiServer;

/// Create the management API router with CORS configured from HttpConfig
pub fn create_router(state: ApiState, http_config: &HttpConfig) -> Router {
    let cors_layer = crate::middleware::cors_layer_from_config(http_config);

    Router::new()
        .nest("/api/v1", routes::create_routes(state))
        .layer(TraceLayer::new_for_http())
        .layer(cors_layer)
}

/// Start the management API server
pub async fn start_server(config: config_engine::HttpConfig, state: ApiState) -> Result<()> {
    let server = ApiServer::new(config, state);
    server.run().await
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_create_router() {
        // Just verify the function exists
    }
}
