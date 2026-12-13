//! SANAD-DNS Management API
//!
//! Provides REST API for:
//! - Configuration management
//! - Statistics and monitoring
//! - Filter list management
//! - Query log access
//! - Client policy management
//!
//! The API is disabled by default and every route except `/api/v1/health`
//! requires bearer authentication.

pub mod auth;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod routes;
pub mod server;

use anyhow::{anyhow, Result};
use axum::{
    http::{header, HeaderValue, Method},
    Router,
};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

pub use crate::auth::AuthConfig;
pub use crate::models::ApiState;
use crate::server::ApiServer;

/// Build a CORS layer from explicit configuration.
///
/// No layer means no CORS headers. A wildcard origin is ignored here and is
/// already rejected by configuration validation.
fn cors_layer(config: &config_engine::HttpConfig) -> Option<CorsLayer> {
    if !config.cors_enabled {
        return None;
    }

    let origins: Vec<HeaderValue> = config
        .cors_origins
        .iter()
        .filter(|origin| origin.as_str() != "*")
        .filter_map(|origin| origin.parse().ok())
        .collect();

    if origins.is_empty() {
        return None;
    }

    Some(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(origins))
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]),
    )
}

/// Create the management API router
pub fn create_router(
    state: ApiState,
    config: &config_engine::HttpConfig,
    auth: AuthConfig,
) -> Router {
    let router = Router::new()
        .nest("/api/v1", routes::create_routes(state, auth))
        .layer(TraceLayer::new_for_http());

    match cors_layer(config) {
        Some(cors) => router.layer(cors),
        None => router,
    }
}

/// Start the management API server.
///
/// Refuses to start without a bearer token: an unauthenticated management API
/// can change DNS policy and must never be exposed.
pub async fn start_server(config: config_engine::HttpConfig, state: ApiState) -> Result<()> {
    let token = auth::resolve_token(&config).ok_or_else(|| {
        anyhow!(
            "management API is enabled without authentication; set SANAD_API_TOKEN \
             or http.authToken"
        )
    })?;

    let server = ApiServer::new(config, state, token);
    server.run().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_is_absent_by_default() {
        let config = config_engine::HttpConfig::default();
        assert!(cors_layer(&config).is_none());
    }

    #[test]
    fn wildcard_cors_never_produces_a_permissive_layer() {
        let config = config_engine::HttpConfig {
            cors_enabled: true,
            cors_origins: vec!["*".to_string()],
            ..config_engine::HttpConfig::default()
        };
        assert!(cors_layer(&config).is_none());
    }

    #[test]
    fn explicit_cors_origin_is_accepted() {
        let config = config_engine::HttpConfig {
            cors_enabled: true,
            cors_origins: vec!["https://admin.example".to_string()],
            ..config_engine::HttpConfig::default()
        };
        assert!(cors_layer(&config).is_some());
    }
}
