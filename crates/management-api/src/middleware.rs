//! API Middleware

use axum::http::HeaderValue;
use config_engine::HttpConfig;
use tower_http::cors::{AllowOrigin, CorsLayer};

/// Creates a CORS layer from HTTP configuration.
///
/// When CORS is disabled, returns a restrictive layer that denies all cross-origin requests
/// by not including any CORS headers (effectively blocking them).
///
/// When CORS is enabled, allows only the explicitly configured origins.
/// An empty origins list with cors_enabled=true will also deny all origins.
pub fn cors_layer_from_config(config: &HttpConfig) -> CorsLayer {
    if !config.cors_enabled || config.cors_origins.is_empty() {
        // CORS disabled or no origins configured: return a restrictive layer
        // that effectively denies all cross-origin requests by not setting ACAO
        CorsLayer::new()
            .allow_origin(AllowOrigin::exact("null".parse::<HeaderValue>().unwrap()))
    } else {
        // CORS enabled with explicit origins: allow only those origins
        let origins: Vec<HeaderValue> = config
            .cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();

        if origins.is_empty() {
            // No valid origins parsed, deny all
            CorsLayer::new()
                .allow_origin(AllowOrigin::exact("null".parse::<HeaderValue>().unwrap()))
        } else {
            CorsLayer::new().allow_origin(AllowOrigin::list(origins))
        }
    }
}

/// Middleware placeholder for future JWT/cookie authentication.
/// Currently a stub - authentication will be implemented in a separate step.
pub struct Middleware {
    // TODO: Add fields for JWT validation, cookie parsing, etc.
}

impl Middleware {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for Middleware {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        Router,
    };
    use config_engine::HttpConfig;
    use tower::ServiceExt;

    /// Helper to create a test router with the given CORS layer
    fn test_router(cors_layer: CorsLayer) -> Router {
        Router::new()
            .route("/test", axum::routing::get(|| async { "OK" }))
            .layer(cors_layer)
    }

    #[test]
    fn test_cors_layer_disabled_by_default() {
        let config = HttpConfig::default();
        // Default should have CORS disabled
        assert!(!config.cors_enabled);
        assert!(config.cors_origins.is_empty());
    }

    #[tokio::test]
    async fn test_cors_denies_when_disabled_no_acao_header() {
        // Default config has CORS disabled
        let config = HttpConfig::default();
        let layer = cors_layer_from_config(&config);
        let app = test_router(layer);

        // Send GET with Origin header from an "evil" domain
        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        // Should NOT have Access-Control-Allow-Origin matching the request origin
        let acao = response.headers().get("access-control-allow-origin");
        assert!(
            acao.is_none() || acao.unwrap() != "https://evil.example",
            "CORS disabled: should not echo back the origin, got: {:?}",
            acao
        );
        // Response should still be successful
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_cors_allows_explicit_origin() {
        // Config with CORS enabled and explicit allowed origin
        let config = HttpConfig {
            cors_enabled: true,
            cors_origins: vec!["https://evil.example".to_string()],
            ..Default::default()
        };
        let layer = cors_layer_from_config(&config);
        let app = test_router(layer);

        // Send GET with Origin header matching the allowed origin
        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        // Should HAVE Access-Control-Allow-Origin matching the request origin
        let acao = response.headers().get("access-control-allow-origin");
        assert_eq!(
            acao.map(|v| v.to_str().unwrap()),
            Some("https://evil.example"),
            "CORS enabled with explicit origin: should echo back the origin"
        );
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_cors_preflight_denied_for_disallowed_origin() {
        // Config with CORS enabled but only localhost allowed
        let config = HttpConfig {
            cors_enabled: true,
            cors_origins: vec!["http://localhost:3000".to_string()],
            ..Default::default()
        };
        let layer = cors_layer_from_config(&config);
        let app = test_router(layer);

        // Send OPTIONS preflight from a disallowed origin
        let request = Request::builder()
            .method("OPTIONS")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .header("Access-Control-Request-Method", "POST")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        // Should NOT have Access-Control-Allow-Origin matching the request origin
        let acao = response.headers().get("access-control-allow-origin");
        assert!(
            acao.is_none() || acao.unwrap() != "https://evil.example",
            "Preflight from disallowed origin: should not echo back the origin, got: {:?}",
            acao
        );
        // Preflight should be rejected (403 or no ACAO)
        // The exact status depends on implementation, but no ACAO for disallowed origin is the key
    }

    #[tokio::test]
    async fn test_cors_preflight_allowed_for_explicit_origin() {
        // Config with CORS enabled and explicit allowed origin
        let config = HttpConfig {
            cors_enabled: true,
            cors_origins: vec!["https://evil.example".to_string()],
            ..Default::default()
        };
        let layer = cors_layer_from_config(&config);
        let app = test_router(layer);

        // Send OPTIONS preflight from the allowed origin
        let request = Request::builder()
            .method("OPTIONS")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .header("Access-Control-Request-Method", "POST")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        // Should HAVE Access-Control-Allow-Origin matching the request origin
        let acao = response.headers().get("access-control-allow-origin");
        assert_eq!(
            acao.map(|v| v.to_str().unwrap()),
            Some("https://evil.example"),
            "Preflight from allowed origin: should echo back the origin"
        );
        // Note: Access-Control-Allow-Methods requires explicit configuration on CorsLayer
        // which is not set in this minimal implementation; the key assertion is ACAO
    }

    #[tokio::test]
    async fn test_cors_denies_when_empty_origins() {
        let config = HttpConfig {
            cors_enabled: true,
            cors_origins: vec![],
            ..Default::default()
        };
        let layer = cors_layer_from_config(&config);
        let app = test_router(layer);

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        let acao = response.headers().get("access-control-allow-origin");
        assert!(
            acao.is_none() || acao.unwrap() != "https://evil.example",
            "Empty origins list: should not echo back the origin, got: {:?}",
            acao
        );
    }

    #[tokio::test]
    async fn test_cors_invalid_origin_fallback_denies() {
        let config = HttpConfig {
            cors_enabled: true,
            cors_origins: vec!["not-a-valid-origin".to_string()],
            ..Default::default()
        };
        let layer = cors_layer_from_config(&config);
        let app = test_router(layer);

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        let acao = response.headers().get("access-control-allow-origin");
        assert!(
            acao.is_none() || acao.unwrap() != "https://evil.example",
            "Invalid origin in config: should not echo back the origin, got: {:?}",
            acao
        );
    }
}
