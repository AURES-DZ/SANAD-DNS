//! API Middleware
//!
//! Two layers protect the management API:
//!
//! - CORS (`cors_layer_from_config`): disabled by default, deny-all unless
//!   explicit origins are configured. Unchanged by authentication.
//! - Bearer auth (`require_bearer_auth`): when `http.apiToken` is set in
//!   configuration, every non-public route requires a matching
//!   `Authorization: Bearer <token>` header and is rejected with `401`
//!   before its handler runs. When no token is configured, the middleware
//!   passes requests through unchanged — that backward-compatible default
//!   stays restricted by the loopback bind default in
//!   `HttpConfig::default` and by CORS being denied by default. Remote
//!   access must never be opened without setting a token.

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderValue, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use config_engine::HttpConfig;
use std::sync::Arc;
use subtle::ConstantTimeEq;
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
        CorsLayer::new().allow_origin(AllowOrigin::exact("null".parse::<HeaderValue>().unwrap()))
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

/// Bearer-token authentication middleware.
///
/// Applied to the protected routes (everything under `/api/v1` except the
/// public `/health` exception; see `routes::create_routes`). The expected
/// token comes from `HttpConfig::api_token`:
///
/// - No token configured (`None`): request passes through unchanged. This
///   preserves the pre-auth behavior exactly and remains restricted by the
///   defaults documented at the top of this module (loopback bind, CORS
///   denied). It never widens access.
/// - Token configured: the request must carry `Authorization: Bearer
///   <token>` with the exact token. Missing, malformed, or mismatched
///   credentials are rejected with `401` (and `WWW-Authenticate: Bearer`)
///   before any protected handler runs. The comparison is constant-time
///   (`subtle`) so it does not leak the token by timing.
pub async fn require_bearer_auth(
    State(expected_token): State<Arc<Option<String>>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(expected) = expected_token.as_deref() else {
        return next.run(request).await;
    };

    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    if bearer_token_matches(expected, authorization) {
        next.run(request).await
    } else {
        let mut response = Json(serde_json::json!({
            "success": false,
            "error": "unauthorized",
        }))
        .into_response();
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        response
    }
}

/// Returns true iff `authorization` is a `Bearer` header whose token exactly
/// matches `expected`. The scheme is ASCII case-insensitive (per RFC 9110);
/// the token comparison itself is constant-time.
pub fn bearer_token_matches(expected: &str, authorization: Option<&str>) -> bool {
    let Some(presented) = authorization.and_then(parse_bearer_token) else {
        return false;
    };
    presented.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 1
}

/// Extracts the token from an `Authorization: Bearer <token>` header value.
fn parse_bearer_token(header_value: &str) -> Option<&str> {
    let (scheme, token) = header_value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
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

    const TEST_TOKEN: &str = "test-token-at-least-16-bytes";

    /// Helper to create a test router protected by bearer auth, mirroring
    /// how `routes::create_routes` layers `require_bearer_auth` over the
    /// protected routes.
    fn auth_test_router(expected_token: Option<String>) -> Router {
        Router::new()
            .route("/test", axum::routing::get(|| async { "OK" }))
            .layer(axum::middleware::from_fn_with_state(
                std::sync::Arc::new(expected_token),
                require_bearer_auth,
            ))
    }

    #[tokio::test]
    async fn test_auth_rejects_request_without_token_401() {
        let app = auth_test_router(Some(TEST_TOKEN.to_string()));

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get("www-authenticate").unwrap(),
            "Bearer"
        );
    }

    #[tokio::test]
    async fn test_auth_rejects_wrong_token_401() {
        let app = auth_test_router(Some(TEST_TOKEN.to_string()));

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Authorization", "Bearer wrong-token-at-least-16-bytes")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_auth_rejects_non_bearer_scheme_401() {
        let app = auth_test_router(Some(TEST_TOKEN.to_string()));

        // Even the correct secret is rejected under the wrong auth scheme.
        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Authorization", format!("Basic {}", TEST_TOKEN))
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_auth_accepts_correct_token() {
        let app = auth_test_router(Some(TEST_TOKEN.to_string()));

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Authorization", format!("Bearer {}", TEST_TOKEN))
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_auth_unconfigured_default_passes_without_opening_cors() {
        // No token configured (the backward-compatible default): requests
        // pass through exactly as before auth existed, and CORS stays
        // denied by default -- an auth-unconfigured API must not suddenly
        // echo back arbitrary origins.
        let config = HttpConfig::default();
        assert!(!config.auth_required());
        let app = Router::new()
            .route("/test", axum::routing::get(|| async { "OK" }))
            .layer(axum::middleware::from_fn_with_state(
                std::sync::Arc::new(None::<String>),
                require_bearer_auth,
            ))
            .layer(cors_layer_from_config(&config));

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .header("Origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let acao = response.headers().get("access-control-allow-origin");
        assert!(
            acao.is_none() || acao.unwrap() != "https://evil.example",
            "Unconfigured default: CORS must stay denied, got: {:?}",
            acao
        );
    }

    #[tokio::test]
    async fn test_auth_empty_token_configured_behaves_as_unconfigured() {
        // An explicitly empty token is the same as no token configured.
        let config = HttpConfig {
            api_token: Some(String::new()),
            ..Default::default()
        };
        assert!(!config.auth_required());

        let app = auth_test_router(config.configured_api_token().map(str::to_owned));

        let request = Request::builder()
            .method("GET")
            .uri("/test")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }
}
