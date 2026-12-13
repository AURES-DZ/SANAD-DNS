//! Authentication Middleware
//!
//! The management API is opt-in and every `/api/v1` route except `/health`
//! requires a bearer token. The token is read from `SANAD_API_TOKEN` or the
//! (never serialized) `http.authToken` configuration field.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::Response,
};
use config_engine::HttpConfig;
use subtle::ConstantTimeEq;

/// Authentication state attached to protected routes.
#[derive(Clone)]
pub struct AuthConfig {
    token: Arc<str>,
}

impl AuthConfig {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: Arc::from(token.into()),
        }
    }

    /// A token must be non-empty for authentication to be usable.
    pub fn is_configured(&self) -> bool {
        !self.token.is_empty()
    }
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never expose the token in logs.
        f.debug_struct("AuthConfig")
            .field("configured", &self.is_configured())
            .finish()
    }
}

/// Resolve the API token, preferring the environment over the config file.
pub fn resolve_token(config: &HttpConfig) -> Option<String> {
    std::env::var("SANAD_API_TOKEN")
        .ok()
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
        .or_else(|| {
            config
                .auth_token
                .as_deref()
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string)
        })
}

fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}

fn token_matches(expected: &str, provided: &str) -> bool {
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    expected.as_bytes().ct_eq(provided.as_bytes()).into()
}

/// Axum middleware: reject requests without a valid bearer token.
pub async fn require_bearer(
    State(auth): State<AuthConfig>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let provided = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(bearer_token);

    match provided {
        Some(token) if token_matches(&auth.token, token) => Ok(next.run(request).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, middleware, routing::get, Router};
    use tower::ServiceExt;

    fn app(token: &str) -> Router {
        let public = Router::new().route("/health", get(|| async { "ok" }));
        let protected = Router::new()
            .route("/config", get(|| async { "secret" }))
            .route_layer(middleware::from_fn_with_state(
                AuthConfig::new(token),
                require_bearer,
            ));
        public.merge(protected)
    }

    async fn status(app: Router, path: &str, authorization: Option<&str>) -> StatusCode {
        let mut request = Request::builder().uri(path);
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn health_is_public() {
        assert_eq!(status(app("secret"), "/health", None).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn unauthenticated_read_returns_401() {
        assert_eq!(
            status(app("secret"), "/config", None).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn wrong_token_returns_401() {
        assert_eq!(
            status(app("secret"), "/config", Some("Bearer nope")).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn malformed_authorization_returns_401() {
        assert_eq!(
            status(app("secret"), "/config", Some("Basic secret")).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn valid_token_allows_access() {
        assert_eq!(
            status(app("secret"), "/config", Some("Bearer secret")).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn empty_configured_token_never_matches() {
        assert_eq!(
            status(app(""), "/config", Some("Bearer ")).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn token_comparison_rejects_empty_values() {
        assert!(!token_matches("", ""));
        assert!(!token_matches("secret", ""));
        assert!(token_matches("secret", "secret"));
    }
}
