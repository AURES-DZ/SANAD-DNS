//! API Routes

use axum::{
    middleware::from_fn_with_state,
    routing::{delete, get, post, put},
    Router,
};
use config_engine::HttpConfig;
use std::sync::Arc;

use crate::{handlers, middleware};

/// Build the `/api/v1` routes.
///
/// Authentication boundary: `/health` is the ONLY public exception (a
/// liveness probe that returns no config, state, or secrets). Every other
/// route below is layered with `middleware::require_bearer_auth`, which
/// rejects with `401` before the handler runs whenever `http.apiToken` is
/// configured and the `Authorization: Bearer <token>` header is missing or
/// mismatched. With no token configured the layer passes requests through,
/// preserving the restricted defaults (loopback bind, CORS denied).
pub fn create_routes(state: crate::models::ApiState, http_config: &HttpConfig) -> Router {
    // Public exception: health only.
    let public = Router::new().route("/health", get(handlers::health));

    // Everything else is protected.
    let expected_token = Arc::new(http_config.configured_api_token().map(str::to_owned));
    let protected = Router::new()
        // Stats
        .route("/stats", get(handlers::get_stats))
        .route("/stats/cache", get(handlers::get_cache_stats))
        .route("/stats/filter", get(handlers::get_filter_stats))
        .route("/stats/resolver", get(handlers::get_resolver_stats))
        // Configuration
        .route("/config", get(handlers::get_config))
        .route("/config", put(handlers::update_config))
        .route("/config/reload", post(handlers::reload_config))
        // DNS Settings
        .route("/config/dns", get(handlers::get_dns_config))
        .route("/config/dns", put(handlers::update_dns_config))
        // Filtering
        .route("/config/filtering", get(handlers::get_filtering_config))
        .route("/config/filtering", put(handlers::update_filtering_config))
        // Filter Lists
        .route("/filter-lists", get(handlers::list_filter_lists))
        .route("/filter-lists", post(handlers::add_filter_list))
        .route("/filter-lists/:name", get(handlers::get_filter_list))
        .route("/filter-lists/:name", put(handlers::update_filter_list))
        .route("/filter-lists/:name", delete(handlers::delete_filter_list))
        .route(
            "/filter-lists/:name/update",
            post(handlers::update_filter_list_content),
        )
        .route(
            "/filter-lists/:name/enable",
            post(handlers::enable_filter_list),
        )
        .route(
            "/filter-lists/:name/disable",
            post(handlers::disable_filter_list),
        )
        // Custom Rules
        .route("/custom-rules", get(handlers::list_custom_rules))
        .route("/custom-rules", post(handlers::add_custom_rule))
        .route("/custom-rules/:index", put(handlers::update_custom_rule))
        .route("/custom-rules/:index", delete(handlers::delete_custom_rule))
        // Rewrites
        .route("/rewrites", get(handlers::list_rewrites))
        .route("/rewrites", post(handlers::add_rewrite))
        .route("/rewrites/:index", put(handlers::update_rewrite))
        .route("/rewrites/:index", delete(handlers::delete_rewrite))
        // Client Policies
        .route("/clients", get(handlers::list_clients))
        .route("/clients", post(handlers::add_client))
        .route("/clients/:name", get(handlers::get_client))
        .route("/clients/:name", put(handlers::update_client))
        .route("/clients/:name", delete(handlers::delete_client))
        // Blocked Services
        .route("/blocked-services", get(handlers::list_blocked_services))
        .route("/blocked-services", post(handlers::add_blocked_service))
        .route(
            "/blocked-services/:name",
            put(handlers::update_blocked_service),
        )
        .route(
            "/blocked-services/:name",
            delete(handlers::delete_blocked_service),
        )
        // Safe Search
        .route("/safe-search", get(handlers::get_safe_search))
        .route("/safe-search", put(handlers::update_safe_search))
        // Parental Control
        .route("/parental-control", get(handlers::get_parental_control))
        .route("/parental-control", put(handlers::update_parental_control))
        // Query Log
        .route("/query-log", get(handlers::query_log))
        .route("/query-log/stats", get(handlers::query_log_stats))
        .route("/query-log/export", get(handlers::export_query_log))
        // Cache Management
        .route("/cache/stats", get(handlers::get_cache_stats))
        .route("/cache/clear", post(handlers::clear_cache))
        .route("/cache/prefetch", post(handlers::prefetch_cache))
        // TLS
        .route("/tls/certificates", get(handlers::list_certificates))
        .route("/tls/certificates", post(handlers::add_certificate))
        // System
        .route("/system/restart", post(handlers::restart_server))
        .route("/system/shutdown", post(handlers::shutdown_server))
        // Diagnostics
        .route("/diagnostics/status", get(handlers::get_diagnostics_status))
        .route(
            "/diagnostics/findings",
            get(handlers::get_diagnostics_findings),
        )
        .route("/diagnostics/run", post(handlers::post_diagnostics_run))
        .route(
            "/diagnostics/hotspots",
            get(handlers::get_diagnostics_hotspots),
        )
        .route(
            "/diagnostics/investigation/:finding_id",
            get(handlers::get_diagnostics_investigation),
        )
        .layer(from_fn_with_state(
            expected_token,
            middleware::require_bearer_auth,
        ));

    public.merge(protected).with_state(state)
}
