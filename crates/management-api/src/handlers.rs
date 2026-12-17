//! API Handlers

use axum::{
    extract::{Json, Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Json as ResponseJson},
};
use prometheus::{Encoder, TextEncoder};
use serde_json::Value;
use std::collections::HashMap;
use uuid::Uuid;

use crate::models::{ApiResponse, ApiState, HealthResponse, PaginatedResponse, StatsResponse};

/// Health check
pub async fn health(State(_state): State<ApiState>) -> ResponseJson<ApiResponse<HealthResponse>> {
    ResponseJson(ApiResponse::ok(HealthResponse {
        status: "healthy".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_seconds: 0, // Would track actual uptime
    }))
}

/// Prometheus metrics endpoint
pub async fn metrics(State(_state): State<ApiState>) -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer).unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        "text/plain; version=0.0.4; charset=utf-8".parse().unwrap(),
    );
    (headers, buffer)
}

/// Get all stats
pub async fn get_stats(State(state): State<ApiState>) -> ResponseJson<ApiResponse<StatsResponse>> {
    let engine_stats = state.engine.stats();
    let cache_stats = state.cache.stats();
    let filter_stats = state.filter_engine.stats();

    ResponseJson(ApiResponse::ok(StatsResponse {
        engine: engine_stats,
        cache: cache_stats,
        filter: filter_stats,
        uptime_seconds: 0,
    }))
}

/// Get cache stats
pub async fn get_cache_stats(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<dns_cache::CacheStatsSnapshot>> {
    let stats = state.cache.stats();
    ResponseJson(ApiResponse::ok(stats))
}

/// Get filter stats
pub async fn get_filter_stats(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<filter_index::FilterStats>> {
    let stats = state.filter_engine.stats();
    ResponseJson(ApiResponse::ok(stats))
}

/// Get resolver stats
pub async fn get_resolver_stats(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<dns_resolver::ResolverStats>> {
    let _ = state.engine.stats(); // Would get from resolver
    ResponseJson(ApiResponse::ok(dns_resolver::ResolverStats {
        total_queries: 0,
        cache_hits: 0,
        cache_misses: 0,
        upstream_failures: 0,
        dnssec_failures: 0,
        avg_latency_ms: 0.0,
    }))
}

/// Get current config
pub async fn get_config(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<config_engine::SanadConfig>> {
    let config = state.config.read().await.clone();
    ResponseJson(ApiResponse::ok(config))
}

/// Update config
pub async fn update_config(
    State(state): State<ApiState>,
    Json(req): Json<crate::models::ConfigUpdateRequest>,
) -> ResponseJson<ApiResponse<()>> {
    // Validate config
    if let Err(e) = config_engine::ConfigValidator::new().validate(&req.config) {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    // Apply config
    *state.config.write().await = req.config.clone();

    // Reload engine
    if let Err(e) = state.engine.reload_config(req.config).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Reload config from file
pub async fn reload_config(State(state): State<ApiState>) -> ResponseJson<ApiResponse<()>> {
    let _config_path = state.config.read().await.dns.listen_address.clone(); // placeholder
                                                                             // In real implementation, would reload from config file
    ResponseJson(ApiResponse::ok(()))
}

/// Get DNS config
pub async fn get_dns_config(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<config_engine::DnsConfig>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.dns.clone()))
}

/// Update DNS config
pub async fn update_dns_config(
    State(state): State<ApiState>,
    Json(dns_config): Json<config_engine::DnsConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.dns = dns_config;
    drop(config);

    // Reload engine
    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Get filtering config
pub async fn get_filtering_config(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<config_engine::FilteringConfig>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.filtering.clone()))
}

/// Update filtering config
pub async fn update_filtering_config(
    State(state): State<ApiState>,
    Json(filtering): Json<config_engine::FilteringConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.filtering = filtering;
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// List filter lists
pub async fn list_filter_lists(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Vec<config_engine::FilterListConfig>>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.filtering.filter_lists.clone()))
}

/// Add filter list
pub async fn add_filter_list(
    State(state): State<ApiState>,
    Json(req): Json<crate::models::FilterListRequest>,
) -> ResponseJson<ApiResponse<()>> {
    let format = match req.format.as_deref() {
        Some("hosts") => config_engine::FilterListFormat::Hosts,
        Some("domain") => config_engine::FilterListFormat::Domain,
        Some("regex") => config_engine::FilterListFormat::Regex,
        _ => config_engine::FilterListFormat::AdGuard,
    };
    let mut config = state.config.write().await;
    config
        .filtering
        .filter_lists
        .push(config_engine::FilterListConfig {
            name: req.name,
            url: req.url,
            path: req.path,
            format,
            enabled: req.enabled,
            update_interval_hours: 24,
        });
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Get filter list
pub async fn get_filter_list(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<config_engine::FilterListConfig>> {
    let config = state.config.read().await;
    if let Some(list) = config
        .filtering
        .filter_lists
        .iter()
        .find(|l| l.name == name)
    {
        ResponseJson(ApiResponse::ok(list.clone()))
    } else {
        ResponseJson(ApiResponse::err("Filter list not found".to_string()))
    }
}

/// Update filter list
pub async fn update_filter_list(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(req): Json<crate::models::FilterListRequest>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(list) = config
        .filtering
        .filter_lists
        .iter_mut()
        .find(|l| l.name == name)
    {
        list.url = req.url;
        list.path = req.path;
        list.format = match req.format.as_deref() {
            Some("hosts") => config_engine::FilterListFormat::Hosts,
            Some("domain") => config_engine::FilterListFormat::Domain,
            Some("regex") => config_engine::FilterListFormat::Regex,
            _ => config_engine::FilterListFormat::AdGuard,
        };
        list.enabled = req.enabled;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Filter list not found".to_string()))
    }
}

/// Delete filter list
pub async fn delete_filter_list(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.filtering.filter_lists.retain(|l| l.name != name);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Update filter list content
pub async fn update_filter_list_content(
    State(_state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<()>> {
    // Trigger update from URL
    // FilterEngine.update_list not yet implemented; config reload handles filter updates
    let _ = name;
    ResponseJson(ApiResponse::ok(()))
}

/// Enable filter list
pub async fn enable_filter_list(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(list) = config
        .filtering
        .filter_lists
        .iter_mut()
        .find(|l| l.name == name)
    {
        list.enabled = true;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Filter list not found".to_string()))
    }
}

/// Disable filter list
pub async fn disable_filter_list(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(list) = config
        .filtering
        .filter_lists
        .iter_mut()
        .find(|l| l.name == name)
    {
        list.enabled = false;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Filter list not found".to_string()))
    }
}

/// List custom rules
pub async fn list_custom_rules(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Vec<config_engine::FilterRuleConfig>>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.filtering.custom_rules.clone()))
}

/// Add custom rule
pub async fn add_custom_rule(
    State(state): State<ApiState>,
    Json(req): Json<crate::models::CustomRuleRequest>,
) -> ResponseJson<ApiResponse<()>> {
    let rule = config_engine::FilterRuleConfig {
        rule_type: parse_filter_rule_type(&req.rule_type),
        pattern: req.pattern,
        action: parse_filter_action(&req.action),
        comment: req.comment,
    };

    let mut config = state.config.write().await;
    config.filtering.custom_rules.push(rule);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Update custom rule
pub async fn update_custom_rule(
    State(state): State<ApiState>,
    Path(index): Path<usize>,
    Json(req): Json<crate::models::CustomRuleRequest>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(rule) = config.filtering.custom_rules.get_mut(index) {
        rule.pattern = req.pattern;
        rule.action = parse_filter_action(&req.action);
        rule.comment = req.comment;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Rule not found".to_string()))
    }
}

/// Delete custom rule
pub async fn delete_custom_rule(
    State(state): State<ApiState>,
    Path(index): Path<usize>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if index < config.filtering.custom_rules.len() {
        config.filtering.custom_rules.remove(index);
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Rule not found".to_string()))
    }
}

/// List rewrites
pub async fn list_rewrites(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Vec<config_engine::RewriteRuleConfig>>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.filtering.rewrite_rules.clone()))
}

/// Add rewrite
pub async fn add_rewrite(
    State(state): State<ApiState>,
    Json(rewrite): Json<config_engine::RewriteRuleConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.filtering.rewrite_rules.push(rewrite);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Update rewrite
pub async fn update_rewrite(
    State(state): State<ApiState>,
    Path(index): Path<usize>,
    Json(rewrite): Json<config_engine::RewriteRuleConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(r) = config.filtering.rewrite_rules.get_mut(index) {
        *r = rewrite;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Rewrite not found".to_string()))
    }
}

/// Delete rewrite
pub async fn delete_rewrite(
    State(state): State<ApiState>,
    Path(index): Path<usize>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if index < config.filtering.rewrite_rules.len() {
        config.filtering.rewrite_rules.remove(index);
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Rewrite not found".to_string()))
    }
}

/// List clients
pub async fn list_clients(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Vec<config_engine::ClientConfig>>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.clients.clone()))
}

/// Add client
pub async fn add_client(
    State(state): State<ApiState>,
    Json(req): Json<crate::models::ClientPolicyRequest>,
) -> ResponseJson<ApiResponse<()>> {
    let client = config_engine::ClientConfig {
        name: req.name,
        ids: req.ids,
        tags: req.tags,
        policy: req.policy,
        schedule: None,
    };

    let mut config = state.config.write().await;
    config.clients.push(client);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Get client
pub async fn get_client(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<config_engine::ClientConfig>> {
    let config = state.config.read().await;
    if let Some(client) = config.clients.iter().find(|c| c.name == name) {
        ResponseJson(ApiResponse::ok(client.clone()))
    } else {
        ResponseJson(ApiResponse::err("Client not found".to_string()))
    }
}

/// Update client
pub async fn update_client(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(req): Json<crate::models::ClientPolicyRequest>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(client) = config.clients.iter_mut().find(|c| c.name == name) {
        client.ids = req.ids;
        client.tags = req.tags;
        client.policy = req.policy;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Client not found".to_string()))
    }
}

/// Delete client
pub async fn delete_client(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.clients.retain(|c| c.name != name);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// List blocked services
pub async fn list_blocked_services(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Vec<config_engine::BlockedServiceConfig>>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.blocked_services.clone()))
}

/// Add blocked service
pub async fn add_blocked_service(
    State(state): State<ApiState>,
    Json(service): Json<config_engine::BlockedServiceConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.blocked_services.push(service);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Update blocked service
pub async fn update_blocked_service(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(service): Json<config_engine::BlockedServiceConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    if let Some(s) = config.blocked_services.iter_mut().find(|s| s.name == name) {
        *s = service;
        drop(config);

        let cfg = state.config.read().await.clone();
        if let Err(e) = state.engine.reload_config(cfg).await {
            return ResponseJson(ApiResponse::err(e.to_string()));
        }

        ResponseJson(ApiResponse::ok(()))
    } else {
        ResponseJson(ApiResponse::err("Blocked service not found".to_string()))
    }
}

/// Delete blocked service
pub async fn delete_blocked_service(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.blocked_services.retain(|s| s.name != name);
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Get safe search config
pub async fn get_safe_search(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<config_engine::SafeSearchConfig>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.safe_search.clone()))
}

/// Update safe search config
pub async fn update_safe_search(
    State(state): State<ApiState>,
    Json(safe_search): Json<config_engine::SafeSearchConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.safe_search = safe_search;
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Get parental control config
pub async fn get_parental_control(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<config_engine::ParentalControlConfig>> {
    let config = state.config.read().await;
    ResponseJson(ApiResponse::ok(config.parental_control.clone()))
}

/// Update parental control config
pub async fn update_parental_control(
    State(state): State<ApiState>,
    Json(parental): Json<config_engine::ParentalControlConfig>,
) -> ResponseJson<ApiResponse<()>> {
    let mut config = state.config.write().await;
    config.parental_control = parental;
    drop(config);

    let cfg = state.config.read().await.clone();
    if let Err(e) = state.engine.reload_config(cfg).await {
        return ResponseJson(ApiResponse::err(e.to_string()));
    }

    ResponseJson(ApiResponse::ok(()))
}

/// Query log
pub async fn query_log(
    State(state): State<ApiState>,
    Query(params): Query<crate::models::QueryLogParams>,
) -> ResponseJson<ApiResponse<PaginatedResponse<query_logger::QueryLogEntry>>> {
    let limit = params.limit.unwrap_or(100).min(1000);
    let offset = params.offset.unwrap_or(0);

    let query_params = query_logger::query::QueryLogParams {
        limit: params.limit,
        offset: params.offset,
        client_ip: params.client_ip,
        domain: params.domain,
        rcode: params.rcode,
        start_time: params.start_time,
        end_time: params.end_time,
    };

    let entries = state
        .query_logger
        .query(query_params)
        .await
        .unwrap_or_default();
    let total = entries.len();

    let paginated = PaginatedResponse {
        items: entries.into_iter().skip(offset).take(limit).collect(),
        total,
        page: offset / limit + 1,
        page_size: limit,
    };

    ResponseJson(ApiResponse::ok(paginated))
}

/// Query log stats
pub async fn query_log_stats(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<query_logger::QueryLogStats>> {
    let stats = state.query_logger.stats().await;
    ResponseJson(ApiResponse::ok(stats))
}

/// Export query log
pub async fn export_query_log(
    State(state): State<ApiState>,
    Query(params): Query<crate::models::QueryLogParams>,
) -> ResponseJson<ApiResponse<String>> {
    let query_params = query_logger::query::QueryLogParams {
        limit: params.limit,
        offset: params.offset,
        client_ip: params.client_ip,
        domain: params.domain,
        rcode: params.rcode,
        start_time: params.start_time,
        end_time: params.end_time,
    };

    let csv = state
        .query_logger
        .export_csv(query_params)
        .await
        .unwrap_or_default();
    ResponseJson(ApiResponse::ok(csv))
}

/// Clear cache
pub async fn clear_cache(State(state): State<ApiState>) -> ResponseJson<ApiResponse<()>> {
    state.cache.clear();
    ResponseJson(ApiResponse::ok(()))
}

/// Prefetch cache
pub async fn prefetch_cache(
    State(state): State<ApiState>,
    Json(domains): Json<Vec<String>>,
) -> ResponseJson<ApiResponse<()>> {
    let keys: Vec<dns_cache::DnsCacheKey> = domains
        .iter()
        .map(|d| dns_cache::DnsCacheKey::simple(d, hickory_proto::rr::RecordType::A))
        .collect();
    state.cache.prefetch(keys);
    ResponseJson(ApiResponse::ok(()))
}

/// List certificates
pub async fn list_certificates(
    State(_state): State<ApiState>,
) -> ResponseJson<ApiResponse<Vec<String>>> {
    ResponseJson(ApiResponse::ok(vec![]))
}

/// Add certificate
pub async fn add_certificate(
    State(_state): State<ApiState>,
    Json(_cert): Json<Value>,
) -> ResponseJson<ApiResponse<()>> {
    ResponseJson(ApiResponse::ok(()))
}

/// Restart server
pub async fn restart_server(State(_state): State<ApiState>) -> ResponseJson<ApiResponse<()>> {
    // Would trigger restart
    ResponseJson(ApiResponse::ok(()))
}

/// Shutdown server
pub async fn shutdown_server(State(_state): State<ApiState>) -> ResponseJson<ApiResponse<()>> {
    // Would trigger shutdown
    ResponseJson(ApiResponse::ok(()))
}

// ============================================================================
// Diagnostics handlers
// ============================================================================

/// Get system diagnostic status
pub async fn get_diagnostics_status(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Value>> {
    let diagnostic = match state.diagnostic.as_ref() {
        Some(d) => d,
        None => return ResponseJson(ApiResponse::err("diagnostics not enabled".to_string())),
    };
    let result: diagnostic_engine::ToolResult<diagnostic_engine::SystemStatus> =
        diagnostic.get_status().await;
    match result.data {
        Some(data) => ResponseJson(ApiResponse::ok(serde_json::to_value(data).unwrap())),
        None => ResponseJson(ApiResponse::err(
            result.error.unwrap_or_else(|| "no status data".to_string()),
        )),
    }
}

/// Parse a comma-separated list of severity strings into Vec<Severity>.
fn parse_severities(value: &str) -> Option<Vec<diagnostic_engine::Severity>> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let s = part.trim();
        let sev = match s {
            "info" => diagnostic_engine::Severity::Info,
            "low" => diagnostic_engine::Severity::Low,
            "medium" => diagnostic_engine::Severity::Medium,
            "high" => diagnostic_engine::Severity::High,
            "critical" => diagnostic_engine::Severity::Critical,
            _ => return None,
        };
        out.push(sev);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parse a comma-separated list of category strings into Vec<Category>.
fn parse_categories(value: &str) -> Option<Vec<diagnostic_engine::Category>> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let s = part.trim();
        let cat = match s {
            "performance" => diagnostic_engine::Category::Performance,
            "memory" => diagnostic_engine::Category::Memory,
            "cpu" => diagnostic_engine::Category::Cpu,
            "network" => diagnostic_engine::Category::Network,
            "dns_pipeline" => diagnostic_engine::Category::DnsPipeline,
            "cache" => diagnostic_engine::Category::Cache,
            "security" => diagnostic_engine::Category::Security,
            "reliability" => diagnostic_engine::Category::Reliability,
            "configuration" => diagnostic_engine::Category::Configuration,
            "dependency" => diagnostic_engine::Category::Dependency,
            "async_runtime" => diagnostic_engine::Category::AsyncRuntime,
            "lock_contention" => diagnostic_engine::Category::LockContention,
            "storage" => diagnostic_engine::Category::Storage,
            _ => return None,
        };
        out.push(cat);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Get diagnostic findings (optionally filtered by severity/category)
pub async fn get_diagnostics_findings(
    State(state): State<ApiState>,
    Query(params): Query<HashMap<String, String>>,
) -> ResponseJson<ApiResponse<Value>> {
    let diagnostic = match state.diagnostic.as_ref() {
        Some(d) => d,
        None => return ResponseJson(ApiResponse::err("diagnostics not enabled".to_string())),
    };

    let mut filter = diagnostic_engine::FindingsFilter {
        severity: None,
        category: None,
        component: None,
        confidence_min: None,
        since: None,
        until: None,
        resolved: None,
        limit: None,
        cursor: None,
    };

    if let Some(sev_str) = params.get("severity") {
        match parse_severities(sev_str) {
            Some(sev) => filter.severity = Some(sev),
            None => {
                return ResponseJson(ApiResponse::err(format!(
                    "invalid severity value: {sev_str}"
                )))
            }
        }
    }

    if let Some(cat_str) = params.get("category") {
        match parse_categories(cat_str) {
            Some(cat) => filter.category = Some(cat),
            None => {
                return ResponseJson(ApiResponse::err(format!(
                    "invalid category value: {cat_str}"
                )))
            }
        }
    }

    if let Some(comp) = params.get("component") {
        filter.component = Some(comp.clone());
    }

    if let Some(limit_str) = params.get("limit") {
        match limit_str.parse::<usize>() {
            Ok(limit) => filter.limit = Some(limit),
            Err(_) => {
                return ResponseJson(ApiResponse::err(format!(
                    "invalid limit value: {limit_str}"
                )))
            }
        }
    }

    let result: diagnostic_engine::ToolResult<Vec<diagnostic_engine::Finding>> =
        diagnostic.list_findings(filter);
    match result.data {
        Some(data) => ResponseJson(ApiResponse::ok(serde_json::to_value(&data).unwrap())),
        None => ResponseJson(ApiResponse::err(
            result
                .error
                .unwrap_or_else(|| "no findings data".to_string()),
        )),
    }
}

/// Run a full diagnostic scan
pub async fn post_diagnostics_run(
    State(state): State<ApiState>,
) -> ResponseJson<ApiResponse<Value>> {
    let diagnostic = match state.diagnostic.as_ref() {
        Some(d) => d,
        None => return ResponseJson(ApiResponse::err("diagnostics not enabled".to_string())),
    };

    let run = diagnostic.run_diagnostic().await;
    match run {
        Ok(run_data) => ResponseJson(ApiResponse::ok(serde_json::to_value(&run_data).unwrap())),
        Err(e) => ResponseJson(ApiResponse::err(e.to_string())),
    }
}

/// Get diagnostic hotspots (top findings)
pub async fn get_diagnostics_hotspots(
    State(state): State<ApiState>,
    Query(params): Query<HashMap<String, String>>,
) -> ResponseJson<ApiResponse<Value>> {
    let diagnostic = match state.diagnostic.as_ref() {
        Some(d) => d,
        None => return ResponseJson(ApiResponse::err("diagnostics not enabled".to_string())),
    };

    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10);

    let result: diagnostic_engine::ToolResult<Vec<diagnostic_engine::Finding>> =
        diagnostic.get_hotspots(limit);
    match result.data {
        Some(data) => ResponseJson(ApiResponse::ok(serde_json::to_value(&data).unwrap())),
        None => ResponseJson(ApiResponse::err(
            result
                .error
                .unwrap_or_else(|| "no hotspots data".to_string()),
        )),
    }
}

/// Get investigation context for a specific finding
pub async fn get_diagnostics_investigation(
    State(state): State<ApiState>,
    Path(finding_id): Path<String>,
) -> ResponseJson<ApiResponse<Value>> {
    let diagnostic = match state.diagnostic.as_ref() {
        Some(d) => d,
        None => return ResponseJson(ApiResponse::err("diagnostics not enabled".to_string())),
    };

    let uuid = match Uuid::parse_str(&finding_id) {
        Ok(u) => u,
        Err(_) => return ResponseJson(ApiResponse::err("invalid finding_id".to_string())),
    };

    let finding_id = diagnostic_engine::FindingId(uuid);
    let result: diagnostic_engine::ToolResult<diagnostic_engine::InvestigationPackage> =
        diagnostic.get_investigation_context(finding_id);
    match result.data {
        Some(data) => ResponseJson(ApiResponse::ok(serde_json::to_value(&data).unwrap())),
        None => ResponseJson(ApiResponse::err(
            result
                .error
                .unwrap_or_else(|| "no investigation data".to_string()),
        )),
    }
}

/// Parse filter rule type from string
fn parse_filter_rule_type(s: &str) -> config_engine::FilterRuleType {
    match s.to_lowercase().as_str() {
        "url" => config_engine::FilterRuleType::Url,
        "hosts" => config_engine::FilterRuleType::Hosts,
        "cosmetic" => config_engine::FilterRuleType::Cosmetic,
        "regex" => config_engine::FilterRuleType::Regex,
        "wildcard" => config_engine::FilterRuleType::Wildcard,
        _ => config_engine::FilterRuleType::Domain,
    }
}

/// Parse filter action from string
fn parse_filter_action(s: &str) -> config_engine::FilterAction {
    match s.to_lowercase().as_str() {
        "allow" => config_engine::FilterAction::Allow,
        "redirect" => config_engine::FilterAction::Redirect,
        _ => config_engine::FilterAction::Block,
    }
}
