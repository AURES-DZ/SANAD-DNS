//! API Models

use config_engine::SanadConfig;
use diagnostic_engine::DiagnosticEngine;
use dns_cache::DnsCache;
use dns_engine::SanadDnsEngine;
use filter_index::FilterEngine;
use policy_engine::PolicyEngine;
use query_logger::QueryLogger;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// API State shared across handlers
#[derive(Clone)]
pub struct ApiState {
    pub config: Arc<tokio::sync::RwLock<SanadConfig>>,
    pub engine: Arc<SanadDnsEngine>,
    pub cache: Arc<DnsCache>,
    pub filter_engine: Arc<FilterEngine>,
    pub policy_engine: Arc<PolicyEngine>,
    pub query_logger: Arc<QueryLogger>,
    pub diagnostic: Option<Arc<DiagnosticEngine>>,
    /// Process start time used for honest uptime reporting.
    pub started_at: std::time::Instant,
}

/// Standard API response
#[derive(Debug, Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(error: String) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(error),
        }
    }
}

/// Paginated response
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
}

/// Stats response
#[derive(Debug, Serialize)]
pub struct StatsResponse {
    pub engine: dns_engine::EngineStats,
    pub cache: dns_cache::CacheStatsSnapshot,
    pub filter: filter_index::FilterStats,
    pub uptime_seconds: u64,
}

/// Config update request
#[derive(Debug, Deserialize)]
pub struct ConfigUpdateRequest {
    pub config: SanadConfig,
}

/// Filter list request
#[derive(Debug, Deserialize)]
pub struct FilterListRequest {
    pub name: String,
    pub url: Option<String>,
    pub path: Option<String>,
    pub format: Option<String>,
    pub enabled: bool,
}

/// Custom rule request
#[derive(Debug, Deserialize)]
pub struct CustomRuleRequest {
    pub rule_type: String,
    pub pattern: String,
    pub action: String,
    pub comment: Option<String>,
}

/// Client policy request
#[derive(Debug, Deserialize)]
pub struct ClientPolicyRequest {
    pub name: String,
    pub ids: Vec<config_engine::ClientIdentifier>,
    pub tags: Vec<String>,
    pub policy: config_engine::ClientPolicyConfig,
}

/// Query log query params
#[derive(Debug, Deserialize)]
pub struct QueryLogParams {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub client_ip: Option<String>,
    pub domain: Option<String>,
    pub rcode: Option<u16>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
}

/// Health check response
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub uptime_seconds: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_response() {
        let resp = ApiResponse::ok("test");
        assert!(resp.success);
        assert_eq!(resp.data, Some("test"));

        let resp = ApiResponse::<String>::err("error".to_string());
        assert!(!resp.success);
        assert_eq!(resp.error, Some("error".to_string()));
    }
}
