//! SANAD-DNS Core DNS Engine
//!
//! Orchestrates the full DNS resolution pipeline:
//! 1. Request filtering (blocklists, parental control, safe search)
//! 2. Cache lookup (with serve-stale support)
//! 3. Policy evaluation (client-specific rules)
//! 4. Upstream resolution (with DNSSEC)
//! 5. Response caching and logging

pub mod context;
pub mod engine;
pub mod filters;
pub mod pipeline;

pub use dns_protocol::DnsProtocol;

use anyhow::Result;
use hickory_proto::op::Message;
use std::sync::Arc;
use std::time::SystemTime;

pub use crate::context::QueryContext;
pub use crate::engine::DnsEngine;

use dns_cache::DnsCache;
use dns_protocol::{DnsRequest, DnsResponse, RequestHandler};
use filter_index::FilterEngine;
use policy_engine::PolicyEngine;
use query_logger::QueryLogger;

use diagnostic_engine::collector::DnsEngineMetrics;
#[cfg(feature = "diagnostics")]
use diagnostic_engine::{DiagnosticConfig, DiagnosticEngine};

/// Main DNS Engine that coordinates all components
pub struct SanadDnsEngine {
    engine: Arc<DnsEngine>,
    #[cfg(feature = "diagnostics")]
    diagnostic: Option<Arc<DiagnosticEngine>>,
}

impl SanadDnsEngine {
    /// Create a new DNS engine from configuration
    pub async fn new(config: config_engine::SanadConfig) -> Result<Self> {
        let engine = Arc::new(DnsEngine::new(config).await?);
        Ok(Self {
            engine,
            #[cfg(feature = "diagnostics")]
            diagnostic: None,
        })
    }

    /// Create a new DNS engine with diagnostics
    #[cfg(feature = "diagnostics")]
    pub async fn new_with_diagnostics(
        config: config_engine::SanadConfig,
        diagnostic_config: DiagnosticConfig,
    ) -> Result<Self> {
        let engine = Arc::new(DnsEngine::new(config).await?);
        let diagnostic = Arc::new(DiagnosticEngine::new(
            diagnostic_config,
            Some(engine.clone() as Arc<dyn DnsEngineMetrics>),
        ));
        diagnostic.start().await?;
        Ok(Self {
            engine,
            diagnostic: Some(diagnostic),
        })
    }

    /// Process a DNS query
    pub async fn process(&self, request: Message, context: QueryContext) -> Result<Message> {
        self.engine.process(request, context).await
    }

    /// Get engine statistics
    pub fn stats(&self) -> EngineStats {
        self.engine.stats()
    }

    /// Reload configuration
    pub async fn reload_config(&self, config: config_engine::SanadConfig) -> Result<()> {
        self.engine.reload_config(config).await
    }

    /// Get the DNS cache
    pub fn cache(&self) -> Arc<DnsCache> {
        self.engine.cache()
    }

    /// Snapshot of the active configuration.
    pub fn config(&self) -> config_engine::SanadConfig {
        self.engine.config()
    }

    /// Custom rules currently configured.
    pub fn custom_rules(&self) -> Vec<config_engine::FilterRuleConfig> {
        self.engine.custom_rules()
    }

    /// Add a custom rule to the live engine.
    pub fn add_custom_rule(&self, rule: config_engine::FilterRuleConfig) -> Result<()> {
        self.engine.add_custom_rule(rule)
    }

    /// Remove a custom rule by index from the live engine.
    pub fn remove_custom_rule(
        &self,
        index: usize,
    ) -> Result<config_engine::FilterRuleConfig> {
        self.engine.remove_custom_rule(index)
    }

    /// Configured filter lists.
    pub fn filter_lists(&self) -> Vec<config_engine::FilterListConfig> {
        self.engine.filter_lists()
    }

    /// Re-read configured filter sources and apply them atomically.
    pub async fn update_filter_list(&self, name: &str) -> Result<()> {
        self.engine.update_filter_list(name).await
    }

    /// Get the filter engine
    pub fn filter_engine(&self) -> Arc<FilterEngine> {
        self.engine.filter_engine()
    }

    /// Get the policy engine
    pub fn policy_engine(&self) -> Arc<PolicyEngine> {
        self.engine.policy_engine()
    }

    /// Get the query logger
    pub fn query_logger(&self) -> Arc<QueryLogger> {
        self.engine.query_logger()
    }

    /// Get the diagnostic engine (if enabled)
    #[cfg(feature = "diagnostics")]
    pub fn diagnostic(&self) -> Option<&Arc<DiagnosticEngine>> {
        self.diagnostic.as_ref()
    }
}

#[async_trait::async_trait]
impl RequestHandler for SanadDnsEngine {
    async fn handle(&self, request: DnsRequest) -> DnsResponse {
        let start = SystemTime::now();
        let context = QueryContext::new(
            request.client_addr,
            request.protocol,
            request.message.clone(),
        );
        let result = self.process(request.message, context).await;
        let elapsed = start.elapsed().unwrap_or_default();
        match result {
            Ok(message) => DnsResponse {
                message,
                protocol: request.protocol,
                elapsed,
                from_cache: false,
                dnssec_validated: false,
            },
            Err(_) => DnsResponse {
                message: Message::new(
                    0,
                    hickory_proto::op::MessageType::Response,
                    hickory_proto::op::OpCode::Query,
                ),
                protocol: request.protocol,
                elapsed,
                from_cache: false,
                dnssec_validated: false,
            },
        }
    }
}

/// Engine statistics
#[derive(Debug, Clone, serde::Serialize)]
pub struct EngineStats {
    pub total_queries: u64,
    pub blocked: u64,
    pub allowed: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub upstream_queries: u64,
    pub upstream_failures: u64,
    pub dnssec_validations: u64,
    pub dnssec_failures: u64,
    pub avg_latency_ms: f64,
}

impl Default for EngineStats {
    fn default() -> Self {
        Self {
            total_queries: 0,
            blocked: 0,
            allowed: 0,
            cache_hits: 0,
            cache_misses: 0,
            upstream_queries: 0,
            upstream_failures: 0,
            dnssec_validations: 0,
            dnssec_failures: 0,
            avg_latency_ms: 0.0,
        }
    }
}

/// Query processing result
#[derive(Debug, Clone)]
pub enum QueryResult {
    /// Query was answered from cache
    Cached(Message),
    /// Query was resolved from upstream
    Resolved(Message),
    /// Query was blocked by filter
    Blocked(Message),
    /// Query was rewritten
    Rewritten(Message),
    /// Query resulted in an error
    Error(hickory_proto::op::ResponseCode),
}

// Diagnostic engine integration
#[cfg(feature = "diagnostics")]
mod diagnostics_integration {
    use super::*;
    use diagnostic_engine::{DnsEngineMetrics, DnsEngineSnapshot};

    impl DnsEngineMetrics for DnsEngine {
        fn get_engine_stats(&self) -> DnsEngineSnapshot {
            let stats = self.stats();
            let cache_stats = self.cache().stats();
            let filter_stats = self.filter_engine().stats();

            DnsEngineSnapshot {
                total_queries: stats.total_queries,
                blocked: stats.blocked,
                allowed: stats.allowed,
                cache_hits: stats.cache_hits,
                cache_misses: stats.cache_misses,
                upstream_queries: stats.upstream_queries,
                upstream_failures: stats.upstream_failures,
                dnssec_validations: stats.dnssec_validations,
                dnssec_failures: stats.dnssec_failures,
                avg_latency_ms: stats.avg_latency_ms,
                cache: diagnostic_engine::snapshot::CacheSnapshot {
                    hits: cache_stats.hits,
                    misses: cache_stats.misses,
                    insertions: cache_stats.insertions,
                    evictions: cache_stats.evictions,
                    negative_hits: cache_stats.negative_hits,
                    stale_served: cache_stats.stale_served,
                    total_entries: cache_stats.total_entries,
                    hit_rate: cache_stats.hit_rate,
                    memory_usage_bytes: 0,
                },
                filter: diagnostic_engine::snapshot::FilterSnapshot {
                    total_rules: filter_stats.total_rules,
                    exact_domains: filter_stats.exact_domains,
                    suffix_rules: filter_stats.suffix_rules,
                    regex_rules: filter_stats.compiled_matchers,
                    memory_usage_bytes: filter_stats.fuse_bytes as u64,
                },
                upstream: Vec::new(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_stats() {
        let stats = EngineStats::default();
        assert_eq!(stats.total_queries, 0);
    }
}
