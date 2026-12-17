//! SANAD-DNS Core DNS Engine
//!
//! Orchestrates the full DNS resolution pipeline:
//! 1. Access control (fail-closed client allow/deny lists)
//! 2. Request filtering (blocklists, parental control, safe search)
//! 3. Cache lookup (with serve-stale support)
//! 4. Policy evaluation (client-specific rules)
//! 5. Upstream resolution (with DNSSEC)
//! 6. Response caching and logging

pub mod access_control;
pub mod context;
pub mod engine;
pub mod pipeline;

pub use access_control::{build_access_control, AccessControl, AccessDecision};
pub use dns_protocol::DnsProtocol;

use anyhow::Result;
use arc_swap::ArcSwap;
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

#[cfg(feature = "diagnostics")]
use diagnostic_engine::{collector::DnsEngineMetrics, DiagnosticConfig, DiagnosticEngine};

/// Main DNS Engine that coordinates all components
pub struct SanadDnsEngine {
    engine: ArcSwap<DnsEngine>,
    #[cfg(feature = "diagnostics")]
    diagnostic: Option<Arc<DiagnosticEngine>>,
}

// Manual Clone implementation since ArcSwap<DnsEngine> doesn't implement Clone
// (DnsEngine is not Clone, but ArcSwap internally holds Arc<DnsEngine> which is Clone)
impl Clone for SanadDnsEngine {
    fn clone(&self) -> Self {
        Self {
            // ArcSwap::load() returns Arc<DnsEngine> which is Clone
            engine: ArcSwap::from(self.engine.load().clone()),
            #[cfg(feature = "diagnostics")]
            diagnostic: self.diagnostic.clone(),
        }
    }
}

impl SanadDnsEngine {
    /// Create a new DNS engine from configuration
    pub async fn new(config: config_engine::SanadConfig) -> Result<Self> {
        let engine = Arc::new(DnsEngine::new(config).await?);
        Ok(Self {
            engine: ArcSwap::from(engine),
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
            engine: ArcSwap::from(engine),
            diagnostic: Some(diagnostic),
        })
    }

    /// Process a DNS query
    pub async fn process(&self, request: Message, context: QueryContext) -> Result<Message> {
        self.engine.load().process(request, context).await
    }

    /// Get engine statistics
    pub fn stats(&self) -> EngineStats {
        self.engine.load().stats()
    }

    /// Reload configuration
    pub async fn reload_config(&self, config: config_engine::SanadConfig) -> Result<()> {
        let old_engine = self.engine.load();
        let new_engine = Arc::new(DnsEngine::new(config).await?);
        self.engine.store(new_engine);
        // The old engine will be dropped when all references are released
        Ok(())
    }

    /// Get the DNS cache
    pub fn cache(&self) -> Arc<DnsCache> {
        self.engine.load().cache()
    }

    /// Get the filter engine
    pub fn filter_engine(&self) -> Arc<FilterEngine> {
        self.engine.load().filter_engine()
    }

    /// Get the policy engine
    pub fn policy_engine(&self) -> Arc<PolicyEngine> {
        self.engine.load().policy_engine()
    }

    /// Get the query logger
    pub fn query_logger(&self) -> Arc<QueryLogger> {
        self.engine.load().query_logger()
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
