//! Core DNS Engine Implementation

use anyhow::Result;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::RecordType;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tracing::{info, warn};

use crate::access_control::build_access_control;
use crate::context::QueryContext;
use crate::pipeline::Pipeline;
use crate::EngineStats;
use config_engine::SanadConfig;
use dns_cache::DnsCache;
use dns_resolver::resolver::{
    DnssecConfig, ResolverConfig, UpstreamConfig as ResolverUpstreamConfig,
};
use dns_resolver::selection::UpstreamSelectionStrategy;
use dns_resolver::DnsResolver;
use filter_index::{FilterEngine, FilterIndex};
use policy_engine::PolicyEngine;
use query_logger::QueryLogger;

/// DNS Engine - main processing component
pub struct DnsEngine {
    config: Arc<parking_lot::RwLock<SanadConfig>>,
    pipeline: Pipeline,
    filter_engine: Arc<FilterEngine>,
    cache: Arc<DnsCache>,
    #[allow(dead_code)]
    resolver: Arc<DnsResolver>,
    query_logger: Arc<QueryLogger>,
    policy_engine: Arc<PolicyEngine>,
    stats: Arc<EngineStatsInner>,
}

#[derive(Debug, Default)]
struct EngineStatsInner {
    total_queries: std::sync::atomic::AtomicU64,
    blocked: std::sync::atomic::AtomicU64,
    allowed: std::sync::atomic::AtomicU64,
    cache_hits: std::sync::atomic::AtomicU64,
    cache_misses: std::sync::atomic::AtomicU64,
    upstream_queries: std::sync::atomic::AtomicU64,
    upstream_failures: std::sync::atomic::AtomicU64,
    dnssec_validations: std::sync::atomic::AtomicU64,
    dnssec_failures: std::sync::atomic::AtomicU64,
    total_latency_ms: std::sync::atomic::AtomicU64,
}

impl DnsEngine {
    pub async fn new(config: SanadConfig) -> Result<Self> {
        let config = Arc::new(parking_lot::RwLock::new(config));

        // Initialize filter engine with empty index
        let filter_index = FilterIndex::empty()?;
        {
            let cfg = config.read();
            for rule in &cfg.filtering.custom_rules {
                filter_index.add_rule(&rule.pattern)?;
            }
        }
        let filter_engine = Arc::new(FilterEngine::new(filter_index));

        // Initialize cache with TTL policy and negative cache config from config
        // Limit borrow scope to avoid E0505
        let (max_entries, ttl_policy, negative_cache_config) = {
            let cfg = config.read();
            let max_entries = (cfg.dns.cache_size_mb as usize * 1024 * 1024 / 1000).max(10000);
            let ttl_policy = if let Some(ref ttl_config) = cfg.dns.ttl_policy {
                dns_cache::TtlPolicy::from_config(ttl_config)
            } else {
                dns_cache::TtlPolicy::default()
            };
            let negative_cache_config = cfg.dns.negative_cache.clone().unwrap_or_default();
            (max_entries, ttl_policy, negative_cache_config)
        };
        let cache = Arc::new(DnsCache::with_negative_cache_config(
            max_entries,
            16,
            ttl_policy,
            negative_cache_config,
        ));

        // Initialize resolver
        let resolver_config = Self::build_resolver_config(&config, cache.clone());
        let resolver = Arc::new(DnsResolver::new(resolver_config).await?);

        // Initialize query logger - extract config first to avoid holding lock across await
        let query_log_cfg = config.read().query_log.clone();
        let query_logger = QueryLogger::new(query_log_cfg).await?;

        // Initialize policy engine - extract config first to avoid holding lock
        let policy_cfg = config.read().clone();
        let policy_engine = Arc::new(PolicyEngine::new(&policy_cfg));

        // Initialize access control - extract config first to avoid holding lock
        let access_cfg = config.read().clone();
        let access_control = build_access_control(&access_cfg);

        // Initialize pipeline
        let pipeline = Pipeline::new(
            access_control,
            filter_engine.clone(),
            cache.clone(),
            resolver.clone(),
            query_logger.clone(),
            policy_engine.clone(),
        );

        let stats = Arc::new(EngineStatsInner::default());

        Ok(Self {
            config,
            pipeline,
            filter_engine,
            cache,
            resolver,
            query_logger,
            policy_engine,
            stats,
        })
    }

    fn build_resolver_config(
        config: &Arc<parking_lot::RwLock<SanadConfig>>,
        cache: Arc<DnsCache>,
    ) -> ResolverConfig {
        let cfg = config.read();
        let upstreams: Vec<ResolverUpstreamConfig> = cfg
            .dns
            .upstream_servers
            .iter()
            .map(|u| {
                let protocol = match u.protocol {
                    config_engine::UpstreamProtocol::Udp => dns_protocol::DnsProtocol::Udp,
                    config_engine::UpstreamProtocol::Tcp => dns_protocol::DnsProtocol::Tcp,
                    config_engine::UpstreamProtocol::Tls => dns_protocol::DnsProtocol::DoT,
                    config_engine::UpstreamProtocol::Https => dns_protocol::DnsProtocol::DoH,
                    config_engine::UpstreamProtocol::Quic => dns_protocol::DnsProtocol::DoQ,
                    config_engine::UpstreamProtocol::Dnscrypt => dns_protocol::DnsProtocol::Udp,
                };
                let address: SocketAddr = u.address.parse().unwrap_or_else(|_| {
                    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)), 53)
                });
                ResolverUpstreamConfig {
                    name: u.address.clone(),
                    protocol,
                    address,
                    hostname: None,
                    tls_config: None,
                    http_config: None,
                    bootstrap: u
                        .bootstrap
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, 53))
                        .collect(),
                    timeout: Duration::from_secs(5),
                    weight: u.weight,
                    tags: Vec::new(),
                }
            })
            .collect();

        let strategy = match cfg.dns.upstream_selection {
            config_engine::UpstreamSelection::Parallel => UpstreamSelectionStrategy::Parallel,
            config_engine::UpstreamSelection::Fastest => UpstreamSelectionStrategy::Fastest,
            config_engine::UpstreamSelection::Random => UpstreamSelectionStrategy::Random,
            config_engine::UpstreamSelection::Ordered => UpstreamSelectionStrategy::Sequential,
        };

        ResolverConfig {
            upstreams,
            strategy,
            cache,
            timeout: Duration::from_secs(5),
            max_concurrent: 10,
            retries: 3,
            retry_delay: Duration::from_secs(1),
            enable_dnssec: cfg.dns.enable_dnssec,
            dnssec_config: DnssecConfig {
                enabled: cfg.dns.enable_dnssec,
                validate: true,
                strict: false,
                trust_anchors: Vec::new(),
                root_keys: Vec::new(),
            },
        }
    }

    /// Process a DNS query through the full pipeline
    pub async fn process(&self, request: Message, context: QueryContext) -> Result<Message> {
        let start = Instant::now();
        self.stats
            .total_queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Extract logging data before context is moved
        let log_protocol = context.protocol;
        let log_client_id = context.client_ids.first().map(|id| id.value.clone());
        let log_tags = context.client_tags.clone();

        // Get client policy
        let client_ids: Vec<String> = context
            .client_ids
            .iter()
            .map(|id| id.value.clone())
            .collect();
        let policy = self
            .policy_engine
            .get_policy(&client_ids, &context.client_tags);

        // Capture request query info before request is moved into the pipeline
        let request_domain = request
            .queries
            .first()
            .map(|q| q.name.to_string())
            .unwrap_or_default();
        let request_qtype = request
            .queries
            .first()
            .map(|q| q.query_type)
            .unwrap_or(RecordType::A);
        let request_client_ip = request
            .queries
            .first()
            .and_then(|q| q.name.to_string().parse::<IpAddr>().ok())
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let request_id = request.metadata.id;
        let request_recursion_desired = request.metadata.recursion_desired;
        let request_queries: Vec<hickory_proto::op::Query> = request.queries.to_vec();

        // Run pipeline
        let result = self.pipeline.run(request, context, policy).await?;

        // Update stats based on result
        match &result {
            crate::QueryResult::Cached(_) => {
                self.stats
                    .cache_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            crate::QueryResult::Resolved(_) => {
                self.stats
                    .cache_misses
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.stats
                    .upstream_queries
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            crate::QueryResult::Blocked(_) => {
                self.stats
                    .blocked
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            crate::QueryResult::Rewritten(_) => {
                self.stats
                    .allowed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            crate::QueryResult::Error(_) => {
                self.stats
                    .upstream_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }

        let latency = start.elapsed().as_millis() as u64;
        self.stats
            .total_latency_ms
            .fetch_add(latency, std::sync::atomic::Ordering::Relaxed);

        // Build log entry from result
        let (domain, qtype, blocked, from_cache, rcode) = match &result {
            crate::QueryResult::Cached(msg) => (
                msg.queries
                    .first()
                    .map(|q| q.name.to_string())
                    .unwrap_or_default(),
                msg.queries
                    .first()
                    .map(|q| q.query_type)
                    .unwrap_or(RecordType::A),
                false,
                true,
                u16::from(msg.metadata.response_code),
            ),
            crate::QueryResult::Resolved(msg) => (
                msg.queries
                    .first()
                    .map(|q| q.name.to_string())
                    .unwrap_or_default(),
                msg.queries
                    .first()
                    .map(|q| q.query_type)
                    .unwrap_or(RecordType::A),
                false,
                false,
                u16::from(msg.metadata.response_code),
            ),
            crate::QueryResult::Blocked(msg) => (
                msg.queries
                    .first()
                    .map(|q| q.name.to_string())
                    .unwrap_or_default(),
                msg.queries
                    .first()
                    .map(|q| q.query_type)
                    .unwrap_or(RecordType::A),
                true,
                false,
                u16::from(msg.metadata.response_code),
            ),
            crate::QueryResult::Rewritten(msg) => (
                msg.queries
                    .first()
                    .map(|q| q.name.to_string())
                    .unwrap_or_default(),
                msg.queries
                    .first()
                    .map(|q| q.query_type)
                    .unwrap_or(RecordType::A),
                false,
                false,
                u16::from(msg.metadata.response_code),
            ),
            crate::QueryResult::Error(rc) => {
                (request_domain, request_qtype, true, false, u16::from(*rc))
            }
        };

        let log_entry = query_logger::QueryLogEntry::new(
            request_client_ip,
            domain,
            qtype,
            rcode,
            latency,
            from_cache,
            blocked,
            log_protocol,
            log_client_id,
            log_tags,
        );

        // Log query
        if let Err(e) = self.query_logger.log(&log_entry).await {
            warn!("Failed to log query: {}", e);
        }

        // Convert result to response message
        let response = match result {
            crate::QueryResult::Cached(msg) => msg,
            crate::QueryResult::Resolved(msg) => msg,
            crate::QueryResult::Blocked(msg) => msg,
            crate::QueryResult::Rewritten(msg) => msg,
            crate::QueryResult::Error(rcode) => Self::build_error_response(
                request_id,
                &request_queries,
                request_recursion_desired,
                rcode,
            ),
        };

        Ok(response)
    }

    fn build_error_response(
        id: u16,
        queries: &[hickory_proto::op::Query],
        recursion_desired: bool,
        rcode: ResponseCode,
    ) -> Message {
        let mut response = Message::new(id, MessageType::Response, OpCode::Query);
        response.metadata.id = id;
        response.metadata.message_type = MessageType::Response;
        response.metadata.response_code = rcode;
        response.metadata.recursion_desired = recursion_desired;
        response.metadata.recursion_available = true;

        for question in queries.iter() {
            response.add_query(question.clone());
        }

        response
    }

    pub fn stats(&self) -> EngineStats {
        let total = self
            .stats
            .total_queries
            .load(std::sync::atomic::Ordering::Relaxed);
        let latency = self
            .stats
            .total_latency_ms
            .load(std::sync::atomic::Ordering::Relaxed);

        EngineStats {
            total_queries: total,
            blocked: self
                .stats
                .blocked
                .load(std::sync::atomic::Ordering::Relaxed),
            allowed: self
                .stats
                .allowed
                .load(std::sync::atomic::Ordering::Relaxed),
            cache_hits: self
                .stats
                .cache_hits
                .load(std::sync::atomic::Ordering::Relaxed),
            cache_misses: self
                .stats
                .cache_misses
                .load(std::sync::atomic::Ordering::Relaxed),
            upstream_queries: self
                .stats
                .upstream_queries
                .load(std::sync::atomic::Ordering::Relaxed),
            upstream_failures: self
                .stats
                .upstream_failures
                .load(std::sync::atomic::Ordering::Relaxed),
            dnssec_validations: self
                .stats
                .dnssec_validations
                .load(std::sync::atomic::Ordering::Relaxed),
            dnssec_failures: self
                .stats
                .dnssec_failures
                .load(std::sync::atomic::Ordering::Relaxed),
            avg_latency_ms: if total > 0 {
                latency as f64 / total as f64
            } else {
                0.0
            },
        }
    }

    pub async fn reload_config(&mut self, config: SanadConfig) -> Result<()> {
        // Extract cache config before moving
        let ttl_policy = if let Some(ref ttl_config) = config.dns.ttl_policy {
            dns_cache::TtlPolicy::from_config(ttl_config)
        } else {
            dns_cache::TtlPolicy::default()
        };
        let _negative_cache_config = config.dns.negative_cache.clone().unwrap_or_default();

        // Update config
        *self.config.write() = config.clone();

        // Update cache TTL policy
        {
            let cache = Arc::get_mut(&mut self.cache).unwrap();
            cache.set_ttl_policy(ttl_policy);
            // Note: negative_cache_config cannot be changed at runtime without recreating the cache
            // This would require a more complex implementation
        }

        // Update policy engine
        self.policy_engine.reload(config.clone());

        // Update query logger
        self.query_logger.reload(config.query_log.clone()).await?;

        info!("Configuration reloaded");
        Ok(())
    }

    /// Get the DNS cache
    pub fn cache(&self) -> Arc<DnsCache> {
        self.cache.clone()
    }

    /// Get the filter engine
    pub fn filter_engine(&self) -> Arc<FilterEngine> {
        self.filter_engine.clone()
    }

    /// Get the policy engine
    pub fn policy_engine(&self) -> Arc<PolicyEngine> {
        self.policy_engine.clone()
    }

    /// Get the query logger
    pub fn query_logger(&self) -> Arc<QueryLogger> {
        self.query_logger.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_error_response() {
        let request = Message::new(1234, MessageType::Query, OpCode::Query);

        let response =
            DnsEngine::build_error_response(1234, &request.queries, true, ResponseCode::ServFail);

        assert_eq!(response.metadata.id, 1234);
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }
}
