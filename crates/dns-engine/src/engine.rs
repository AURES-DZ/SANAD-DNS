//! Core DNS Engine Implementation

use anyhow::Result;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tokio::sync::Semaphore;
use tracing::{info, warn};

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
use filter_index::FilterEngine;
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
    request_limit: Arc<Semaphore>,
    rate_limiter: parking_lot::Mutex<HashMap<IpAddr, RateBucket>>,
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
        let filter_index = crate::filters::load_filter_index(&config).await?;
        let filter_engine = Arc::new(FilterEngine::new(filter_index));
        let config = Arc::new(parking_lot::RwLock::new(config));

        // Initialize cache
        let cache = Arc::new(DnsCache::new(
            config.read().dns.cache_size_mb as usize * 1024 * 1024 / 1000, // approximate entries
            16,
            dns_cache::TtlPolicy::default(),
        ));

        // Initialize resolver
        let resolver_config = Self::build_resolver_config(&config.read(), cache.clone());
        let resolver = Arc::new(DnsResolver::new(resolver_config).await?);

        // Initialize query logger
        let query_log_config = config.read().query_log.clone();
        let query_logger = QueryLogger::new(query_log_config).await?;

        // Initialize policy engine
        let policy_engine = Arc::new(PolicyEngine::new(&config.read()));

        // Initialize pipeline
        let pipeline = Pipeline::new(
            filter_engine.clone(),
            cache.clone(),
            resolver.clone(),
            query_logger.clone(),
            policy_engine.clone(),
        );

        let stats = Arc::new(EngineStatsInner::default());
        let max_requests = config.read().dns.max_concurrent_requests.max(1);

        Ok(Self {
            config,
            pipeline,
            filter_engine,
            cache,
            resolver,
            query_logger,
            policy_engine,
            stats,
            request_limit: Arc::new(Semaphore::new(max_requests)),
            rate_limiter: parking_lot::Mutex::new(HashMap::new()),
        })
    }

    fn build_resolver_config(cfg: &SanadConfig, cache: Arc<DnsCache>) -> ResolverConfig {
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

        // Enforce client ACL and rate limits before doing any DNS work.
        let client_ip = context.client_addr.ip();
        {
            let config = self.config.read();
            if !client_allowed(&config.dns, client_ip) {
                warn!("Rejected DNS query from disallowed client {}", client_ip);
                return Ok(Self::build_error_response(
                    request.metadata.id,
                    &request.queries,
                    request.metadata.recursion_desired,
                    ResponseCode::Refused,
                ));
            }
            if let Some(limit) = &config.dns.ratelimit {
                if !self.rate_limiter.lock().allow_query(client_ip, limit) {
                    warn!("Rate limit exceeded for client {}", client_ip);
                    return Ok(Self::build_error_response(
                        request.metadata.id,
                        &request.queries,
                        request.metadata.recursion_desired,
                        ResponseCode::Refused,
                    ));
                }
            }
        }

        let _permit = self.request_limit.acquire().await?;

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
        let request_client_ip = context.client_addr.ip().to_string();
        let request_id = request.metadata.id;
        let request_recursion_desired = request.metadata.recursion_desired;
        let request_queries: Vec<hickory_proto::op::Query> = request.queries.to_vec();

        // Run pipeline
        let mut result = self.pipeline.run(request, context, policy).await?;

        // Rebinding protection: refuse answers that point at private or
        // special-use addresses when the operator enabled it.
        if self.config.read().dns.rebinding_protection {
            let blocked = match &result {
                crate::QueryResult::Resolved(message) | crate::QueryResult::Cached(message) => {
                    message.answers.iter().any(record_is_private)
                }
                _ => false,
            };
            if blocked {
                warn!(
                    "Rebinding protection blocked a private answer for {}",
                    request_domain
                );
                result = crate::QueryResult::Blocked(Self::build_error_response(
                    request_id,
                    &request_queries,
                    request_recursion_desired,
                    ResponseCode::NXDomain,
                ));
            }
        }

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

    pub async fn reload_config(&self, config: SanadConfig) -> Result<()> {
        // Fields that require re-binding listeners or rebuilding upstream
        // clients are not hot-reloadable. Report that honestly instead of
        // claiming a successful reload that did not happen.
        {
            let current = self.config.read();
            if current.dns.listen_address != config.dns.listen_address
                || current.dns.port != config.dns.port
                || current.dns.enable_doh != config.dns.enable_doh
                || current.dns.enable_dot != config.dns.enable_dot
                || current.dns.enable_doq != config.dns.enable_doq
                || current.dns.enable_dnscrypt != config.dns.enable_dnscrypt
            {
                anyhow::bail!("listener settings changed; a restart is required");
            }
            if upstream_signature(&current) != upstream_signature(&config) {
                anyhow::bail!("upstream servers changed; a restart is required");
            }
        }

        // Compile first, swap only after success: a broken download keeps the
        // previous working snapshot.
        let lines = crate::filters::load_filter_lines(&config).await?;
        self.filter_engine.reload(lines)?;

        *self.config.write() = config.clone();
        self.policy_engine.reload(config.clone());
        self.query_logger.reload(config.query_log.clone()).await?;

        info!("Configuration reloaded");
        Ok(())
    }

    /// Get the DNS cache
    pub fn cache(&self) -> Arc<DnsCache> {
        self.cache.clone()
    }

    /// Snapshot of the active configuration.
    pub fn config(&self) -> SanadConfig {
        self.config.read().clone()
    }

    /// Custom rules currently configured (live view).
    pub fn custom_rules(&self) -> Vec<config_engine::FilterRuleConfig> {
        self.config.read().filtering.custom_rules.clone()
    }

    /// Add a custom rule to the live filter index and the active config.
    ///
    /// The caller is responsible for persisting the returned config (for
    /// example through `config_engine::persist_custom_rules`). If compiling
    /// the rule fails, neither the index nor the config is changed.
    pub fn add_custom_rule(&self, rule: config_engine::FilterRuleConfig) -> Result<()> {
        let line = crate::filters::custom_rule_line(&rule)?;
        self.filter_engine.add_rule(&line)?;
        self.config.write().filtering.custom_rules.push(rule);
        Ok(())
    }

    /// Remove a custom rule by its position in the configured list.
    pub fn remove_custom_rule(&self, index: usize) -> Result<config_engine::FilterRuleConfig> {
        let rule = {
            let config = self.config.read();
            config
                .filtering
                .custom_rules
                .get(index)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("custom rule index {index} is out of range"))?
        };

        self.filter_engine.remove_rule(&rule.pattern)?;
        let mut config = self.config.write();
        config.filtering.custom_rules.remove(index);
        Ok(rule)
    }

    /// Configured filter lists (live view).
    pub fn filter_lists(&self) -> Vec<config_engine::FilterListConfig> {
        self.config.read().filtering.filter_lists.clone()
    }

    /// Re-read every configured source so a changed local file or a new
    /// HTTPS copy is applied atomically. Fails without replacing the current
    /// snapshot if any source cannot be loaded.
    pub async fn update_filter_list(&self, name: &str) -> Result<()> {
        let config = self.config();
        if !config
            .filtering
            .filter_lists
            .iter()
            .any(|list| list.name == name)
        {
            anyhow::bail!("filter list '{name}' is not configured");
        }
        if !config
            .filtering
            .filter_lists
            .iter()
            .any(|list| list.name == name && list.enabled)
        {
            anyhow::bail!("filter list '{name}' is disabled");
        }
        self.reload_config(config).await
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

fn upstream_signature(config: &SanadConfig) -> Vec<(String, String)> {
    config
        .dns
        .upstream_servers
        .iter()
        .map(|upstream| (upstream.address.clone(), upstream.protocol.to_string()))
        .collect()
}

/// Exact-IP client ACL (wildcard `*` allowed).
fn client_allowed(config: &config_engine::DnsConfig, ip: IpAddr) -> bool {
    let ip = ip.to_string();
    let matches = |list: &[String]| list.iter().any(|entry| entry == "*" || entry == &ip);

    if !config.allowed_clients.is_empty() && !matches(&config.allowed_clients) {
        return false;
    }

    !matches(&config.disallowed_clients)
}

fn record_is_private(record: &Record) -> bool {
    match &record.data {
        RData::A(address) => is_private_or_special(IpAddr::V4(address.0)),
        RData::AAAA(address) => is_private_or_special(IpAddr::V6(address.0)),
        _ => false,
    }
}

/// Private, loopback, link-local, CGNAT, documentation, multicast, and
/// reserved ranges that DNS rebinding attacks rely on.
fn is_private_or_special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            let octets = address.octets();
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
                || address.is_broadcast()
                || address.is_multicast()
                || address.is_documentation()
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 198 && (18..=19).contains(&octets[1]))
                || octets[0] >= 240
        }
        IpAddr::V6(address) => {
            let segments = address.segments();
            address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

struct RateBucket {
    tokens: f64,
    last: Instant,
}

trait RateLimitMap {
    fn allow_query(&mut self, client: IpAddr, limit: &config_engine::RateLimitConfig) -> bool;
}

impl RateLimitMap for HashMap<IpAddr, RateBucket> {
    fn allow_query(&mut self, client: IpAddr, limit: &config_engine::RateLimitConfig) -> bool {
        if self.len() > 10_000 {
            self.retain(|_, bucket| bucket.last.elapsed() < Duration::from_secs(60));
        }

        let key = if limit.per_client {
            client
        } else {
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        };

        let bucket = self.entry(key).or_insert_with(|| RateBucket {
            tokens: limit.burst as f64,
            last: Instant::now(),
        });

        let now = Instant::now();
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * limit.queries_per_sec as f64).min(limit.burst as f64);
        bucket.last = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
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

    #[test]
    fn upstream_signature_tracks_protocol_changes() {
        let base = SanadConfig::default();
        let mut changed = base.clone();
        changed.dns.upstream_servers[0].address = "9.9.9.9:53".to_string();

        assert_ne!(upstream_signature(&base), upstream_signature(&changed));
    }

    #[test]
    fn private_and_special_addresses_are_flagged() {
        for address in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(
                is_private_or_special(address.parse().expect("ip")),
                "{address} should be flagged"
            );
        }
    }

    #[test]
    fn public_addresses_are_not_flagged() {
        for address in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(
                !is_private_or_special(address.parse().expect("ip")),
                "{address} should be allowed"
            );
        }
    }

    #[test]
    fn acl_rejects_disallowed_client() {
        let mut dns = config_engine::DnsConfig::default();
        dns.disallowed_clients.push("10.0.0.9".to_string());

        assert!(!client_allowed(&dns, "10.0.0.9".parse().expect("ip")));
        assert!(client_allowed(&dns, "10.0.0.10".parse().expect("ip")));
    }

    #[test]
    fn acl_allows_everything_when_empty() {
        let dns = config_engine::DnsConfig::default();
        assert!(client_allowed(&dns, "203.0.113.9".parse().expect("ip")));
    }

    #[test]
    fn rate_bucket_enforces_burst() {
        let mut buckets = HashMap::new();
        let limit = config_engine::RateLimitConfig {
            queries_per_sec: 1,
            burst: 2,
            per_client: true,
        };
        let client = "10.0.0.9".parse().expect("ip");

        assert!(buckets.allow_query(client, &limit));
        assert!(buckets.allow_query(client, &limit));
        assert!(!buckets.allow_query(client, &limit));
    }

    fn test_config() -> SanadConfig {
        let mut config = SanadConfig::default();
        config.query_log.enabled = false;
        config.query_log.path = std::env::temp_dir()
            .join(format!("sanad-engine-test-{}.log", std::process::id()))
            .to_string_lossy()
            .into_owned();
        config.dns.rebinding_protection = false;
        config.dns.upstream_servers = vec![config_engine::UpstreamConfig::new("127.0.0.1:9")];
        config
    }

    fn domain_rule(
        pattern: &str,
        action: config_engine::FilterAction,
    ) -> config_engine::FilterRuleConfig {
        config_engine::FilterRuleConfig {
            rule_type: config_engine::FilterRuleType::Domain,
            pattern: pattern.to_string(),
            action,
            comment: None,
        }
    }

    fn query(name: &str) -> Message {
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        message.metadata.id = 1;
        message.add_query(hickory_proto::op::Query::query(
            name.parse().expect("valid name"),
            RecordType::A,
        ));
        message
    }

    #[tokio::test]
    async fn add_rule_changes_resolution() {
        let engine = DnsEngine::new(test_config()).await.expect("engine");
        assert_eq!(
            engine.filter_engine().evaluate("ads.example"),
            filter_index::FilterDecision::Allowed
        );

        engine
            .add_custom_rule(domain_rule(
                "ads.example",
                config_engine::FilterAction::Block,
            ))
            .expect("add rule");

        assert_eq!(
            engine.filter_engine().evaluate("ads.example"),
            filter_index::FilterDecision::Blocked
        );
        assert_eq!(engine.custom_rules().len(), 1);

        let context = QueryContext::new(
            "127.0.0.1:1234".parse().expect("addr"),
            dns_protocol::DnsProtocol::Udp,
            query("ads.example"),
        );
        let response = engine
            .process(query("ads.example"), context)
            .await
            .expect("blocked response");
        assert_eq!(
            response.metadata.response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
    }

    #[tokio::test]
    async fn remove_rule_restores_resolution() {
        let engine = DnsEngine::new(test_config()).await.expect("engine");
        engine
            .add_custom_rule(domain_rule(
                "ads.example",
                config_engine::FilterAction::Block,
            ))
            .expect("add rule");
        assert_eq!(
            engine.filter_engine().evaluate("ads.example"),
            filter_index::FilterDecision::Blocked
        );

        let removed = engine.remove_custom_rule(0).expect("remove rule");
        assert_eq!(removed.pattern, "ads.example");
        assert!(engine.custom_rules().is_empty());
        assert_eq!(
            engine.filter_engine().evaluate("ads.example"),
            filter_index::FilterDecision::Allowed
        );
        assert!(engine.remove_custom_rule(0).is_err());
    }

    #[tokio::test]
    async fn list_filter_lists_returns_configured_entries() {
        let mut config = test_config();
        config
            .filtering
            .filter_lists
            .push(config_engine::FilterListConfig {
                name: "local".into(),
                url: None,
                path: Some("/tmp/does-not-matter.list".into()),
                enabled: false,
                update_interval_hours: 0,
                format: config_engine::FilterListFormat::Domain,
            });
        let engine = DnsEngine::new(config).await.expect("engine");

        let lists = engine.filter_lists();
        assert_eq!(lists.len(), 1);
        assert_eq!(lists[0].name, "local");
        assert!(!lists[0].enabled);
    }

    #[tokio::test]
    async fn update_filter_list_reports_download_failure() {
        let dir = std::env::temp_dir().join(format!(
            "sanad-list-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("block.list");
        std::fs::write(&path, "ads.example\n").expect("seed list");

        let mut config = test_config();
        config
            .filtering
            .filter_lists
            .push(config_engine::FilterListConfig {
                name: "local".into(),
                url: None,
                path: Some(path.to_string_lossy().into_owned()),
                enabled: true,
                update_interval_hours: 0,
                format: config_engine::FilterListFormat::Domain,
            });
        let engine = DnsEngine::new(config).await.expect("engine");
        assert_eq!(
            engine.filter_engine().evaluate("ads.example"),
            filter_index::FilterDecision::Blocked
        );

        std::fs::remove_file(&path).expect("remove list");
        assert!(engine.update_filter_list("local").await.is_err());
        assert!(engine.update_filter_list("missing").await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
