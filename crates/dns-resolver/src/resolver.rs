//! Core Resolver Implementation

use anyhow::{Context, Result};
use hickory_proto::op::Message;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::selection::UpstreamSelectionStrategy;
use dns_cache::DnsCache;
use dns_protocol::upstream::{
    UpstreamClient as ProtoUpstreamClient, UpstreamConfig as ProtoUpstreamConfig, UpstreamPool,
};

/// Resolver configuration
#[derive(Clone)]
pub struct ResolverConfig {
    pub upstreams: Vec<UpstreamConfig>,
    pub strategy: UpstreamSelectionStrategy,
    pub cache: Arc<DnsCache>,
    pub timeout: Duration,
    pub max_concurrent: usize,
    pub retries: u32,
    pub retry_delay: Duration,
    pub enable_dnssec: bool,
    pub dnssec_config: DnssecConfig,
}

/// Upstream server configuration
#[derive(Clone)]
pub struct UpstreamConfig {
    pub name: String,
    pub protocol: dns_protocol::DnsProtocol,
    pub address: std::net::SocketAddr,
    pub hostname: Option<String>,
    pub tls_config: Option<rustls::ClientConfig>,
    pub http_config: Option<dns_protocol::upstream::HttpConfig>,
    pub bootstrap: Vec<std::net::SocketAddr>,
    pub timeout: Duration,
    pub weight: u32,       // For weighted selection
    pub tags: Vec<String>, // For policy-based selection
}

/// DNSSEC configuration
#[derive(Debug, Clone)]
pub struct DnssecConfig {
    pub enabled: bool,
    pub validate: bool,
    pub strict: bool, // Fail on validation error
    pub trust_anchors: Vec<String>,
    pub root_keys: Vec<TrustAnchor>,
}

/// DNSSEC Trust Anchor
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub name: String,
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl Default for DnssecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            validate: true,
            strict: false,
            trust_anchors: Vec::new(),
            root_keys: Vec::new(),
        }
    }
}

/// Resolver implementation
pub struct Resolver {
    _config: ResolverConfig,
    upstream_pool: UpstreamPool,
    semaphore: Arc<Semaphore>,
    stats: Arc<ResolverStatsInner>,
}

#[derive(Debug, Default)]
struct ResolverStatsInner {
    total_queries: std::sync::atomic::AtomicU64,
    cache_hits: std::sync::atomic::AtomicU64,
    cache_misses: std::sync::atomic::AtomicU64,
    upstream_failures: std::sync::atomic::AtomicU64,
    dnssec_failures: std::sync::atomic::AtomicU64,
    total_latency_ms: std::sync::atomic::AtomicU64,
}

impl Resolver {
    pub async fn new(config: ResolverConfig) -> Result<Self> {
        // Build upstream clients
        let mut clients = Vec::new();
        for upstream in &config.upstreams {
            let proto_config = ProtoUpstreamConfig {
                name: upstream.name.clone(),
                protocol: upstream.protocol,
                address: upstream.address,
                hostname: upstream.hostname.clone(),
                tls_config: upstream.tls_config.clone(),
                http_config: upstream.http_config.clone(),
                bootstrap: upstream.bootstrap.clone(),
                timeout: upstream.timeout,
                max_concurrent: config.max_concurrent,
                enable_dnssec: config.enable_dnssec,
                validate_hostname: true,
            };

            let client = ProtoUpstreamClient::new(proto_config)
                .await
                .context(format!(
                    "Failed to create upstream client for {}",
                    upstream.name
                ))?;

            clients.push(client);
        }

        let upstream_pool = UpstreamPool::new(clients, config.strategy);

        Ok(Self {
            _config: config.clone(),
            upstream_pool,
            semaphore: Arc::new(Semaphore::new(config.max_concurrent)),
            stats: Arc::new(ResolverStatsInner::default()),
        })
    }

    /// Query upstream servers.
    ///
    /// Caching is deliberately *not* done here: the engine's pipeline owns
    /// the cache and keys entries by policy, upstream view, DNSSEC flags and
    /// ECS. Caching at this layer would use an incomplete key and could
    /// return an answer that bypasses a newer policy.
    pub async fn query(&self, request: &Message) -> Result<Message> {
        let _permit = self.semaphore.acquire().await?;
        let start = Instant::now();

        self.stats
            .total_queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let response = match self.upstream_pool.query(request).await {
            Ok(response) => response,
            Err(error) => {
                self.stats
                    .upstream_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(error);
            }
        };

        let latency = start.elapsed().as_millis() as u64;
        self.stats
            .total_latency_ms
            .fetch_add(latency, std::sync::atomic::Ordering::Relaxed);

        Ok(response)
    }

    pub fn stats(&self) -> super::ResolverStats {
        let total = self
            .stats
            .total_queries
            .load(std::sync::atomic::Ordering::Relaxed);
        let hits = self
            .stats
            .cache_hits
            .load(std::sync::atomic::Ordering::Relaxed);
        let misses = self
            .stats
            .cache_misses
            .load(std::sync::atomic::Ordering::Relaxed);
        let failures = self
            .stats
            .upstream_failures
            .load(std::sync::atomic::Ordering::Relaxed);
        let dnssec_failures = self
            .stats
            .dnssec_failures
            .load(std::sync::atomic::Ordering::Relaxed);
        let total_latency = self
            .stats
            .total_latency_ms
            .load(std::sync::atomic::Ordering::Relaxed);

        super::ResolverStats {
            total_queries: total,
            cache_hits: hits,
            cache_misses: misses,
            upstream_failures: failures,
            dnssec_failures,
            avg_latency_ms: if total > 0 {
                total_latency as f64 / total as f64
            } else {
                0.0
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_cache::TtlPolicy;

    #[test]
    fn test_resolver_config() {
        let cache = Arc::new(dns_cache::DnsCache::new(1000, 4, TtlPolicy::default()));

        let config = ResolverConfig {
            upstreams: Vec::new(),
            strategy: UpstreamSelectionStrategy::Parallel,
            cache,
            timeout: Duration::from_secs(5),
            max_concurrent: 100,
            retries: 2,
            retry_delay: Duration::from_millis(100),
            enable_dnssec: true,
            dnssec_config: DnssecConfig::default(),
        };

        assert_eq!(config.strategy, UpstreamSelectionStrategy::Parallel);
        assert_eq!(config.max_concurrent, 100);
    }
}
