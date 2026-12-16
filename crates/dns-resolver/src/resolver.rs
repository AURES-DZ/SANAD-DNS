//! Core Resolver Implementation

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::selection::UpstreamSelectionStrategy;
use dns_cache::{CacheLookup, DnsCache, DnsCacheEntry};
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
    upstream_pool: Arc<UpstreamPool>,
    cache: Arc<DnsCache>,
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

/// Build a response `Message` from a cached entry (fresh or stale).
/// Fresh entries keep their remaining TTL; stale entries get the clipped
/// stale-response TTL (RFC 8767). Negative fresh entries keep their RCODE.
fn build_cached_response(request: &Message, entry: &DnsCacheEntry, cache: &DnsCache) -> Message {
    let mut response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    response.metadata.id = request.metadata.id;
    response.metadata.message_type = MessageType::Response;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = if entry.is_negative {
        match entry.rcode {
            Some(3) => ResponseCode::NXDomain,
            _ => ResponseCode::NoError,
        }
    } else {
        ResponseCode::NoError
    };

    for question in &request.queries {
        response.add_query(question.clone());
    }

    let records = if entry.is_expired(cache.ttl_policy()) {
        entry.records_with_stale_ttl(cache.ttl_policy())
    } else {
        entry.records_with_ttl(cache.ttl_policy())
    };
    for record in records {
        response.add_answer(record);
    }

    response
}

/// Store a successful upstream response in the cache when it is cacheable
/// (NoError with answers and TTL > 0). Returns whether it was stored. The
/// cache itself also refuses TTL=0 entries.
fn store_response(cache: &DnsCache, key: &dns_cache::DnsCacheKey, response: &Message) -> bool {
    if response.metadata.response_code != ResponseCode::NoError || response.answers.is_empty() {
        return false;
    }
    let records: Vec<Record> = response.answers.to_vec();
    let ttl = records.iter().map(|r| r.ttl).min().unwrap_or(0);
    if ttl == 0 {
        return false;
    }

    let entry = dns_cache::DnsCacheEntry::new(
        records, ttl, false, // dnssec_validated - would be set after validation
        false, // is_negative
        None,
    );
    cache.insert(key.clone(), entry);
    true
}

/// Spawn the throttled background recheck for a key whose synchronous
/// stale refresh just failed. The background task sleeps for the failure
/// throttle window, then re-attempts a (single-flight) upstream refresh if
/// the entry is still stale, so failed keys are rechecked at most once per
/// throttle interval instead of on every request (renewal-storm guard).
fn spawn_background_refresh<F, Fut>(
    cache: Arc<DnsCache>,
    key: dns_cache::DnsCacheKey,
    make_query: Arc<F>,
) where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Message>> + Send + 'static,
{
    tokio::spawn(async move {
        let throttle_secs = cache.ttl_policy().stale_failure_throttle_secs;
        if throttle_secs > 0 {
            tokio::time::sleep(Duration::from_secs(throttle_secs)).await;
        }

        // Only refresh when the entry is still stale-eligible.
        if !matches!(cache.lookup(&key), CacheLookup::Stale(_)) {
            return;
        }
        if cache.refresh_throttled(&key) {
            return;
        }
        let Some(guard) = cache.try_acquire_refresh(&key) else {
            return;
        };

        let bg_timeout = cache
            .ttl_policy()
            .stale_refresh_timeout()
            .max(Duration::from_secs(5));
        match tokio::time::timeout(bg_timeout, make_query()).await {
            Ok(Ok(response)) => {
                store_response(&cache, &key, &response);
                cache.record_refresh_success(&key);
            }
            _ => cache.record_refresh_failure(&key),
        }
        drop(guard);
    });
}

/// RFC 8767 serve-stale flow for an expired positive entry:
///
/// 1. The single-flight leader attempts an upstream refresh first, waiting
///    at most `TtlPolicy::stale_refresh_timeout` (default 1.8s). Success is
///    stored and served fresh; an authoritative non-positive answer is
///    served as-is.
/// 2. Failure/timeout serves the stale entry with the clipped stale TTL,
///    records the failure (starting the per-key throttle window so later
///    requests serve stale immediately without an upstream call), and
///    spawns the throttled background recheck.
/// 3. Followers for the same key wait (bounded by the same timeout) for the
///    leader, then serve the refreshed entry if one landed, else stale —
///    exactly one upstream call per key per refresh episode.
async fn refresh_stale_or_serve<F, Fut>(
    cache: Arc<DnsCache>,
    key: dns_cache::DnsCacheKey,
    stale_entry: &DnsCacheEntry,
    request: &Message,
    make_query: Arc<F>,
) -> Message
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Message>> + Send + 'static,
{
    let refresh_timeout = cache.ttl_policy().stale_refresh_timeout();

    // Throttled: a previous refresh failed recently; serve stale now.
    if cache.refresh_throttled(&key) {
        cache.note_stale_served();
        return build_cached_response(request, stale_entry, &cache);
    }

    match cache.try_acquire_refresh(&key) {
        Some(guard) => match tokio::time::timeout(refresh_timeout, make_query()).await {
            Ok(Ok(mut response)) => {
                store_response(&cache, &key, &response);
                cache.record_refresh_success(&key);
                drop(guard);
                response.metadata.id = request.metadata.id;
                response
            }
            _ => {
                cache.record_refresh_failure(&key);
                spawn_background_refresh(cache.clone(), key.clone(), make_query);
                drop(guard);
                cache.note_stale_served();
                build_cached_response(request, stale_entry, &cache)
            }
        },
        None => {
            // Follower: wait bounded time for the leader's refresh to land.
            let deadline = Instant::now() + refresh_timeout;
            while cache.is_refresh_inflight(&key) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            match cache.lookup(&key) {
                CacheLookup::Fresh(entry) => build_cached_response(request, &entry, &cache),
                CacheLookup::Stale(entry) => {
                    cache.note_stale_served();
                    build_cached_response(request, &entry, &cache)
                }
                CacheLookup::Miss => {
                    cache.note_stale_served();
                    build_cached_response(request, stale_entry, &cache)
                }
            }
        }
    }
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

        let upstream_pool = Arc::new(UpstreamPool::new(clients, config.strategy));

        Ok(Self {
            _config: config.clone(),
            upstream_pool,
            cache: config.cache.clone(),
            semaphore: Arc::new(Semaphore::new(config.max_concurrent)),
            stats: Arc::new(ResolverStatsInner::default()),
        })
    }

    /// Query upstream servers
    pub async fn query(&self, request: &Message) -> Result<Message> {
        let _permit = self.semaphore.acquire().await?;
        let start = Instant::now();

        self.stats
            .total_queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Check cache first
        let cache_key = dns_cache::DnsCacheKey::simple(
            &request
                .queries
                .first()
                .map(|q| q.name.to_string())
                .unwrap_or_default(),
            request
                .queries
                .first()
                .map(|q| q.query_type)
                .unwrap_or(RecordType::A),
        );

        // Single cache-decision source (RFC 8767): DnsCache::lookup decides
        // fresh / stale / miss for both this resolver and the pipeline.
        match self.cache.lookup(&cache_key) {
            CacheLookup::Fresh(cached) => {
                self.stats
                    .cache_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let latency = start.elapsed().as_millis() as u64;
                self.stats
                    .total_latency_ms
                    .fetch_add(latency, std::sync::atomic::Ordering::Relaxed);

                return Ok(build_cached_response(request, &cached, &self.cache));
            }
            CacheLookup::Stale(stale_entry) => {
                // Expired positive entry: refresh upstream first (bounded,
                // single-flight), serve stale only if that fails.
                let pool = self.upstream_pool.clone();
                let upstream_request = request.clone();
                let make_query = Arc::new(move || {
                    let pool = pool.clone();
                    let upstream_request = upstream_request.clone();
                    async move { pool.query(&upstream_request).await }
                });

                let response = refresh_stale_or_serve(
                    self.cache.clone(),
                    cache_key.clone(),
                    &stale_entry,
                    request,
                    make_query,
                )
                .await;

                let latency = start.elapsed().as_millis() as u64;
                self.stats
                    .total_latency_ms
                    .fetch_add(latency, std::sync::atomic::Ordering::Relaxed);

                return Ok(response);
            }
            CacheLookup::Miss => {}
        }

        self.stats
            .cache_misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Query upstream
        let response = self.upstream_pool.query(request).await?;

        // Cache successful responses (TTL=0 responses are refused by the cache)
        store_response(&self.cache, &cache_key, &response);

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

    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::SystemTime;

    fn test_policy() -> TtlPolicy {
        TtlPolicy {
            min_ttl: 1,
            max_ttl: 86400,
            negative_ttl: 300,
            serve_stale_enabled: true,
            stale_ttl: Some(86400),
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
            cname_ttl: 3600,
            respect_authoritative: true,
            wildcard_ttl: 3600,
            referral_ttl: 3600,
        }
    }

    fn a_record(ip: Ipv4Addr, ttl: u32) -> Record {
        Record::from_rdata("example.com.".parse().unwrap(), ttl, RData::A(A(ip)))
    }

    fn request_message(id: u16) -> Message {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.id = id;
        request.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            RecordType::A,
        ));
        request
    }

    fn fresh_upstream_message(id: u16) -> Message {
        let mut response = Message::new(id, MessageType::Response, OpCode::Query);
        response.metadata.id = id;
        response.metadata.response_code = ResponseCode::NoError;
        response.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            RecordType::A,
        ));
        response.add_answer(a_record(Ipv4Addr::new(192, 0, 2, 2), 3600));
        response
    }

    /// Entry inserted 120s ago with effective TTL 60s: expired 60s ago,
    /// well inside the default 86400s stale window.
    fn expired_entry() -> dns_cache::DnsCacheEntry {
        dns_cache::DnsCacheEntry {
            records: vec![dns_cache::CachedRecord::from(a_record(
                Ipv4Addr::new(192, 0, 2, 1),
                60,
            ))],
            original_ttl: 60,
            cached_at: SystemTime::now() - Duration::from_secs(120),
            dnssec_validated: false,
            is_negative: false,
            rcode: None,
        }
    }

    fn cache_with_stale() -> (Arc<dns_cache::DnsCache>, dns_cache::DnsCacheKey) {
        let cache = Arc::new(dns_cache::DnsCache::new(1000, 4, test_policy()));
        let key = dns_cache::DnsCacheKey::simple("example.com", RecordType::A);
        cache.insert(key.clone(), expired_entry());
        assert!(matches!(
            cache.lookup(&key),
            dns_cache::CacheLookup::Stale(_)
        ));
        (cache, key)
    }

    // (i) Fresh entry is served with no upstream call at all (empty pool
    // would fail any upstream attempt).
    #[tokio::test]
    async fn test_stale_refresh_fresh_entry_served_without_upstream() {
        let cache = Arc::new(dns_cache::DnsCache::new(1000, 4, test_policy()));
        let key = dns_cache::DnsCacheKey::simple("example.com", RecordType::A);
        cache.insert(
            key,
            dns_cache::DnsCacheEntry::new(
                vec![a_record(Ipv4Addr::new(192, 0, 2, 1), 3600)],
                3600,
                false,
                false,
                None,
            ),
        );

        let resolver = Resolver::new(ResolverConfig {
            upstreams: Vec::new(),
            strategy: UpstreamSelectionStrategy::Parallel,
            cache,
            timeout: Duration::from_secs(5),
            max_concurrent: 10,
            retries: 0,
            retry_delay: Duration::from_millis(1),
            enable_dnssec: false,
            dnssec_config: DnssecConfig::default(),
        })
        .await
        .unwrap();

        let response = resolver.query(&request_message(7)).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        assert!(
            response.answers[0].ttl > 3500,
            "fresh TTL kept: {}",
            response.answers[0].ttl
        );
        if let RData::A(ip) = &response.answers[0].data {
            assert_eq!(ip.to_string(), "192.0.2.1");
        } else {
            panic!("expected A record");
        }
    }

    // (ii) Expired entry + upstream down: one refresh attempt, then stale
    // served with clipped TTL=30.
    #[tokio::test]
    async fn test_stale_refresh_upstream_down_serves_stale_clipped_ttl() {
        let (cache, key) = cache_with_stale();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_factory = calls.clone();
        let make_query = Arc::new(move || {
            let calls = calls_in_factory.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(anyhow::anyhow!("upstream down"))
            }
        });

        let response = refresh_stale_or_serve(
            cache.clone(),
            key.clone(),
            &expired_entry(),
            &request_message(11),
            make_query,
        )
        .await;

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "exactly one refresh attempt"
        );
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 30, "stale TTL clipped to 30s");
        if let RData::A(ip) = &response.answers[0].data {
            assert_eq!(ip.to_string(), "192.0.2.1", "stale data served");
        } else {
            panic!("expected A record");
        }

        let stats = cache.stats();
        assert_eq!(stats.stale_served, 1);
        assert_eq!(stats.stale_refresh_fail, 1);
        assert_eq!(stats.stale_refresh_ok, 0);
    }

    // After a failed refresh, the per-key throttle (default 300s) makes the
    // next request serve stale immediately with no new upstream call.
    #[tokio::test]
    async fn test_stale_refresh_failure_throttles_immediate_recheck() {
        let (cache, key) = cache_with_stale();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_factory = calls.clone();
        let make_query = Arc::new(move || {
            let calls = calls_in_factory.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(anyhow::anyhow!("upstream down"))
            }
        });

        for _ in 0..2 {
            let response = refresh_stale_or_serve(
                cache.clone(),
                key.clone(),
                &expired_entry(),
                &request_message(12),
                make_query.clone(),
            )
            .await;
            assert_eq!(response.answers[0].ttl, 30);
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second request within throttle window must not hit upstream"
        );
        let stats = cache.stats();
        assert_eq!(stats.stale_served, 2);
        assert_eq!(stats.stale_refresh_fail, 1);
    }

    // (iii) Expired entry + upstream alive: refresh succeeds, is stored,
    // and is served fresh.
    #[tokio::test]
    async fn test_stale_refresh_upstream_alive_serves_fresh() {
        let (cache, key) = cache_with_stale();
        let template = fresh_upstream_message(13);
        let make_query = Arc::new(move || {
            let template = template.clone();
            async move { Ok(template) }
        });

        let response = refresh_stale_or_serve(
            cache.clone(),
            key.clone(),
            &expired_entry(),
            &request_message(13),
            make_query,
        )
        .await;

        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].ttl, 3600,
            "fresh upstream TTL, not clipped"
        );
        if let RData::A(ip) = &response.answers[0].data {
            assert_eq!(ip.to_string(), "192.0.2.2", "refreshed data served");
        } else {
            panic!("expected A record");
        }

        // Stored: a subsequent lookup is Fresh.
        assert!(matches!(
            cache.lookup(&key),
            dns_cache::CacheLookup::Fresh(_)
        ));
        let stats = cache.stats();
        assert_eq!(stats.stale_refresh_ok, 1);
        assert_eq!(stats.stale_served, 0);
    }

    // (vi) Concurrent requests for the same expired key produce exactly
    // one upstream refresh; all callers end up with fresh data.
    #[tokio::test]
    async fn test_stale_refresh_concurrent_same_key_single_upstream() {
        let (cache, key) = cache_with_stale();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_factory = calls.clone();
        let template = fresh_upstream_message(14);
        let make_query = Arc::new(move || {
            let calls = calls_in_factory.clone();
            let template = template.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(template)
            }
        });

        let mut joins = Vec::new();
        for _ in 0..8 {
            let stale_entry = expired_entry();
            let request = request_message(14);
            let fut_cache = cache.clone();
            let fut_key = key.clone();
            let fut_factory = make_query.clone();
            joins.push(async move {
                refresh_stale_or_serve(fut_cache, fut_key, &stale_entry, &request, fut_factory)
                    .await
            });
        }
        let responses = futures::future::join_all(joins).await;

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "concurrent stale requests must share one upstream refresh"
        );
        for response in &responses {
            assert_eq!(response.answers.len(), 1);
            assert!(
                response.answers[0].ttl > 3500,
                "all callers serve fresh refreshed data, ttl={}",
                response.answers[0].ttl
            );
        }
        assert_eq!(cache.stats().stale_refresh_ok, 1);
    }
}
