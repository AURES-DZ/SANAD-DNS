//! SANAD-DNS TTL-aware Concurrent Cache
//!
//! High-performance DNS cache with TTL management, serve-stale support (RFC 8767),
//! and efficient concurrent access using sharded design.

use std::collections::hash_map::DefaultHasher;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, BinEncoder, Restrict};
use quick_cache::sync::Cache as QuickCache;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::ttl::TtlPolicy;
use config_engine::NegativeCacheConfig;

/// DNS Cache Key - includes all factors that make a DNS response unique
#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct DnsCacheKey {
    /// Query name (canonicalized)
    pub qname: String,
    /// Query type (A, AAAA, CNAME, etc.)
    pub qtype: u16,
    /// Query class (usually IN = 1)
    pub qclass: u16,
    /// Upstream view identifier (for split-horizon DNS)
    pub upstream_view: String,
    /// DNSSEC flags (DO bit, etc.)
    pub dnssec_flags: u16,
    /// EDNS Client Subnet context
    pub ecs_context: Option<String>,
    /// Policy context (client policy hash)
    pub policy_context: Option<String>,
}

impl DnsCacheKey {
    /// Create a new cache key from query parameters
    pub fn new(
        qname: Name,
        qtype: RecordType,
        qclass: u16,
        upstream_view: String,
        dnssec_flags: u16,
        ecs_context: Option<String>,
        policy_context: Option<String>,
    ) -> Self {
        Self {
            qname: qname.to_string().to_lowercase(),
            qtype: qtype.into(),
            qclass,
            upstream_view,
            dnssec_flags,
            ecs_context,
            policy_context,
        }
    }

    /// Create a simplified key for basic lookups
    pub fn simple(qname: &str, qtype: RecordType) -> Self {
        Self {
            qname: qname.to_lowercase(),
            qtype: qtype.into(),
            qclass: 1, // IN
            upstream_view: "default".to_string(),
            dnssec_flags: 0,
            ecs_context: None,
            policy_context: None,
        }
    }
}

/// Cached DNS response entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCacheEntry {
    /// The DNS records in this response
    pub records: Vec<CachedRecord>,
    /// Original TTL from authoritative response
    pub original_ttl: u32,
    /// When this entry was cached
    pub cached_at: SystemTime,
    /// Whether this entry has DNSSEC validation
    pub dnssec_validated: bool,
    /// Whether this entry is a negative cache entry (NXDOMAIN, NODATA)
    pub is_negative: bool,
    /// RCODE for negative responses
    pub rcode: Option<u16>,
}

impl DnsCacheEntry {
    /// Create a new cache entry from response records
    pub fn new(
        records: Vec<Record>,
        ttl: u32,
        dnssec_validated: bool,
        is_negative: bool,
        rcode: Option<u16>,
    ) -> Self {
        let cached_records = records.into_iter().map(CachedRecord::from).collect();

        Self {
            records: cached_records,
            original_ttl: ttl,
            cached_at: SystemTime::now(),
            dnssec_validated,
            is_negative,
            rcode,
        }
    }

    /// Check if entry is expired
    pub fn is_expired(&self, ttl_policy: &TtlPolicy) -> bool {
        let elapsed = SystemTime::now()
            .duration_since(self.cached_at)
            .unwrap_or(Duration::MAX);

        let effective_ttl = ttl_policy.effective_ttl(self.original_ttl, self.is_negative);
        elapsed >= Duration::from_secs(effective_ttl as u64)
    }

    /// Get remaining TTL in seconds
    pub fn remaining_ttl(&self, ttl_policy: &TtlPolicy) -> u32 {
        let elapsed = SystemTime::now()
            .duration_since(self.cached_at)
            .unwrap_or(Duration::MAX);

        let effective_ttl = ttl_policy.effective_ttl(self.original_ttl, self.is_negative);
        let elapsed_secs = elapsed.as_secs() as u32;

        effective_ttl.saturating_sub(elapsed_secs)
    }

    /// Time elapsed since this entry was cached
    pub fn elapsed(&self) -> Duration {
        SystemTime::now()
            .duration_since(self.cached_at)
            .unwrap_or(Duration::MAX)
    }

    /// Effective TTL (seconds) for this entry under `ttl_policy`.
    pub fn effective_ttl(&self, ttl_policy: &TtlPolicy) -> u32 {
        ttl_policy.effective_ttl(self.original_ttl, self.is_negative)
    }

    /// Time elapsed since this entry expired, or `None` while it is still
    /// fresh. The serve-stale window is measured from expiry, i.e. from
    /// `cached_at + effective_ttl`, not from insertion (RFC 8767).
    pub fn time_since_expiry(&self, ttl_policy: &TtlPolicy) -> Option<Duration> {
        let effective = Duration::from_secs(self.effective_ttl(ttl_policy) as u64);
        if effective == Duration::ZERO {
            return None;
        }
        let elapsed = self.elapsed();
        if elapsed >= effective {
            Some(elapsed - effective)
        } else {
            None
        }
    }

    /// Check if entry can be served stale (RFC 8767). Delegates to
    /// [`TtlPolicy::stale_status`] with this entry's insertion age and
    /// effective TTL. TTL=0 entries can never be served stale.
    pub fn can_serve_stale(&self, ttl_policy: &TtlPolicy) -> bool {
        let effective = Duration::from_secs(self.effective_ttl(ttl_policy) as u64);
        let (can_serve, _) = ttl_policy.stale_status(self.elapsed(), effective);
        can_serve
    }

    /// Get records with adjusted TTL for response (fresh entry)
    pub fn records_with_ttl(&self, ttl_policy: &TtlPolicy) -> Vec<Record> {
        let remaining_ttl = self.remaining_ttl(ttl_policy);

        self.records
            .iter()
            .filter_map(|cr| {
                let mut record = cr.to_record()?;
                record.ttl = remaining_ttl;
                Some(record)
            })
            .collect()
    }

    /// Get records with stale TTL for response (RFC 8767)
    /// When serving stale data, RFC 8767 recommends a small TTL (e.g., 30 seconds)
    /// to indicate the data is stale while avoiding cache storms.
    pub fn records_with_stale_ttl(&self, ttl_policy: &TtlPolicy) -> Vec<Record> {
        // RFC 8767: serve stale with a small clipped TTL (30s default,
        // configurable via TtlPolicy::stale_response_ttl_secs) so downstream
        // caches do not hold the stale data for long.
        let stale_ttl = ttl_policy.stale_response_ttl();

        self.records
            .iter()
            .filter_map(|cr| {
                let mut record = cr.to_record()?;
                record.ttl = stale_ttl;
                Some(record)
            })
            .collect()
    }
}

/// Serialized DNS record for storage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedRecord {
    pub name: String,
    pub record_type: u16,
    pub record_class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl From<Record> for CachedRecord {
    fn from(record: Record) -> Self {
        let mut rdata_buf = Vec::new();
        let mut encoder = BinEncoder::new(&mut rdata_buf);
        record.data.emit(&mut encoder).unwrap_or_default();

        let record_type = record.data.record_type();

        Self {
            name: record.name.to_string(),
            record_type: record_type.into(),
            record_class: record.dns_class.into(),
            ttl: record.ttl,
            rdata: rdata_buf,
        }
    }
}

impl CachedRecord {
    /// Decode the stored wire-format RDATA back into a `Record`.
    ///
    /// Decoding is delegated to hickory-proto 0.26.4's generic
    /// `RData::read(decoder, record_type, length)`, which parses every
    /// supported record type (including SVCB, HTTPS, SRV, CAA, TLSA, ...)
    /// and, for type codes hickory does not support, internally falls back
    /// to `RData::Unknown { code, rdata: NULL(anything) }` — preserving both
    /// the numeric type code and the raw RDATA bytes. This replaces the
    /// previous hand-written decoder that silently rewrote every type other
    /// than A/AAAA/CNAME/TXT/NS/MX/SOA/PTR as an (often empty) `RData::NULL`,
    /// corrupting e.g. SVCB/HTTPS records on cache retrieval.
    ///
    /// Returns `None` only when the stored bytes cannot be decoded at all
    /// (corrupt/truncated bytes, or meta-types such as ANY/AXFR/IXFR that
    /// `RData::read` rejects). Callers skip such records instead of serving
    /// a fabricated NULL record with the wrong type.
    fn to_record(&self) -> Option<Record> {
        let name: Name = self.name.parse().unwrap_or_else(|_| Name::root());
        let mut decoder = BinDecoder::new(&self.rdata);
        let record_type = RecordType::from(self.record_type);
        let rdata_len = u16::try_from(self.rdata.len()).unwrap_or(u16::MAX);
        let rdata = RData::read(&mut decoder, record_type, Restrict::new(rdata_len)).ok()?;
        Some(Record::from_rdata(name, self.ttl, rdata))
    }
}

/// Weighter for QuickCache - estimates size of cache entry
#[derive(Clone)]
struct CacheEntryWeighter;

impl quick_cache::Weighter<DnsCacheKey, DnsCacheEntry> for CacheEntryWeighter {
    fn weight(&self, _key: &DnsCacheKey, entry: &DnsCacheEntry) -> u64 {
        // Estimate memory size of entry
        let records_size: usize = entry
            .records
            .iter()
            .map(|r| r.rdata.len() + 100) // approximate
            .sum();
        (records_size + 512) as u64 // base overhead
    }
}

/// Sharded concurrent DNS cache
/// Uses multiple shards to reduce lock contention
pub struct DnsCache {
    /// Sharded cache for high concurrency
    shards: Vec<CacheShard>,
    /// Number of shards (power of 2)
    num_shards: usize,
    /// TTL policy
    ttl_policy: TtlPolicy,
    /// Cache statistics
    stats: Arc<CacheStats>,
    /// Negative cache (separate for faster NXDOMAIN lookups) - bounded by config
    negative_cache: DashMap<DnsCacheKey, DnsCacheEntry>,
    /// Negative cache configuration (ceiling for entries/memory)
    negative_cache_config: NegativeCacheConfig,
    /// Tracked negative-cache memory usage in bytes (dual ceiling with max_entries)
    negative_bytes: AtomicU64,
    /// FIFO insertion order of negative keys, for oldest-first eviction.
    /// May contain stale entries for keys already removed/expired; eviction
    /// skips keys no longer present.
    negative_order: parking_lot::Mutex<VecDeque<DnsCacheKey>>,
    /// Keys with an in-flight stale refresh (single-flight, RFC 8767):
    /// concurrent requests for the same expired key share one upstream call.
    refresh_inflight: DashMap<DnsCacheKey, ()>,
    /// Last failed stale-refresh attempt per key, for the recheck throttle.
    last_refresh_failure: DashMap<DnsCacheKey, Instant>,
    /// Maximum cache size per shard
    #[allow(dead_code)]
    max_size_per_shard: usize,
}

struct CacheShard {
    cache: QuickCache<DnsCacheKey, DnsCacheEntry, CacheEntryWeighter>,
    max_size: usize,
}

impl CacheShard {
    fn new(max_size: usize) -> Self {
        // Weight capacity: estimate ~1KB per entry average
        let weight_capacity = (max_size as u64) * 1024;
        Self {
            cache: QuickCache::with_weighter(max_size, weight_capacity, CacheEntryWeighter),
            max_size,
        }
    }
}

/// Cache statistics
#[derive(Debug, Default)]
pub struct CacheStats {
    pub hits: std::sync::atomic::AtomicU64,
    pub misses: std::sync::atomic::AtomicU64,
    pub insertions: std::sync::atomic::AtomicU64,
    pub evictions: std::sync::atomic::AtomicU64,
    pub negative_hits: std::sync::atomic::AtomicU64,
    pub stale_served: std::sync::atomic::AtomicU64,
    pub stale_refresh_ok: std::sync::atomic::AtomicU64,
    pub stale_refresh_fail: std::sync::atomic::AtomicU64,
    pub negative_evictions: std::sync::atomic::AtomicU64,
}

impl CacheStats {
    pub fn hit_rate(&self) -> f64 {
        let hits = self.hits.load(std::sync::atomic::Ordering::Relaxed);
        let misses = self.misses.load(std::sync::atomic::Ordering::Relaxed);
        let total = hits + misses;

        if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64
        }
    }
}

/// Estimated memory weight of a negative-cache entry, used for the
/// byte ceiling (`NegativeCacheConfig::max_memory_bytes`).
fn negative_entry_weight(key: &DnsCacheKey, entry: &DnsCacheEntry) -> u64 {
    let records_size: usize = entry
        .records
        .iter()
        .map(|r| r.rdata.len() + r.name.len() + 100)
        .sum();
    (records_size + 512 + key.qname.len()) as u64
}

fn atomic_sub_saturating(counter: &AtomicU64, value: u64) {
    // Manual CAS loop (fetch_update is deprecated/renamed in newer
    // toolchains; compare_exchange_weak is stable everywhere).
    let mut current = counter.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        let next = current.saturating_sub(value);
        match counter.compare_exchange_weak(
            current,
            next,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
}

/// Result of a [`DnsCache::lookup`]: the single source of truth for the
/// fresh / stale / miss decision shared by the pipeline and the resolver.
#[derive(Debug, Clone)]
pub enum CacheLookup {
    /// Entry is present and within its effective TTL.
    Fresh(DnsCacheEntry),
    /// Positive entry is expired but still inside the RFC 8767 stale
    /// window (measured from expiry). Callers must attempt an upstream
    /// refresh first and may serve this entry stale only if that fails.
    Stale(DnsCacheEntry),
    /// No usable entry (absent, TTL=0, or beyond the stale window).
    Miss,
}

/// Single-flight guard for a stale refresh of one key. While a guard is
/// alive, [`DnsCache::try_acquire_refresh`] returns `None` for the same
/// key, so concurrent requests share one upstream refresh. Dropping the
/// guard releases the key.
pub struct RefreshGuard<'a> {
    cache: &'a DnsCache,
    key: DnsCacheKey,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        self.cache.refresh_inflight.remove(&self.key);
    }
}

impl DnsCache {
    /// Create a new DNS cache
    pub fn new(max_size: usize, num_shards: usize, ttl_policy: TtlPolicy) -> Self {
        Self::with_negative_cache_config(
            max_size,
            num_shards,
            ttl_policy,
            NegativeCacheConfig::default(),
        )
    }

    /// Create a new DNS cache with negative cache configuration
    pub fn with_negative_cache_config(
        max_size: usize,
        num_shards: usize,
        ttl_policy: TtlPolicy,
        negative_cache_config: NegativeCacheConfig,
    ) -> Self {
        // Ensure num_shards is power of 2
        let num_shards = num_shards.next_power_of_two();
        let shard_size = (max_size / num_shards).max(1000);

        let shards = (0..num_shards)
            .map(|_| CacheShard::new(shard_size))
            .collect();

        Self {
            shards,
            num_shards,
            ttl_policy,
            stats: Arc::new(CacheStats::default()),
            negative_cache: DashMap::new(),
            negative_cache_config,
            negative_bytes: AtomicU64::new(0),
            negative_order: parking_lot::Mutex::new(VecDeque::new()),
            refresh_inflight: DashMap::new(),
            last_refresh_failure: DashMap::new(),
            max_size_per_shard: shard_size,
        }
    }

    /// Create a new DNS cache with default settings
    pub fn default_cache() -> Self {
        Self::new(1_000_000, 16, TtlPolicy::default())
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::default_cache()
    }
}

impl DnsCache {
    /// Get shard index for a key
    fn shard_index(&self, key: &DnsCacheKey) -> usize {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        (hasher.finish() as usize) & (self.num_shards - 1)
    }

    /// Enforce the dual negative-cache ceiling (entry count and bytes):
    /// while either ceiling (when > 0, 0 = unlimited) is exceeded, evict the
    /// oldest inserted entry (FIFO) and count it in `negative_evictions`.
    fn enforce_negative_cache_ceiling(&self) {
        let max_entries = self.negative_cache_config.max_entries;
        let max_bytes = self.negative_cache_config.max_memory_bytes as u64;

        loop {
            let over_entries = max_entries > 0 && self.negative_cache.len() > max_entries;
            let over_bytes = max_bytes > 0
                && self
                    .negative_bytes
                    .load(std::sync::atomic::Ordering::Relaxed)
                    > max_bytes;
            if !over_entries && !over_bytes {
                break;
            }

            // Pop the oldest key; the order lock is released before touching
            // the DashMap so shard locks are never held across the mutex.
            let candidate = self.negative_order.lock().pop_front();
            let Some(key) = candidate else {
                break;
            };

            // DashMap::remove returns Option<(key, value)> (unlike insert,
            // which returns Option<value> only).
            if let Some((removed_key, removed_entry)) = self.negative_cache.remove(&key) {
                let weight = negative_entry_weight(&removed_key, &removed_entry);
                atomic_sub_saturating(&self.negative_bytes, weight);
                self.stats
                    .negative_evictions
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.stats
                    .evictions
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            // Keys already gone (expired/removed) are skipped silently.
        }
    }

    /// Tracked negative-cache memory usage in bytes.
    pub fn negative_bytes(&self) -> u64 {
        self.negative_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Decide whether a key may start a stale refresh now: it must not be
    /// within the failure throttle window (`stale_failure_throttle_secs`,
    /// default 300s from the last failed refresh for this key).
    pub fn refresh_throttled(&self, key: &DnsCacheKey) -> bool {
        let throttle = self.ttl_policy.stale_failure_throttle_secs;
        if throttle == 0 {
            return false;
        }
        match self.last_refresh_failure.get(key).map(|ts| *ts) {
            Some(last) => last.elapsed() < Duration::from_secs(throttle),
            None => false,
        }
    }

    /// Whether a stale refresh for `key` is currently in flight.
    pub fn is_refresh_inflight(&self, key: &DnsCacheKey) -> bool {
        self.refresh_inflight.contains_key(key)
    }

    /// Try to become the single-flight refresh leader for `key`. Returns
    /// `None` when another request is already refreshing this key.
    pub fn try_acquire_refresh(&self, key: &DnsCacheKey) -> Option<RefreshGuard<'_>> {
        match self.refresh_inflight.entry(key.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(());
                Some(RefreshGuard {
                    cache: self,
                    key: key.clone(),
                })
            }
            Entry::Occupied(_) => None,
        }
    }

    /// Record a successful stale refresh: bumps `stale_refresh_ok` and
    /// clears the failure-throttle timestamp for the key.
    pub fn record_refresh_success(&self, key: &DnsCacheKey) {
        self.stats
            .stale_refresh_ok
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.last_refresh_failure.remove(key);
    }

    /// Record a failed stale refresh: bumps `stale_refresh_fail` and starts
    /// the per-key throttle window for subsequent rechecks.
    pub fn record_refresh_failure(&self, key: &DnsCacheKey) {
        self.stats
            .stale_refresh_fail
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.last_refresh_failure
            .insert(key.clone(), Instant::now());
    }

    /// Count one stale serve (the caller actually returned stale data).
    pub fn note_stale_served(&self) {
        self.stats
            .stale_served
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.stats
            .hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Single-source lookup decision (fresh / stale / miss) used by both
    /// the engine pipeline and the resolver. Fresh hits bump `hits` (plus
    /// `negative_hits` for negative entries); a miss bumps `misses`. A
    /// stale result bumps nothing: callers count it via
    /// [`DnsCache::note_stale_served`] only when they actually serve it,
    /// after an upstream refresh attempt (RFC 8767).
    pub fn lookup(&self, key: &DnsCacheKey) -> CacheLookup {
        // Check negative cache first. Clone the entry out of the DashMap
        // ref before removing it below: holding the ref keeps the shard
        // locked, and remove() on the same shard would deadlock.
        // (Deadlock fix from 9e6d5de1; preserved verbatim.)
        if let Some(entry) = self.negative_cache.get(key).map(|entry| entry.clone()) {
            if entry.effective_ttl(&self.ttl_policy) > 0 && !entry.is_expired(&self.ttl_policy) {
                self.stats
                    .negative_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.stats
                    .hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return CacheLookup::Fresh(entry);
            } else {
                // Expired (or TTL=0) negative entry - remove it. Negative
                // entries are never served stale.
                if let Some((removed_key, removed_entry)) = self.negative_cache.remove(key) {
                    let weight = negative_entry_weight(&removed_key, &removed_entry);
                    atomic_sub_saturating(&self.negative_bytes, weight);
                }
            }
        }

        // Check positive cache. Clone out of the shard first so the shard
        // ref is dropped before any remove() below.
        let shard_idx = self.shard_index(key);
        let shard = &self.shards[shard_idx];
        // QuickCache::get already returns an owned clone and releases its
        // lock before returning, so the shard ref is gone before remove().
        let cloned = shard.cache.get(key);

        if let Some(entry) = cloned {
            if entry.effective_ttl(&self.ttl_policy) > 0 && !entry.is_expired(&self.ttl_policy) {
                self.stats
                    .hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return CacheLookup::Fresh(entry);
            }
            if entry.can_serve_stale(&self.ttl_policy) {
                return CacheLookup::Stale(entry);
            }
            // Beyond the stale window (or TTL=0): truly unusable, remove so
            // it can never be served stale later.
            shard.cache.remove(key);
        }

        self.stats
            .misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        CacheLookup::Miss
    }

    /// Lookup a key in the cache (legacy convenience): returns fresh entries
    /// and, for backwards compatibility, stale-eligible entries (counted in
    /// `stale_served`). New callers should use [`DnsCache::lookup`] and
    /// drive the RFC 8767 refresh flow themselves.
    pub fn get(&self, key: &DnsCacheKey) -> Option<DnsCacheEntry> {
        match self.lookup(key) {
            CacheLookup::Fresh(entry) => Some(entry),
            CacheLookup::Stale(entry) => {
                self.note_stale_served();
                Some(entry)
            }
            CacheLookup::Miss => None,
        }
    }

    /// Insert an entry into the cache. Entries with `original_ttl == 0`
    /// are never stored (positive or negative) and never serve-staled
    /// (RFC 8767 / RFC 2308).
    pub fn insert(&self, key: DnsCacheKey, entry: DnsCacheEntry) {
        if entry.original_ttl == 0 {
            return;
        }

        self.stats
            .insertions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        if entry.is_negative {
            let weight = negative_entry_weight(&key, &entry);
            let replaced = self.negative_cache.insert(key.clone(), entry);
            if let Some(old_entry) = replaced {
                atomic_sub_saturating(
                    &self.negative_bytes,
                    negative_entry_weight(&key, &old_entry),
                );
            }
            self.negative_bytes
                .fetch_add(weight, std::sync::atomic::Ordering::Relaxed);
            self.negative_order.lock().push_back(key);
            // Enforce the dual ceiling (entries + bytes), evicting oldest.
            self.enforce_negative_cache_ceiling();
            return;
        }

        let shard_idx = self.shard_index(&key);
        let shard = &self.shards[shard_idx];

        // Check if we need to evict from positive cache
        if shard.cache.len() >= shard.max_size {
            self.stats
                .evictions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        shard.cache.insert(key.clone(), entry);
        // Fresh data supersedes any earlier refresh failure for this key.
        self.last_refresh_failure.remove(&key);
    }

    /// Remove an entry from the cache
    pub fn remove(&self, key: &DnsCacheKey) -> bool {
        let shard_idx = self.shard_index(key);
        let shard = &self.shards[shard_idx];

        let removed_positive = shard.cache.remove(key).is_some();
        let removed_negative =
            if let Some((removed_key, removed_entry)) = self.negative_cache.remove(key) {
                let weight = negative_entry_weight(&removed_key, &removed_entry);
                atomic_sub_saturating(&self.negative_bytes, weight);
                true
            } else {
                false
            };
        removed_positive || removed_negative
    }

    /// Clear all caches
    pub fn clear(&self) {
        for shard in &self.shards {
            shard.cache.clear();
        }
        self.negative_cache.clear();
        self.negative_bytes
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.negative_order.lock().clear();
        self.last_refresh_failure.clear();
    }

    /// Get cache statistics
    pub fn stats(&self) -> CacheStatsSnapshot {
        CacheStatsSnapshot {
            hits: self.stats.hits.load(std::sync::atomic::Ordering::Relaxed),
            misses: self.stats.misses.load(std::sync::atomic::Ordering::Relaxed),
            insertions: self
                .stats
                .insertions
                .load(std::sync::atomic::Ordering::Relaxed),
            evictions: self
                .stats
                .evictions
                .load(std::sync::atomic::Ordering::Relaxed),
            negative_hits: self
                .stats
                .negative_hits
                .load(std::sync::atomic::Ordering::Relaxed),
            stale_served: self
                .stats
                .stale_served
                .load(std::sync::atomic::Ordering::Relaxed),
            stale_refresh_ok: self
                .stats
                .stale_refresh_ok
                .load(std::sync::atomic::Ordering::Relaxed),
            stale_refresh_fail: self
                .stats
                .stale_refresh_fail
                .load(std::sync::atomic::Ordering::Relaxed),
            negative_evictions: self
                .stats
                .negative_evictions
                .load(std::sync::atomic::Ordering::Relaxed),
            total_entries: self.total_entries(),
            hit_rate: self.stats.hit_rate(),
        }
    }

    /// Get total number of entries across all shards
    fn total_entries(&self) -> usize {
        let positive: usize = self.shards.iter().map(|s| s.cache.len()).sum();
        let negative = self.negative_cache.len();
        positive + negative
    }

    /// Get TTL policy
    pub fn ttl_policy(&self) -> &TtlPolicy {
        &self.ttl_policy
    }

    /// Set TTL policy
    pub fn set_ttl_policy(&mut self, policy: TtlPolicy) {
        self.ttl_policy = policy;
    }

    /// Prefetch entries (warm cache)
    pub fn prefetch(&self, keys: Vec<DnsCacheKey>) {
        // In a real implementation, this would trigger upstream lookups
        // For now, just log
        debug!("Prefetch requested for {} keys", keys.len());
    }

    /// Get cache size info
    pub fn size_info(&self) -> CacheSizeInfo {
        let positive: usize = self.shards.iter().map(|s| s.cache.len()).sum();
        let negative = self.negative_cache.len();
        let max_positive: usize = self.shards.iter().map(|s| s.max_size).sum();

        CacheSizeInfo {
            positive_entries: positive,
            negative_entries: negative,
            negative_bytes: self.negative_bytes(),
            max_positive_entries: max_positive,
            num_shards: self.num_shards,
            negative_cache_max_entries: self.negative_cache_config.max_entries,
            negative_cache_max_bytes: self.negative_cache_config.max_memory_bytes,
        }
    }

    /// Get negative cache configuration
    pub fn negative_cache_config(&self) -> &NegativeCacheConfig {
        &self.negative_cache_config
    }
}

/// Cache statistics snapshot
#[derive(Debug, Clone, Serialize)]
pub struct CacheStatsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub insertions: u64,
    pub evictions: u64,
    pub negative_hits: u64,
    pub stale_served: u64,
    pub stale_refresh_ok: u64,
    pub stale_refresh_fail: u64,
    pub negative_evictions: u64,
    pub total_entries: usize,
    pub hit_rate: f64,
}

/// Cache size information
#[derive(Debug, Clone, Serialize)]
pub struct CacheSizeInfo {
    pub positive_entries: usize,
    pub negative_entries: usize,
    pub negative_bytes: u64,
    pub max_positive_entries: usize,
    pub num_shards: usize,
    pub negative_cache_max_entries: usize,
    pub negative_cache_max_bytes: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::RecordType;
    use std::net::Ipv4Addr;

    #[test]
    fn test_cache_key_creation() {
        let key = DnsCacheKey::simple("example.com", RecordType::A);
        assert_eq!(key.qname, "example.com");
        assert_eq!(key.qtype, 1); // A
        assert_eq!(key.qclass, 1); // IN
    }

    #[test]
    fn test_cache_key_hash() {
        let key1 = DnsCacheKey::simple("example.com", RecordType::A);
        let key2 = DnsCacheKey::simple("example.com", RecordType::A);
        let key3 = DnsCacheKey::simple("test.com", RecordType::A);

        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_ttl_policy() {
        let policy = TtlPolicy::default();

        // Positive response - respect_authoritative is true in default
        assert_eq!(policy.effective_ttl(3600, false), 3600); // within range
        assert_eq!(policy.effective_ttl(0, false), 0); // TTL=0: never cached (RFC 8767)
        assert_eq!(policy.effective_ttl(100000, false), policy.max_ttl); // above max -> clamped to max

        // Negative response: configured negative TTL for TTL>0, 0 stays 0
        assert_eq!(policy.effective_ttl(3600, true), policy.negative_ttl);
        assert_eq!(policy.effective_ttl(0, true), 0);
    }

    #[test]
    fn test_cache_basic() {
        let cache = DnsCache::new(1000, 4, TtlPolicy::default());

        let key = DnsCacheKey::simple("example.com", RecordType::A);
        let entry = DnsCacheEntry::new(Vec::new(), 3600, false, false, None);

        // Insert
        cache.insert(key.clone(), entry);

        // Get
        let result = cache.get(&key);
        assert!(result.is_some());

        // Stats
        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 0);
    }

    #[test]
    fn test_cache_miss() {
        let cache = DnsCache::default();

        let key = DnsCacheKey::simple("nonexistent.com", RecordType::A);
        let result = cache.get(&key);

        assert!(result.is_none());

        let stats = cache.stats();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 1);
    }

    #[test]
    fn test_negative_cache() {
        let cache = DnsCache::default();

        let key = DnsCacheKey::simple("nxdomain.com", RecordType::A);
        let entry = DnsCacheEntry::new(Vec::new(), 300, false, true, Some(3)); // NXDOMAIN

        cache.insert(key.clone(), entry);

        let result = cache.get(&key);
        assert!(result.is_some());

        let stats = cache.stats();
        assert_eq!(stats.negative_hits, 1);
    }

    #[test]
    fn test_ttl_policy_defaults() {
        let policy = TtlPolicy::default();

        assert_eq!(policy.min_ttl, 1);
        assert_eq!(policy.max_ttl, 86400);
        assert_eq!(policy.negative_ttl, 300);
        assert!(policy.serve_stale_enabled);
        assert_eq!(policy.stale_ttl, Some(86400));
        assert_eq!(policy.stale_response_ttl_secs, 30);
        assert_eq!(policy.stale_failure_throttle_secs, 300);
    }

    #[test]
    fn test_cache_sharding() {
        let cache = DnsCache::new(10000, 16, TtlPolicy::default());

        // Insert many entries
        for i in 0..1000 {
            let key = DnsCacheKey::simple(&format!("test{}.com", i), RecordType::A);
            let entry = DnsCacheEntry::new(Vec::new(), 3600, false, false, None);
            cache.insert(key, entry);
        }

        let stats = cache.stats();
        assert_eq!(stats.insertions, 1000);
        assert!(stats.total_entries > 0);
    }

    #[test]
    fn test_cache_clear() {
        let cache = DnsCache::default();

        let key = DnsCacheKey::simple("example.com", RecordType::A);
        let entry = DnsCacheEntry::new(Vec::new(), 3600, false, false, None);

        cache.insert(key.clone(), entry);
        cache.clear();

        let result = cache.get(&key);
        assert!(result.is_none());
    }

    #[test]
    fn test_cache_remove() {
        let cache = DnsCache::default();

        let key = DnsCacheKey::simple("example.com", RecordType::A);
        let entry = DnsCacheEntry::new(Vec::new(), 3600, false, false, None);

        cache.insert(key.clone(), entry);
        assert!(cache.get(&key).is_some());

        cache.remove(&key);
        assert!(cache.get(&key).is_none());
    }

    #[test]
    fn test_cache_stats() {
        let cache = DnsCache::default();

        // Insert some entries
        for i in 0..10 {
            let key = DnsCacheKey::simple(&format!("test{}.com", i), RecordType::A);
            let entry = DnsCacheEntry::new(Vec::new(), 3600, false, false, None);
            cache.insert(key, entry);
        }

        // Hit some
        for i in 0..5 {
            let key = DnsCacheKey::simple(&format!("test{}.com", i), RecordType::A);
            cache.get(&key);
        }

        // Miss some
        for i in 10..15 {
            let key = DnsCacheKey::simple(&format!("miss{}.com", i), RecordType::A);
            cache.get(&key);
        }

        let stats = cache.stats();
        assert_eq!(stats.hits, 5);
        assert_eq!(stats.misses, 5);
        assert!((stats.hit_rate - 0.5).abs() < 0.01);
    }

    #[test]
    fn test_negative_cache_entry() {
        let cache = DnsCache::default();

        let key = DnsCacheKey::simple("nxdomain.test", RecordType::A);
        let entry = DnsCacheEntry::new(Vec::new(), 300, false, true, Some(3));

        cache.insert(key.clone(), entry);

        let result = cache.get(&key);
        assert!(result.is_some());
        assert!(result.unwrap().is_negative);
    }

    #[test]
    fn test_cache_size_info() {
        let cache = DnsCache::new(10000, 8, TtlPolicy::default());

        for i in 0..100 {
            let key = DnsCacheKey::simple(&format!("test{}.com", i), RecordType::A);
            let entry = DnsCacheEntry::new(Vec::new(), 3600, false, false, None);
            cache.insert(key, entry);
        }

        let info = cache.size_info();
        assert_eq!(info.positive_entries, 100);
        assert_eq!(info.num_shards, 8);
        assert_eq!(info.negative_cache_max_entries, 0); // default is unlimited
    }

    #[test]
    fn test_negative_cache_ceiling() {
        let config = NegativeCacheConfig {
            max_entries: 10,
            max_memory_bytes: 0,
            max_negative_ttl: 0,
        };
        let cache = DnsCache::with_negative_cache_config(1000, 4, TtlPolicy::default(), config);

        // Insert 15 negative entries
        for i in 0..15 {
            let key = DnsCacheKey::simple(&format!("nxdomain{}.com", i), RecordType::A);
            let entry = DnsCacheEntry::new(Vec::new(), 300, false, true, Some(3));
            cache.insert(key, entry);
        }

        // Should have evicted some entries (at least 5, but we evict in batches)
        let info = cache.size_info();
        assert!(info.negative_entries <= 10);
    }

    #[test]
    fn test_stale_status_rfc8767() {
        // Effective TTL 100s, stale window 1000s measured from expiry.
        let policy_short = TtlPolicy {
            min_ttl: 1,
            max_ttl: 100,
            negative_ttl: 60,
            serve_stale_enabled: true,
            stale_ttl: Some(1000),
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
            cname_ttl: 3600,
            respect_authoritative: true,
            wildcard_ttl: 3600,
            referral_ttl: 3600,
        };
        let effective = Duration::from_secs(100);

        // Fresh entry (age 50 < effective 100): never stale.
        let (can_serve, within_window) =
            policy_short.stale_status(Duration::from_secs(50), effective);
        assert!(!can_serve);
        assert!(!within_window);

        // Expired 400s ago (age 500): within the 1000s stale window.
        let (can_serve, within_window) =
            policy_short.stale_status(Duration::from_secs(500), effective);
        assert!(can_serve);
        assert!(within_window);

        // Key regression check: age 1050 is past insert+window (100+1000)
        // even though a from-insertion reading would also reject it; and
        // age 1099 with effective 100 is 999s past expiry (still inside),
        // which a from-insertion window of 1000 would wrongly reject.
        let (can_serve, within_window) =
            policy_short.stale_status(Duration::from_secs(1099), effective);
        assert!(can_serve);
        assert!(within_window);

        // Beyond the stale window: 1900s past expiry.
        let (can_serve, within_window) =
            policy_short.stale_status(Duration::from_secs(2000), effective);
        assert!(!can_serve);
        assert!(!within_window);

        // Hard cap: configured window above 604800s is clamped.
        let mut capped = policy_short.clone();
        capped.stale_ttl = Some(999_999);
        assert_eq!(capped.max_stale_age(), Some(Duration::from_secs(604_800)));

        // TTL=0 entries are never within the stale window.
        let (can_serve, within_window) =
            policy_short.stale_status(Duration::from_secs(500), Duration::ZERO);
        assert!(!can_serve);
        assert!(!within_window);
    }

    #[test]
    fn test_cached_record_roundtrip() {
        use hickory_proto::rr::{RData, Record};

        // Create a test record with absolute name (trailing dot)
        let record = Record::from_rdata(
            "example.com.".parse().unwrap(),
            3600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        );

        // Convert to cached record
        let cached = CachedRecord::from(record.clone());

        // Convert back
        let decoded = cached.to_record().expect("A record must decode");

        // Name should preserve trailing dot for absolute names
        assert_eq!(decoded.name.to_string(), "example.com.");
        assert_eq!(decoded.record_type(), RecordType::A);
        assert_eq!(decoded.ttl, 3600);

        if let RData::A(ip) = &decoded.data {
            assert_eq!(ip.to_string(), "192.0.2.1");
        } else {
            panic!("Expected A record");
        }
    }

    #[test]
    fn test_cached_record_svcb_roundtrip() {
        use hickory_proto::rr::rdata::svcb::{SvcParamKey, SvcParamValue};
        use hickory_proto::rr::rdata::SVCB;

        let svcb = SVCB::new(
            1,
            "svc.example.com.".parse().unwrap(),
            vec![(SvcParamKey::Port, SvcParamValue::Port(8443))],
        );
        let record = Record::from_rdata(
            "example.com.".parse().unwrap(),
            3600,
            RData::SVCB(svcb.clone()),
        );

        let cached = CachedRecord::from(record);
        let decoded = cached.to_record().expect("SVCB record must decode");

        assert_eq!(decoded.record_type(), RecordType::SVCB);
        assert_eq!(decoded.data, RData::SVCB(svcb));
    }

    #[test]
    fn test_cached_record_https_roundtrip() {
        use hickory_proto::rr::rdata::{HTTPS, SVCB};

        let https = HTTPS(SVCB::new(
            1,
            "svc.example.com.".parse().unwrap(),
            Vec::new(),
        ));
        let record = Record::from_rdata(
            "example.com.".parse().unwrap(),
            3600,
            RData::HTTPS(https.clone()),
        );

        let cached = CachedRecord::from(record);
        let decoded = cached.to_record().expect("HTTPS record must decode");

        assert_eq!(decoded.record_type(), RecordType::HTTPS);
        assert_eq!(decoded.data, RData::HTTPS(https));
    }

    #[test]
    fn test_cached_record_srv_roundtrip() {
        use hickory_proto::rr::rdata::SRV;

        let srv = SRV::new(10, 5, 5060, "sip.example.com.".parse().unwrap());
        let record = Record::from_rdata(
            "_sip._tcp.example.com.".parse().unwrap(),
            3600,
            RData::SRV(srv.clone()),
        );

        let cached = CachedRecord::from(record);
        let decoded = cached.to_record().expect("SRV record must decode");

        assert_eq!(decoded.record_type(), RecordType::SRV);
        assert_eq!(decoded.data, RData::SRV(srv));
    }

    #[test]
    fn test_cached_record_unknown_type_roundtrip() {
        // Synthetic private-use type code (65280) with opaque RDATA bytes:
        // hickory-proto 0.26.4 represents unsupported codes as
        // `RData::Unknown { code, rdata: NULL(anything) }`, and the cache
        // must preserve both the code and the bytes verbatim.
        let raw = vec![0xDE_u8, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
        let cached = CachedRecord {
            name: "example.com.".to_string(),
            record_type: 65280,
            record_class: 1,
            ttl: 3600,
            rdata: raw.clone(),
        };

        let decoded = cached.to_record().expect("unknown type must decode");

        assert_eq!(decoded.record_type(), RecordType::Unknown(65280));
        match &decoded.data {
            RData::Unknown { code, rdata } => {
                assert_eq!(*code, RecordType::Unknown(65280));
                assert_eq!(rdata.anything, raw);
            }
            other => panic!("Expected RData::Unknown, got {other:?}"),
        }
    }

    #[test]
    fn test_cached_record_undecodable_skipped_not_null() {
        // Truncated A RDATA (2 of 4 bytes) and the ANY meta-type must be
        // skipped explicitly, never served as a fabricated NULL record.
        let cache = DnsCache::default();
        let key = DnsCacheKey::simple("example.com", RecordType::A);
        let entry = DnsCacheEntry {
            records: vec![
                CachedRecord {
                    name: "example.com.".to_string(),
                    record_type: u16::from(RecordType::A),
                    record_class: 1,
                    ttl: 3600,
                    rdata: vec![0xC0, 0x00],
                },
                CachedRecord {
                    name: "example.com.".to_string(),
                    record_type: u16::from(RecordType::ANY),
                    record_class: 1,
                    ttl: 3600,
                    rdata: vec![0x01, 0x02],
                },
                CachedRecord::from(Record::from_rdata(
                    "example.com.".parse().unwrap(),
                    3600,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                )),
            ],
            original_ttl: 3600,
            cached_at: SystemTime::now(),
            dnssec_validated: false,
            is_negative: false,
            rcode: None,
        };
        cache.insert(key.clone(), entry);

        let served = cache.get(&key).expect("cache entry must hit");
        let records = served.records_with_ttl(cache.ttl_policy());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type(), RecordType::A);
        assert_eq!(records[0].data, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));
    }

    #[test]
    fn test_cache_full_cycle_svcb_https_unknown_and_a() {
        use hickory_proto::rr::rdata::{HTTPS, SVCB};

        let cache = DnsCache::default();
        let key = DnsCacheKey::simple("example.com", RecordType::SVCB);

        let svcb_record = Record::from_rdata(
            "example.com.".parse().unwrap(),
            3600,
            RData::SVCB(SVCB::new(
                1,
                "svc.example.com.".parse().unwrap(),
                Vec::new(),
            )),
        );
        let https_record = Record::from_rdata(
            "example.com.".parse().unwrap(),
            3600,
            RData::HTTPS(HTTPS(SVCB::new(
                1,
                "svc.example.com.".parse().unwrap(),
                Vec::new(),
            ))),
        );
        let a_record = Record::from_rdata(
            "example.com.".parse().unwrap(),
            3600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        );
        let unknown_cached = CachedRecord {
            name: "example.com.".to_string(),
            record_type: 65280,
            record_class: 1,
            ttl: 3600,
            rdata: vec![0x10, 0x20, 0x30],
        };

        // Build the entry directly so the synthetic unknown-type record
        // (not constructible via `Record` without `RData::Unknown`) is
        // included alongside the SVCB/HTTPS/A records.
        let entry = DnsCacheEntry {
            records: vec![
                CachedRecord::from(svcb_record.clone()),
                CachedRecord::from(https_record.clone()),
                CachedRecord::from(a_record.clone()),
                unknown_cached,
            ],
            original_ttl: 3600,
            cached_at: SystemTime::now(),
            dnssec_validated: false,
            is_negative: false,
            rcode: None,
        };
        cache.insert(key.clone(), entry);

        let served = cache.get(&key).expect("cache entry must hit");
        let records = served.records_with_ttl(cache.ttl_policy());
        assert_eq!(records.len(), 4);

        assert_eq!(records[0].record_type(), RecordType::SVCB);
        assert_eq!(records[0].data, svcb_record.data);
        assert_eq!(records[1].record_type(), RecordType::HTTPS);
        assert_eq!(records[1].data, https_record.data);
        assert_eq!(records[2].record_type(), RecordType::A);
        assert_eq!(records[2].data, a_record.data);
        assert_eq!(records[3].record_type(), RecordType::Unknown(65280));
        match &records[3].data {
            RData::Unknown { code, rdata } => {
                assert_eq!(*code, RecordType::Unknown(65280));
                assert_eq!(rdata.anything, vec![0x10, 0x20, 0x30]);
            }
            other => panic!("Expected RData::Unknown, got {other:?}"),
        }
    }

    #[test]
    fn test_serve_stale_rfc8767_fresh_entry() {
        let cache = DnsCache::default();
        let key = DnsCacheKey::simple("example.com", RecordType::A);
        let entry = DnsCacheEntry::new(
            vec![Record::from_rdata(
                "example.com.".parse().unwrap(),
                3600,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            )],
            3600,
            false,
            false,
            None,
        );
        cache.insert(key.clone(), entry);

        // Fresh entry - should be served with remaining TTL
        let served = cache.get(&key).expect("cache entry must hit");
        assert!(!served.is_expired(cache.ttl_policy()));
        let records = served.records_with_ttl(cache.ttl_policy());
        assert_eq!(records.len(), 1);
        // TTL should be close to original (3600 - small elapsed)
        assert!(records[0].ttl > 3500 && records[0].ttl <= 3600);
    }

    #[test]
    fn test_serve_stale_rfc8767_expired_but_within_stale_window() {
        let policy = TtlPolicy {
            min_ttl: 1,
            max_ttl: 10, // Short TTL for testing
            negative_ttl: 5,
            serve_stale_enabled: true,
            stale_ttl: Some(100), // Stale window extends beyond TTL
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
            cname_ttl: 3600,
            respect_authoritative: true,
            wildcard_ttl: 3600,
            referral_ttl: 3600,
        };
        let cache = DnsCache::new(1000, 4, policy);
        let key = DnsCacheKey::simple("stale.example.com", RecordType::A);
        let entry = DnsCacheEntry::new(
            vec![Record::from_rdata(
                "stale.example.com.".parse().unwrap(),
                10,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            )],
            10,
            false,
            false,
            None,
        );
        cache.insert(key.clone(), entry);

        // Wait for TTL to expire but still within stale window
        std::thread::sleep(Duration::from_secs(15));

        // Entry should be expired but served stale
        let served = cache.get(&key).expect("stale entry must be served");
        assert!(served.is_expired(cache.ttl_policy()));
        let (can_serve, within_window) = cache.ttl_policy().stale_status(
            served.elapsed(),
            Duration::from_secs(served.effective_ttl(cache.ttl_policy()) as u64),
        );
        assert!(can_serve);
        assert!(within_window);

        // Records should have stale TTL (30 seconds)
        let records = served.records_with_stale_ttl(cache.ttl_policy());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].ttl, 30); // RFC 8767 stale TTL
    }

    #[test]
    fn test_serve_stale_disabled() {
        let policy = TtlPolicy {
            min_ttl: 1,
            max_ttl: 10,
            negative_ttl: 5,
            serve_stale_enabled: false, // Disabled
            stale_ttl: Some(100),
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
            cname_ttl: 3600,
            respect_authoritative: true,
            wildcard_ttl: 3600,
            referral_ttl: 3600,
        };
        let cache = DnsCache::new(1000, 4, policy);
        let key = DnsCacheKey::simple("disabled.example.com", RecordType::A);
        let entry = DnsCacheEntry::new(
            vec![Record::from_rdata(
                "disabled.example.com.".parse().unwrap(),
                10,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            )],
            10,
            false,
            false,
            None,
        );
        cache.insert(key.clone(), entry);

        // Wait for TTL to expire
        std::thread::sleep(Duration::from_secs(15));

        // Entry should NOT be served when stale is disabled
        let result = cache.get(&key);
        assert!(result.is_none());
    }

    #[test]
    fn test_serve_stale_beyond_stale_window() {
        let policy = TtlPolicy {
            min_ttl: 1,
            max_ttl: 10,
            negative_ttl: 5,
            serve_stale_enabled: true,
            stale_ttl: Some(10), // Short stale window (from expiry)
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
            cname_ttl: 3600,
            respect_authoritative: true,
            wildcard_ttl: 3600,
            referral_ttl: 3600,
        };
        let cache = DnsCache::new(1000, 4, policy);
        let key = DnsCacheKey::simple("beyond.example.com", RecordType::A);
        let entry = DnsCacheEntry::new(
            vec![Record::from_rdata(
                "beyond.example.com.".parse().unwrap(),
                10,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            )],
            10,
            false,
            false,
            None,
        );
        cache.insert(key.clone(), entry);

        // Wait beyond stale window
        std::thread::sleep(Duration::from_secs(25));

        // Entry should NOT be served (beyond stale window)
        let result = cache.get(&key);
        assert!(result.is_none());
    }

    #[test]
    fn test_negative_cache_ceiling_eviction() {
        let config = NegativeCacheConfig {
            max_entries: 5,
            max_memory_bytes: 0,
            max_negative_ttl: 0,
        };
        let cache = DnsCache::with_negative_cache_config(1000, 4, TtlPolicy::default(), config);

        // Insert 10 negative entries (double the ceiling)
        for i in 0..10 {
            let key = DnsCacheKey::simple(&format!("nx{}.com", i), RecordType::A);
            let entry = DnsCacheEntry::new(Vec::new(), 300, false, true, Some(3));
            cache.insert(key, entry);
        }

        // Should have evicted some entries
        let info = cache.size_info();
        assert!(
            info.negative_entries <= 5,
            "Negative cache should not exceed ceiling"
        );
    }

    #[test]
    fn test_negative_cache_expired_entries_removed() {
        let config = NegativeCacheConfig {
            max_entries: 100,
            max_memory_bytes: 0,
            max_negative_ttl: 0,
        };
        let policy = TtlPolicy {
            min_ttl: 1,
            max_ttl: 10,
            negative_ttl: 2, // Very short negative TTL
            serve_stale_enabled: true,
            stale_ttl: Some(100),
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
            cname_ttl: 3600,
            respect_authoritative: true,
            wildcard_ttl: 3600,
            referral_ttl: 3600,
        };
        let cache = DnsCache::with_negative_cache_config(1000, 4, policy, config);

        let key = DnsCacheKey::simple("expired-nx.com", RecordType::A);
        let entry = DnsCacheEntry::new(Vec::new(), 2, false, true, Some(3));
        cache.insert(key.clone(), entry);

        // Should be available initially
        assert!(cache.get(&key).is_some());

        // Wait for negative TTL to expire
        std::thread::sleep(Duration::from_secs(3));

        // Should be removed on next access
        assert!(cache.get(&key).is_none());
    }

    #[test]
    fn test_records_with_stale_ttl() {
        let policy = TtlPolicy::default();
        let entry = DnsCacheEntry::new(
            vec![Record::from_rdata(
                "example.com.".parse().unwrap(),
                3600,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            )],
            3600,
            false,
            false,
            None,
        );

        // Fresh entry - records_with_ttl returns remaining TTL
        let fresh_records = entry.records_with_ttl(&policy);
        assert!(fresh_records[0].ttl > 3500);

        // Stale TTL is always 30 seconds
        let stale_records = entry.records_with_stale_ttl(&policy);
        assert_eq!(stale_records[0].ttl, 30);
    }

    fn backdated_entry(record_ttl: u32, age_secs: u64, is_negative: bool) -> DnsCacheEntry {
        DnsCacheEntry {
            records: vec![CachedRecord::from(Record::from_rdata(
                "example.com.".parse().unwrap(),
                record_ttl,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            ))],
            original_ttl: record_ttl,
            cached_at: SystemTime::now() - Duration::from_secs(age_secs),
            dnssec_validated: false,
            is_negative,
            rcode: if is_negative { Some(3) } else { None },
        }
    }

    // (iv) After max_stale (measured from expiry) the entry is a plain miss.
    #[test]
    fn test_rfc8767_beyond_max_stale_is_miss_never_stale() {
        let policy = TtlPolicy {
            max_ttl: 3600,
            stale_ttl: Some(100), // 100s stale window from expiry
            ..Default::default()
        };
        let cache = DnsCache::new(1000, 4, policy);

        // Effective TTL 60s, inserted 1000s ago => 940s past expiry >> 100s.
        let key = DnsCacheKey::simple("ancient.example.com", RecordType::A);
        cache.insert(key.clone(), backdated_entry(60, 1000, false));

        assert!(matches!(cache.lookup(&key), CacheLookup::Miss));
        assert!(cache.get(&key).is_none());

        // And 50s past expiry is still stale-eligible (window from expiry).
        let key2 = DnsCacheKey::simple("recent.example.com", RecordType::A);
        cache.insert(key2.clone(), backdated_entry(60, 110, false));
        assert!(matches!(cache.lookup(&key2), CacheLookup::Stale(_)));
    }

    // (v) TTL=0 is never stored (positive or negative) and never served.
    #[test]
    fn test_rfc8767_ttl_zero_never_stored_or_served_stale() {
        let cache = DnsCache::default();

        let pos_key = DnsCacheKey::simple("zero.example.com", RecordType::A);
        cache.insert(pos_key.clone(), backdated_entry(0, 0, false));
        assert!(cache.get(&pos_key).is_none());
        assert!(matches!(cache.lookup(&pos_key), CacheLookup::Miss));

        let neg_key = DnsCacheKey::simple("zero-nx.example.com", RecordType::A);
        let mut neg = backdated_entry(0, 0, true);
        neg.records = Vec::new();
        cache.insert(neg_key.clone(), neg);
        assert!(cache.get(&neg_key).is_none());

        let info = cache.size_info();
        assert_eq!(info.positive_entries, 0);
        assert_eq!(info.negative_entries, 0);
        assert_eq!(info.negative_bytes, 0);
    }

    // (vii) 10000 random NXDOMAIN pollution stays under both ceilings,
    // oldest entries are evicted first, and the cache stays healthy.
    #[test]
    fn test_negative_cache_pollution_10000_bounded_by_entries_and_bytes() {
        let max_bytes = 512 * 50; // ~50 empty negative entries by weight
        let config = NegativeCacheConfig {
            max_entries: 1000,
            max_memory_bytes: max_bytes,
            max_negative_ttl: 0,
        };
        let cache = DnsCache::with_negative_cache_config(1000, 4, TtlPolicy::default(), config);

        for i in 0..10_000 {
            let key = DnsCacheKey::simple(&format!("pollute{i}.example.com"), RecordType::A);
            let entry = DnsCacheEntry::new(Vec::new(), 300, false, true, Some(3));
            cache.insert(key, entry);
        }

        let info = cache.size_info();
        assert!(
            info.negative_entries <= 1000,
            "entry ceiling exceeded: {}",
            info.negative_entries
        );
        assert!(
            info.negative_bytes <= max_bytes as u64,
            "byte ceiling exceeded: {} > {}",
            info.negative_bytes,
            max_bytes
        );
        assert!(info.negative_entries > 0, "some entries must remain");

        // Oldest polluted key was evicted (FIFO); newest is present.
        let oldest = DnsCacheKey::simple("pollute0.example.com", RecordType::A);
        assert!(cache.get(&oldest).is_none(), "oldest entry must be evicted");
        let newest = DnsCacheKey::simple("pollute9999.example.com", RecordType::A);
        assert!(cache.get(&newest).is_some(), "newest entry must remain");

        let stats = cache.stats();
        assert!(stats.negative_evictions > 0, "evictions must be counted");

        // Process stays healthy: fresh inserts/lookups still work.
        let key = DnsCacheKey::simple("after-pollution.example.com", RecordType::A);
        cache.insert(
            key.clone(),
            DnsCacheEntry::new(Vec::new(), 300, false, true, Some(3)),
        );
        assert!(cache.get(&key).is_some());
    }

    // Single-flight guard: exactly one leader per key at a time.
    #[test]
    fn test_refresh_single_flight_guard_one_leader_per_key() {
        let cache = DnsCache::default();
        let key = DnsCacheKey::simple("flight.example.com", RecordType::A);
        let other = DnsCacheKey::simple("other.example.com", RecordType::A);

        let guard = cache
            .try_acquire_refresh(&key)
            .expect("first caller leads the refresh");
        assert!(cache.is_refresh_inflight(&key));
        assert!(cache.try_acquire_refresh(&key).is_none());
        assert!(cache.try_acquire_refresh(&other).is_some());

        drop(guard);
        assert!(!cache.is_refresh_inflight(&key));
        assert!(cache.try_acquire_refresh(&key).is_some());
    }

    // Failure throttle: after a failed refresh the key is throttled for the
    // configured window (default 300s); success clears the throttle.
    #[test]
    fn test_refresh_failure_throttle_and_success_clears() {
        let cache = DnsCache::default();
        let key = DnsCacheKey::simple("throttle.example.com", RecordType::A);

        assert!(!cache.refresh_throttled(&key));
        cache.record_refresh_failure(&key);
        assert!(cache.refresh_throttled(&key));

        let stats = cache.stats();
        assert_eq!(stats.stale_refresh_fail, 1);
        assert_eq!(stats.stale_refresh_ok, 0);

        cache.record_refresh_success(&key);
        assert!(!cache.refresh_throttled(&key));
        let stats = cache.stats();
        assert_eq!(stats.stale_refresh_ok, 1);
    }

    // Performance guard (no Criterion harness exists in this repo): measure
    // the fresh cached-hit path in CI and assert a generous p99 bound.
    // Run with --nocapture (see CI) to surface the measured values:
    // FRESH_HIT_P99_MEASURED p50_us=.. p99_us=.. n=20000
    #[test]
    fn test_fresh_hit_p99_measurement() {
        let cache = DnsCache::default();
        let key = DnsCacheKey::simple("perf.example.com", RecordType::A);
        cache.insert(
            key.clone(),
            DnsCacheEntry::new(Vec::new(), 3600, false, false, None),
        );

        // Warmup (untimed).
        for _ in 0..1_000 {
            assert!(cache.get(&key).is_some());
        }

        let n = 20_000usize;
        let mut samples = Vec::with_capacity(n);
        for _ in 0..n {
            let start = Instant::now();
            assert!(cache.get(&key).is_some());
            samples.push(start.elapsed());
        }
        samples.sort();

        let p50 = samples[n / 2];
        let p99 = samples[(n as f64 * 0.99) as usize];
        eprintln!(
            "FRESH_HIT_P99_MEASURED p50_us={} p99_us={} n={}",
            p50.as_micros(),
            p99.as_micros(),
            n
        );
        assert!(
            p99 < Duration::from_millis(1),
            "fresh-hit p99 regression: {}us >= 1000us",
            p99.as_micros()
        );
    }
}
