//! SANAD-DNS TTL-aware Concurrent Cache
//!
//! High-performance DNS cache with TTL management and serve-stale support.

pub mod cache;
pub mod ttl;

pub use cache::{
    CacheLookup, CacheSizeInfo, CacheStatsSnapshot, CachedRecord, DnsCache, DnsCacheEntry,
    DnsCacheKey, RefreshGuard,
};
pub use ttl::{TtlEntry, TtlManager, TtlPolicy, TtlStatsSnapshot, MAX_STALE_HARD_CAP_SECS};
