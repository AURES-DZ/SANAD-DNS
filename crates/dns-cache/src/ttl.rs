//! TTL (Time-To-Live) Management for DNS Cache
//!
//! Provides TTL policies, entry management, and cache expiration logic
//! following DNS RFC standards and RFC 8767 (Serve-Stale).

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

/// TTL Entry representing a cached item with expiration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TtlEntry {
    /// When this entry was created
    pub created_at: SystemTime,
    /// TTL in seconds
    pub ttl_seconds: u32,
    /// Whether this is a negative cache entry
    pub is_negative: bool,
}

impl TtlEntry {
    /// Create a new TTL entry
    pub fn new(ttl_seconds: u32, is_negative: bool) -> Self {
        Self {
            created_at: SystemTime::now(),
            ttl_seconds,
            is_negative,
        }
    }

    /// Check if the entry is expired
    pub fn is_expired(&self, policy: &TtlPolicy) -> bool {
        let elapsed = SystemTime::now()
            .duration_since(self.created_at)
            .unwrap_or(Duration::MAX);

        let effective_ttl = policy.effective_ttl(self.ttl_seconds, self.is_negative);
        elapsed >= Duration::from_secs(effective_ttl as u64)
    }

    /// Get remaining TTL in seconds
    pub fn remaining_ttl(&self, policy: &TtlPolicy) -> u32 {
        let elapsed = SystemTime::now()
            .duration_since(self.created_at)
            .unwrap_or(Duration::MAX);

        let effective_ttl = policy.effective_ttl(self.ttl_seconds, self.is_negative);
        let elapsed_secs = elapsed.as_secs() as u32;

        effective_ttl.saturating_sub(elapsed_secs)
    }

    /// Get elapsed time since creation
    pub fn elapsed(&self) -> Duration {
        SystemTime::now()
            .duration_since(self.created_at)
            .unwrap_or(Duration::MAX)
    }
}

/// TTL Policy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TtlPolicy {
    /// Minimum TTL to enforce (seconds)
    pub min_ttl: u32,
    /// Maximum TTL to enforce (seconds)
    pub max_ttl: u32,
    /// TTL for negative responses (NXDOMAIN, NODATA) in seconds
    pub negative_ttl: u32,
    /// Enable serve-stale (RFC 8767)
    pub serve_stale_enabled: bool,
    /// Maximum stale TTL in seconds (how long to serve expired entries after TTL expiry)
    /// When None, defaults to max_ttl for backward compatibility
    pub stale_ttl: Option<u32>,
    /// Maximum time to wait for upstream refresh before serving stale (milliseconds)
    /// This implements the RFC 8767 "stale-while-revalidate" behavior
    pub stale_refresh_timeout_ms: u64,
    /// TTL for CNAME chains in seconds
    pub cname_ttl: u32,
    /// Respect authoritative TTL (don't override)
    pub respect_authoritative: bool,
    /// TTL for wildcard responses
    pub wildcard_ttl: u32,
    /// TTL for referral responses
    pub referral_ttl: u32,
}

impl Default for TtlPolicy {
    fn default() -> Self {
        Self {
            min_ttl: 1,        // 1 second minimum
            max_ttl: 86400,    // 24 hours maximum
            negative_ttl: 300, // 5 minutes for negative responses
            serve_stale_enabled: true,
            stale_ttl: Some(86400),         // 24 hours stale
            stale_refresh_timeout_ms: 1800, // 1.8 seconds for upstream refresh
            cname_ttl: 3600,                // 1 hour for CNAME
            respect_authoritative: true,
            wildcard_ttl: 3600, // 1 hour for wildcard
            referral_ttl: 3600, // 1 hour for referrals
        }
    }
}

impl TtlPolicy {
    /// Create a TtlPolicy from config-engine's TtlPolicyConfig
    pub fn from_config(config: &config_engine::TtlPolicyConfig) -> Self {
        Self {
            min_ttl: config.min_ttl,
            max_ttl: config.max_ttl,
            negative_ttl: config.negative_ttl,
            serve_stale_enabled: config.serve_stale_enabled,
            stale_ttl: config.stale_ttl,
            stale_refresh_timeout_ms: config.stale_refresh_timeout_ms,
            cname_ttl: config.cname_ttl,
            respect_authoritative: config.respect_authoritative,
            wildcard_ttl: config.wildcard_ttl,
            referral_ttl: config.referral_ttl,
        }
    }
}

impl TtlPolicy {
    /// Create a conservative TTL policy (longer TTLs, more caching)
    pub fn conservative() -> Self {
        Self {
            min_ttl: 60,
            max_ttl: 604800,    // 1 week
            negative_ttl: 3600, // 1 hour
            serve_stale_enabled: true,
            stale_ttl: Some(604800), // 1 week stale
            stale_refresh_timeout_ms: 1800,
            cname_ttl: 86400, // 1 day
            respect_authoritative: true,
            wildcard_ttl: 86400,
            referral_ttl: 86400,
        }
    }

    /// Create an aggressive TTL policy (shorter TTLs, less caching)
    pub fn aggressive() -> Self {
        Self {
            min_ttl: 1,
            max_ttl: 3600,    // 1 hour
            negative_ttl: 60, // 1 minute
            serve_stale_enabled: false,
            stale_ttl: None,
            stale_refresh_timeout_ms: 1800,
            cname_ttl: 300, // 5 minutes
            respect_authoritative: true,
            wildcard_ttl: 300,
            referral_ttl: 300,
        }
    }

    /// Create a development/testing TTL policy (very short TTLs)
    pub fn development() -> Self {
        Self {
            min_ttl: 1,
            max_ttl: 10,     // 10 seconds
            negative_ttl: 5, // 5 seconds
            serve_stale_enabled: true,
            stale_ttl: Some(30), // 30 seconds stale
            stale_refresh_timeout_ms: 500,
            cname_ttl: 10,
            respect_authoritative: false,
            wildcard_ttl: 10,
            referral_ttl: 10,
        }
    }

    /// Calculate effective TTL for a response
    pub fn effective_ttl(&self, original_ttl: u32, is_negative: bool) -> u32 {
        if is_negative {
            return self.negative_ttl.clamp(self.min_ttl, self.max_ttl);
        }

        if self.respect_authoritative {
            original_ttl.clamp(self.min_ttl, self.max_ttl)
        } else {
            self.max_ttl
        }
    }

    /// Get TTL for CNAME records
    pub fn cname_effective_ttl(&self, original_ttl: u32) -> u32 {
        original_ttl.clamp(self.min_ttl, self.cname_ttl)
    }

    /// Get TTL for wildcard records
    pub fn wildcard_effective_ttl(&self, original_ttl: u32) -> u32 {
        original_ttl.clamp(self.min_ttl, self.wildcard_ttl)
    }

    /// Get TTL for referral responses
    pub fn referral_effective_ttl(&self, original_ttl: u32) -> u32 {
        original_ttl.clamp(self.min_ttl, self.referral_ttl)
    }

    /// Check if stale serving is allowed for an expired entry
    pub fn can_serve_stale(&self, entry_age: Duration) -> bool {
        if !self.serve_stale_enabled {
            return false;
        }

        if let Some(stale_ttl) = self.stale_ttl {
            entry_age < Duration::from_secs(stale_ttl as u64)
        } else {
            false
        }
    }

    /// Get maximum age for stale serving
    pub fn max_stale_age(&self) -> Option<Duration> {
        self.stale_ttl.map(|s| Duration::from_secs(s as u64))
    }

    /// Get the stale refresh timeout (RFC 8767 stale-while-revalidate)
    /// This is the maximum time to wait for upstream refresh before serving stale
    pub fn stale_refresh_timeout(&self) -> Duration {
        Duration::from_millis(self.stale_refresh_timeout_ms)
    }

    /// Check if stale serving is allowed for an expired entry (RFC 8767)
    /// Returns (can_serve_stale, is_within_stale_window)
    /// - can_serve_stale: true if stale serving is enabled and entry is within stale_ttl window
    /// - is_within_stale_window: true if entry age is within stale_ttl (regardless of serve_stale_enabled)
    pub fn stale_status(&self, entry_age: Duration) -> (bool, bool) {
        let stale_ttl_duration = self.stale_ttl.map(|s| Duration::from_secs(s as u64));
        let within_stale_window =
            stale_ttl_duration.map_or(false, |stale_ttl| entry_age < stale_ttl);

        let can_serve = self.serve_stale_enabled && within_stale_window;
        (can_serve, within_stale_window)
    }
}

/// TTL Manager for handling TTL operations
pub struct TtlManager {
    policy: TtlPolicy,
    /// Statistics
    stats: TtlStats,
}

/// TTL Statistics
#[derive(Debug, Default)]
pub struct TtlStats {
    pub total_entries: std::sync::atomic::AtomicU64,
    pub expired_entries: std::sync::atomic::AtomicU64,
    pub stale_served: std::sync::atomic::AtomicU64,
    pub ttl_adjusted: std::sync::atomic::AtomicU64,
}

impl TtlManager {
    pub fn new(policy: TtlPolicy) -> Self {
        Self {
            policy,
            stats: TtlStats::default(),
        }
    }

    pub fn with_default_policy() -> Self {
        Self::new(TtlPolicy::default())
    }

    /// Get the TTL policy
    pub fn policy(&self) -> &TtlPolicy {
        &self.policy
    }

    /// Update the TTL policy
    pub fn set_policy(&mut self, policy: TtlPolicy) {
        self.policy = policy;
    }

    /// Calculate adjusted TTL for a response record
    pub fn adjust_ttl(
        &self,
        record_ttl: u32,
        is_negative: bool,
        record_type: Option<RecordType>,
    ) -> u32 {
        let mut ttl = record_ttl;

        // Apply negative TTL if needed
        if is_negative {
            ttl = self.policy.effective_ttl(ttl, true);
        } else {
            ttl = self.policy.effective_ttl(ttl, false);
        }

        // Apply specific TTL limits based on record type
        if let Some(rtype) = record_type {
            ttl = self.apply_record_type_ttl(ttl, rtype);
        }

        self.stats
            .ttl_adjusted
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ttl
    }

    /// Apply record-type-specific TTL limits
    fn apply_record_type_ttl(&self, ttl: u32, record_type: RecordType) -> u32 {
        match record_type {
            RecordType::CNAME => self.policy.cname_effective_ttl(ttl),
            RecordType::DNAME => self.policy.cname_effective_ttl(ttl),
            _ if record_type.is_wildcard() => self.policy.wildcard_effective_ttl(ttl),
            RecordType::NS => self.policy.referral_effective_ttl(ttl),
            RecordType::SOA => ttl.clamp(self.policy.min_ttl, self.policy.max_ttl),
            _ => ttl.clamp(self.policy.min_ttl, self.policy.max_ttl),
        }
    }

    /// Check if an entry can be served stale
    pub fn can_serve_stale(&self, entry_age: Duration) -> bool {
        self.policy.can_serve_stale(entry_age)
    }

    /// Get TTL statistics
    pub fn stats(&self) -> TtlStatsSnapshot {
        TtlStatsSnapshot {
            total_entries: self
                .stats
                .total_entries
                .load(std::sync::atomic::Ordering::Relaxed),
            expired_entries: self
                .stats
                .expired_entries
                .load(std::sync::atomic::Ordering::Relaxed),
            stale_served: self
                .stats
                .stale_served
                .load(std::sync::atomic::Ordering::Relaxed),
            ttl_adjusted: self
                .stats
                .ttl_adjusted
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Record an expired entry
    pub fn record_expired(&self) {
        self.stats
            .expired_entries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record a stale-served entry
    pub fn record_stale_served(&self) {
        self.stats
            .stale_served
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// TTL Statistics Snapshot
#[derive(Debug, Clone, Serialize)]
pub struct TtlStatsSnapshot {
    pub total_entries: u64,
    pub expired_entries: u64,
    pub stale_served: u64,
    pub ttl_adjusted: u64,
}

/// RecordType helper for wildcard detection
use hickory_proto::rr::RecordType;

trait RecordTypeExt {
    fn is_wildcard(&self) -> bool;
}

impl RecordTypeExt for RecordType {
    fn is_wildcard(&self) -> bool {
        // This would need actual implementation based on record name
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::RecordType;

    #[test]
    fn test_ttl_entry_creation() {
        let entry = TtlEntry::new(3600, false);

        assert_eq!(entry.ttl_seconds, 3600);
        assert!(!entry.is_negative);
    }

    #[test]
    fn test_ttl_entry_expiration() {
        let policy = TtlPolicy::default();
        let entry = TtlEntry::new(1, false); // 1 second TTL

        // Should not be expired immediately
        assert!(!entry.is_expired(&policy));

        // Wait for expiration
        std::thread::sleep(Duration::from_secs(2));
        assert!(entry.is_expired(&policy));
    }

    #[test]
    fn test_ttl_entry_remaining() {
        let policy = TtlPolicy::default();
        let entry = TtlEntry::new(3600, false);

        let remaining = entry.remaining_ttl(&policy);
        assert!(remaining > 0 && remaining <= 3600);
    }

    #[test]
    fn test_ttl_policy_defaults() {
        let policy = TtlPolicy::default();

        assert_eq!(policy.min_ttl, 1);
        assert_eq!(policy.max_ttl, 86400);
        assert_eq!(policy.negative_ttl, 300);
        assert!(policy.serve_stale_enabled);
        assert_eq!(policy.stale_ttl, Some(86400));
    }

    #[test]
    fn test_ttl_policy_effective_ttl() {
        let policy = TtlPolicy::default();

        // Positive response
        assert_eq!(policy.effective_ttl(3600, false), 3600);
        assert_eq!(policy.effective_ttl(0, false), policy.min_ttl);
        assert_eq!(policy.effective_ttl(100000, false), policy.max_ttl);

        // Negative response
        assert_eq!(policy.effective_ttl(0, true), policy.negative_ttl);
    }

    #[test]
    fn test_ttl_policy_conservative() {
        let policy = TtlPolicy::conservative();

        assert_eq!(policy.min_ttl, 60);
        assert_eq!(policy.max_ttl, 604800);
        assert!(policy.serve_stale_enabled);
    }

    #[test]
    fn test_ttl_policy_aggressive() {
        let policy = TtlPolicy::aggressive();

        assert_eq!(policy.max_ttl, 3600);
        assert!(!policy.serve_stale_enabled);
    }

    #[test]
    fn test_ttl_policy_development() {
        let policy = TtlPolicy::development();

        assert_eq!(policy.max_ttl, 10);
        assert_eq!(policy.negative_ttl, 5);
    }

    #[test]
    fn test_ttl_manager() {
        let manager = TtlManager::new(TtlPolicy::default());

        let adjusted = manager.adjust_ttl(3600, false, Some(RecordType::A));
        assert_eq!(adjusted, 3600);

        let adjusted = manager.adjust_ttl(0, false, Some(RecordType::A));
        assert_eq!(adjusted, 1); // min_ttl

        let adjusted = manager.adjust_ttl(100000, false, Some(RecordType::A));
        assert_eq!(adjusted, 86400); // max_ttl
    }

    #[test]
    fn test_ttl_manager_cname() {
        let manager = TtlManager::new(TtlPolicy::default());

        let adjusted = manager.adjust_ttl(10000, false, Some(RecordType::CNAME));
        assert_eq!(adjusted, 3600); // cname_ttl limit
    }

    #[test]
    fn test_ttl_manager_negative() {
        let manager = TtlManager::new(TtlPolicy::default());

        let adjusted = manager.adjust_ttl(3600, true, Some(RecordType::A));
        assert_eq!(adjusted, 300); // negative_ttl
    }

    #[test]
    fn test_can_serve_stale() {
        let manager = TtlManager::new(TtlPolicy::default());

        assert!(manager.can_serve_stale(Duration::from_secs(100)));
        assert!(!manager.can_serve_stale(Duration::from_secs(100000)));
    }

    #[test]
    fn test_ttl_stats() {
        let manager = TtlManager::new(TtlPolicy::default());

        manager.record_expired();
        manager.record_expired();
        manager.record_stale_served();

        let stats = manager.stats();
        assert_eq!(stats.expired_entries, 2);
        assert_eq!(stats.stale_served, 1);
    }

    #[test]
    fn test_ttl_entry_negative() {
        let entry = TtlEntry::new(300, true);
        let policy = TtlPolicy::default();

        assert!(entry.is_negative);
        assert!(!entry.is_expired(&policy));

        let remaining = entry.remaining_ttl(&policy);
        assert!(remaining > 0 && remaining <= 300);
    }
}
