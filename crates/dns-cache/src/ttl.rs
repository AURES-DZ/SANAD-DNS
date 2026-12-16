//! TTL (Time-To-Live) Management for DNS Cache
//!
//! Provides TTL policies, entry management, and cache expiration logic
//! following DNS RFC standards and RFC 8767 (Serve-Stale).

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

/// Hard upper bound for the serve-stale window (RFC 8767 §4: caches MUST NOT
/// serve stale data beyond one week after expiry). Configured values above
/// this cap are clamped to it in [`TtlPolicy::max_stale_age`].
pub const MAX_STALE_HARD_CAP_SECS: u32 = 604_800;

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
    /// Maximum stale window in seconds, measured from the moment the entry
    /// expired (`cached_at + effective_ttl`), not from insertion. When None,
    /// expired entries are never served stale. Values are hard-capped at
    /// [`MAX_STALE_HARD_CAP_SECS`] (7 days, RFC 8767).
    pub stale_ttl: Option<u32>,
    /// Maximum time to wait for upstream refresh before serving stale (milliseconds)
    /// This implements the RFC 8767 "stale-while-revalidate" behavior
    pub stale_refresh_timeout_ms: u64,
    /// TTL (seconds) stamped on records when stale data is served (RFC 8767
    /// recommends a small clipped TTL so downstream caches do not hold the
    /// stale data for long). Default 30.
    pub stale_response_ttl_secs: u32,
    /// Minimum interval (seconds) between upstream rechecks for the same key
    /// after a failed stale refresh, preventing renewal storms. Default 300.
    pub stale_failure_throttle_secs: u64,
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
            stale_ttl: Some(86400), // 24 hours stale window from expiry
            stale_refresh_timeout_ms: 1800, // 1.8 seconds for upstream refresh
            stale_response_ttl_secs: 30, // clipped TTL on stale-served records
            stale_failure_throttle_secs: 300, // min 5 min between failed rechecks
            cname_ttl: 3600,        // 1 hour for CNAME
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
            stale_response_ttl_secs: config.stale_response_ttl_secs,
            stale_failure_throttle_secs: config.stale_failure_throttle_secs,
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
            stale_ttl: Some(604800), // 1 week stale window from expiry (hard cap)
            stale_refresh_timeout_ms: 1800,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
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
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 300,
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
            stale_ttl: Some(30), // 30 seconds stale window from expiry
            stale_refresh_timeout_ms: 500,
            stale_response_ttl_secs: 30,
            stale_failure_throttle_secs: 60,
            cname_ttl: 10,
            respect_authoritative: false,
            wildcard_ttl: 10,
            referral_ttl: 10,
        }
    }

    /// Calculate effective TTL for a response.
    ///
    /// A TTL of 0 is never clamped up: RFC 8767 (and RFC 2308 for negative
    /// responses) forbid storing or serve-staling TTL=0 data, so callers
    /// must treat an effective TTL of 0 as "do not cache".
    pub fn effective_ttl(&self, original_ttl: u32, is_negative: bool) -> u32 {
        if original_ttl == 0 {
            return 0;
        }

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
        if original_ttl == 0 {
            return 0;
        }
        original_ttl.clamp(self.min_ttl, self.cname_ttl)
    }

    /// Get TTL for wildcard records
    pub fn wildcard_effective_ttl(&self, original_ttl: u32) -> u32 {
        if original_ttl == 0 {
            return 0;
        }
        original_ttl.clamp(self.min_ttl, self.wildcard_ttl)
    }

    /// Get TTL for referral responses
    pub fn referral_effective_ttl(&self, original_ttl: u32) -> u32 {
        if original_ttl == 0 {
            return 0;
        }
        original_ttl.clamp(self.min_ttl, self.referral_ttl)
    }

    /// Check if stale serving is allowed for an expired entry.
    ///
    /// `entry_age` is measured from insertion and `effective_ttl` is the
    /// entry's effective TTL; the stale window is measured from expiry
    /// (`entry_age - effective_ttl`), per RFC 8767. TTL=0 entries
    /// (`effective_ttl == 0`) can never be served stale.
    pub fn can_serve_stale(&self, entry_age: Duration, effective_ttl: Duration) -> bool {
        let (can_serve, _) = self.stale_status(entry_age, effective_ttl);
        can_serve
    }

    /// Get the maximum stale window measured from expiry, hard-capped at
    /// [`MAX_STALE_HARD_CAP_SECS`]. `None` means serve-stale is not configured.
    pub fn max_stale_age(&self) -> Option<Duration> {
        self.stale_ttl
            .map(|s| Duration::from_secs(u64::from(s.min(MAX_STALE_HARD_CAP_SECS))))
    }

    /// TTL stamped on records served stale (default 30 when misconfigured as 0).
    pub fn stale_response_ttl(&self) -> u32 {
        if self.stale_response_ttl_secs == 0 {
            30
        } else {
            self.stale_response_ttl_secs
        }
    }

    /// Get the stale refresh timeout (RFC 8767 stale-while-revalidate)
    /// This is the maximum time to wait for upstream refresh before serving stale
    pub fn stale_refresh_timeout(&self) -> Duration {
        Duration::from_millis(self.stale_refresh_timeout_ms)
    }

    /// Check if stale serving is allowed for an expired entry (RFC 8767)
    ///
    /// Returns `(can_serve_stale, is_within_stale_window)` where the window
    /// is measured from expiry: an entry inserted at T with effective TTL E
    /// may be served stale only while `entry_age - E < max_stale_age`.
    /// Fresh entries and TTL=0 entries are never within the stale window.
    pub fn stale_status(&self, entry_age: Duration, effective_ttl: Duration) -> (bool, bool) {
        let within_stale_window = effective_ttl > Duration::ZERO
            && entry_age >= effective_ttl
            && self
                .max_stale_age()
                .is_some_and(|max_stale| entry_age - effective_ttl < max_stale);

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

        // TTL=0 must never be cached or serve-staled (RFC 8767 / RFC 2308);
        // return 0 verbatim instead of clamping up to a minimum.
        if ttl == 0 {
            self.stats
                .ttl_adjusted
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return 0;
        }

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

    /// Check if an entry can be served stale; the stale window is measured
    /// from expiry (`entry_age - effective_ttl`).
    pub fn can_serve_stale(&self, entry_age: Duration, effective_ttl: Duration) -> bool {
        self.policy.can_serve_stale(entry_age, effective_ttl)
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
        assert_eq!(policy.stale_response_ttl_secs, 30);
        assert_eq!(policy.stale_failure_throttle_secs, 300);
        assert_eq!(
            policy.max_stale_age(),
            Some(Duration::from_secs(86400)),
            "default stale window is 86400s measured from expiry"
        );
    }

    #[test]
    fn test_ttl_policy_effective_ttl() {
        let policy = TtlPolicy::default();

        // Positive response
        assert_eq!(policy.effective_ttl(3600, false), 3600);
        // TTL=0 is never clamped up: it means "do not cache" (RFC 8767).
        assert_eq!(policy.effective_ttl(0, false), 0);
        assert_eq!(policy.effective_ttl(100000, false), policy.max_ttl);

        // Negative response keeps the configured negative TTL for TTL>0,
        // while TTL=0 stays 0 so it is never stored (RFC 2308).
        assert_eq!(policy.effective_ttl(3600, true), policy.negative_ttl);
        assert_eq!(policy.effective_ttl(0, true), 0);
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
        assert_eq!(adjusted, 0); // TTL=0 stays 0: never cached (RFC 8767)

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
        // Effective TTL 3600s; default stale window 86400s from expiry.
        let effective = Duration::from_secs(3600);

        // Fresh entry: not stale yet.
        assert!(!manager.can_serve_stale(Duration::from_secs(100), effective));
        // Expired 100s ago: within the stale window.
        assert!(manager.can_serve_stale(Duration::from_secs(3700), effective));
        // Expired long past the window (age 100000s = 96400s past expiry).
        assert!(!manager.can_serve_stale(Duration::from_secs(100000), effective));
        // TTL=0 entries can never be served stale.
        assert!(!manager.can_serve_stale(Duration::from_secs(100), Duration::ZERO));
    }

    #[test]
    fn test_max_stale_hard_cap() {
        let mut policy = TtlPolicy {
            stale_ttl: Some(999_999_999),
            ..Default::default()
        };
        assert_eq!(
            policy.max_stale_age(),
            Some(Duration::from_secs(u64::from(MAX_STALE_HARD_CAP_SECS)))
        );

        policy.stale_ttl = Some(100);
        assert_eq!(policy.max_stale_age(), Some(Duration::from_secs(100)));

        policy.stale_ttl = None;
        assert_eq!(policy.max_stale_age(), None);
        assert!(!policy.can_serve_stale(Duration::from_secs(3700), Duration::from_secs(3600)));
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
