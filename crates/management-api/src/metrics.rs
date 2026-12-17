//! Prometheus Metrics for SANAD-DNS Management API
//!
//! Provides counters, histograms, and gauges for monitoring DNS server performance,
//! cache efficiency, filter effectiveness, upstream health, and system resources.

use once_cell::sync::Lazy;
use prometheus::{
    register_counter, register_gauge, register_histogram, register_int_counter, register_int_gauge,
    Counter, Gauge, Histogram, IntCounter, IntGauge,
};

/// DNS Query Metrics
pub static DNS_QUERIES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_queries_total",
        "Total number of DNS queries received",
        &["rcode", "transport"]
    )
    .unwrap()
});

pub static DNS_QUERIES_DURATION: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "sanad_dns_query_duration_seconds",
        "DNS query processing duration in seconds",
        &["transport"],
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
    )
    .unwrap()
});

/// Cache Metrics
pub static CACHE_HITS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_cache_hits_total",
        "Total number of cache hits",
        &["cache_type"]
    )
    .unwrap()
});

pub static CACHE_MISSES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_cache_misses_total",
        "Total number of cache misses",
        &["cache_type"]
    )
    .unwrap()
});

pub static CACHE_ENTRIES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "sanad_dns_cache_entries",
        "Current number of entries in cache",
        &["cache_type"]
    )
    .unwrap()
});

pub static CACHE_EVICTIONS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_cache_evictions_total",
        "Total number of cache evictions",
        &["cache_type", "reason"]
    )
    .unwrap()
});

pub static CACHE_STALE_SERVED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_cache_stale_served_total",
        "Total number of stale responses served (RFC 8767)",
        &["cache_type"]
    )
    .unwrap()
});

/// Filter Metrics
pub static FILTER_MATCHES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_filter_matches_total",
        "Total number of filter rule matches",
        &["action", "rule_type"]
    )
    .unwrap()
});

pub static FILTER_RULES_LOADED: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "sanad_dns_filter_rules_loaded",
        "Number of filter rules currently loaded",
        &["rule_type"]
    )
    .unwrap()
});

pub static FILTER_LISTS_LOADED: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "sanad_dns_filter_lists_loaded",
        "Number of filter lists currently loaded",
        &[]
    )
    .unwrap()
});

/// Upstream Metrics
pub static UPSTREAM_QUERIES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_upstream_queries_total",
        "Total queries sent to upstream servers",
        &["upstream", "protocol", "result"]
    )
    .unwrap()
});

pub static UPSTREAM_LATENCY: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "sanad_dns_upstream_latency_seconds",
        "Upstream query latency in seconds",
        &["upstream", "protocol"],
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
    )
    .unwrap()
});

pub static UPSTREAM_HEALTH: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "sanad_dns_upstream_healthy",
        "Upstream health status (1 = healthy, 0 = unhealthy)",
        &["upstream", "protocol"]
    )
    .unwrap()
});

/// Client Policy Metrics
pub static ACTIVE_CLIENTS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "sanad_dns_active_clients",
        "Number of active client policies",
        &[]
    )
    .unwrap()
});

pub static CLIENT_QUERIES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dns_client_queries_total",
        "Total queries per client",
        &["client", "policy"]
    )
    .unwrap()
});

/// VPN Metrics (Android)
pub static VPN_BYTES_SENT: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "sanad_vpn_bytes_sent_total",
        "Total bytes sent through VPN tunnel",
        &["direction"]
    )
    .unwrap()
});

pub static VPN_PACKETS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_vpn_packets_total",
        "Total packets processed by VPN",
        &["direction", "protocol"]
    )
    .unwrap()
});

pub static VPN_ACTIVE_SESSIONS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "sanad_vpn_active_sessions",
        "Number of active VPN sessions",
        &[]
    )
    .unwrap()
});

/// System Metrics
pub static CONFIG_RELOADS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_config_reloads_total",
        "Total number of configuration reloads",
        &["result"]
    )
    .unwrap()
});

pub static DNSSEC_VALIDATIONS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_dnssec_validations_total",
        "Total DNSSEC validations performed",
        &["result"]
    )
    .unwrap()
});

/// Query Logger Metrics
pub static QUERY_LOG_ENTRIES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "sanad_query_log_entries",
        "Current number of query log entries",
        &[]
    )
    .unwrap()
});

pub static QUERY_LOG_WRITES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "sanad_query_log_writes_total",
        "Total query log write operations",
        &["result"]
    )
    .unwrap()
});

/// Initialize all metrics (call once at startup)
pub fn init_metrics() {
    // Force lazy initialization by accessing all metrics
    Lazy::force(&DNS_QUERIES_TOTAL);
    Lazy::force(&DNS_QUERIES_DURATION);
    Lazy::force(&CACHE_HITS_TOTAL);
    Lazy::force(&CACHE_MISSES_TOTAL);
    Lazy::force(&CACHE_ENTRIES);
    Lazy::force(&CACHE_EVICTIONS_TOTAL);
    Lazy::force(&CACHE_STALE_SERVED_TOTAL);
    Lazy::force(&FILTER_MATCHES_TOTAL);
    Lazy::force(&FILTER_RULES_LOADED);
    Lazy::force(&FILTER_LISTS_LOADED);
    Lazy::force(&UPSTREAM_QUERIES_TOTAL);
    Lazy::force(&UPSTREAM_LATENCY);
    Lazy::force(&UPSTREAM_HEALTH);
    Lazy::force(&ACTIVE_CLIENTS);
    Lazy::force(&CLIENT_QUERIES_TOTAL);
    Lazy::force(&VPN_BYTES_SENT);
    Lazy::force(&VPN_PACKETS_TOTAL);
    Lazy::force(&VPN_ACTIVE_SESSIONS);
    Lazy::force(&CONFIG_RELOADS_TOTAL);
    Lazy::force(&DNSSEC_VALIDATIONS_TOTAL);
    Lazy::force(&QUERY_LOG_ENTRIES);
    Lazy::force(&QUERY_LOG_WRITES_TOTAL);
}

/// Helper functions for recording metrics

/// Record a DNS query
pub fn record_dns_query(rcode: &str, transport: &str, duration_secs: f64) {
    DNS_QUERIES_TOTAL
        .with_label_values(&[rcode, transport])
        .inc();
    DNS_QUERIES_DURATION
        .with_label_values(&[transport])
        .observe(duration_secs);
}

/// Record cache hit/miss
pub fn record_cache_hit(cache_type: &str) {
    CACHE_HITS_TOTAL.with_label_values(&[cache_type]).inc();
}

pub fn record_cache_miss(cache_type: &str) {
    CACHE_MISSES_TOTAL.with_label_values(&[cache_type]).inc();
}

pub fn set_cache_entries(cache_type: &str, count: i64) {
    CACHE_ENTRIES.with_label_values(&[cache_type]).set(count);
}

pub fn record_cache_eviction(cache_type: &str, reason: &str) {
    CACHE_EVICTIONS_TOTAL
        .with_label_values(&[cache_type, reason])
        .inc();
}

pub fn record_stale_served(cache_type: &str) {
    CACHE_STALE_SERVED_TOTAL
        .with_label_values(&[cache_type])
        .inc();
}

/// Record filter match
pub fn record_filter_match(action: &str, rule_type: &str) {
    FILTER_MATCHES_TOTAL
        .with_label_values(&[action, rule_type])
        .inc();
}

pub fn set_filter_rules_loaded(rule_type: &str, count: i64) {
    FILTER_RULES_LOADED
        .with_label_values(&[rule_type])
        .set(count);
}

pub fn set_filter_lists_loaded(count: i64) {
    FILTER_LISTS_LOADED.with_label_values(&[]).set(count);
}

/// Record upstream query
pub fn record_upstream_query(upstream: &str, protocol: &str, result: &str, latency_secs: f64) {
    UPSTREAM_QUERIES_TOTAL
        .with_label_values(&[upstream, protocol, result])
        .inc();
    UPSTREAM_LATENCY
        .with_label_values(&[upstream, protocol])
        .observe(latency_secs);
}

pub fn set_upstream_health(upstream: &str, protocol: &str, healthy: bool) {
    UPSTREAM_HEALTH
        .with_label_values(&[upstream, protocol])
        .set(if healthy { 1.0 } else { 0.0 });
}

/// Record client metrics
pub fn set_active_clients(count: i64) {
    ACTIVE_CLIENTS.with_label_values(&[]).set(count);
}

pub fn record_client_query(client: &str, policy: &str) {
    CLIENT_QUERIES_TOTAL
        .with_label_values(&[client, policy])
        .inc();
}

/// Record VPN metrics
pub fn record_vpn_bytes(direction: &str, bytes: f64) {
    VPN_BYTES_SENT.with_label_values(&[direction]).inc_by(bytes);
}

pub fn record_vpn_packet(direction: &str, protocol: &str) {
    VPN_PACKETS_TOTAL
        .with_label_values(&[direction, protocol])
        .inc();
}

pub fn set_vpn_active_sessions(count: i64) {
    VPN_ACTIVE_SESSIONS.with_label_values(&[]).set(count);
}

/// Record config reload
pub fn record_config_reload(result: &str) {
    CONFIG_RELOADS_TOTAL.with_label_values(&[result]).inc();
}

/// Record DNSSEC validation
pub fn record_dnssec_validation(result: &str) {
    DNSSEC_VALIDATIONS_TOTAL.with_label_values(&[result]).inc();
}

/// Record query log metrics
pub fn set_query_log_entries(count: i64) {
    QUERY_LOG_ENTRIES.with_label_values(&[]).set(count);
}

pub fn record_query_log_write(result: &str) {
    QUERY_LOG_WRITES_TOTAL.with_label_values(&[result]).inc();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_initialization() {
        init_metrics();
        // All metrics should be registered without panic
    }

    #[test]
    fn test_record_dns_query() {
        init_metrics();
        record_dns_query("NOERROR", "udp", 0.005);
        record_dns_query("NXDOMAIN", "tcp", 0.012);
    }

    #[test]
    fn test_record_cache_metrics() {
        init_metrics();
        record_cache_hit("positive");
        record_cache_miss("positive");
        record_cache_hit("negative");
        set_cache_entries("positive", 1000);
        set_cache_entries("negative", 500);
        record_cache_eviction("positive", "capacity");
        record_stale_served("positive");
    }

    #[test]
    fn test_record_filter_metrics() {
        init_metrics();
        record_filter_match("block", "domain");
        record_filter_match("allow", "regex");
        set_filter_rules_loaded("domain", 50000);
        set_filter_rules_loaded("regex", 100);
        set_filter_lists_loaded(10);
    }

    #[test]
    fn test_record_upstream_metrics() {
        init_metrics();
        record_upstream_query("8.8.8.8", "udp", "success", 0.025);
        record_upstream_query("1.1.1.1", "dot", "timeout", 5.0);
        set_upstream_health("8.8.8.8", "udp", true);
        set_upstream_health("1.1.1.1", "dot", false);
    }

    #[test]
    fn test_record_client_metrics() {
        init_metrics();
        set_active_clients(5);
        record_client_query("client-1", "strict");
        record_client_query("client-2", "permissive");
    }

    #[test]
    fn test_record_vpn_metrics() {
        init_metrics();
        record_vpn_bytes("in", 1024.0);
        record_vpn_bytes("out", 2048.0);
        record_vpn_packet("in", "dns");
        record_vpn_packet("out", "dns");
        set_vpn_active_sessions(1);
    }

    #[test]
    fn test_record_system_metrics() {
        init_metrics();
        record_config_reload("success");
        record_config_reload("failed");
        record_dnssec_validation("success");
        record_dnssec_validation("bogus");
        set_query_log_entries(10000);
        record_query_log_write("success");
        record_query_log_write("failed");
    }
}
