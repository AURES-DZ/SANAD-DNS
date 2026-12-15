//! Diagnostic analyzers

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::finding::{Finding, FindingBuilder};
use super::repository::DiagnosticRepository;
use super::snapshot::RuntimeSnapshot;
use super::types::{ComponentId, SourceLocation};

/// Analyzer configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzerConfig {
    pub cpu_threshold_percent: f32,
    pub memory_threshold_percent: f32,
    pub cache_hit_rate_threshold: f64,
    pub upstream_latency_threshold_ms: f64,
    pub upstream_failure_rate_threshold: f64,
    pub dns_latency_p99_threshold_ms: f64,
    pub lock_contention_threshold: f64,
    pub enable_deep_analysis: bool,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            cpu_threshold_percent: 70.0,
            memory_threshold_percent: 80.0,
            cache_hit_rate_threshold: 0.8,
            upstream_latency_threshold_ms: 500.0,
            upstream_failure_rate_threshold: 0.05,
            dns_latency_p99_threshold_ms: 1000.0,
            lock_contention_threshold: 0.1,
            enable_deep_analysis: true,
        }
    }
}

/// Performance baselines for comparison
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PerformanceBaselines {
    cpu_baseline: Option<f64>,
    memory_baseline: Option<f64>,
    cache_hit_rate_baseline: Option<f64>,
    dns_latency_p50_baseline: Option<f64>,
    dns_latency_p99_baseline: Option<f64>,
    upstream_latency_baseline: HashMap<String, f64>,
    last_updated: Option<DateTime<Utc>>,
}

/// Diagnostic analyzer
pub struct DiagnosticAnalyzer {
    config: AnalyzerConfig,
    #[allow(dead_code)]
    repository: Arc<DiagnosticRepository>,
    baselines: Arc<RwLock<PerformanceBaselines>>,
}

impl DiagnosticAnalyzer {
    pub fn new(config: AnalyzerConfig, repository: Arc<DiagnosticRepository>) -> Self {
        Self {
            config,
            repository,
            baselines: Arc::new(RwLock::new(PerformanceBaselines::default())),
        }
    }

    /// Run full diagnostic analysis
    pub async fn analyze(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // Run all analyzers
        findings.extend(self.analyze_cpu(snapshot, report_id).await?);
        findings.extend(self.analyze_memory(snapshot, report_id).await?);
        findings.extend(self.analyze_dns_engine(snapshot, report_id).await?);
        findings.extend(self.analyze_cache(snapshot, report_id).await?);
        findings.extend(self.analyze_upstreams(snapshot, report_id).await?);
        findings.extend(self.analyze_async_runtime(snapshot, report_id).await?);
        findings.extend(self.analyze_network(snapshot, report_id).await?);

        if self.config.enable_deep_analysis {
            findings.extend(self.analyze_security(snapshot, report_id).await?);
            findings.extend(self.analyze_reliability(snapshot, report_id).await?);
            findings.extend(self.analyze_configuration(snapshot, report_id).await?);
        }

        // Update baselines
        self.update_baselines(snapshot).await;

        Ok(findings)
    }

    /// CPU analyzer
    async fn analyze_cpu(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let cpu = &snapshot.cpu;

        // High CPU usage
        if cpu.global_usage > self.config.cpu_threshold_percent {
            let component = ComponentId::new("runtime", "cpu");
            let finding = FindingBuilder::new(
                report_id,
                if cpu.global_usage > 90.0 { super::Severity::Critical } else { super::Severity::High },
                super::Confidence::High,
                super::Category::Cpu,
                component.clone(),
                "High CPU Usage",
                &format!("Global CPU usage at {:.1}% (threshold: {:.1}%)", cpu.global_usage, self.config.cpu_threshold_percent),
                "DNS query processing latency may increase; cache efficiency may degrade",
            )
            .expected_baseline(&format!("{:.1}%", self.config.cpu_threshold_percent), &format!("{:.1}%", cpu.global_usage))
            .source_location(SourceLocation::new("crates/dns-engine/src/engine.rs").with_symbol("DnsEngine::process"))
            .recommended_investigation("Check for CPU-intensive operations in query processing pipeline. Profile with `cargo flamegraph` or `perf`. Look for lock contention or inefficient algorithms.")
            .build();
            findings.push(finding);
        }

        // Per-core imbalance
        if cpu.per_core.len() > 1 {
            let max_core = cpu.per_core.iter().fold(0.0f32, |a, &b| a.max(b));
            let avg_core = cpu.per_core.iter().sum::<f32>() / cpu.per_core.len() as f32;
            if max_core > avg_core * 2.0 && max_core > 50.0 {
                let component = ComponentId::new("runtime", "cpu");
                let finding = FindingBuilder::new(
                    report_id,
                    super::Severity::Medium,
                    super::Confidence::Medium,
                    super::Category::Cpu,
                    component.clone(),
                    "CPU Core Imbalance",
                    &format!("Core imbalance detected: max {:.1}% vs avg {:.1}%", max_core, avg_core),
                    "Uneven load distribution may indicate single-threaded bottleneck",
                )
                .expected_baseline("Balanced across cores", &format!("max: {:.1}%, avg: {:.1}%", max_core, avg_core))
                .source_location(SourceLocation::new("crates/dns-engine/src/pipeline.rs").with_symbol("Pipeline::process"))
                .recommended_investigation("Check if DNS processing is properly parallelized. Verify tokio worker threads configuration.")
                .build();
                findings.push(finding);
            }
        }

        // High load average
        let num_cores = num_cpus::get() as f64;
        if cpu.load_average.one_min > num_cores * 2.0 {
            let component = ComponentId::new("runtime", "cpu");
            let finding = FindingBuilder::new(
                report_id,
                super::Severity::High,
                super::Confidence::High,
                super::Category::Cpu,
                component,
                "High System Load",
                &format!("Load average (1m): {:.2} (cores: {})", cpu.load_average.one_min, num_cpus::get()),
                "System overloaded; DNS requests may timeout or queue",
            )
            .expected_baseline(&format!("< {:.1}", num_cores * 1.5), &format!("{:.2}", cpu.load_average.one_min))
            .source_location(SourceLocation::new("crates/dns-engine/src/engine.rs"))
            .recommended_investigation("Check for runaway processes, excessive logging, or upstream DNS timeouts causing queue buildup.")
            .build();
            findings.push(finding);
        }

        Ok(findings)
    }

    /// Memory analyzer
    async fn analyze_memory(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let mem = &snapshot.memory;
        let process = &snapshot.process;

        // System memory pressure
        let mem_usage_pct = (mem.used_bytes as f64 / mem.total_bytes as f64) * 100.0;
        if mem_usage_pct > self.config.memory_threshold_percent as f64 {
            let component = ComponentId::new("runtime", "memory");
            let finding = FindingBuilder::new(
                report_id,
                if mem_usage_pct > 95.0 { super::Severity::Critical } else { super::Severity::High },
                super::Confidence::High,
                super::Category::Memory,
                component.clone(),
                "High System Memory Usage",
                &format!("System memory at {:.1}% (threshold: {:.1}%)", mem_usage_pct, self.config.memory_threshold_percent),
                "Risk of OOM kills; cache eviction may increase",
            )
            .expected_baseline(&format!("{:.1}%", self.config.memory_threshold_percent), &format!("{:.1}%", mem_usage_pct))
            .source_location(SourceLocation::new("crates/dns-cache/src/cache.rs").with_symbol("DnsCache::insert"))
            .recommended_investigation("Check cache size configuration. Consider reducing max cache size or enabling more aggressive TTL policies. Look for memory leaks in query processing.")
            .build();
            findings.push(finding);
        }

        // Process memory growth
        if process.memory_rss > 500 * 1024 * 1024 {
            // 500 MB
            let component = ComponentId::new("application", "sanad-dns");
            let finding = FindingBuilder::new(
                report_id,
                super::Severity::Medium,
                super::Confidence::Medium,
                super::Category::Memory,
                component.clone(),
                "High Process Memory",
                &format!("SANAD-DNS process RSS: {:.1} MB", process.memory_rss as f64 / 1024.0 / 1024.0),
                "May indicate memory leak or excessive caching",
            )
            .expected_baseline("< 200 MB", &format!("{:.1} MB", process.memory_rss as f64 / 1024.0 / 1024.0))
            .source_location(SourceLocation::new("crates/dns-engine/src/engine.rs").with_symbol("DnsEngine::new"))
            .recommended_investigation("Profile memory allocations with `heaptrack` or `valgrind --tool=massif`. Check for unbounded data structures in cache, filter index, or query logger.")
            .build();
            findings.push(finding);
        }

        // Swap usage
        if mem.swap_total > 0 && mem.swap_used > mem.swap_total / 2 {
            let component = ComponentId::new("runtime", "memory");
            let finding = FindingBuilder::new(
                report_id,
                super::Severity::High,
                super::Confidence::High,
                super::Category::Memory,
                component,
                "Swap Usage High",
                &format!("Swap used: {:.1}% ({:.1} GB / {:.1} GB)", 
                    (mem.swap_used as f64 / mem.swap_total as f64) * 100.0,
                    mem.swap_used as f64 / 1024.0 / 1024.0 / 1024.0,
                    mem.swap_total as f64 / 1024.0 / 1024.0 / 1024.0),
                "Severe performance degradation due to swapping",
            )
            .expected_baseline("Swap usage < 10%", &format!("{:.1}%", (mem.swap_used as f64 / mem.swap_total as f64) * 100.0))
            .source_location(SourceLocation::new("crates/dns-cache/src/cache.rs"))
            .recommended_investigation("Increase physical memory or reduce cache size. Swap usage destroys DNS latency guarantees.")
            .build();
            findings.push(finding);
        }

        Ok(findings)
    }

    /// DNS Engine analyzer
    async fn analyze_dns_engine(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        if let Some(dns) = &snapshot.dns_engine {
            // High DNS latency
            if dns.avg_latency_ms > self.config.dns_latency_p99_threshold_ms {
                let component = ComponentId::new("dns", "engine");
                let finding = FindingBuilder::new(
                    report_id,
                    super::Severity::High,
                    super::Confidence::High,
                    super::Category::DnsPipeline,
                    component.clone(),
                    "High DNS Resolution Latency",
                    &format!("Average DNS latency: {:.1} ms (threshold: {:.1} ms)", dns.avg_latency_ms, self.config.dns_latency_p99_threshold_ms),
                    "Client-visible latency degradation; timeouts may occur",
                )
                .expected_baseline(&format!("{:.1} ms", self.config.dns_latency_p99_threshold_ms), &format!("{:.1} ms", dns.avg_latency_ms))
                .source_location(SourceLocation::new("crates/dns-engine/src/pipeline.rs").with_symbol("Pipeline::process"))
                .recommended_investigation("Check upstream resolver latency. Enable cache serve-stale. Profile pipeline stages: filter -> cache -> resolver -> response.")
                .build();
                findings.push(finding);
            }

            // High block rate
            if dns.total_queries > 0 {
                let block_rate = dns.blocked as f64 / dns.total_queries as f64;
                if block_rate > 0.5 {
                    let component = ComponentId::new("dns", "filter");
                    let finding = FindingBuilder::new(
                        report_id,
                        super::Severity::Medium,
                        super::Confidence::Medium,
                        super::Category::DnsPipeline,
                        component.clone(),
                        "High Block Rate",
                        &format!("Block rate: {:.1}% ({}/{} queries)", block_rate * 100.0, dns.blocked, dns.total_queries),
                        "May indicate over-aggressive filtering or attack",
                    )
                    .expected_baseline("< 30%", &format!("{:.1}%", block_rate * 100.0))
                    .source_location(SourceLocation::new("crates/filter-index/src/index.rs").with_symbol("FilterIndex::check"))
                    .recommended_investigation("Review filter lists for false positives. Check query log for patterns. Consider allowlisting legitimate domains.")
                    .build();
                    findings.push(finding);
                }
            }

            // DNSSEC validation failures
            if dns.dnssec_validations > 0 {
                let dnssec_fail_rate = dns.dnssec_failures as f64 / dns.dnssec_validations as f64;
                if dnssec_fail_rate > 0.1 {
                    let component = ComponentId::new("dns", "dnssec");
                    let finding = FindingBuilder::new(
                        report_id,
                        super::Severity::High,
                        super::Confidence::High,
                        super::Category::Security,
                        component.clone(),
                        "DNSSEC Validation Failures",
                        &format!("DNSSEC failure rate: {:.1}% ({}/{})", dnssec_fail_rate * 100.0, dns.dnssec_failures, dns.dnssec_validations),
                        "DNSSEC failures may indicate hijacking, misconfiguration, or upstream issues",
                    )
                    .expected_baseline("< 1%", &format!("{:.1}%", dnssec_fail_rate * 100.0))
                    .source_location(SourceLocation::new("crates/dns-resolver/src/dnssec.rs").with_symbol("DnssecValidator::validate"))
                    .recommended_investigation("Check upstream DNSSEC support. Verify trust anchors. Review validation logs for specific domains.")
                    .build();
                    findings.push(finding);
                }
            }
        }

        Ok(findings)
    }

    /// Cache analyzer
    async fn analyze_cache(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        if let Some(dns) = &snapshot.dns_engine {
            let cache = &dns.cache;

            // Low cache hit rate
            if cache.hit_rate < self.config.cache_hit_rate_threshold {
                let component = ComponentId::new("dns", "cache");
                let finding = FindingBuilder::new(
                    report_id,
                    if cache.hit_rate < 0.5 { super::Severity::High } else { super::Severity::Medium },
                    super::Confidence::High,
                    super::Category::Cache,
                    component.clone(),
                    "Low Cache Hit Rate",
                    &format!("Cache hit rate: {:.1}% (threshold: {:.1}%)", cache.hit_rate * 100.0, self.config.cache_hit_rate_threshold * 100.0),
                    "Increased upstream load; higher latency; more network traffic",
                )
                .expected_baseline(&format!("{:.1}%", self.config.cache_hit_rate_threshold * 100.0), &format!("{:.1}%", cache.hit_rate * 100.0))
                .source_location(SourceLocation::new("crates/dns-cache/src/cache.rs").with_symbol("DnsCache::get"))
                .recommended_investigation("Check TTL policy (min/max TTL). Consider increasing max_ttl. Review negative caching. Check for cache fragmentation across shards.")
                .build();
                findings.push(finding);
            }

            // High eviction rate
            if cache.insertions > 0 {
                let eviction_rate = cache.evictions as f64 / cache.insertions as f64;
                if eviction_rate > 0.3 {
                    let component = ComponentId::new("dns", "cache");
                    let finding = FindingBuilder::new(
                        report_id,
                        super::Severity::Medium,
                        super::Confidence::Medium,
                        super::Category::Cache,
                        component.clone(),
                        "High Cache Eviction Rate",
                        &format!("Eviction rate: {:.1}% ({}/{})", eviction_rate * 100.0, cache.evictions, cache.insertions),
                        "Cache too small for working set; thrashing",
                    )
                    .expected_baseline("< 10%", &format!("{:.1}%", eviction_rate * 100.0))
                    .source_location(SourceLocation::new("crates/dns-cache/src/cache.rs").with_symbol("DnsCache::insert"))
                    .recommended_investigation("Increase cache size. Check shard count. Consider adjusting weight capacity in QuickCache.")
                    .build();
                    findings.push(finding);
                }
            }

            // Stale serving
            if cache.stale_served > 0 && cache.hits > 0 {
                let stale_rate = cache.stale_served as f64 / cache.hits as f64;
                if stale_rate > 0.05 {
                    let component = ComponentId::new("dns", "cache");
                    let finding = FindingBuilder::new(
                        report_id,
                        super::Severity::Low,
                        super::Confidence::Medium,
                        super::Category::Cache,
                        component.clone(),
                        "Stale Responses Served",
                        &format!("Stale serve rate: {:.1}% ({}/{})", stale_rate * 100.0, cache.stale_served, cache.hits),
                        "Clients receiving potentially outdated data",
                    )
                    .expected_baseline("< 1%", &format!("{:.1}%", stale_rate * 100.0))
                    .source_location(SourceLocation::new("crates/dns-cache/src/cache.rs").with_symbol("DnsCacheEntry::can_serve_stale"))
                    .recommended_investigation("Review serve-stale configuration. Check upstream availability. Consider reducing stale_ttl.")
                    .build();
                    findings.push(finding);
                }
            }
        }

        Ok(findings)
    }

    /// Upstream analyzer
    async fn analyze_upstreams(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        if let Some(dns) = &snapshot.dns_engine {
            for upstream in &dns.upstream {
                // High upstream latency
                if upstream.avg_latency_ms > self.config.upstream_latency_threshold_ms {
                    let component = ComponentId::with_instance("dns", "upstream", &upstream.name);
                    let finding = FindingBuilder::new(
                        report_id,
                        if upstream.avg_latency_ms > 2000.0 { super::Severity::High } else { super::Severity::Medium },
                        super::Confidence::High,
                        super::Category::Network,
                        component.clone(),
                        &format!("High Upstream Latency: {}", upstream.name),
                        &format!("Upstream {} avg latency: {:.1} ms (threshold: {:.1} ms)", upstream.name, upstream.avg_latency_ms, self.config.upstream_latency_threshold_ms),
                        "Increases overall DNS resolution latency",
                    )
                    .expected_baseline(&format!("{:.1} ms", self.config.upstream_latency_threshold_ms), &format!("{:.1} ms", upstream.avg_latency_ms))
                    .source_location(SourceLocation::new("crates/dns-resolver/src/resolver.rs").with_symbol("Resolver::query"))
                    .recommended_investigation("Check network path to upstream. Consider switching to closer/faster upstream. Enable DoH/DoT if not using. Check for IPv6 issues.")
                    .build();
                    findings.push(finding);
                }

                // High upstream failure rate
                if upstream.queries > 10 {
                    let failure_rate = upstream.failures as f64 / upstream.queries as f64;
                    if failure_rate > self.config.upstream_failure_rate_threshold {
                        let component =
                            ComponentId::with_instance("dns", "upstream", &upstream.name);
                        let finding = FindingBuilder::new(
                            report_id,
                            if failure_rate > 0.2 { super::Severity::Critical } else { super::Severity::High },
                            super::Confidence::High,
                            super::Category::Reliability,
                            component.clone(),
                            &format!("Upstream Failures: {}", upstream.name),
                            &format!("Failure rate: {:.1}% ({}/{})", failure_rate * 100.0, upstream.failures, upstream.queries),
                            "Upstream unreliable; failover may be slow",
                        )
                        .expected_baseline(&format!("{:.1}%", self.config.upstream_failure_rate_threshold * 100.0), &format!("{:.1}%", failure_rate * 100.0))
                        .source_location(SourceLocation::new("crates/dns-resolver/src/selection.rs").with_symbol("UpstreamSelector::select"))
                        .recommended_investigation("Check upstream health endpoint. Verify network connectivity. Consider removing or deprioritizing this upstream. Check for rate limiting.")
                        .build();
                        findings.push(finding);
                    }
                }

                // Unhealthy upstream
                if !upstream.healthy {
                    let component = ComponentId::with_instance("dns", "upstream", &upstream.name);
                    let finding = FindingBuilder::new(
                        report_id,
                        super::Severity::High,
                        super::Confidence::Verified,
                        super::Category::Reliability,
                        component.clone(),
                        &format!("Upstream Unhealthy: {}", upstream.name),
                        &format!("Upstream {} marked as unhealthy", upstream.name),
                        "Queries will not be sent to this upstream",
                    )
                    .source_location(SourceLocation::new("crates/dns-protocol/src/upstream.rs").with_symbol("UpstreamClient::record_failure"))
                    .recommended_investigation("Investigate why health check fails. Check connectivity, TLS certificates, and upstream status.")
                    .build();
                    findings.push(finding);
                }
            }
        }

        Ok(findings)
    }

    /// Async runtime analyzer
    async fn analyze_async_runtime(
        &self,
        _snapshot: &RuntimeSnapshot,
        _report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let findings = Vec::new();

        Ok(findings)
    }

    /// Network analyzer
    async fn analyze_network(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        for (name, iface) in &snapshot.network.interfaces {
            // High error rate
            let total_packets = iface.packets_received + iface.packets_transmitted;
            let total_errors = iface.errors_received + iface.errors_transmitted;

            if total_packets > 1000 && total_errors > 0 {
                let error_rate = total_errors as f64 / total_packets as f64;
                if error_rate > 0.01 {
                    let component = ComponentId::with_instance("network", "interface", name);
                    let finding = FindingBuilder::new(
                        report_id,
                        super::Severity::Medium,
                        super::Confidence::Medium,
                        super::Category::Network,
                        component.clone(),
                        &format!("Network Interface Errors: {}", name),
                        &format!("Error rate: {:.2}% ({}/{} packets)", error_rate * 100.0, total_errors, total_packets),
                        "Packet loss may cause DNS retries and latency",
                    )
                    .expected_baseline("< 0.1%", &format!("{:.2}%", error_rate * 100.0))
                    .source_location(SourceLocation::new("crates/dns-protocol/src/udp_server.rs").with_symbol("UdpServer::handle_connection"))
                    .recommended_investigation("Check network interface statistics with `ethtool -S`. Look for CRC errors, collisions, or buffer overruns. Check MTU settings.")
                    .build();
                    findings.push(finding);
                }
            }
        }

        Ok(findings)
    }

    /// Security analyzer
    async fn analyze_security(
        &self,
        _snapshot: &RuntimeSnapshot,
        _report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let findings = Vec::new();

        Ok(findings)
    }

    /// Reliability analyzer
    async fn analyze_reliability(
        &self,
        snapshot: &RuntimeSnapshot,
        report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // Check process uptime for unexpected restarts
        let process = &snapshot.process;
        if process.uptime < Duration::from_secs(300) {
            // Less than 5 minutes
            let component = ComponentId::new("application", "sanad-dns");
            let finding = FindingBuilder::new(
                report_id,
                super::Severity::High,
                super::Confidence::Medium,
                super::Category::Reliability,
                component.clone(),
                "Recent Process Restart",
                &format!("Process uptime: {:.0} seconds", process.uptime.as_secs()),
                "Possible crash or restart; check logs for panic or OOM",
            )
            .expected_baseline("Uptime > 1 hour", &format!("{:.0}s", process.uptime.as_secs()))
            .source_location(SourceLocation::new("apps/sanadd/src/main.rs").with_symbol("main"))
            .recommended_investigation("Check systemd journal or log files for panic messages. Look for OOM killer in dmesg. Review recent configuration changes.")
            .build();
            findings.push(finding);
        }

        Ok(findings)
    }

    /// Configuration analyzer
    async fn analyze_configuration(
        &self,
        _snapshot: &RuntimeSnapshot,
        _report_id: Uuid,
    ) -> Result<Vec<Finding>> {
        let findings = Vec::new();

        Ok(findings)
    }

    async fn update_baselines(&self, snapshot: &RuntimeSnapshot) {
        let mut baselines = self.baselines.write();

        // Update CPU baseline (exponential moving average)
        let cpu_usage = snapshot.cpu.global_usage as f64;
        baselines.cpu_baseline = Some(match baselines.cpu_baseline {
            Some(old) => old * 0.9 + cpu_usage * 0.1,
            None => cpu_usage,
        });

        // Update memory baseline
        let mem_usage =
            (snapshot.memory.used_bytes as f64 / snapshot.memory.total_bytes as f64) * 100.0;
        baselines.memory_baseline = Some(match baselines.memory_baseline {
            Some(old) => old * 0.9 + mem_usage * 0.1,
            None => mem_usage,
        });

        if let Some(dns) = &snapshot.dns_engine {
            // Update cache hit rate baseline
            baselines.cache_hit_rate_baseline = Some(match baselines.cache_hit_rate_baseline {
                Some(old) => old * 0.9 + dns.cache.hit_rate * 0.1,
                None => dns.cache.hit_rate,
            });

            // Update DNS latency baselines
            baselines.dns_latency_p50_baseline = Some(match baselines.dns_latency_p50_baseline {
                Some(old) => old * 0.9 + dns.avg_latency_ms * 0.1,
                None => dns.avg_latency_ms,
            });

            // Update upstream baselines
            for upstream in &dns.upstream {
                let old_value = baselines
                    .upstream_latency_baseline
                    .get(&upstream.name)
                    .copied();
                let new_value = match old_value {
                    Some(old) => old * 0.9 + upstream.avg_latency_ms * 0.1,
                    None => upstream.avg_latency_ms,
                };
                baselines
                    .upstream_latency_baseline
                    .insert(upstream.name.clone(), new_value);
            }
        }

        baselines.last_updated = Some(Utc::now());
    }

    /// Get current baselines
    pub fn get_baselines(&self) -> PerformanceBaselines {
        self.baselines.read().clone()
    }
}
