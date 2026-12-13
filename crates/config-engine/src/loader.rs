//! Configuration Loader
//!
//! Loads and parses SANAD-DNS configuration from YAML files.
//! Supports AdGuardHome.yaml migration format.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use tokio::fs;

use crate::config::*;
use crate::SanadConfig;

pub struct ConfigLoader {
    pub config_path: Option<String>,
}

impl ConfigLoader {
    pub fn new() -> Self {
        Self { config_path: None }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Load configuration from file
    pub async fn load(&self, path: &str) -> Result<SanadConfig> {
        let content = fs::read_to_string(path)
            .await
            .with_context(|| format!("Failed to read config file: {}", path))?;

        self.parse(&content)
            .with_context(|| format!("Failed to parse config: {}", path))
    }

    /// Load configuration from string
    pub fn parse(&self, content: &str) -> Result<SanadConfig> {
        // First try to parse as SANAD-DNS format
        if let Ok(config) = serde_yaml::from_str::<SanadConfig>(content) {
            return Ok(config);
        }

        // Try to parse as AdGuardHome.yaml and migrate
        self.parse_adguard_format(content)
    }

    /// Parse AdGuardHome.yaml format and convert to SANAD-DNS
    fn parse_adguard_format(&self, content: &str) -> Result<SanadConfig> {
        let adguard: AdGuardConfig =
            serde_yaml::from_str(content).context("Failed to parse as AdGuardHome.yaml")?;

        Ok(self.convert_adguard_config(adguard))
    }

    fn convert_adguard_config(&self, adguard: AdGuardConfig) -> SanadConfig {
        let mut config = SanadConfig::default();

        // DNS settings
        if let Some(dns) = adguard.dns {
            config.dns = self.convert_dns_config(dns);
        }

        // Filtering settings
        if let Some(filtering) = adguard.filtering {
            config.filtering = self.convert_filtering_config(filtering);
        }

        // Query log settings
        if let Some(querylog) = adguard.querylog {
            config.query_log = self.convert_query_log_config(querylog);
        }

        // Statistics settings
        if let Some(stats) = adguard.statistics {
            config.statistics = self.convert_statistics_config(stats);
        }

        // Clients
        if let Some(clients) = adguard.clients {
            config.clients = clients
                .into_iter()
                .map(|c| self.convert_client_config(c))
                .collect();
        }

        // Blocked services
        if let Some(services) = adguard.blocked_services {
            config.blocked_services = services
                .into_iter()
                .map(|s| self.convert_blocked_service(s))
                .collect();
        }

        // Safe search
        if let Some(safe_search) = adguard.safe_search {
            config.safe_search = self.convert_safe_search_config(safe_search);
        }

        // Parental control
        if let Some(parental) = adguard.parental_control {
            config.parental_control = self.convert_parental_control_config(parental);
        }

        // DHCP
        if let Some(dhcp) = adguard.dhcp {
            config.dhcp = self.convert_dhcp_config(dhcp);
        }

        config
    }

    fn convert_dns_config(&self, dns: AdGuardDnsConfig) -> DnsConfig {
        DnsConfig {
            listen_address: dns.bind_host.unwrap_or_else(|| "0.0.0.0".to_string()),
            port: dns.port.unwrap_or(53),
            upstream_servers: dns
                .upstream_dns
                .unwrap_or_default()
                .into_iter()
                .map(UpstreamConfig::new)
                .collect(),
            upstream_selection: match dns.upstream_mode.as_deref() {
                Some("parallel") => UpstreamSelection::Parallel,
                Some("fastest") => UpstreamSelection::Fastest,
                Some("random") => UpstreamSelection::Random,
                Some("ordered") => UpstreamSelection::Ordered,
                _ => UpstreamSelection::Parallel,
            },
            cache_size_mb: dns.cache_size.unwrap_or(4194304) / 1024 / 1024,
            cache_enabled: true,
            enable_dnssec: dns.enable_dnssec.unwrap_or(false),
            dnssec_validation_mode: DnssecValidationMode::None,
            // AdGuard's DoH/DoT/DoQ listeners have no equivalent here yet.
            enable_doh: false,
            enable_dot: false,
            enable_doq: false,
            enable_dnscrypt: false,
            ratelimit: dns.ratelimit.map(|r| RateLimitConfig {
                queries_per_sec: r.interval.unwrap_or(1000) as u32,
                burst: r.burst.unwrap_or(2000) as u32,
                per_client: true,
            }),
            rebinding_protection: dns.rebind_protection.unwrap_or(true),
            allowed_clients: dns.allowed_clients.unwrap_or_default(),
            disallowed_clients: dns.disallowed_clients.unwrap_or_default(),
            max_concurrent_requests: crate::config::default_max_concurrent_requests(),
        }
    }

    fn convert_filtering_config(&self, filtering: AdGuardFilteringConfig) -> FilteringConfig {
        FilteringConfig {
            enabled: filtering.protection_enabled.unwrap_or(true),
            protection: filtering.filtering_enabled.unwrap_or(true),
            parental_control: ParentalControlFilterConfig {
                enabled: filtering.parental_enabled.unwrap_or(false),
                safe_search: filtering.safe_search_enabled.unwrap_or(false),
                blocked_categories: filtering.blocked_categories.unwrap_or_default(),
            },
            safe_search: SafeSearchFilterConfig {
                enabled: filtering.safe_search_enabled.unwrap_or(false),
                enforce_google: false,
                enforce_bing: false,
                enforce_youtube: false,
                enforce_duckduckgo: false,
            },
            blocked_response_ttl: filtering.blocked_response_ttl.unwrap_or(10) as u32,
            custom_rules: filtering
                .rules
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| self.parse_filter_rule(&r))
                .collect(),
            filter_lists: Vec::new(),
            allow_lists: Vec::new(),
            rewrite_rules: filtering
                .rewrites
                .unwrap_or_default()
                .into_iter()
                .map(|r| RewriteRuleConfig {
                    domain: r.domain,
                    answer: r.answer,
                    comment: None,
                })
                .collect(),
        }
    }

    fn parse_filter_rule(&self, rule: &str) -> Option<FilterRuleConfig> {
        let rule = rule.trim();
        if rule.is_empty() || rule.starts_with('#') || rule.starts_with('!') {
            return None;
        }

        let (rule_type, action, pattern) = if let Some(stripped) = rule.strip_prefix("@@") {
            // Exception rule
            let pattern = stripped.trim();
            (
                FilterRuleType::Domain,
                FilterAction::Allow,
                pattern.to_string(),
            )
        } else if rule.starts_with("||") && rule.ends_with('^') {
            // Domain rule
            let pattern = rule[2..rule.len() - 1].trim().to_string();
            (FilterRuleType::Domain, FilterAction::Block, pattern)
        } else if rule.starts_with('|') && rule.ends_with('|') {
            // URL rule
            let pattern = rule[1..rule.len() - 1].trim().to_string();
            (FilterRuleType::Url, FilterAction::Block, pattern)
        } else if rule.starts_with("##") || rule.starts_with("#@#") {
            // Cosmetic rule
            (
                FilterRuleType::Cosmetic,
                FilterAction::Block,
                rule.to_string(),
            )
        } else if rule.contains('*') || rule.contains('?') {
            // Wildcard rule
            (
                FilterRuleType::Wildcard,
                FilterAction::Block,
                rule.to_string(),
            )
        } else {
            // Hosts or domain
            (
                FilterRuleType::Domain,
                FilterAction::Block,
                rule.to_string(),
            )
        };

        Some(FilterRuleConfig {
            rule_type,
            pattern,
            action,
            comment: None,
        })
    }

    fn convert_query_log_config(&self, querylog: AdGuardQueryLogConfig) -> QueryLogConfig {
        QueryLogConfig {
            enabled: querylog.enabled.unwrap_or(true),
            path: querylog
                .path
                .unwrap_or_else(|| "/var/log/sanad-dns/query.log".to_string()),
            retention_days: querylog.retention_days.unwrap_or(30) as u32,
            max_size_mb: querylog.max_size.unwrap_or(100),
            anonymize_clients: querylog.anonymize.unwrap_or(false),
            log_blocked: true,
            log_allowed: true,
            log_cached: true,
        }
    }

    fn convert_statistics_config(&self, stats: AdGuardStatisticsConfig) -> StatisticsConfig {
        StatisticsConfig {
            enabled: stats.enabled.unwrap_or(true),
            path: stats
                .path
                .unwrap_or_else(|| "/var/lib/sanad-dns/statistics".to_string()),
            retention_days: stats.retention_days.unwrap_or(365) as u32,
            interval_secs: stats.interval.unwrap_or(60),
        }
    }

    fn convert_client_config(&self, client: AdGuardClientConfig) -> ClientConfig {
        ClientConfig {
            name: client.name.unwrap_or_default(),
            ids: client
                .ids
                .unwrap_or_default()
                .into_iter()
                .map(|id| ClientIdentifier {
                    identifier_type: if id.contains(':') {
                        ClientIdentifierType::Mac
                    } else {
                        ClientIdentifierType::Ip
                    },
                    value: id,
                })
                .collect(),
            tags: client.tags.unwrap_or_default(),
            policy: ClientPolicyConfig {
                use_global: client.use_global_settings.unwrap_or(true),
                filtering: client.filtering_enabled.unwrap_or(true),
                parental_control: client.parental_enabled.unwrap_or(false),
                safe_search: client.safe_search_enabled.unwrap_or(false),
                blocked_services: client.blocked_services.unwrap_or_default(),
                allowed_domains: client.allowed_domains.unwrap_or_default(),
                blocked_domains: client.blocked_domains.unwrap_or_default(),
                upstream_servers: client.upstream_servers.unwrap_or_default(),
            },
            schedule: None,
        }
    }

    fn convert_blocked_service(
        &self,
        service: AdGuardBlockedServiceConfig,
    ) -> BlockedServiceConfig {
        BlockedServiceConfig {
            name: service.name.unwrap_or_default(),
            domains: service.domains.unwrap_or_default(),
            enabled: service.enabled.unwrap_or(true),
        }
    }

    fn convert_safe_search_config(&self, safe_search: AdGuardSafeSearchConfig) -> SafeSearchConfig {
        SafeSearchConfig {
            enabled: safe_search.enabled.unwrap_or(false),
            enforce_google: safe_search.enforce_google.unwrap_or(false),
            enforce_bing: safe_search.enforce_bing.unwrap_or(false),
            enforce_youtube: safe_search.enforce_youtube.unwrap_or(false),
            enforce_duckduckgo: safe_search.enforce_duckduckgo.unwrap_or(false),
            enforce_yandex: false,
            custom_domains: HashMap::new(),
        }
    }

    fn convert_parental_control_config(
        &self,
        parental: AdGuardParentalControlConfig,
    ) -> ParentalControlConfig {
        ParentalControlConfig {
            enabled: parental.enabled.unwrap_or(false),
            safe_search: parental.safe_search.unwrap_or(false),
            blocked_categories: parental.blocked_categories.unwrap_or_default(),
            allowed_categories: parental.allowed_categories.unwrap_or_default(),
            schedules: Vec::new(),
        }
    }

    fn convert_dhcp_config(&self, dhcp: AdGuardDhcpConfig) -> DhcpConfig {
        DhcpConfig {
            enabled: dhcp.enabled.unwrap_or(false),
            interface: dhcp.interface.unwrap_or_default(),
            start_ip: dhcp.start_ip.and_then(|s| s.parse().ok()),
            end_ip: dhcp.end_ip.and_then(|s| s.parse().ok()),
            lease_time_secs: dhcp.lease_time.unwrap_or(86400) as u32,
            dns_servers: dhcp
                .dns_servers
                .unwrap_or_default()
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
            gateway: dhcp.gateway.and_then(|s| s.parse().ok()),
            domain: dhcp.domain,
        }
    }
}

impl Default for ConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for ConfigLoader {
    fn clone(&self) -> Self {
        Self::new().with_path(self.config_path.clone().unwrap_or_default())
    }
}

// AdGuard Home config structures for migration
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardConfig {
    #[serde(default)]
    dns: Option<AdGuardDnsConfig>,
    #[serde(default)]
    filtering: Option<AdGuardFilteringConfig>,
    #[serde(default)]
    querylog: Option<AdGuardQueryLogConfig>,
    #[serde(default)]
    statistics: Option<AdGuardStatisticsConfig>,
    #[serde(default)]
    clients: Option<Vec<AdGuardClientConfig>>,
    #[serde(default)]
    blocked_services: Option<Vec<AdGuardBlockedServiceConfig>>,
    #[serde(default)]
    safe_search: Option<AdGuardSafeSearchConfig>,
    #[serde(default)]
    parental_control: Option<AdGuardParentalControlConfig>,
    #[serde(default)]
    dhcp: Option<AdGuardDhcpConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardDnsConfig {
    bind_host: Option<String>,
    port: Option<u16>,
    upstream_dns: Option<Vec<String>>,
    upstream_mode: Option<String>,
    cache_size: Option<u64>,
    enable_dnssec: Option<bool>,
    ratelimit: Option<AdGuardRateLimit>,
    rebind_protection: Option<bool>,
    allowed_clients: Option<Vec<String>>,
    disallowed_clients: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct AdGuardRateLimit {
    interval: Option<u64>,
    burst: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardFilteringConfig {
    protection_enabled: Option<bool>,
    filtering_enabled: Option<bool>,
    parental_enabled: Option<bool>,
    safe_search_enabled: Option<bool>,
    blocked_response_ttl: Option<u64>,
    rules: Option<Vec<String>>,
    rewrites: Option<Vec<AdGuardRewrite>>,
    blocked_categories: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardRewrite {
    domain: String,
    answer: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardQueryLogConfig {
    enabled: Option<bool>,
    path: Option<String>,
    retention_days: Option<u64>,
    max_size: Option<u64>,
    anonymize: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardStatisticsConfig {
    enabled: Option<bool>,
    path: Option<String>,
    retention_days: Option<u64>,
    interval: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardClientConfig {
    name: Option<String>,
    ids: Option<Vec<String>>,
    tags: Option<Vec<String>>,
    use_global_settings: Option<bool>,
    filtering_enabled: Option<bool>,
    parental_enabled: Option<bool>,
    safe_search_enabled: Option<bool>,
    blocked_services: Option<Vec<String>>,
    allowed_domains: Option<Vec<String>>,
    blocked_domains: Option<Vec<String>>,
    upstream_servers: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardBlockedServiceConfig {
    name: Option<String>,
    domains: Option<Vec<String>>,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardSafeSearchConfig {
    enabled: Option<bool>,
    enforce_google: Option<bool>,
    enforce_bing: Option<bool>,
    enforce_youtube: Option<bool>,
    enforce_duckduckgo: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardParentalControlConfig {
    enabled: Option<bool>,
    safe_search: Option<bool>,
    blocked_categories: Option<Vec<String>>,
    allowed_categories: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdGuardDhcpConfig {
    enabled: Option<bool>,
    interface: Option<String>,
    start_ip: Option<String>,
    end_ip: Option<String>,
    lease_time: Option<u64>,
    dns_servers: Option<Vec<String>>,
    gateway: Option<String>,
    domain: Option<String>,
}

/// Rewrite only the `filtering.customRules` key of an existing YAML config.
///
/// Other keys are preserved, including values that are intentionally skipped
/// during normal serialization (for example `http.authToken`). Comments and
/// formatting are not preserved.
pub fn persist_custom_rules(
    path: impl AsRef<Path>,
    rules: &[FilterRuleConfig],
) -> Result<()> {
    let path = path.as_ref();
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file: {}", path.display()))?;
    let mut root: serde_yaml::Value = serde_yaml::from_str(&text)
        .with_context(|| format!("Failed to parse config file: {}", path.display()))?;

    let mapping = root
        .as_mapping_mut()
        .context("Config root must be a YAML mapping")?;

    let filtering = mapping
        .entry(serde_yaml::Value::String("filtering".into()))
        .or_insert_with(|| serde_yaml::Value::Mapping(Default::default()));
    let filtering = filtering
        .as_mapping_mut()
        .context("Config 'filtering' must be a YAML mapping")?;

    filtering.insert(
        serde_yaml::Value::String("customRules".into()),
        serde_yaml::to_value(rules).context("Failed to serialize custom rules")?,
    );

    let yaml = serde_yaml::to_string(&root).context("Failed to serialize config")?;
    write_atomically(path, yaml.as_bytes())
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .context("Config path has no file name")?
        .to_string_lossy();
    let tmp = parent.join(format!(".{file_name}.tmp"));
    std::fs::write(&tmp, bytes).with_context(|| format!("Failed to write {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("Failed to replace {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod persist_tests {
    use super::*;

    #[test]
    fn persists_custom_rules_and_keeps_unserialized_values() {
        let dir = std::env::temp_dir().join(format!(
            "sanad-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("config.yaml");
        std::fs::write(
            &path,
            "dns:\n  listenAddress: 127.0.0.1\n  port: 53\nhttp:\n  enabled: true\n  authToken: secret-token\n",
        )
        .expect("seed config");

        let rules = vec![FilterRuleConfig {
            rule_type: FilterRuleType::Domain,
            pattern: "ads.example".into(),
            action: FilterAction::Block,
            comment: Some("test".into()),
        }];
        persist_custom_rules(&path, &rules).expect("persist");

        let rewritten = std::fs::read_to_string(&path).expect("read");
        assert!(rewritten.contains("authToken: secret-token"), "{rewritten}");
        assert!(rewritten.contains("customRules:"), "{rewritten}");

        let parsed = ConfigLoader::new().parse(&rewritten).expect("parse");
        assert_eq!(parsed.filtering.custom_rules.len(), 1);
        assert_eq!(parsed.filtering.custom_rules[0].pattern, "ads.example");
        assert_eq!(parsed.http.auth_token.as_deref(), Some("secret-token"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
