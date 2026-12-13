//! Configuration Validator
//!
//! Validates SANAD-DNS configuration before applying.

use anyhow::{Context, Result};
use regex::Regex;
use std::net::IpAddr;
use std::path::Path;

use crate::config::*;
use crate::{ConfigError, SanadConfig};

pub struct ConfigValidator;

impl ConfigValidator {
    pub fn new() -> Self {
        Self
    }

    /// Validate the entire configuration
    pub fn validate(&self, config: &SanadConfig) -> Result<()> {
        self.validate_dns(&config.dns)?;
        self.validate_filtering(&config.filtering)?;
        self.validate_query_log(&config.query_log)?;
        self.validate_statistics(&config.statistics)?;
        self.validate_clients(&config.clients)?;
        self.validate_tls(&config.tls)?;
        self.validate_http(&config.http)?;

        Ok(())
    }

    fn validate_dns(&self, dns: &DnsConfig) -> Result<()> {
        // Validate listen address
        if dns.listen_address.is_empty() {
            return Err(
                ConfigError::InvalidValue("dns.listen_address cannot be empty".into()).into(),
            );
        }

        // Validate port
        if dns.port == 0 {
            return Err(ConfigError::InvalidValue("dns.port cannot be 0".into()).into());
        }

        // Fail loudly for features that are not implemented in this release.
        // Reporting success for a listener that never starts is worse than
        // refusing to start at all.
        if dns.enable_dnssec {
            return Err(ConfigError::InvalidValue(
                "dns.enableDnssec is not implemented in this release; set it to false".into(),
            )
            .into());
        }
        if dns.enable_doh {
            return Err(ConfigError::InvalidValue(
                "dns.enableDoh is not implemented in this release; set it to false".into(),
            )
            .into());
        }
        if dns.enable_dot {
            return Err(ConfigError::InvalidValue(
                "dns.enableDot is not implemented in this release; set it to false".into(),
            )
            .into());
        }
        if dns.enable_doq {
            return Err(ConfigError::InvalidValue(
                "dns.enableDoq is not implemented in this release; set it to false".into(),
            )
            .into());
        }
        if dns.enable_dnscrypt {
            return Err(ConfigError::InvalidValue(
                "dns.enableDnscrypt is not implemented in this release; set it to false".into(),
            )
            .into());
        }

        // Validate upstream servers
        for upstream in &dns.upstream_servers {
            self.validate_upstream(upstream)?;
        }

        // Validate cache size
        if dns.cache_size_mb == 0 {
            return Err(ConfigError::InvalidValue("dns.cache_size_mb cannot be 0".into()).into());
        }

        // Validate rate limit if present
        if let Some(ratelimit) = &dns.ratelimit {
            if ratelimit.queries_per_sec == 0 {
                return Err(ConfigError::InvalidValue(
                    "dns.ratelimit.queries_per_sec cannot be 0".into(),
                )
                .into());
            }
            if ratelimit.burst == 0 {
                return Err(ConfigError::InvalidValue(
                    "dns.ratelimit.burst cannot be 0".into(),
                )
                .into());
            }
        }

        if dns.max_concurrent_requests == 0 {
            return Err(ConfigError::InvalidValue(
                "dns.maxConcurrentRequests cannot be 0".into(),
            )
            .into());
        }

        Ok(())
    }

    fn validate_upstream(&self, upstream: &UpstreamConfig) -> Result<()> {
        if upstream.address.is_empty() {
            return Err(
                ConfigError::InvalidValue("upstream.address cannot be empty".into()).into(),
            );
        }

        // Only plain UDP/TCP upstreams exist in this release. Encrypted
        // transports are advertised by the model but not implemented, so
        // accepting them would silently fall back to something else.
        match upstream.protocol {
            UpstreamProtocol::Udp | UpstreamProtocol::Tcp => {}
            ref protocol => {
                return Err(ConfigError::InvalidValue(format!(
                    "upstream '{}' uses {} which is not implemented in this release; use a plain UDP upstream",
                    upstream.address, protocol
                ))
                .into());
            }
        }

        let address = upstream.address.to_ascii_lowercase();
        for scheme in ["tls://", "https://", "quic://", "sdns://", "dnscrypt://"] {
            if address.starts_with(scheme) {
                return Err(ConfigError::InvalidValue(format!(
                    "upstream '{}' uses unsupported scheme '{}'; use a plain UDP upstream",
                    upstream.address, scheme
                ))
                .into());
            }
        }

        Ok(())
    }

    fn validate_filtering(&self, filtering: &FilteringConfig) -> Result<()> {
        if filtering.parental_control.enabled {
            return Err(ConfigError::InvalidValue(
                "filtering.parentalControl is not implemented in this release; disable it".into(),
            )
            .into());
        }
        if filtering.safe_search.enabled {
            return Err(ConfigError::InvalidValue(
                "filtering.safeSearch is not implemented in this release; disable it".into(),
            )
            .into());
        }

        // Validate custom rules
        for rule in &filtering.custom_rules {
            self.validate_filter_rule(rule)?;
        }

        // Validate filter lists
        for list in &filtering.filter_lists {
            if list.name.is_empty() {
                return Err(
                    ConfigError::InvalidValue("filter list name cannot be empty".into()).into(),
                );
            }
            if list.url.is_none() && list.path.is_none() {
                return Err(ConfigError::InvalidValue(format!(
                    "filter list '{}' must have either url or path",
                    list.name
                ))
                .into());
            }
        }

        // Validate rewrite rules
        for rewrite in &filtering.rewrite_rules {
            if rewrite.domain.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "rewrite rule domain cannot be empty".into(),
                )
                .into());
            }
            if rewrite.answer.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "rewrite rule answer cannot be empty".into(),
                )
                .into());
            }
        }

        Ok(())
    }

    fn validate_filter_rule(&self, rule: &FilterRuleConfig) -> Result<()> {
        if rule.pattern.is_empty() {
            return Err(
                ConfigError::InvalidValue("filter rule pattern cannot be empty".into()).into(),
            );
        }

        if matches!(rule.action, FilterAction::Redirect) {
            return Err(ConfigError::InvalidValue(format!(
                "redirect rule '{}' is not implemented in this release",
                rule.pattern
            ))
            .into());
        }

        // Validate regex patterns if applicable
        if matches!(rule.rule_type, FilterRuleType::Regex) {
            Regex::new(&rule.pattern)
                .with_context(|| format!("Invalid regex pattern: {}", rule.pattern))?;
        }

        Ok(())
    }

    fn validate_query_log(&self, query_log: &QueryLogConfig) -> Result<()> {
        if query_log.path.is_empty() {
            return Err(ConfigError::InvalidValue("query_log.path cannot be empty".into()).into());
        }

        if query_log.retention_days == 0 {
            return Err(
                ConfigError::InvalidValue("query_log.retention_days cannot be 0".into()).into(),
            );
        }

        if query_log.max_size_mb == 0 {
            return Err(
                ConfigError::InvalidValue("query_log.max_size_mb cannot be 0".into()).into(),
            );
        }

        // Validate path is writable
        let path = Path::new(&query_log.path);
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                return Err(ConfigError::InvalidValue(format!(
                    "query_log directory does not exist: {}",
                    parent.display()
                ))
                .into());
            }
        }

        Ok(())
    }

    fn validate_statistics(&self, stats: &StatisticsConfig) -> Result<()> {
        if stats.path.is_empty() {
            return Err(ConfigError::InvalidValue("statistics.path cannot be empty".into()).into());
        }

        if stats.retention_days == 0 {
            return Err(
                ConfigError::InvalidValue("statistics.retention_days cannot be 0".into()).into(),
            );
        }

        if stats.interval_secs == 0 {
            return Err(
                ConfigError::InvalidValue("statistics.interval_secs cannot be 0".into()).into(),
            );
        }

        Ok(())
    }

    fn validate_clients(&self, clients: &[ClientConfig]) -> Result<()> {
        let mut names = std::collections::HashSet::new();

        for client in clients {
            if client.name.is_empty() {
                return Err(ConfigError::InvalidValue("client name cannot be empty".into()).into());
            }

            if !names.insert(&client.name) {
                return Err(ConfigError::InvalidValue(format!(
                    "duplicate client name: {}",
                    client.name
                ))
                .into());
            }

            // Validate client identifiers
            for id in &client.ids {
                match id.identifier_type {
                    ClientIdentifierType::Ip | ClientIdentifierType::Ipv6 => {
                        id.value
                            .parse::<IpAddr>()
                            .with_context(|| format!("invalid IP address: {}", id.value))?;
                    }
                    ClientIdentifierType::Mac => {
                        if !self.is_valid_mac(&id.value) {
                            return Err(ConfigError::InvalidValue(format!(
                                "invalid MAC address: {}",
                                id.value
                            ))
                            .into());
                        }
                    }
                    ClientIdentifierType::Dhcp | ClientIdentifierType::ClientId => {
                        // No validation needed for DHCP or ClientId identifiers
                    }
                }
            }

            // Validate client policy
            self.validate_client_policy(&client.policy)?;
        }

        Ok(())
    }

    fn is_valid_mac(&self, mac: &str) -> bool {
        let parts: Vec<&str> = mac.split(':').collect();
        if parts.len() != 6 {
            return false;
        }
        parts
            .iter()
            .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
    }

    fn validate_client_policy(&self, policy: &ClientPolicyConfig) -> Result<()> {
        // Validate upstream servers if specified
        for upstream in &policy.upstream_servers {
            // Just check format, actual validation happens in DNS config
            if upstream.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "client upstream server cannot be empty".into(),
                )
                .into());
            }
        }
        Ok(())
    }

    fn validate_tls(&self, tls: &TlsConfig) -> Result<()> {
        if !tls.enabled {
            return Ok(());
        }

        if tls.certificate_path.is_none() {
            return Err(ConfigError::MissingField(
                "tls.certificate_path is required when TLS is enabled".into(),
            )
            .into());
        }

        if tls.private_key_path.is_none() {
            return Err(ConfigError::MissingField(
                "tls.private_key_path is required when TLS is enabled".into(),
            )
            .into());
        }

        // Validate certificate and key files exist
        if let Some(cert_path) = &tls.certificate_path {
            if !Path::new(cert_path).exists() {
                return Err(ConfigError::InvalidValue(format!(
                    "TLS certificate not found: {}",
                    cert_path
                ))
                .into());
            }
        }

        if let Some(key_path) = &tls.private_key_path {
            if !Path::new(key_path).exists() {
                return Err(ConfigError::InvalidValue(format!(
                    "TLS private key not found: {}",
                    key_path
                ))
                .into());
            }
        }

        if tls.client_auth {
            if tls.client_ca_path.is_none() {
                return Err(ConfigError::MissingField(
                    "tls.client_ca_path is required when client_auth is enabled".into(),
                )
                .into());
            }
            if let Some(ca_path) = &tls.client_ca_path {
                if !Path::new(ca_path).exists() {
                    return Err(ConfigError::InvalidValue(format!(
                        "TLS client CA not found: {}",
                        ca_path
                    ))
                    .into());
                }
            }
        }

        Ok(())
    }

    fn validate_http(&self, http: &HttpConfig) -> Result<()> {
        if !http.enabled {
            return Ok(());
        }

        if http.listen_address.is_empty() {
            return Err(
                ConfigError::InvalidValue("http.listen_address cannot be empty".into()).into(),
            );
        }

        if http.port == 0 {
            return Err(ConfigError::InvalidValue("http.port cannot be 0".into()).into());
        }

        if let Some(tls) = &http.tls_config {
            self.validate_tls(tls)?;
        }

        // A wildcard origin is effectively no CORS protection. Require an
        // explicit allowlist when CORS is turned on.
        if http.cors_enabled {
            if http.cors_origins.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "http.corsOrigins cannot be empty when CORS is enabled".into(),
                )
                .into());
            }
            if http.cors_origins.iter().any(|origin| origin == "*") {
                return Err(ConfigError::InvalidValue(
                    "http.corsOrigins cannot contain '*' when CORS is enabled".into(),
                )
                .into());
            }
        }

        Ok(())
    }
}

impl Default for ConfigValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for ConfigValidator {
    fn clone(&self) -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validator() -> ConfigValidator {
        ConfigValidator::new()
    }

    #[test]
    fn rejects_enabled_doh_listener() {
        let dns = DnsConfig {
            enable_doh: true,
            ..DnsConfig::default()
        };
        assert!(validator().validate_dns(&dns).is_err());
    }

    #[test]
    fn rejects_enabled_dot_listener() {
        let dns = DnsConfig {
            enable_dot: true,
            ..DnsConfig::default()
        };
        assert!(validator().validate_dns(&dns).is_err());
    }

    #[test]
    fn rejects_enabled_doq_listener() {
        let dns = DnsConfig {
            enable_doq: true,
            ..DnsConfig::default()
        };
        assert!(validator().validate_dns(&dns).is_err());
    }

    #[test]
    fn rejects_enabled_dnscrypt_listener() {
        let dns = DnsConfig {
            enable_dnscrypt: true,
            ..DnsConfig::default()
        };
        assert!(validator().validate_dns(&dns).is_err());
    }

    #[test]
    fn rejects_enabled_dnssec() {
        let dns = DnsConfig {
            enable_dnssec: true,
            ..DnsConfig::default()
        };
        assert!(validator().validate_dns(&dns).is_err());
    }

    #[test]
    fn rejects_encrypted_upstream_scheme() {
        let tls = UpstreamConfig::new("tls://1.1.1.1:853");
        assert!(validator().validate_upstream(&tls).is_err());

        let https = UpstreamConfig::new("https://dns.google/dns-query");
        assert!(validator().validate_upstream(&https).is_err());

        let mut quic = UpstreamConfig::new("quic://dns.adguard.com");
        quic.protocol = UpstreamProtocol::Quic;
        assert!(validator().validate_upstream(&quic).is_err());
    }

    #[test]
    fn accepts_udp_upstream_with_port() {
        assert!(validator()
            .validate_upstream(&UpstreamConfig::new("8.8.8.8:53"))
            .is_ok());
        assert!(validator()
            .validate_upstream(&UpstreamConfig::new("1.1.1.1"))
            .is_ok());
    }

    #[test]
    fn rejects_wildcard_cors_when_enabled() {
        let mut http = HttpConfig {
            enabled: true,
            auth_token: Some("token".to_string()),
            ..HttpConfig::default()
        };
        http.cors_enabled = true;
        http.cors_origins = vec!["*".to_string()];
        assert!(validator().validate_http(&http).is_err());

        http.cors_origins = vec!["https://admin.example".to_string()];
        assert!(validator().validate_http(&http).is_ok());
    }

    #[test]
    fn disabled_api_accepts_defaults() {
        assert!(validator().validate_http(&HttpConfig::default()).is_ok());
    }

    #[test]
    fn rejects_safe_search_when_enabled() {
        let mut filtering = FilteringConfig::default();
        filtering.safe_search.enabled = true;
        assert!(validator().validate_filtering(&filtering).is_err());
    }

    #[test]
    fn rejects_parental_control_when_enabled() {
        let mut filtering = FilteringConfig::default();
        filtering.parental_control.enabled = true;
        assert!(validator().validate_filtering(&filtering).is_err());
    }

    #[test]
    fn rejects_redirect_custom_rule() {
        let rule = FilterRuleConfig {
            rule_type: FilterRuleType::Domain,
            pattern: "example.com".to_string(),
            action: FilterAction::Redirect,
            comment: None,
        };
        assert!(validator().validate_filter_rule(&rule).is_err());
    }
}
