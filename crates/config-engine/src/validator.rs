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
        }

        // Validate DoH configuration
        if dns.enable_doh {
            if dns.doh.port == 0 {
                return Err(ConfigError::InvalidValue("dns.doh.port cannot be 0".into()).into());
            }
            // DoH requires TLS for inbound connections
            if dns.doh.tls_config.is_none() {
                return Err(ConfigError::MissingField(
                    "dns.doh.tls_config is required when DoH is enabled (DoH requires TLS)".into(),
                )
                .into());
            }
            // Validate TLS config if present
            if let Some(tls) = &dns.doh.tls_config {
                self.validate_tls(tls)?;
            }
        }

        // Validate DoT configuration
        if dns.enable_dot {
            if dns.dot.port == 0 {
                return Err(ConfigError::InvalidValue("dns.dot.port cannot be 0".into()).into());
            }
            // DoT requires TLS
            if dns.dot.tls_config.is_none() {
                return Err(ConfigError::MissingField(
                    "dns.dot.tls_config is required when DoT is enabled (DoT requires TLS)".into(),
                )
                .into());
            }
            if let Some(tls) = &dns.dot.tls_config {
                self.validate_tls(tls)?;
            }
        }

        // Validate DoQ configuration
        if dns.enable_doq {
            if dns.doq.port == 0 {
                return Err(ConfigError::InvalidValue("dns.doq.port cannot be 0".into()).into());
            }
            // DoQ requires TLS
            if dns.doq.tls_config.is_none() {
                return Err(ConfigError::MissingField(
                    "dns.doq.tls_config is required when DoQ is enabled (DoQ requires TLS)".into(),
                )
                .into());
            }
            if let Some(tls) = &dns.doq.tls_config {
                self.validate_tls(tls)?;
            }
        }

        // Validate TTL policy if present
        if let Some(ttl_policy) = &dns.ttl_policy {
            self.validate_ttl_policy(ttl_policy)?;
        }

        // Validate negative cache config if present
        if let Some(negative_cache) = &dns.negative_cache {
            self.validate_negative_cache(negative_cache)?;
        }

        Ok(())
    }

    fn validate_upstream(&self, upstream: &UpstreamConfig) -> Result<()> {
        if upstream.address.is_empty() {
            return Err(
                ConfigError::InvalidValue("upstream.address cannot be empty".into()).into(),
            );
        }

        // Validate protocol-specific configs
        match upstream.protocol {
            UpstreamProtocol::Tls | UpstreamProtocol::Https | UpstreamProtocol::Quic
                if upstream.tls_config.is_none() =>
            {
                return Err(ConfigError::MissingField(format!(
                    "upstream '{}' uses {} but has no tls_config",
                    upstream.address, upstream.protocol
                ))
                .into());
            }
            UpstreamProtocol::Https if upstream.http_config.is_none() => {
                return Err(ConfigError::MissingField(format!(
                    "upstream '{}' uses HTTPS but has no http_config",
                    upstream.address
                ))
                .into());
            }
            _ => {}
        }

        Ok(())
    }

    fn validate_filtering(&self, filtering: &FilteringConfig) -> Result<()> {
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
        // Reject a set-but-too-short API token. An absent/empty token is
        // the backward-compatible default (no token configured) and always
        // validates; only a non-empty token below the minimum is refused.
        if let Some(token) = http.configured_api_token() {
            if token.len() < MIN_API_TOKEN_LEN {
                return Err(ConfigError::InvalidValue(format!(
                    "http.apiToken must be at least {} characters when set",
                    MIN_API_TOKEN_LEN
                ))
                .into());
            }
        }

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

        Ok(())
    }

    fn validate_ttl_policy(&self, ttl: &TtlPolicyConfig) -> Result<()> {
        if ttl.min_ttl == 0 {
            return Err(
                ConfigError::InvalidValue("dns.ttl_policy.min_ttl cannot be 0".into()).into(),
            );
        }
        if ttl.max_ttl < ttl.min_ttl {
            return Err(ConfigError::InvalidValue(
                "dns.ttl_policy.max_ttl must be >= min_ttl".into(),
            )
            .into());
        }
        if ttl.negative_ttl == 0 {
            return Err(ConfigError::InvalidValue(
                "dns.ttl_policy.negative_ttl cannot be 0".into(),
            )
            .into());
        }
        if ttl.stale_refresh_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue(
                "dns.ttl_policy.stale_refresh_timeout_ms cannot be 0".into(),
            )
            .into());
        }
        if ttl.stale_response_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue(
                "dns.ttl_policy.stale_response_ttl_secs cannot be 0".into(),
            )
            .into());
        }
        // stale_failure_throttle_secs may be 0 (throttle disabled). The
        // stale window itself is hard-capped at 604800s inside dns-cache,
        // so over-cap stale_ttl values are clamped there, not rejected.
        if let Some(stale_ttl) = ttl.stale_ttl {
            if stale_ttl < ttl.min_ttl {
                return Err(ConfigError::InvalidValue(
                    "dns.ttl_policy.stale_ttl must be >= min_ttl".into(),
                )
                .into());
            }
        }
        Ok(())
    }

    fn validate_negative_cache(&self, _nc: &NegativeCacheConfig) -> Result<()> {
        // Every u32 is valid here: 0 means "use the global negative TTL"
        // (see NegativeCacheConfig::max_negative_ttl), and any positive
        // value is a usable ceiling. Nothing to reject.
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

    #[test]
    fn test_validate_http_rejects_short_api_token() {
        let http = HttpConfig {
            api_token: Some("short".to_string()),
            ..Default::default()
        };
        assert!(ConfigValidator::new().validate_http(&http).is_err());
    }

    #[test]
    fn test_validate_http_rejects_api_token_one_below_minimum() {
        let http = HttpConfig {
            api_token: Some("a".repeat(MIN_API_TOKEN_LEN - 1)),
            ..Default::default()
        };
        assert!(ConfigValidator::new().validate_http(&http).is_err());
    }

    #[test]
    fn test_validate_http_accepts_unset_and_empty_api_token() {
        // Backward-compatible defaults: no field, or an explicitly empty
        // token, must keep validating exactly as before api_token existed.
        let unset = HttpConfig {
            api_token: None,
            ..Default::default()
        };
        assert!(ConfigValidator::new().validate_http(&unset).is_ok());

        let empty = HttpConfig {
            api_token: Some(String::new()),
            ..Default::default()
        };
        assert!(ConfigValidator::new().validate_http(&empty).is_ok());
        assert!(!empty.auth_required());
    }

    #[test]
    fn test_validate_http_accepts_api_token_at_minimum_length() {
        let http = HttpConfig {
            api_token: Some("a".repeat(MIN_API_TOKEN_LEN)),
            ..Default::default()
        };
        assert!(http.auth_required());
        assert!(ConfigValidator::new().validate_http(&http).is_ok());
    }

    #[test]
    fn test_http_default_stays_loopback_without_token() {
        // Restricted-by-default invariant: no token configured, loopback
        // bind, and CORS denied unless explicitly enabled.
        let http = HttpConfig::default();
        assert_eq!(http.listen_address, "127.0.0.1");
        assert!(!http.auth_required());
        assert!(!http.cors_enabled);
        assert!(http.cors_origins.is_empty());
    }
}
