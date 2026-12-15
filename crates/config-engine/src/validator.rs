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
        if dns.upstream_servers.is_empty() {
            return Err(
                ConfigError::InvalidValue("At least one upstream server is required".into()).into(),
            );
        }

        for upstream in &dns.upstream_servers {
            self.validate_upstream(upstream)?;
        }

        // Validate cache size
        if dns.cache_size_mb == 0 {
            return Err(
                ConfigError::InvalidValue("dns.cache_size_mb must be greater than 0".into()).into(),
            );
        }

        // Validate DoH configuration
        if dns.enable_doh {
            if dns.doh.port == 0 {
                return Err(
                    ConfigError::InvalidValue("dns.doh.port cannot be 0 when DoH is enabled".into())
                        .into(),
                );
            }
            if dns.doh.path.is_empty() {
                return Err(
                    ConfigError::InvalidValue(
                        "dns.doh.path cannot be empty when DoH is enabled".into(),
                    )
                    .into(),
                );
            }
            // Require TLS config for DoH
            if dns.doh.tls_config.is_none() {
                return Err(
                    ConfigError::InvalidValue(
                        "DoH is enabled but tls_config is missing (required for HTTPS)".into(),
                    )
                    .into(),
                );
            }
        }

        // Validate DoT configuration
        if dns.enable_dot {
            if dns.dot.port == 0 {
                return Err(
                    ConfigError::InvalidValue("dns.dot.port cannot be 0 when DoT is enabled".into())
                        .into(),
                );
            }
            // Require TLS config for DoT
            if dns.dot.tls_config.is_none() {
                return Err(
                    ConfigError::InvalidValue(
                        "DoT is enabled but tls_config is missing (required for TLS)".into(),
                    )
                    .into(),
                );
            }
        }

        // Validate DoQ configuration
        if dns.enable_doq {
            if dns.doq.port == 0 {
                return Err(
                    ConfigError::InvalidValue("dns.doq.port cannot be 0 when DoQ is enabled".into())
                        .into(),
                );
            }
            // Require TLS config for DoQ
            if dns.doq.tls_config.is_none() {
                return Err(
                    ConfigError::InvalidValue(
                        "DoQ is enabled but tls_config is missing (required for QUIC)".into(),
                    )
                    .into(),
                );
            }
        }

        // Validate rate limit
        if let Some(ratelimit) = &dns.ratelimit {
            if ratelimit.queries_per_sec == 0 {
                return Err(
                    ConfigError::InvalidValue(
                        "dns.ratelimit.queries_per_sec must be greater than 0".into(),
                    )
                    .into(),
                );
            }
        }

        Ok(())
    }

    fn validate_upstream(&self, upstream: &UpstreamConfig) -> Result<()> {
        if upstream.address.is_empty() {
            return Err(
                ConfigError::InvalidValue("upstream address cannot be empty".into()).into(),
            );
        }

        if upstream.weight == 0 {
            return Err(
                ConfigError::InvalidValue("upstream weight must be greater than 0".into()).into(),
            );
        }

        // Validate TLS config if protocol requires it
        match upstream.protocol {
            UpstreamProtocol::Tls | UpstreamProtocol::Https | UpstreamProtocol::Quic => {
                if upstream.tls_config.is_none() {
                    return Err(
                        ConfigError::InvalidValue(format!(
                            "Upstream '{}' uses {} but has no tls_config",
                            upstream.address, upstream.protocol
                        ))
                        .into(),
                    );
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn validate_filtering(&self, filtering: &FilteringConfig) -> Result<()> {
        // Validate custom rules
        for rule in &filtering.custom_rules {
            if rule.pattern.is_empty() {
                return Err(
                    ConfigError::InvalidValue("Filter rule pattern cannot be empty".into()).into(),
                );
            }
        }

        // Validate filter lists
        for list in &filtering.filter_lists {
            if list.name.is_empty() {
                return Err(
                    ConfigError::InvalidValue("Filter list name cannot be empty".into()).into(),
                );
            }
            if list.url.is_none() && list.path.is_none() {
                return Err(
                    ConfigError::InvalidValue(
                        format!("Filter list '{}' must have either url or path", list.name),
                    )
                    .into(),
                );
            }
        }

        // Validate rewrite rules
        for rule in &filtering.rewrite_rules {
            if rule.domain.is_empty() {
                return Err(
                    ConfigError::InvalidValue("Rewrite rule domain cannot be empty".into()).into(),
                );
            }
            if rule.answer.is_empty() {
                return Err(
                    ConfigError::InvalidValue("Rewrite rule answer cannot be empty".into()).into(),
                );
            }
        }

        Ok(())
    }

    fn validate_query_log(&self, query_log: &QueryLogConfig) -> Result<()> {
        if !query_log.enabled {
            return Ok(());
        }

        if query_log.path.is_empty() {
            return Err(
                ConfigError::InvalidValue("query_log.path cannot be empty when enabled".into())
                    .into(),
            );
        }

        if query_log.retention_days == 0 {
            return Err(
                ConfigError::InvalidValue(
                    "query_log.retention_days must be greater than 0".into(),
                )
                .into(),
            );
        }

        if query_log.max_size_mb == 0 {
            return Err(
                ConfigError::InvalidValue("query_log.max_size_mb must be greater than 0".into())
                    .into(),
            );
        }

        Ok(())
    }

    fn validate_statistics(&self, statistics: &StatisticsConfig) -> Result<()> {
        if !statistics.enabled {
            return Ok(());
        }

        if statistics.path.is_empty() {
            return Err(
                ConfigError::InvalidValue("statistics.path cannot be empty when enabled".into())
                    .into(),
            );
        }

        if statistics.retention_days == 0 {
            return Err(
                ConfigError::InvalidValue(
                    "statistics.retention_days must be greater than 0".into(),
                )
                .into(),
            );
        }

        if statistics.interval_secs == 0 {
            return Err(
                ConfigError::InvalidValue("statistics.interval_secs must be greater than 0".into())
                    .into(),
            );
        }

        Ok(())
    }

    fn validate_clients(&self, clients: &[ClientConfig]) -> Result<()> {
        for client in clients {
            if client.name.is_empty() {
                return Err(
                    ConfigError::InvalidValue("Client name cannot be empty".into()).into(),
                );
            }

            if client.ids.is_empty() {
                return Err(
                    ConfigError::InvalidValue(
                        format!("Client '{}' must have at least one identifier", client.name),
                    )
                    .into(),
                );
            }

            for id in &client.ids {
                match id.identifier_type {
                    ClientIdentifierType::Ip => {
                        if id.value.parse::<IpAddr>().is_err() {
                            return Err(
                                ConfigError::InvalidValue(format!(
                                    "Client '{}' has invalid IP identifier: {}",
                                    client.name, id.value
                                ))
                                .into(),
                            );
                        }
                    }
                    ClientIdentifierType::Ipv6 => {
                        if let Ok(ip) = id.value.parse::<IpAddr>() {
                            if !ip.is_ipv6() {
                                return Err(
                                    ConfigError::InvalidValue(format!(
                                        "Client '{}' IPv6 identifier is not IPv6: {}",
                                        client.name, id.value
                                    ))
                                    .into(),
                                );
                            }
                        } else {
                            return Err(
                                ConfigError::InvalidValue(format!(
                                    "Client '{}' has invalid IPv6 identifier: {}",
                                    client.name, id.value
                                ))
                                .into(),
                            );
                        }
                    }
                    ClientIdentifierType::Mac => {
                        if !Regex::new(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
                            .unwrap()
                            .is_match(&id.value)
                        {
                            return Err(
                                ConfigError::InvalidValue(format!(
                                    "Client '{}' has invalid MAC identifier: {}",
                                    client.name, id.value
                                ))
                                .into(),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(())
    }

    fn validate_tls(&self, tls: &TlsConfig) -> Result<()> {
        if !tls.enabled {
            return Ok(());
        }

        if tls.certificate_path.is_none() {
            return Err(
                ConfigError::InvalidValue(
                    "tls.certificate_path is required when TLS is enabled".into(),
                )
                .into(),
            );
        }

        if tls.private_key_path.is_none() {
            return Err(
                ConfigError::InvalidValue(
                    "tls.private_key_path is required when TLS is enabled".into(),
                )
                .into(),
            );
        }

        let cert_path = Path::new(tls.certificate_path.as_ref().unwrap());
        if !cert_path.exists() {
            return Err(
                ConfigError::InvalidValue(format!(
                    "TLS certificate not found: {}",
                    tls.certificate_path.as_ref().unwrap()
                ))
                .into(),
            );
        }

        let key_path = Path::new(tls.private_key_path.as_ref().unwrap());
        if !key_path.exists() {
            return Err(
                ConfigError::InvalidValue(format!(
                    "TLS private key not found: {}",
                    tls.private_key_path.as_ref().unwrap()
                ))
                .into(),
            );
        }

        // Validate min_version
        if !["1.2", "1.3"].contains(&tls.min_version.as_str()) {
            return Err(
                ConfigError::InvalidValue(
                    "tls.min_version must be '1.2' or '1.3'".into(),
                )
                .into(),
            );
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

        if http.cors_enabled && http.cors_origins.is_empty() {
            return Err(
                ConfigError::InvalidValue(
                    "http.cors_origins cannot be empty when CORS is enabled".into(),
                )
                .into(),
            );
        }

        if let Some(tls) = &http.tls_config {
            self.validate_tls(tls)?;
        }

        Ok(())
    }
}

impl Default for ConfigValidator {
    fn default() -> Self {
        Self::new()
    }
}

/// Configuration error types
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Invalid value: {0}")]
    InvalidValue(String),
    #[error("Missing required field: {0}")]
    MissingField(String),
    #[error("Validation failed: {0}")]
    ValidationFailed(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    #[test]
    fn test_validate_empty_config() {
        let config = SanadConfig::default();
        let validator = ConfigValidator::new();
        let result = validator.validate(&config);
        assert!(result.is_err()); // Should fail because upstream_servers is empty in default
    }

    #[test]
    fn test_validate_dns_port_zero() {
        let mut config = SanadConfig::default();
        config.dns.port = 0;
        let validator = ConfigValidator::new();
        let result = validator.validate(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_doh_without_tls() {
        let mut config = SanadConfig::default();
        config.dns.enable_doh = true;
        config.dns.doh.tls_config = None;
        let validator = ConfigValidator::new();
        let result = validator.validate(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_dot_without_tls() {
        let mut config = SanadConfig::default();
        config.dns.enable_dot = true;
        config.dns.dot.tls_config = None;
        let validator = ConfigValidator::new();
        let result = validator.validate(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_doq_without_tls() {
        let mut config = SanadConfig::default();
        config.dns.enable_doq = true;
        config.dns.doq.tls_config = None;
        let validator = ConfigValidator::new();
        let result = validator.validate(&config);
        assert!(result.is_err());
    }
}
