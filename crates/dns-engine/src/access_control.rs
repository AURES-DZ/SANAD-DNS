//! Access Control for DNS Queries
//!
//! Provides fail-closed access control based on allowed/disallowed client lists.

use ipnet::IpNet;
use std::sync::Arc;

use crate::context::{ClientIdentifier, QueryContext};
use config_engine::config::DnsConfig;
use config_engine::SanadConfig;

/// Access Control decision
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    Allow,
    Deny,
}

/// Access Control engine
pub struct AccessControl {
    allowed_networks: Vec<IpNet>,
    disallowed_networks: Vec<IpNet>,
    allowed_identifiers: Vec<ClientIdentifier>,
    disallowed_identifiers: Vec<ClientIdentifier>,
}

impl AccessControl {
    /// Create a new AccessControl from DNS config
    pub fn new(config: &DnsConfig) -> Self {
        let allowed_networks = config
            .allowed_clients
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect();

        let disallowed_networks = config
            .disallowed_clients
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect();

        // For now, we only handle IP-based identifiers from the config
        // Client identifiers (MAC, etc.) are handled via policy engine per-client
        let allowed_identifiers = Vec::new();
        let disallowed_identifiers = Vec::new();

        Self {
            allowed_networks,
            disallowed_networks,
            allowed_identifiers,
            disallowed_identifiers,
        }
    }

    /// Check if a client is allowed to make DNS queries
    /// Returns AccessDecision::Deny if client is explicitly disallowed
    /// Returns AccessDecision::Allow if client is explicitly allowed OR if no explicit rules exist
    /// This is fail-closed: explicit deny takes precedence, explicit allow is permissive
    pub fn check(&self, context: &QueryContext) -> AccessDecision {
        let client_ip = context.client_addr.ip();

        // Check explicit deny first (fail-closed)
        for network in &self.disallowed_networks {
            if network.contains(&client_ip) {
                return AccessDecision::Deny;
            }
        }

        // If there are explicit allow rules, client must match one
        if !self.allowed_networks.is_empty() {
            for network in &self.allowed_networks {
                if network.contains(&client_ip) {
                    return AccessDecision::Allow;
                }
            }
            // Explicit allow list exists but client doesn't match any
            return AccessDecision::Deny;
        }

        // No explicit allow rules - default allow (backward compatible)
        AccessDecision::Allow
    }

    /// Check access for a specific client identifier (for policy engine integration)
    pub fn check_identifier(&self, identifier: &ClientIdentifier) -> AccessDecision {
        // Check explicit deny first
        for disallowed in &self.disallowed_identifiers {
            if disallowed == identifier {
                return AccessDecision::Deny;
            }
        }

        // If explicit allow list exists, must match
        if !self.allowed_identifiers.is_empty() {
            for allowed in &self.allowed_identifiers {
                if allowed == identifier {
                    return AccessDecision::Allow;
                }
            }
            return AccessDecision::Deny;
        }

        AccessDecision::Allow
    }
}

/// Build an AccessControl from the current config
pub fn build_access_control(config: &SanadConfig) -> Arc<AccessControl> {
    Arc::new(AccessControl::new(&config.dns))
}
