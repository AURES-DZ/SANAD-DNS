//! Policy Types and Configuration

use chrono::Datelike;
use serde::{Deserialize, Serialize};

/// Client policy evaluated at query time
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientPolicy {
    /// Whether to use global settings as base
    pub use_global: bool,
    /// Enable domain filtering
    pub filtering: bool,
    /// Enable parental control
    pub parental_control: bool,
    /// Enable safe search
    pub safe_search: bool,
    /// Enable response caching
    pub enable_cache: bool,
    /// Blocked services by name
    pub blocked_services: Vec<String>,
    /// Allowed domains (exceptions)
    pub allowed_domains: Vec<String>,
    /// Blocked domains
    pub blocked_domains: Vec<String>,
    /// Custom upstream servers
    pub upstream_servers: Vec<String>,
    /// Blocked categories (parental control)
    pub blocked_categories: Vec<String>,
    /// Allowed categories (parental control)
    pub allowed_categories: Vec<String>,
    /// Schedule (optional)
    pub schedule: Option<ScheduleConfig>,
    /// Timezone for schedule
    pub timezone: Option<String>,
}

/// Schedule configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    /// Enabled
    pub enabled: bool,
    /// Timezone
    pub timezone: String,
    /// Rules
    pub rules: Vec<ScheduleRule>,
}

/// Schedule rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleRule {
    /// Days of week (0=Sunday, 6=Saturday)
    pub days: Vec<u8>,
    /// Start time (HH:MM)
    pub start: String,
    /// End time (HH:MM)
    pub end: String,
    /// Action during this period
    pub action: ScheduleAction,
}

/// Schedule action
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleAction {
    /// Apply parental control
    ParentalControl,
    /// Block all
    Block,
    /// Allow all
    Allow,
    /// Custom policy
    Custom(String),
}

/// Client policy configuration (from config file)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientPolicyConfig {
    /// Use global settings
    #[serde(default = "default_true")]
    pub use_global: bool,
    /// Enable filtering
    #[serde(default = "default_true")]
    pub filtering: bool,
    /// Enable parental control
    #[serde(default)]
    pub parental_control: bool,
    /// Enable safe search
    #[serde(default)]
    pub safe_search: bool,
    /// Blocked services
    #[serde(default)]
    pub blocked_services: Vec<String>,
    /// Allowed domains
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Blocked domains
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    /// Custom upstream servers
    #[serde(default)]
    pub upstream_servers: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for ClientPolicyConfig {
    fn default() -> Self {
        Self {
            use_global: true,
            filtering: true,
            parental_control: false,
            safe_search: false,
            blocked_services: Vec::new(),
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            upstream_servers: Vec::new(),
        }
    }
}

/// Blocked service configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedServiceConfig {
    pub name: String,
    pub domains: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Policy evaluator result
#[derive(Debug, Clone)]
pub struct PolicyResult {
    /// Action to take
    pub action: PolicyAction,
    /// Reason
    pub reason: String,
    /// Matched rule (if any)
    pub matched_rule: Option<String>,
}

/// Policy action
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAction {
    /// Allow query
    Allow,
    /// Block query (NXDOMAIN)
    Block,
    /// Block with custom response
    BlockWithResponse(hickory_proto::op::ResponseCode),
    /// Redirect to different domain
    Redirect(String),
    /// Use custom upstream
    CustomUpstream(String),
    /// Continue with default
    Continue,
}

impl Default for ClientPolicy {
    fn default() -> Self {
        Self {
            use_global: true,
            filtering: true,
            parental_control: false,
            safe_search: false,
            enable_cache: true,
            blocked_services: Vec::new(),
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            upstream_servers: Vec::new(),
            blocked_categories: Vec::new(),
            allowed_categories: Vec::new(),
            schedule: None,
            timezone: None,
        }
    }
}

impl ClientPolicy {
    /// Check if domain has an explicit allow rule.
    pub fn is_explicitly_allowed(&self, domain: &str) -> bool {
        self.allowed_domains
            .iter()
            .any(|allowed| domain_matches(domain, allowed))
    }

    /// Check if domain is allowed
    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        // Check allowed domains first (exceptions)
        if self.is_explicitly_allowed(domain) {
            return true;
        }

        // Check blocked domains
        for blocked in &self.blocked_domains {
            if domain_matches(domain, blocked) {
                return false;
            }
        }

        true
    }

    /// Check if service is blocked
    pub fn is_service_blocked(&self, service: &str) -> bool {
        self.blocked_services.contains(&service.to_string())
    }

    /// Get effective upstream servers
    pub fn effective_upstreams(&self, global_upstreams: &[String]) -> Vec<String> {
        if self.upstream_servers.is_empty() {
            global_upstreams.to_vec()
        } else {
            self.upstream_servers.clone()
        }
    }

    /// Check schedule
    pub fn check_schedule(&self, now: chrono::DateTime<chrono::FixedOffset>) -> bool {
        if let Some(schedule) = &self.schedule {
            if !schedule.enabled {
                return true;
            }

            let weekday = now.weekday().num_days_from_sunday() as u8;
            let time = now.time();

            for rule in &schedule.rules {
                if rule.days.contains(&weekday) {
                    if let (Ok(start), Ok(end)) = (
                        chrono::NaiveTime::parse_from_str(&rule.start, "%H:%M"),
                        chrono::NaiveTime::parse_from_str(&rule.end, "%H:%M"),
                    ) {
                        if time >= start && time < end {
                            return match rule.action {
                                ScheduleAction::Block => false,
                                ScheduleAction::ParentalControl => true, // Enable parental control
                                ScheduleAction::Allow => true,
                                ScheduleAction::Custom(_) => true,
                            };
                        }
                    }
                }
            }
        }

        true
    }
}

/// Match an exact domain or a real subdomain (not a partial label).
fn domain_matches(domain: &str, pattern: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() {
        return false;
    }
    domain == pattern || domain.ends_with(&format!(".{pattern}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_policy_default() {
        let policy = ClientPolicy::default();
        assert!(policy.use_global);
        assert!(policy.filtering);
        assert!(!policy.parental_control);
    }

    #[test]
    fn test_domain_allowed() {
        let mut policy = ClientPolicy::default();
        policy.allowed_domains.push("example.com".to_string());
        policy.blocked_domains.push("bad.com".to_string());

        assert!(policy.is_domain_allowed("example.com"));
        assert!(policy.is_domain_allowed("sub.example.com"));
        assert!(!policy.is_domain_allowed("bad.com"));
        assert!(!policy.is_domain_allowed("sub.bad.com"));
    }

    #[test]
    fn test_domain_matching_requires_a_label_boundary() {
        let mut policy = ClientPolicy::default();
        policy.blocked_domains.push("example.com".to_string());

        assert!(policy.is_domain_allowed("notexample.com"));
        assert!(!policy.is_domain_allowed("sub.example.com"));
    }

    #[test]
    fn test_explicit_allow_overrides_blocked_domain() {
        let mut policy = ClientPolicy::default();
        policy.blocked_domains.push("example.com".to_string());
        policy.allowed_domains.push("safe.example.com".to_string());

        assert!(policy.is_explicitly_allowed("safe.example.com"));
        assert!(policy.is_domain_allowed("safe.example.com"));
        assert!(!policy.is_domain_allowed("other.example.com"));
    }
}
