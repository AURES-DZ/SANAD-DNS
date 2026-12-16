//! SANAD-DNS Configuration Models
//!
//! Compatible with AdGuardHome.yaml format for seamless migration.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Main SANAD-DNS configuration structure
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SanadConfig {
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub filtering: FilteringConfig,
    #[serde(default)]
    pub query_log: QueryLogConfig,
    #[serde(default)]
    pub statistics: StatisticsConfig,
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
    #[serde(default)]
    pub blocked_services: Vec<BlockedServiceConfig>,
    #[serde(default)]
    pub safe_search: SafeSearchConfig,
    #[serde(default)]
    pub parental_control: ParentalControlConfig,
    #[serde(default)]
    pub dhcp: DhcpConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub http3: Http3Config,
}

/// DoH (DNS over HTTPS) Server Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DohConfig {
    #[serde(default = "default_doh_port")]
    pub port: u16,
    #[serde(default = "default_doh_path")]
    pub path: String,
    #[serde(default)]
    pub tls_config: Option<TlsConfig>,
}

/// DoT (DNS over TLS) Server Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DotConfig {
    #[serde(default = "default_dot_port")]
    pub port: u16,
    #[serde(default)]
    pub tls_config: Option<TlsConfig>,
}

/// DoQ (DNS over QUIC) Server Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoqConfig {
    #[serde(default = "default_doq_port")]
    pub port: u16,
    #[serde(default)]
    pub tls_config: Option<TlsConfig>,
}

fn default_doh_port() -> u16 {
    443
}

fn default_doh_path() -> String {
    "/dns-query".to_string()
}

fn default_dot_port() -> u16 {
    853
}

fn default_doq_port() -> u16 {
    853
}

/// DNS Server Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsConfig {
    pub listen_address: String,
    pub port: u16,
    #[serde(default)]
    pub upstream_servers: Vec<UpstreamConfig>,
    #[serde(default = "default_upstream_selection")]
    pub upstream_selection: UpstreamSelection,
    #[serde(default = "default_cache_size_mb")]
    pub cache_size_mb: u64,
    #[serde(default)]
    pub cache_enabled: bool,
    #[serde(default)]
    pub enable_dnssec: bool,
    #[serde(default)]
    pub dnssec_validation_mode: DnssecValidationMode,
    #[serde(default)]
    pub enable_doh: bool,
    #[serde(default)]
    pub doh: DohConfig,
    #[serde(default)]
    pub enable_dot: bool,
    #[serde(default)]
    pub dot: DotConfig,
    #[serde(default)]
    pub enable_doq: bool,
    #[serde(default)]
    pub doq: DoqConfig,
    #[serde(default)]
    pub enable_dnscrypt: bool,
    #[serde(default)]
    pub ratelimit: Option<RateLimitConfig>,
    #[serde(default)]
    pub rebinding_protection: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    #[serde(default)]
    pub disallowed_clients: Vec<String>,

    /// TTL and serve-stale policy (RFC 8767)
    #[serde(default)]
    pub ttl_policy: Option<TtlPolicyConfig>,
    /// Negative cache ceiling configuration
    #[serde(default)]
    pub negative_cache: Option<NegativeCacheConfig>,
}

fn default_upstream_selection() -> UpstreamSelection {
    UpstreamSelection::Parallel
}

fn default_cache_size_mb() -> u64 {
    64
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            port: default_doh_port(),
            path: default_doh_path(),
            tls_config: None,
        }
    }
}

impl Default for DotConfig {
    fn default() -> Self {
        Self {
            port: default_dot_port(),
            tls_config: None,
        }
    }
}

impl Default for DoqConfig {
    fn default() -> Self {
        Self {
            port: default_doq_port(),
            tls_config: None,
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen_address: "0.0.0.0".to_string(),
            port: 53,
            upstream_servers: vec![
                UpstreamConfig::new("8.8.8.8"),
                UpstreamConfig::new("8.8.4.4"),
                UpstreamConfig::new("1.1.1.1"),
                UpstreamConfig::new("1.0.0.1"),
            ],
            upstream_selection: UpstreamSelection::Parallel,
            cache_size_mb: 64,
            cache_enabled: true,
            enable_dnssec: false,
            dnssec_validation_mode: DnssecValidationMode::None,
            enable_doh: true,
            doh: DohConfig::default(),
            enable_dot: true,
            dot: DotConfig::default(),
            enable_doq: true,
            doq: DoqConfig::default(),
            enable_dnscrypt: false,
            ratelimit: None,
            rebinding_protection: true,
            allowed_clients: Vec::new(),
            disallowed_clients: Vec::new(),
            ttl_policy: None,
            negative_cache: None,
        }
    }
}

/// Upstream DNS Server Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamConfig {
    pub address: String,
    #[serde(default = "default_protocol")]
    pub protocol: UpstreamProtocol,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default)]
    pub tls_config: Option<TlsClientConfig>,
    #[serde(default)]
    pub http_config: Option<HttpUpstreamConfig>,
    #[serde(default)]
    pub bootstrap: Vec<IpAddr>,
}

fn default_protocol() -> UpstreamProtocol {
    UpstreamProtocol::Udp
}

fn default_weight() -> u32 {
    1
}

impl UpstreamConfig {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            protocol: UpstreamProtocol::Udp,
            weight: 1,
            tls_config: None,
            http_config: None,
            bootstrap: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Dnscrypt,
}

impl std::fmt::Display for UpstreamProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamProtocol::Udp => write!(f, "udp"),
            UpstreamProtocol::Tcp => write!(f, "tcp"),
            UpstreamProtocol::Tls => write!(f, "tls"),
            UpstreamProtocol::Https => write!(f, "https"),
            UpstreamProtocol::Quic => write!(f, "quic"),
            UpstreamProtocol::Dnscrypt => write!(f, "dnscrypt"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsClientConfig {
    #[serde(default)]
    pub verify_hostname: bool,
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub cert_file: Option<String>,
    #[serde(default)]
    pub key_file: Option<String>,
    #[serde(default = "default_tls_version")]
    pub min_version: String,
}

fn default_tls_version() -> String {
    "1.3".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUpstreamConfig {
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default = "default_http_timeout")]
    pub timeout_secs: u64,
}

fn default_http_timeout() -> u64 {
    10
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamSelection {
    #[default]
    Parallel,
    Fastest,
    Random,
    Ordered,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnssecValidationMode {
    #[default]
    None,
    Validate,
    ValidateStrict,
}

/// Filtering Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilteringConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub protection: bool,
    #[serde(default)]
    pub parental_control: ParentalControlFilterConfig,
    #[serde(default)]
    pub safe_search: SafeSearchFilterConfig,
    #[serde(default = "default_blocked_response_ttl")]
    pub blocked_response_ttl: u32,
    #[serde(default)]
    pub custom_rules: Vec<FilterRuleConfig>,
    #[serde(default)]
    pub filter_lists: Vec<FilterListConfig>,
    #[serde(default)]
    pub allow_lists: Vec<FilterListConfig>,
    #[serde(default)]
    pub rewrite_rules: Vec<RewriteRuleConfig>,
}

fn default_true() -> bool {
    true
}

fn default_blocked_response_ttl() -> u32 {
    10
}

impl Default for FilteringConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            protection: true,
            parental_control: ParentalControlFilterConfig::default(),
            safe_search: SafeSearchFilterConfig::default(),
            blocked_response_ttl: 10,
            custom_rules: Vec::new(),
            filter_lists: Vec::new(),
            allow_lists: Vec::new(),
            rewrite_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterRuleConfig {
    pub rule_type: FilterRuleType,
    pub pattern: String,
    pub action: FilterAction,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterRuleType {
    Domain,
    Url,
    Hosts,
    Cosmetic,
    Regex,
    Wildcard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterAction {
    Block,
    Allow,
    Redirect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterListConfig {
    pub name: String,
    pub url: Option<String>,
    pub path: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub update_interval_hours: u32,
    #[serde(default)]
    pub format: FilterListFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FilterListFormat {
    #[default]
    AdGuard,
    Hosts,
    Domain,
    Regex,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RewriteRuleConfig {
    pub domain: String,
    pub answer: String,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ParentalControlFilterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub safe_search: bool,
    #[serde(default)]
    pub blocked_categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SafeSearchFilterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub enforce_google: bool,
    #[serde(default)]
    pub enforce_bing: bool,
    #[serde(default)]
    pub enforce_youtube: bool,
    #[serde(default)]
    pub enforce_duckduckgo: bool,
}

/// Query Logging Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryLogConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default = "default_max_size_mb")]
    pub max_size_mb: u64,
    #[serde(default)]
    pub anonymize_clients: bool,
    #[serde(default)]
    pub log_blocked: bool,
    #[serde(default)]
    pub log_allowed: bool,
    #[serde(default)]
    pub log_cached: bool,
}

fn default_retention_days() -> u32 {
    30
}

fn default_max_size_mb() -> u64 {
    100
}

impl Default for QueryLogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/var/log/sanad-dns/query.log".to_string(),
            retention_days: 30,
            max_size_mb: 100,
            anonymize_clients: false,
            log_blocked: true,
            log_allowed: true,
            log_cached: true,
        }
    }
}

/// Statistics Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatisticsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
}

fn default_interval_secs() -> u64 {
    60
}

impl Default for StatisticsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/var/lib/sanad-dns/statistics".to_string(),
            retention_days: 365,
            interval_secs: 60,
        }
    }
}

/// Client Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    pub name: String,
    #[serde(default)]
    pub ids: Vec<ClientIdentifier>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub policy: ClientPolicyConfig,
    #[serde(default)]
    pub schedule: Option<ScheduleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientIdentifier {
    pub identifier_type: ClientIdentifierType,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientIdentifierType {
    Ip,
    Ipv6,
    Mac,
    Dhcp,
    ClientId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPolicyConfig {
    #[serde(default)]
    pub use_global: bool,
    #[serde(default)]
    pub filtering: bool,
    #[serde(default)]
    pub parental_control: bool,
    #[serde(default)]
    pub safe_search: bool,
    #[serde(default)]
    pub blocked_services: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub upstream_servers: Vec<String>,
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

/// Blocked Service Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedServiceConfig {
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}

impl Default for BlockedServiceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            domains: Vec::new(),
            enabled: true,
        }
    }
}

/// Safe Search Configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SafeSearchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub enforce_google: bool,
    #[serde(default)]
    pub enforce_bing: bool,
    #[serde(default)]
    pub enforce_youtube: bool,
    #[serde(default)]
    pub enforce_duckduckgo: bool,
    #[serde(default)]
    pub enforce_yandex: bool,
    #[serde(default)]
    pub custom_domains: HashMap<String, String>,
}

/// Parental Control Configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ParentalControlConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub safe_search: bool,
    #[serde(default)]
    pub blocked_categories: Vec<String>,
    #[serde(default)]
    pub allowed_categories: Vec<String>,
    #[serde(default)]
    pub schedules: Vec<ScheduleConfig>,
}

/// Schedule Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleConfig {
    pub name: String,
    #[serde(default)]
    pub days: Vec<String>,
    #[serde(default)]
    pub start_time: String,
    #[serde(default)]
    pub end_time: String,
    #[serde(default)]
    pub timezone: String,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            days: Vec::new(),
            start_time: "00:00".to_string(),
            end_time: "23:59".to_string(),
            timezone: "UTC".to_string(),
        }
    }
}

/// DHCP Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub start_ip: Option<IpAddr>,
    #[serde(default)]
    pub end_ip: Option<IpAddr>,
    #[serde(default)]
    pub lease_time_secs: u32,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    #[serde(default)]
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub domain: Option<String>,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: String::new(),
            start_ip: None,
            end_ip: None,
            lease_time_secs: 86400,
            dns_servers: Vec::new(),
            gateway: None,
            domain: None,
        }
    }
}

/// TLS Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub certificate_path: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default = "default_tls_version")]
    pub min_version: String,
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    #[serde(default)]
    pub client_auth: bool,
    #[serde(default)]
    pub client_ca_path: Option<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            certificate_path: None,
            private_key_path: None,
            min_version: "1.3".to_string(),
            cipher_suites: Vec::new(),
            client_auth: false,
            client_ca_path: None,
        }
    }
}

/// Minimum length for a configured management API bearer token.
///
/// A token that is set (non-empty) but shorter than this is rejected by
/// the config validator instead of silently protecting the API with a
/// guessable secret.
pub const MIN_API_TOKEN_LEN: usize = 16;

/// HTTP Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub listen_address: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub tls_config: Option<TlsConfig>,
    #[serde(default)]
    pub cors_enabled: bool,
    #[serde(default)]
    pub cors_origins: Vec<String>,
    /// Bearer token required by the management API (`Authorization: Bearer <token>`).
    ///
    /// Backward compatible: `None` (field absent) or an empty string means
    /// no token is configured and behavior is unchanged from before this
    /// field existed. That pass-through is only safe under the restricted
    /// defaults kept here -- loopback bind (`127.0.0.1`, see `Default`) and
    /// CORS disabled by default (`cors_enabled = false`, no origins). Never
    /// bind this API to a non-loopback address without setting a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,
}

impl HttpConfig {
    /// The configured API token, if authentication is enabled.
    ///
    /// Returns `None` when no token is set (`None` or empty string), which
    /// preserves the pre-token behavior exactly.
    pub fn configured_api_token(&self) -> Option<&str> {
        self.api_token.as_deref().filter(|token| !token.is_empty())
    }

    /// Whether the management API requires a bearer token.
    pub fn auth_required(&self) -> bool {
        self.configured_api_token().is_some()
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // Restricted default: loopback only. Remote access is never
            // opened by default; binding elsewhere requires an explicit
            // listen_address (and should set api_token).
            listen_address: "127.0.0.1".to_string(),
            port: 8080,
            tls_config: None,
            cors_enabled: false,
            cors_origins: Vec::new(),
            api_token: None,
        }
    }
}

/// HTTP/3 Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Http3Config {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub port: u16,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 443,
        }
    }
}

/// Rate Limit Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitConfig {
    #[serde(default = "default_queries_per_sec")]
    pub queries_per_sec: u32,
    #[serde(default = "default_burst")]
    pub burst: u32,
    #[serde(default)]
    pub per_client: bool,
    /// Max concurrently pending (in-flight) requests per client subnet
    /// (IPv4 /24, IPv6 /64), enforced by the protocol-layer guard in all
    /// transports. `0` disables the pending cap (unlimited). Backward
    /// compatible: configs without this field get the safe default.
    #[serde(default = "default_max_pending_per_subnet")]
    pub max_pending_per_subnet: u32,
}

fn default_queries_per_sec() -> u32 {
    1000
}

fn default_burst() -> u32 {
    2000
}

fn default_max_pending_per_subnet() -> u32 {
    256
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            queries_per_sec: 1000,
            burst: 2000,
            per_client: true,
            max_pending_per_subnet: default_max_pending_per_subnet(),
        }
    }
}

fn default_min_ttl() -> u32 {
    1
}

fn default_max_ttl() -> u32 {
    86400
}

fn default_negative_ttl() -> u32 {
    300
}

fn default_stale_refresh_timeout_ms() -> u64 {
    1800
}

fn default_stale_response_ttl_secs() -> u32 {
    30
}

fn default_stale_failure_throttle_secs() -> u64 {
    300
}

fn default_cname_ttl() -> u32 {
    3600
}

fn default_wildcard_ttl() -> u32 {
    3600
}

fn default_referral_ttl() -> u32 {
    3600
}

/// TTL and serve-stale policy configuration (RFC 8767)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TtlPolicyConfig {
    /// Minimum TTL to enforce (seconds)
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,
    /// Maximum TTL to enforce (seconds)
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,
    /// TTL for negative responses (NXDOMAIN, NODATA) in seconds
    #[serde(default = "default_negative_ttl")]
    pub negative_ttl: u32,
    /// Enable serve-stale (RFC 8767)
    #[serde(default = "default_true")]
    pub serve_stale_enabled: bool,
    /// Maximum stale window in seconds, measured from expiry (insert +
    /// effective TTL), not from insertion. Hard-capped at 604800s (7 days)
    /// in dns-cache. When None, expired entries are never served stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_ttl: Option<u32>,
    /// Maximum time to wait for upstream refresh before serving stale (milliseconds)
    /// This implements the RFC 8767 "stale-while-revalidate" behavior
    #[serde(default = "default_stale_refresh_timeout_ms")]
    pub stale_refresh_timeout_ms: u64,
    /// TTL (seconds) stamped on records served stale (clipped; default 30)
    #[serde(default = "default_stale_response_ttl_secs")]
    pub stale_response_ttl_secs: u32,
    /// Minimum seconds between upstream rechecks for the same key after a
    /// failed stale refresh (default 300)
    #[serde(default = "default_stale_failure_throttle_secs")]
    pub stale_failure_throttle_secs: u64,
    /// TTL for CNAME chains in seconds
    #[serde(default = "default_cname_ttl")]
    pub cname_ttl: u32,
    /// Respect authoritative TTL (don't override)
    #[serde(default = "default_true")]
    pub respect_authoritative: bool,
    /// TTL for wildcard responses
    #[serde(default = "default_wildcard_ttl")]
    pub wildcard_ttl: u32,
    /// TTL for referral responses
    #[serde(default = "default_referral_ttl")]
    pub referral_ttl: u32,
}

// Manual Default mirroring the serde field defaults (and dns-cache's
// TtlPolicy::default()), like RateLimitConfig above: the derived Default
// would zero every numeric field and silently disable serve-stale timers.
impl Default for TtlPolicyConfig {
    fn default() -> Self {
        Self {
            min_ttl: default_min_ttl(),
            max_ttl: default_max_ttl(),
            negative_ttl: default_negative_ttl(),
            serve_stale_enabled: true,
            stale_ttl: Some(86400),
            stale_refresh_timeout_ms: default_stale_refresh_timeout_ms(),
            stale_response_ttl_secs: default_stale_response_ttl_secs(),
            stale_failure_throttle_secs: default_stale_failure_throttle_secs(),
            cname_ttl: default_cname_ttl(),
            respect_authoritative: true,
            wildcard_ttl: default_wildcard_ttl(),
            referral_ttl: default_referral_ttl(),
        }
    }
}

/// Negative cache ceiling configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NegativeCacheConfig {
    /// Maximum number of negative cache entries (0 = unlimited, uses global cache size)
    #[serde(default)]
    pub max_entries: usize,
    /// Maximum memory for negative cache in bytes (0 = unlimited)
    #[serde(default)]
    pub max_memory_bytes: usize,
    /// Maximum TTL for negative entries in seconds (0 = use global negative_ttl)
    #[serde(default)]
    pub max_negative_ttl: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ratelimit_max_pending_defaults_when_field_absent() {
        // Backward-compatible: YAML written before maxPendingPerSubnet
        // existed must still load, with the safe default pending cap.
        let cfg: RateLimitConfig =
            serde_yaml::from_str("queriesPerSec: 10\nburst: 20\nperClient: true\n").unwrap();
        assert_eq!(cfg.queries_per_sec, 10);
        assert_eq!(cfg.max_pending_per_subnet, 256);
    }

    #[test]
    fn test_ratelimit_max_pending_explicit_value_and_zero_unlimited() {
        let cfg: RateLimitConfig = serde_yaml::from_str("maxPendingPerSubnet: 7\n").unwrap();
        assert_eq!(cfg.max_pending_per_subnet, 7);

        let cfg: RateLimitConfig = serde_yaml::from_str("maxPendingPerSubnet: 0\n").unwrap();
        assert_eq!(cfg.max_pending_per_subnet, 0);

        assert_eq!(RateLimitConfig::default().max_pending_per_subnet, 256);
    }

    #[test]
    fn test_ttl_policy_defaults_when_fields_absent() {
        // Serde defaults must mirror dns-cache's TtlPolicy::default():
        // a ttlPolicy block that omits a field keeps the shared default
        // instead of failing to compile/load or falling back to zero.
        let cfg: TtlPolicyConfig = serde_yaml::from_str("{}\n").unwrap();
        assert_eq!(cfg.min_ttl, 1);
        assert_eq!(cfg.max_ttl, 86400);
        assert_eq!(cfg.negative_ttl, 300);
        assert_eq!(cfg.stale_refresh_timeout_ms, 1800);
        assert_eq!(cfg.stale_response_ttl_secs, 30);
        assert_eq!(cfg.stale_failure_throttle_secs, 300);
        // Programmatic Default mirrors the serde defaults.
        let cfg = TtlPolicyConfig::default();
        assert_eq!(cfg.stale_response_ttl_secs, 30);
        assert_eq!(cfg.stale_failure_throttle_secs, 300);
        assert_eq!(cfg.min_ttl, 1);
        assert_eq!(cfg.cname_ttl, 3600);
        assert_eq!(cfg.wildcard_ttl, 3600);
        assert_eq!(cfg.referral_ttl, 3600);
        assert!(cfg.serve_stale_enabled);
        assert!(cfg.respect_authoritative);
    }
}
