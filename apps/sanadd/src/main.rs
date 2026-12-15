//! SANAD-DNS Daemon
//!
//! Main entry point for the SANAD-DNS server.

use anyhow::{Context, Result};
use clap::Parser;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
use tracing::{error, info};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use config_engine::{ConfigLoader, ConfigValidator, ConfigWatcher, SanadConfig};
use dns_engine::SanadDnsEngine;
use dns_protocol::{
    build_server_config_rustls, build_server_config_tokio, DnsServerManager, DohServer,
    DohServerConfig, DoqServer, DoqServerConfig, DotServer, DotServerConfig, TcpServer,
    TcpServerConfig, UdpServer, UdpServerConfig,
};
use management_api::{start_server as start_mgmt_api, ApiState};

#[derive(Parser, Debug)]
#[command(name = "sanadd", version, about = "SANAD-DNS Daemon")]
struct Args {
    /// Configuration file path
    #[arg(short, long, default_value = "/etc/sanad-dns/sanad.yaml")]
    config: String,

    /// Run in foreground (don't daemonize)
    #[arg(short, long)]
    foreground: bool,

    /// Validate configuration and exit
    #[arg(long)]
    validate: bool,

    /// Print configuration and exit
    #[arg(long)]
    print_config: bool,

    /// Log level
    #[arg(short, long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args.log_level)?;

    info!("Starting SANAD-DNS v{}", env!("CARGO_PKG_VERSION"));

    // Load configuration
    let config = load_config(&args.config).await?;

    if args.validate {
        validate_config(&config)?;
        info!("Configuration is valid");
        return Ok(());
    }

    if args.print_config {
        print_config(&config);
        return Ok(());
    }

    // Create DNS engine
    let engine = Arc::new(SanadDnsEngine::new(config.clone()).await?);
    info!("DNS engine initialized");

    // Create API state
    let api_state = ApiState {
        config: Arc::new(tokio::sync::RwLock::new(config.clone())),
        engine: engine.clone(),
        cache: engine.cache(),
        filter_engine: engine.filter_engine(),
        policy_engine: engine.policy_engine(),
        query_logger: engine.query_logger(),
        diagnostic: None,
    };

    // Start servers
    let mut server_manager = DnsServerManager::new();

    // Pending-request cap per client subnet, from the existing
    // dns.ratelimit block when configured; the safe protocol default
    // otherwise. 0 in config means unlimited.
    let max_pending_per_subnet = config
        .dns
        .ratelimit
        .as_ref()
        .map(|r| r.max_pending_per_subnet as usize)
        .unwrap_or(dns_protocol::guard::DEFAULT_MAX_PENDING_PER_SUBNET);

    // UDP Server
    let udp_config = UdpServerConfig {
        bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.port).parse()?,
        max_packet_size: 4096,
        worker_count: 4,
        request_timeout: Duration::from_secs(5),
        max_pending_per_subnet,
    };
    let udp_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
    server_manager.add_server(Box::new(UdpServer::new(udp_config, udp_handler)));

    // TCP Server
    let tcp_config = TcpServerConfig {
        bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.port).parse()?,
        max_packet_size: 4096,
        max_connections: 1000,
        request_timeout: Duration::from_secs(10),
        keepalive: Some(Duration::from_secs(30)),
        max_pending_per_subnet,
    };
    let tcp_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
    server_manager.add_server(Box::new(TcpServer::new(tcp_config, tcp_handler)));

    // DoH Server (if enabled)
    if config.dns.enable_doh {
        let doh_tls = config
            .dns
            .doh
            .tls_config
            .as_ref()
            .context("DoH is enabled but tls_config is missing (required for DoH)")?;
        // DoH terminates TLS with tokio-rustls (like DoT): the workspace
        // rustls 0.23 config cannot drive tokio_rustls::TlsAcceptor, which
        // carries rustls 0.21 (see tls_config.rs).
        let doh_tls_config_arc = build_server_config_tokio(doh_tls)
            .context("Failed to build DoH TLS config from certificates")?;

        let doh_config = DohServerConfig {
            bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.doh.port).parse()?,
            path: config.dns.doh.path.clone(),
            max_body_size: 65536,
            request_timeout: Duration::from_secs(10),
            enable_json: true,
            tls_config: Some(doh_tls_config_arc),
            max_pending_per_subnet,
        };
        let doh_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
        server_manager.add_server(Box::new(DohServer::new(doh_config, doh_handler)));
        info!(
            "DoH server configured on {}:{}",
            config.dns.listen_address, config.dns.doh.port
        );
    }

    // DoT Server (if enabled)
    if config.dns.enable_dot {
        let dot_tls = config
            .dns
            .dot
            .tls_config
            .as_ref()
            .context("DoT is enabled but tls_config is missing (required for DoT)")?;
        let dot_tls_config = build_server_config_tokio(dot_tls)
            .context("Failed to build DoT TLS config from certificates")?;

        let dot_config = DotServerConfig {
            bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.dot.port).parse()?,
            tls_config: dot_tls_config,
            max_packet_size: 4096,
            max_connections: 1000,
            request_timeout: Duration::from_secs(10),
            keepalive: Some(Duration::from_secs(30)),
            max_pending_per_subnet,
        };
        let dot_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
        server_manager.add_server(Box::new(DotServer::new(dot_config, dot_handler)));
        info!(
            "DoT server configured on {}:{}",
            config.dns.listen_address, config.dns.dot.port
        );
    }

    // DoQ Server (if enabled)
    if config.dns.enable_doq {
        let doq_tls = config
            .dns
            .doq
            .tls_config
            .as_ref()
            .context("DoQ is enabled but tls_config is missing (required for DoQ)")?;
        let doq_tls_config = build_server_config_rustls(doq_tls)
            .context("Failed to build DoQ TLS config from certificates")?;

        let doq_config = DoqServerConfig {
            bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.doq.port).parse()?,
            tls_config: doq_tls_config,
            max_packet_size: 4096,
            max_connections: 1000,
            request_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(10),
            max_pending_per_subnet,
        };
        let doq_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
        server_manager.add_server(Box::new(DoqServer::new(doq_config, doq_handler)));
        info!(
            "DoQ server configured on {}:{}",
            config.dns.listen_address, config.dns.doq.port
        );
    }

    // Start DNS servers
    server_manager.start_all().await?;
    info!("DNS servers started");

    // Start management API
    if config.http.enabled {
        let mgmt_config = config.http.clone();
        let api_state_clone = api_state.clone();
        tokio::spawn(async move {
            if let Err(e) = start_mgmt_api(mgmt_config, api_state_clone).await {
                error!("Management API error: {}", e);
            }
        });
        info!(
            "Management API started on {}:{}",
            config.http.listen_address, config.http.port
        );
    }

    // Start config watcher
    let config_watcher = ConfigWatcher::new(&args.config).with_debounce(500);
    let _engine_clone = engine.clone();
    tokio::spawn(async move {
        if let Err(e) = config_watcher.watch().await {
            error!("Config watcher error: {}", e);
        }
    });

    // Handle shutdown signals
    let _shutdown = async {
        signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
        info!("Shutdown signal received");
    };

    #[cfg(unix)]
    let _shutdown = async {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install signal handler");
        tokio::select! {
            _ = signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        info!("Shutdown signal received");
    };

    _shutdown.await;

    // Graceful shutdown
    info!("Shutting down...");
    server_manager.stop_all().await?;
    info!("SANAD-DNS stopped");

    Ok(())
}

fn init_logging(level: &str) -> Result<()> {
    let filter = match level.to_lowercase().as_str() {
        "trace" => "trace",
        "debug" => "debug",
        "info" => "info",
        "warn" => "warn",
        "error" => "error",
        _ => "info",
    };

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(filter))
        .with(tracing_subscriber::fmt::layer())
        .init();

    Ok(())
}

async fn load_config(path: &str) -> Result<SanadConfig> {
    let loader = ConfigLoader::new();
    let config = loader
        .load(path)
        .await
        .context(format!("Failed to load config from {}", path))?;

    // Validate
    let validator = ConfigValidator::new();
    validator
        .validate(&config)
        .context("Configuration validation failed")?;

    Ok(config)
}

fn validate_config(config: &SanadConfig) -> Result<()> {
    let validator = ConfigValidator::new();
    validator.validate(config)
}

fn print_config(config: &SanadConfig) {
    println!("{}", serde_yaml::to_string(config).unwrap());
}
