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
    DnsServerManager, DohServer, DohServerConfig, TcpServer, TcpServerConfig, UdpServer,
    UdpServerConfig,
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
        started_at: std::time::Instant::now(),
    };

    // Start servers
    let mut server_manager = DnsServerManager::new();

    // UDP Server
    let udp_config = UdpServerConfig {
        bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.port).parse()?,
        max_packet_size: 4096,
        worker_count: 4,
        request_timeout: Duration::from_secs(5),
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
    };
    let tcp_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
    server_manager.add_server(Box::new(TcpServer::new(tcp_config, tcp_handler)));

    // DoH Server (if enabled)
    if config.dns.enable_doh {
        let doh_config = DohServerConfig {
            bind_addr: format!("{}:{}", config.dns.listen_address, config.dns.port + 1).parse()?, // 443 typically
            path: "/dns-query".to_string(),
            max_body_size: 65536,
            request_timeout: Duration::from_secs(10),
            enable_json: true,
            tls_config: None, // Would load from config
        };
        let doh_handler = engine.clone() as Arc<dyn dns_protocol::RequestHandler>;
        server_manager.add_server(Box::new(DohServer::new(doh_config, doh_handler)));
    }

    // DoT Server (if enabled)
    if config.dns.enable_dot {
        // Would load TLS config
    }

    // DoQ Server (if enabled)
    if config.dns.enable_doq {
        // Would load TLS config
    }

    // Start DNS servers
    server_manager.start_all().await?;
    info!("DNS servers started");

    // Start management API
    if config.http.enabled {
        if management_api::auth::resolve_token(&config.http).is_none() {
            error!(
                "Management API is enabled but has no token; set SANAD_API_TOKEN or \
                 http.authToken. Refusing to start it."
            );
        } else {
            let mgmt_config = config.http.clone();
            let api_state_clone = api_state.clone();
            tokio::spawn(async move {
                if let Err(e) = start_mgmt_api(mgmt_config, api_state_clone).await {
                    error!("Management API error: {}", e);
                }
            });
            info!(
                "Management API starting on {}:{}",
                config.http.listen_address, config.http.port
            );
        }
    }

    // Start config watcher
    let config_watcher = ConfigWatcher::new(&args.config).with_debounce(500);
    let mut reload_rx = config_watcher.subscribe();
    tokio::spawn(async move {
        if let Err(e) = config_watcher.watch().await {
            error!("Config watcher error: {}", e);
        }
    });

    // Handle shutdown signals and apply validated configuration changes.
    let shutdown = async {
        #[cfg(unix)]
        {
            let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("Failed to install signal handler");
            tokio::select! {
                _ = signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = signal::ctrl_c().await;
        }
        info!("Shutdown signal received");
    };
    tokio::pin!(shutdown);

    // The watcher sends the already-loaded configuration once on startup.
    // The engine was built from that same config, so skip the duplicate work.
    let mut first_reload = true;

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            result = reload_rx.recv() => {
                match result {
                    Ok(new_config) => {
                        if first_reload {
                            first_reload = false;
                            continue;
                        }
                        match engine.reload_config(new_config).await {
                            Ok(()) => info!("Applied configuration reload"),
                            Err(e) => error!("Configuration reload failed: {}", e),
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        error!("Config watcher lagged; skipped {} events", skipped);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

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
