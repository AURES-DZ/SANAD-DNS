//! UDP DNS Server Implementation

use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::codec::Decoder;
use tracing::{error, info, warn};

use crate::codec::DnsUdpCodec;
use crate::dns_message::is_valid_query;
use crate::{build_error_response, DnsProtocol, DnsRequest, DnsServer, RequestHandler};
use hickory_proto::op::ResponseCode;

/// Hard ceiling on concurrent UDP queries handled by one server. The queue
/// is bounded so a flood cannot spawn unbounded tasks.
const MAX_INFLIGHT_UDP: usize = 1024;

/// UDP Server configuration
#[derive(Debug, Clone)]
pub struct UdpServerConfig {
    pub bind_addr: SocketAddr,
    pub max_packet_size: usize,
    pub worker_count: usize,
    pub request_timeout: Duration,
}

/// UDP DNS Server
pub struct UdpServer {
    config: UdpServerConfig,
    handler: Arc<dyn RequestHandler>,
    socket: Option<Arc<UdpSocket>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    worker_handles: Vec<JoinHandle<()>>,
}

impl UdpServer {
    pub fn new(config: UdpServerConfig, handler: Arc<dyn RequestHandler>) -> Self {
        Self {
            config,
            handler,
            socket: None,
            shutdown_tx: None,
            worker_handles: Vec::new(),
        }
    }

    pub async fn bind(&mut self) -> Result<()> {
        let socket = UdpSocket::bind(self.config.bind_addr)
            .await
            .context("Failed to bind UDP socket")?;

        let local_addr = socket.local_addr()?;
        info!("UDP DNS server listening on {}", local_addr);

        self.socket = Some(Arc::new(socket));
        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsServer for UdpServer {
    async fn bind(&mut self) -> Result<()> {
        UdpServer::bind(self).await
    }

    async fn start(&mut self) -> Result<()> {
        let socket = self.socket.as_ref().context("Server not bound")?.clone();

        let handler = self.handler.clone();
        let config = self.config.clone();
        let in_flight = Arc::new(Semaphore::new(MAX_INFLIGHT_UDP));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; config.max_packet_size];

            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("UDP server shutdown requested");
                        break;
                    }
                    result = socket.recv_from(&mut buf) => {
                        match result {
                            Ok((len, client_addr)) => {
                                let data = &buf[..len];

                                // Parse message
                                let mut bytes = bytes::BytesMut::from(data);
                                let request_msg = match DnsUdpCodec.decode(&mut bytes) {
                                    Ok(Some(msg)) => msg,
                                    Ok(None) => continue,
                                    Err(e) => {
                                        warn!("Failed to parse DNS query from {}: {}", client_addr, e);
                                        continue;
                                    }
                                };

                                // Validate query
                                if !is_valid_query(&request_msg) {
                                    warn!("Invalid DNS query from {}", client_addr);
                                    let error_resp = build_error_response(&request_msg, ResponseCode::FormErr);
                                    let response_data = crate::dns_message::serialize_message(&error_resp).unwrap_or_default();
                                    let _ = socket.send_to(&response_data, client_addr).await;
                                    continue;
                                }

                                // Create request context
                                let request = DnsRequest {
                                    message: request_msg,
                                    protocol: DnsProtocol::Udp,
                                    client_addr,
                                    local_addr: socket.local_addr().unwrap_or(config.bind_addr),
                                    tls_verified: false,
                                    ecs: None,
                                };

                                // Handle request
                                let permit = match in_flight.clone().try_acquire_owned() {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        warn!(
                                            "UDP concurrency limit reached; dropping query from {}",
                                            client_addr
                                        );
                                        continue;
                                    }
                                };
                                let handler = handler.clone();
                                let socket = socket.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let response = handler.handle(request).await;

                                    // Serialize response
                                    let response_data = crate::dns_message::serialize_message(&response.message).unwrap_or_default();

                                    // Send response
                                    if let Err(e) = socket.send_to(&response_data, client_addr).await {
                                        warn!("Failed to send UDP response to {}: {}", client_addr, e);
                                    }
                                });
                            }
                            Err(e) => {
                                error!("UDP recv error: {}", e);
                            }
                        }
                    }
                }
            }
        });

        self.worker_handles.push(handle);
        Ok(())
    }

    async fn stop(&mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }

        for handle in self.worker_handles.drain(..) {
            handle.await?;
        }

        info!("UDP server stopped");
        Ok(())
    }

    fn local_addr(&self) -> SocketAddr {
        self.socket
            .as_ref()
            .map(|s| s.local_addr().unwrap())
            .unwrap_or(self.config.bind_addr)
    }

    fn protocol(&self) -> DnsProtocol {
        DnsProtocol::Udp
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        if self.shutdown_tx.is_some() {
            let _ = self.shutdown_tx.take().unwrap().send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn test_udp_server_config() {
        let config = UdpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 53),
            max_packet_size: 4096,
            worker_count: 4,
            request_timeout: Duration::from_secs(5),
        };

        assert_eq!(config.bind_addr.port(), 53);
        assert_eq!(config.max_packet_size, 4096);
    }
}
