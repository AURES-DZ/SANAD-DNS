//! TCP DNS Server Implementation

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::dns_message::{is_valid_query, parse_message, serialize_message};
use crate::{build_error_response, DnsProtocol, DnsRequest, DnsServer};

/// TCP Server configuration
#[derive(Debug, Clone)]
pub struct TcpServerConfig {
    pub bind_addr: SocketAddr,
    pub max_packet_size: usize,
    pub max_connections: usize,
    pub request_timeout: Duration,
    pub keepalive: Option<Duration>,
}

/// TCP DNS Server
pub struct TcpServer {
    config: TcpServerConfig,
    handler: Arc<dyn crate::RequestHandler>,
    listener: Option<TcpListener>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    worker_handles: Vec<JoinHandle<()>>,
}

impl TcpServer {
    pub fn new(config: TcpServerConfig, handler: Arc<dyn crate::RequestHandler>) -> Self {
        Self {
            config,
            handler,
            listener: None,
            shutdown_tx: None,
            worker_handles: Vec::new(),
        }
    }

    pub async fn bind(&mut self) -> Result<()> {
        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .context("Failed to bind TCP listener")?;

        let local_addr = listener.local_addr()?;
        info!("TCP DNS server listening on {}", local_addr);

        self.listener = Some(listener);
        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsServer for TcpServer {
    async fn bind(&mut self) -> Result<()> {
        TcpServer::bind(self).await
    }

    async fn start(&mut self) -> Result<()> {
        let listener = self.listener.take().context("Server not bound")?;

        let handler = self.handler.clone();
        let config = self.config.clone();
        let connection_limit = Arc::new(tokio::sync::Semaphore::new(
            self.config.max_connections.max(1),
        ));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("TCP server shutdown requested");
                        break;
                    }
                    result = listener.accept() => {
                        match result {
                            Ok((stream, client_addr)) => {
                                let permit = match connection_limit.clone().try_acquire_owned() {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        warn!(
                                            "TCP connection limit ({}) reached; dropping {}",
                                            config.max_connections, client_addr
                                        );
                                        drop(stream);
                                        continue;
                                    }
                                };

                                let handler = handler.clone();
                                let config = config.clone();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_connection(stream, client_addr, handler, config).await {
                                        warn!("TCP connection error from {}: {}", client_addr, e);
                                    }
                                });
                            }
                            Err(e) => {
                                error!("TCP accept error: {}", e);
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

        info!("TCP server stopped");
        Ok(())
    }

    fn local_addr(&self) -> SocketAddr {
        self.listener
            .as_ref()
            .map(|l| l.local_addr().unwrap())
            .unwrap_or(self.config.bind_addr)
    }

    fn protocol(&self) -> DnsProtocol {
        DnsProtocol::Tcp
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    client_addr: SocketAddr,
    handler: Arc<dyn crate::RequestHandler>,
    config: TcpServerConfig,
) -> Result<()> {
    // Set timeouts
    if config.keepalive.is_some() {
        let _ = stream.set_nodelay(true);
    }

    let mut buf = vec![0u8; config.max_packet_size];

    loop {
        // Read length prefix
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(config.request_timeout, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Ok(()); // Client closed connection
                }
                return Err(e.into());
            }
            Err(_) => {
                return Err(anyhow::anyhow!("Read timeout"));
            }
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len > config.max_packet_size {
            return Err(anyhow::anyhow!("Message too large: {}", msg_len));
        }

        // Read message
        buf.resize(msg_len, 0);
        tokio::time::timeout(config.request_timeout, stream.read_exact(&mut buf))
            .await
            .context("Read timeout")??;

        // The two-byte length prefix was already consumed above.
        let request_msg = match parse_message(&buf) {
            Ok(msg) => msg,
            Err(e) => {
                warn!("Failed to parse DNS query from {}: {}", client_addr, e);
                let error_resp = build_error_response(
                    &Message::new(0, MessageType::Response, OpCode::Query),
                    ResponseCode::FormErr,
                );
                send_response(&mut stream, &error_resp).await?;
                continue;
            }
        };

        // Validate query
        if !is_valid_query(&request_msg) {
            warn!("Invalid DNS query from {}", client_addr);
            let error_resp = build_error_response(&request_msg, ResponseCode::FormErr);
            send_response(&mut stream, &error_resp).await?;
            continue;
        }

        // Create request context
        let request = DnsRequest {
            message: request_msg,
            protocol: DnsProtocol::Tcp,
            client_addr,
            local_addr: stream.local_addr().unwrap_or(config.bind_addr),
            tls_verified: false,
            ecs: None,
        };

        // Handle request
        let response = handler.handle(request).await;

        // Send response
        send_response(&mut stream, &response.message).await?;
    }
}

async fn send_response(stream: &mut TcpStream, response: &Message) -> Result<()> {
    let data = serialize_message(response)?;
    let len = (data.len() as u16).to_be_bytes();

    stream.write_all(&len).await?;
    stream.write_all(&data).await?;
    stream.flush().await?;

    Ok(())
}

impl Drop for TcpServer {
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
    fn test_tcp_server_config() {
        let config = TcpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 53),
            max_packet_size: 4096,
            max_connections: 1000,
            request_timeout: Duration::from_secs(10),
            keepalive: Some(Duration::from_secs(30)),
        };

        assert_eq!(config.bind_addr.port(), 53);
        assert_eq!(config.max_connections, 1000);
    }
}
