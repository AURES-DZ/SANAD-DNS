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
    /// Max concurrently pending requests per client subnet (IPv4 /24,
    /// IPv6 /64); excess requests get a small REFUSED. 0 = unlimited.
    pub max_pending_per_subnet: usize,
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
    async fn start(&mut self) -> Result<()> {
        let listener = self.listener.take().context("Server not bound")?;

        let handler = self.handler.clone();
        let config = self.config.clone();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let limiter = crate::guard::PendingLimiter::new(config.max_pending_per_subnet);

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
                                // Check connection limit
                                // In production, use a semaphore

                                let handler = handler.clone();
                                let config = config.clone();
                                let limiter = limiter.clone();

                                tokio::spawn(async move {
                                    if let Err(e) = handle_connection(stream, client_addr, handler, config, limiter).await {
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
    limiter: Arc<crate::guard::PendingLimiter>,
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

        // Handle request (ANY and over-limit pending requests are refused
        // inside handle_guarded, before the handler runs)
        let response = crate::guard::handle_guarded(&handler, &limiter, request).await;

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
    use hickory_proto::rr::RecordType;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_tcp_server_config() {
        let config = TcpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 53),
            max_packet_size: 4096,
            max_connections: 1000,
            request_timeout: Duration::from_secs(10),
            keepalive: Some(Duration::from_secs(30)),
            max_pending_per_subnet: 256,
        };

        assert_eq!(config.bind_addr.port(), 53);
        assert_eq!(config.max_connections, 1000);
    }

    struct CountingHandler {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::RequestHandler for CountingHandler {
        async fn handle(&self, request: DnsRequest) -> crate::DnsResponse {
            self.calls.fetch_add(1, Ordering::SeqCst);
            crate::DnsResponse {
                message: build_error_response(&request.message, ResponseCode::NoError),
                protocol: DnsProtocol::Tcp,
                elapsed: Duration::ZERO,
                from_cache: false,
                dnssec_validated: false,
            }
        }
    }

    fn wire_query(id: u16, record_type: RecordType) -> Vec<u8> {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            record_type,
        ));
        serialize_message(&query).unwrap()
    }

    async fn write_framed(stream: &mut TcpStream, wire: &[u8]) -> anyhow::Result<()> {
        let len = (wire.len() as u16).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(wire).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn read_framed(stream: &mut TcpStream) -> Message {
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf))
            .await
            .expect("timed out reading TCP response length")
            .unwrap();
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .expect("timed out reading TCP response")
            .unwrap();
        parse_message(&buf).unwrap()
    }

    #[tokio::test]
    async fn test_tcp_any_query_refused_then_normal_query_passes() {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn crate::RequestHandler> = Arc::new(CountingHandler {
            calls: Arc::clone(&calls),
        });
        let config = TcpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            max_packet_size: 4096,
            max_connections: 100,
            request_timeout: Duration::from_secs(10),
            keepalive: None,
            max_pending_per_subnet: 256,
        };
        let mut server = TcpServer::new(config, handler);
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let mut stream = TcpStream::connect(addr).await.unwrap();

        // ANY (QTYPE 255): refused before the handler runs.
        write_framed(&mut stream, &wire_query(0xAAAA, RecordType::ANY))
            .await
            .unwrap();
        let response = read_framed(&mut stream).await;
        assert_eq!(response.metadata.id, 0xAAAA);
        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        assert!(response.answers.is_empty());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "ANY must not reach the handler"
        );

        // Normal query under the limit passes on the same connection.
        write_framed(&mut stream, &wire_query(0xAAAB, RecordType::A))
            .await
            .unwrap();
        let response = read_framed(&mut stream).await;
        assert_eq!(response.metadata.id, 0xAAAB);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        drop(stream);
        server.stop().await.unwrap();
    }
}
