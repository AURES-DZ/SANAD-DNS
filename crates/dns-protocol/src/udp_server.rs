//! UDP DNS Server Implementation

use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::codec::Decoder;
use tracing::{error, info, warn};

use crate::codec::DnsUdpCodec;
use crate::dns_message::is_valid_query;
use crate::{build_error_response, DnsProtocol, DnsRequest, DnsServer, RequestHandler};
use hickory_proto::op::ResponseCode;

/// UDP Server configuration
#[derive(Debug, Clone)]
pub struct UdpServerConfig {
    pub bind_addr: SocketAddr,
    pub max_packet_size: usize,
    pub worker_count: usize,
    pub request_timeout: Duration,
    /// Max concurrently pending requests per client subnet (IPv4 /24,
    /// IPv6 /64); excess requests get a small REFUSED. 0 = unlimited.
    pub max_pending_per_subnet: usize,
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
    async fn start(&mut self) -> Result<()> {
        let socket = self.socket.as_ref().context("Server not bound")?.clone();

        let handler = self.handler.clone();
        let config = self.config.clone();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let limiter = crate::guard::PendingLimiter::new(config.max_pending_per_subnet);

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

                                // Anti-amplification bound for this request:
                                // EDNS-advertised payload (512 without EDNS),
                                // capped at the server packet size.
                                let udp_limit =
                                    crate::guard::udp_response_limit(&request.message, config.max_packet_size);

                                // Handle request (ANY and over-limit pending
                                // requests are refused inside handle_guarded,
                                // before the handler runs)
                                let handler = handler.clone();
                                let limiter = limiter.clone();
                                let socket = socket.clone();
                                tokio::spawn(async move {
                                    let response =
                                        crate::guard::handle_guarded(&handler, &limiter, request).await;

                                    // Serialize response, truncating (TC bit)
                                    // to the anti-amplification limit if needed
                                    let mut response_message = response.message;
                                    let mut response_data = crate::dns_message::serialize_message(&response_message).unwrap_or_default();
                                    if response_data.len() > udp_limit {
                                        crate::dns_message::truncate_message(&mut response_message, udp_limit);
                                        response_data = crate::dns_message::serialize_message(&response_message).unwrap_or_default();
                                    }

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
    use crate::dns_message::{parse_message, serialize_message};
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::RecordType;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::net::UdpSocket;
    use tokio::time::Duration as TokioDuration;

    #[test]
    fn test_udp_server_config() {
        let config = UdpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 53),
            max_packet_size: 4096,
            worker_count: 4,
            request_timeout: Duration::from_secs(5),
            max_pending_per_subnet: 256,
        };

        assert_eq!(config.bind_addr.port(), 53);
        assert_eq!(config.max_packet_size, 4096);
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
                protocol: DnsProtocol::Udp,
                elapsed: Duration::ZERO,
                from_cache: false,
                dnssec_validated: false,
            }
        }
    }

    /// Handler that stays pending until the test releases it, so the test
    /// can hold a deterministic number of requests in flight.
    struct BlockingHandler {
        entered: Arc<AtomicUsize>,
        released: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl crate::RequestHandler for BlockingHandler {
        async fn handle(&self, request: DnsRequest) -> crate::DnsResponse {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let mut waited = Duration::ZERO;
            while !self.released.load(Ordering::SeqCst) && waited < Duration::from_secs(10) {
                tokio::time::sleep(TokioDuration::from_millis(1)).await;
                waited += TokioDuration::from_millis(1);
            }
            crate::DnsResponse {
                message: build_error_response(&request.message, ResponseCode::NoError),
                protocol: DnsProtocol::Udp,
                elapsed: Duration::ZERO,
                from_cache: false,
                dnssec_validated: false,
            }
        }
    }

    fn udp_test_config(max_pending_per_subnet: usize) -> UdpServerConfig {
        UdpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            max_packet_size: 4096,
            worker_count: 4,
            request_timeout: Duration::from_secs(5),
            max_pending_per_subnet,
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

    async fn recv_wire(socket: &UdpSocket) -> (Vec<u8>, usize) {
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .expect("timed out waiting for UDP response")
            .unwrap();
        (buf[..len].to_vec(), len)
    }

    #[tokio::test]
    async fn test_udp_any_query_refused_small_and_handler_not_called() {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn crate::RequestHandler> = Arc::new(CountingHandler {
            calls: Arc::clone(&calls),
        });
        let mut server = UdpServer::new(udp_test_config(256), handler);
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();

        // ANY (QTYPE 255): refused before the handler, small response.
        client
            .send(&wire_query(0xAAAA, RecordType::ANY))
            .await
            .unwrap();
        let (wire, len) = recv_wire(&client).await;
        let response = parse_message(&wire).unwrap();
        assert_eq!(response.metadata.id, 0xAAAA);
        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        assert!(response.answers.is_empty());
        assert!(len < 512, "refusal must stay small, got {len} bytes");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "ANY must not reach the handler"
        );

        // Normal query under the limit passes through unchanged.
        client
            .send(&wire_query(0xAAAB, RecordType::A))
            .await
            .unwrap();
        let (wire, _) = recv_wire(&client).await;
        let response = parse_message(&wire).unwrap();
        assert_eq!(response.metadata.id, 0xAAAB);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        server.stop().await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_pending_limit_refuses_excess_and_passes_under_limit() {
        let entered = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(AtomicBool::new(false));
        let handler: Arc<dyn crate::RequestHandler> = Arc::new(BlockingHandler {
            entered: Arc::clone(&entered),
            released: Arc::clone(&released),
        });
        let mut server = UdpServer::new(udp_test_config(2), handler);
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();

        // Two requests from the same client (/24) fill the pending budget
        // and block inside the handler; both are under the limit.
        client.send(&wire_query(1, RecordType::A)).await.unwrap();
        client.send(&wire_query(2, RecordType::A)).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while entered.load(Ordering::SeqCst) < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "handler never received the first two requests"
            );
            tokio::time::sleep(TokioDuration::from_millis(5)).await;
        }

        // Third concurrent request from the same subnet: explicitly
        // refused (small REFUSED), without entering the handler.
        client.send(&wire_query(3, RecordType::A)).await.unwrap();
        let (wire, _) = recv_wire(&client).await;
        let response = parse_message(&wire).unwrap();
        assert_eq!(response.metadata.id, 3);
        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        assert_eq!(entered.load(Ordering::SeqCst), 2);

        // Release the handler: the two under-limit requests complete.
        released.store(true, Ordering::SeqCst);
        let mut completed_ids = Vec::new();
        for _ in 0..2 {
            let (wire, _) = recv_wire(&client).await;
            let response = parse_message(&wire).unwrap();
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            completed_ids.push(response.metadata.id);
        }
        completed_ids.sort_unstable();
        assert_eq!(completed_ids, vec![1, 2]);

        server.stop().await.unwrap();
    }
}
