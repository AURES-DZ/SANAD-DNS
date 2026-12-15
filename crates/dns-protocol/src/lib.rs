//! SANAD-DNS Protocol Handling
//!
//! Implements DNS over UDP, TCP, DoH (HTTPS), DoT (TLS), and DoQ (QUIC).
//! Provides unified interface for all DNS transport protocols.

pub mod codec;
pub mod dns_message;
pub mod doh_server;
pub mod doq_server;
pub mod dot_server;
pub mod guard;
pub mod tcp_server;
pub mod tls_config;
pub mod udp_server;
pub mod upstream;

pub use doh_server::{DohServer, DohServerConfig};
pub use doq_server::{DoqServer, DoqServerConfig};
pub use dot_server::{DotServer, DotServerConfig};
pub use tcp_server::{TcpServer, TcpServerConfig};
pub use tls_config::{build_server_config_rustls, build_server_config_tokio};
pub use udp_server::{UdpServer, UdpServerConfig};

use anyhow::Result;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::Record;

/// DNS Protocol type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    Udp,
    Tcp,
    DoH,
    DoT,
    DoQ,
}

/// DNS request context
#[derive(Debug, Clone)]
pub struct DnsRequest {
    pub message: Message,
    pub protocol: DnsProtocol,
    pub client_addr: std::net::SocketAddr,
    pub local_addr: std::net::SocketAddr,
    pub tls_verified: bool,
    pub ecs: Option<crate::dns_message::EcsOption>,
}

/// DNS response context
#[derive(Debug, Clone)]
pub struct DnsResponse {
    pub message: Message,
    pub protocol: DnsProtocol,
    pub elapsed: std::time::Duration,
    pub from_cache: bool,
    pub dnssec_validated: bool,
}

/// Handle a DNS request and produce its response.
#[async_trait::async_trait]
pub trait RequestHandler: Send + Sync {
    async fn handle(&self, request: DnsRequest) -> DnsResponse;
}

/// Unified DNS server trait
#[async_trait::async_trait]
pub trait DnsServer: Send + Sync {
    /// Start the server
    async fn start(&mut self) -> Result<()>;

    /// Stop the server
    async fn stop(&mut self) -> Result<()>;

    /// Get the local address the server is bound to
    fn local_addr(&self) -> std::net::SocketAddr;

    /// Get the protocol type
    fn protocol(&self) -> DnsProtocol;
}

/// Server handle for managing a running DNS server
pub struct ServerHandle {
    pub protocol: DnsProtocol,
    pub local_addr: std::net::SocketAddr,
    pub shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    pub join_handle: tokio::task::JoinHandle<Result<()>>,
}

impl ServerHandle {
    /// Wait for the server to finish
    pub async fn wait(self) -> Result<()> {
        self.join_handle.await?
    }

    /// Gracefully shutdown the server
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.wait().await
    }
}

/// Multi-protocol DNS server manager
pub struct DnsServerManager {
    servers: Vec<Box<dyn DnsServer>>,
    handles: Vec<ServerHandle>,
}

impl DnsServerManager {
    pub fn new() -> Self {
        Self {
            servers: Vec::new(),
            handles: Vec::new(),
        }
    }

    /// Add a DNS server
    pub fn add_server(&mut self, server: Box<dyn DnsServer>) {
        self.servers.push(server);
    }

    /// Start all servers
    pub async fn start_all(&mut self) -> Result<()> {
        for mut server in self.servers.drain(..) {
            let protocol = server.protocol();
            let local_addr = server.local_addr();

            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

            let handle = tokio::spawn(async move {
                tokio::select! {
                    result = server.start() => result,
                    _ = shutdown_rx => Ok(()),
                }
            });

            self.handles.push(ServerHandle {
                protocol,
                local_addr,
                shutdown_tx: Some(shutdown_tx),
                join_handle: handle,
            });
        }
        Ok(())
    }

    /// Stop all servers
    pub async fn stop_all(&mut self) -> Result<()> {
        for handle in self.handles.drain(..) {
            handle.shutdown().await?;
        }
        Ok(())
    }

    /// Get running server handles
    pub fn handles(&self) -> &[ServerHandle] {
        &self.handles
    }
}

impl Default for DnsServerManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Build a DNS response message
pub fn build_response(
    request: &Message,
    records: Vec<Record>,
    rcode: ResponseCode,
    ttl: u32,
) -> Message {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.metadata.response_code = rcode;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = request.metadata.checking_disabled;

    // Copy questions
    for question in &request.queries {
        response.add_query(question.clone());
    }

    // Add answer records with TTL
    for mut record in records {
        record.ttl = ttl;
        response.add_answer(record);
    }

    response
}

/// Build an error response
pub fn build_error_response(request: &Message, rcode: ResponseCode) -> Message {
    build_response(request, Vec::new(), rcode, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::RecordType;

    #[test]
    fn test_build_response() {
        let mut request = Message::new(1234, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            RecordType::A,
        ));

        let response = build_response(&request, Vec::new(), ResponseCode::NoError, 3600);

        assert_eq!(response.metadata.id, 1234);
        assert_eq!(response.metadata.message_type, MessageType::Response);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.metadata.recursion_available);
    }

    #[test]
    fn test_build_error_response() {
        let request = Message::new(5678, MessageType::Query, OpCode::Query);

        let response = build_error_response(&request, ResponseCode::ServFail);

        assert_eq!(response.metadata.id, 5678);
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }
}
