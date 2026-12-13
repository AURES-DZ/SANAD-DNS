//! DoH (DNS over HTTPS) Server Implementation

use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{body::Incoming as IncomingBody, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::dns_message::{extract_ecs, is_valid_query, parse_message, serialize_message};
use crate::{build_error_response, DnsProtocol, DnsRequest, DnsServer};
use hickory_proto::op::ResponseCode;

/// DoH Server configuration
#[derive(Debug, Clone)]
pub struct DohServerConfig {
    pub bind_addr: SocketAddr,
    pub path: String,
    pub max_body_size: usize,
    pub request_timeout: Duration,
    pub enable_json: bool, // Support application/dns-json
    pub tls_config: Option<rustls::ServerConfig>,
}

/// DoH DNS Server
pub struct DohServer {
    config: DohServerConfig,
    handler: Arc<dyn crate::RequestHandler>,
    listener: Option<TcpListener>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    worker_handles: Vec<JoinHandle<()>>,
}

impl DohServer {
    pub fn new(config: DohServerConfig, handler: Arc<dyn crate::RequestHandler>) -> Self {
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
            .context("Failed to bind DoH listener")?;

        let local_addr = listener.local_addr()?;
        info!("DoH server listening on {}", local_addr);

        self.listener = Some(listener);
        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsServer for DohServer {
    async fn bind(&mut self) -> Result<()> {
        DohServer::bind(self).await
    }

    async fn start(&mut self) -> Result<()> {
        let listener = self.listener.take().context("Server not bound")?;

        let handler = self.handler.clone();
        let config = self.config.clone();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let handle = tokio::spawn(async move {
            let config_for_service = config.clone();
            let service = service_fn(move |req: Request<IncomingBody>| {
                let handler = handler.clone();
                let config = config_for_service.clone();

                async move { handle_doh_request(req, handler, config).await }
            });

            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("DoH server shutdown requested");
                        break;
                    }
                    result = listener.accept() => {
                        match result {
                            Ok((stream, client_addr)) => {
                                let service = service.clone();

                                tokio::spawn(async move {
                                    let io = TokioIo::new(stream);
                                    let conn = http1::Builder::new()
                                        .serve_connection(io, service)
                                        .await;

                                    if let Err(e) = conn {
                                        debug!("DoH connection error from {}: {}", client_addr, e);
                                    }
                                });
                            }
                            Err(e) => {
                                error!("DoH accept error: {}", e);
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

        info!("DoH server stopped");
        Ok(())
    }

    fn local_addr(&self) -> SocketAddr {
        self.listener
            .as_ref()
            .map(|l| l.local_addr().unwrap())
            .unwrap_or(self.config.bind_addr)
    }

    fn protocol(&self) -> DnsProtocol {
        DnsProtocol::DoH
    }
}

async fn handle_doh_request(
    req: Request<IncomingBody>,
    handler: Arc<dyn crate::RequestHandler>,
    config: DohServerConfig,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // Check method
    if req.method() != hyper::Method::GET && req.method() != hyper::Method::POST {
        return Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::from("Method not allowed"))
            .unwrap());
    }

    // Check path
    if req.uri().path() != config.path && req.uri().path() != "/" {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::from("Not found"))
            .unwrap());
    }

    // Get client address (from headers or connection)
    let client_addr = extract_client_addr(&req).unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());

    // Parse DNS query from request
    let request_msg = match parse_doh_request(req, config.enable_json).await {
        Ok(msg) => msg,
        Err(e) => {
            warn!("Failed to parse DoH request: {}", e);
            let error_resp = build_error_response(
                &Message::new(0, MessageType::Response, OpCode::Query),
                ResponseCode::FormErr,
            );
            return Ok(build_doh_response(&error_resp, false));
        }
    };

    // Validate query
    if !is_valid_query(&request_msg) {
        warn!("Invalid DNS query in DoH request");
        let error_resp = build_error_response(&request_msg, ResponseCode::FormErr);
        return Ok(build_doh_response(&error_resp, false));
    }

    // Extract ECS if present
    let ecs = extract_ecs(&request_msg);

    // Create request context
    let request = DnsRequest {
        message: request_msg,
        protocol: DnsProtocol::DoH,
        client_addr,
        local_addr: config.bind_addr,
        tls_verified: false, // Would be true if TLS terminated here
        ecs,
    };

    // Handle request
    let response = handler.handle(request).await;

    // Build DoH response
    Ok(build_doh_response(&response.message, config.enable_json))
}

fn extract_client_addr(req: &Request<IncomingBody>) -> Option<SocketAddr> {
    // Check X-Forwarded-For header
    if let Some(forwarded) = req.headers().get("x-forwarded-for") {
        if let Ok(s) = forwarded.to_str() {
            if let Some(ip) = s.split(',').next() {
                if let Ok(addr) = format!("{}:0", ip.trim()).parse() {
                    return Some(addr);
                }
            }
        }
    }

    // Check Forwarded header
    if let Some(forwarded) = req.headers().get("forwarded") {
        if let Ok(s) = forwarded.to_str() {
            for part in s.split(';') {
                if part.trim().starts_with("for=") {
                    let ip = part
                        .trim()
                        .strip_prefix("for=")
                        .unwrap_or("")
                        .trim_matches('"');
                    if let Ok(addr) = format!("{}:0", ip).parse() {
                        return Some(addr);
                    }
                }
            }
        }
    }

    None
}

async fn parse_doh_request(
    req: Request<IncomingBody>,
    enable_json: bool,
) -> anyhow::Result<Message> {
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let accept = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let use_json =
        enable_json && (content_type.contains("dns-json") || accept.contains("dns-json"));
    let method = req.method().clone();
    let uri_query = req.uri().query().map(|q| q.to_string());

    let body_bytes = req.into_body().collect().await?.to_bytes();

    if use_json {
        // Parse JSON format
        parse_doh_json(&body_bytes)
    } else if method == hyper::Method::GET {
        // GET with base64url encoded query
        parse_doh_get(uri_query.as_deref(), &body_bytes)
    } else {
        // POST with wire format
        parse_message(&body_bytes)
    }
}

fn parse_doh_get(query: Option<&str>, body: &[u8]) -> anyhow::Result<Message> {
    if let Some(q) = query {
        // Parse ?dns=base64url
        for pair in q.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                if key == "dns" {
                    let decoded = URL_SAFE_NO_PAD.decode(value)?;
                    return parse_message(&decoded);
                }
            }
        }
    }

    // Fallback to body
    parse_message(body)
}

fn parse_doh_json(body: &[u8]) -> anyhow::Result<Message> {
    // Simplified JSON parsing - in production use serde_json
    // For now, fall back to wire format
    parse_message(body)
}

fn build_doh_response(response: &Message, use_json: bool) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(StatusCode::OK);

    if use_json {
        builder = builder.header("content-type", "application/dns-json");
        // TODO: Implement JSON serialization
        builder.body(Full::from("{}")).unwrap()
    } else {
        builder = builder.header("content-type", "application/dns-message");
        let data = serialize_message(response).unwrap_or_default();
        builder.body(Full::from(data)).unwrap()
    }
}

impl Drop for DohServer {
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
    fn test_doh_server_config() {
        let config = DohServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 443),
            path: "/dns-query".to_string(),
            max_body_size: 65536,
            request_timeout: Duration::from_secs(10),
            enable_json: true,
            tls_config: None,
        };

        assert_eq!(config.path, "/dns-query");
        assert!(config.enable_json);
    }
}
