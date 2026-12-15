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
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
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
    /// TLS config built by `build_server_config_tokio` (same builder family
    /// as DoT). Required: `None` makes `bind`/`start` fail fast instead of
    /// silently serving DNS over plaintext HTTP. There is no plaintext mode.
    pub tls_config: Option<Arc<ServerConfig>>,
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

    /// DoH is only served over TLS. Refuse to start without a TLS config
    /// instead of falling back to plaintext HTTP.
    fn require_tls_config(&self) -> Result<Arc<ServerConfig>> {
        self.config.tls_config.clone().context(
            "DoH requires TLS but tls_config is missing: refusing to serve DNS over plaintext HTTP",
        )
    }

    pub async fn bind(&mut self) -> Result<()> {
        let _ = self.require_tls_config()?;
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
    async fn start(&mut self) -> Result<()> {
        let tls_config = self.require_tls_config()?;
        let listener = self.listener.take().context("Server not bound")?;
        let tls_acceptor = TlsAcceptor::from(tls_config);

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
                                let tls_acceptor = tls_acceptor.clone();
                                let service = service.clone();

                                tokio::spawn(async move {
                                    // Terminate TLS before serving HTTP/1.
                                    // A plaintext client fails the handshake
                                    // here and is dropped; it never reaches
                                    // the DNS handler.
                                    let tls_stream = match tls_acceptor.accept(stream).await {
                                        Ok(stream) => stream,
                                        Err(e) => {
                                            warn!(
                                                "DoH TLS handshake failed from {}: {}",
                                                client_addr, e
                                            );
                                            return;
                                        }
                                    };

                                    let io = TokioIo::new(tls_stream);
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
        tls_verified: true, // TLS terminated in the accept loop; no plaintext path reaches here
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
    use crate::DnsServer as _;
    use base64::{engine::general_purpose::STANDARD as b64_engine, Engine as _};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::rustls::{Certificate, ClientConfig, PrivateKey, RootCertStore, ServerName};

    // Test-only self-signed certificate for "localhost" (SAN DNS:localhost,
    // CA:TRUE, valid 2024-01-01..2036-01-01), embedded with the same PEM test
    // pattern as the DoT/DoQ server tests so a real TLS client can verify
    // this server through a root store.
    const TEST_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDRjCCAi6gAwIBAgIUeGfJxafxCV2Nj4U3HvORyylV4g4wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI0MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAtcNYEoFrvOzvmKwoeMGksbPBz5LiSDfG2dyILl1YsCPY
D5rNOZ16+eHaHtA6qZqra29rqgRCIqR8jvBSAg/xJyL8axAcL00gWPEx7fhvgCzB
N3cvderdNTeJUjsl8/ls31svMRryXDu+uGiNe0GLX+jR/qd76hIJKEygJVbTo6rN
f2T2ArCu+vXUrzxe41356MwN4xdSRumHw8oO72X57hdWS14tEyhCVJ6nMPhrubpd
LOJ+0yR+Km2hOzHS6gq7TfZQSwPh8mkzkKu37aHoH25np07hSk1C8Sq7xkZt5qYn
2eQ7zSlJE32ZOTa4DMbqY7VOqbM4fh6bhsy6fqyIIQIDAQABo4GPMIGMMBQGA1Ud
EQQNMAuCCWxvY2FsaG9zdDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB
pjATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUXZH735DhQz40R0FTkGdR
CchDl/8wHwYDVR0jBBgwFoAUXZH735DhQz40R0FTkGdRCchDl/8wDQYJKoZIhvcN
AQELBQADggEBALQxe0Ns8pkMP/JUq225TfzGEBDTWlc0PMeNB2DOqp+TFuuEVMUm
qNOZ1uxq0f9CsR3FGjXOy6jk/KWd8SE7D8zxx6411f0pqM1CLJJE+evWPR5IjIfB
BfMS49nl5YyXWuYjp2IcmrRhHFeha4Cit7E6Vyo0/mt9ChDgY6odZMZ7Ia0i58YS
MMaD2GLubkLlYUXz13JyqvLHhYuOQ0btFmFKafgwujaRkKGz1H61ByuWxt8RpBBO
SP/MNsEExR+x+uHvM1JjroIeZh32CVQgic1iT4/Me4pzupIpv51r+z/7mGfyV7IM
Xeod7IAq7uhscNjK2AqSaQHB8AlGd5mxHlk=
-----END CERTIFICATE-----"#;

    const TEST_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC1w1gSgWu87O+Y
rCh4waSxs8HPkuJIN8bZ3IguXViwI9gPms05nXr54doe0Dqpmqtrb2uqBEIipHyO
8FICD/EnIvxrEBwvTSBY8THt+G+ALME3dy916t01N4lSOyXz+WzfWy8xGvJcO764
aI17QYtf6NH+p3vqEgkoTKAlVtOjqs1/ZPYCsK769dSvPF7jXfnozA3jF1JG6YfD
yg7vZfnuF1ZLXi0TKEJUnqcw+Gu5ul0s4n7TJH4qbaE7MdLqCrtN9lBLA+HyaTOQ
q7ftoegfbmenTuFKTULxKrvGRm3mpifZ5DvNKUkTfZk5NrgMxupjtU6pszh+HpuG
zLp+rIghAgMBAAECggEAIwqv0FOErJXmREIOhGdaw8qixwyrlN4x9z75vyyOZFjo
tutyfNTUSFgHN/EPmjKgMTR4Jn0vLeQVwm3o9Y5SwOeRD+f5cxIUtij75gPDJUwb
jQCslPhsYK3eCs0t7jkMSQxYjwhBqM/43y8C9bwHbXxifcyWymPjQZJyPnickT0R
ZfbN8TbtRrAQyStcGMZrBXeie+JwLgBS2Br1MlQMwPc6YvOOyvQctyiy31X/iJZ8
qXdw0I1dZGoTEenMu3Rf9D2Lpkdj0pINpSp2YDP08P8t54s9ktHRpqjcUUiWD1GZ
1FGeBgx8iRnNbITAaFA+MKF67hDTTUaeFfmpdy4UBQKBgQDrf8a6B+JRildIEmBN
pPLSLBDledtGMiP5234pm9qY1lww0ICSqzqf2vemBl0QNyJy3LQOJG1Cy9tMqIMf
JDWDwZgGA8Fafx9TAHt2nJcORY/0tEs7QroZR0S5AHRFwkOwNWJC2uVE5KZKJ1aB
UqPH6AGgxC0olVHTy3l6rS+adQKBgQDFlgfpFD37LdcipR0AFagz0g2g6ANJw4Cf
W/A57tL/SiwwUkHrGPSi/c9s/3PLV5kR+JvY1QwJspOoZoPLnt4g/WHiPRunu5/8
CytGZ2jU1lX+jVa1Ya9y0YuLGERqP1l7wJTJ3DIQGFLWkVUzWN+gy+TNYIgYluOY
+KBr+gAJfQKBgQC31Hh2Qy1BZXIYim+ubHI36boOx36JXx6CLfpf1I9g+wPf/wI+
e3c5zZ2/dfwzajZz3yCWYY0AtU0sm+Yu6v7zKK3ZFBlc4Rq8mgXGYxnvRBHJfOu1
CLNohB97IoWg5rIb3LAla+XIT4wXGnoGXVIH/G0456owoc7MO2tKfeJI+QKBgQCL
A1SLcxdsikLreBmgPpx54RZ/l90AX9E1zXyFdfbzcB8I3EbOfl9X8ZSnjk7MyNPE
JhKYCsSOahqjB4VAlISZ10uv3eiAKWyU6tLGlOjXnfkgwBY6RQEomi9AbJFt4yY1
ADhukUKTullF5zh3iNbFjc5rhLgb/MUikgJkFZ9DDQKBgQDq9ruuL4Cq2Hla6+U8
U6y4Eb5NcVAo+trlcmDdp3pcwWdgml+ciTsg6eC/Akkn70Z8cp3pUPXZVMp97+Oh
N6D/3vXSK887lHaOMPbs2QeG0EB2bzvII/diMtTJMUQ9OHorgwMyczObObpjCKsP
+7jN7slCNocH+I3gl9tc77xhNA==
-----END PRIVATE KEY-----"#;

    fn pem_to_der(pem: &str, begin_marker: &str, end_marker: &str) -> Vec<u8> {
        let mut in_block = false;
        let mut pem_b64 = String::new();
        for line in pem.lines() {
            if line.contains(begin_marker) {
                in_block = true;
                continue;
            }
            if line.contains(end_marker) {
                break;
            }
            if in_block {
                pem_b64.push_str(line.trim());
            }
        }
        b64_engine.decode(pem_b64.as_bytes()).unwrap()
    }

    fn test_tls_config() -> Arc<ServerConfig> {
        let cert_der = pem_to_der(
            TEST_CERT_PEM,
            "-----BEGIN CERTIFICATE-----",
            "-----END CERTIFICATE-----",
        );
        let key_der = pem_to_der(
            TEST_KEY_PEM,
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
        );

        let tls_config = ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(vec![Certificate(cert_der)], PrivateKey(key_der))
            .unwrap();

        Arc::new(tls_config)
    }

    fn doh_test_config(tls_config: Option<Arc<ServerConfig>>) -> DohServerConfig {
        DohServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            path: "/dns-query".to_string(),
            max_body_size: 65536,
            request_timeout: Duration::from_secs(10),
            enable_json: false,
            tls_config,
        }
    }

    struct EchoHandler;

    #[async_trait::async_trait]
    impl crate::RequestHandler for EchoHandler {
        async fn handle(&self, request: DnsRequest) -> crate::DnsResponse {
            crate::DnsResponse {
                message: build_error_response(&request.message, ResponseCode::NoError),
                protocol: DnsProtocol::DoH,
                elapsed: Duration::ZERO,
                from_cache: false,
                dnssec_validated: false,
            }
        }
    }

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

    #[tokio::test]
    async fn test_doh_bind_refuses_without_tls() {
        let mut server = DohServer::new(doh_test_config(None), Arc::new(EchoHandler));
        let err = server
            .bind()
            .await
            .expect_err("DoH bind without TLS must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("DoH requires TLS"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn test_doh_start_refuses_without_tls() {
        let mut server = DohServer::new(doh_test_config(None), Arc::new(EchoHandler));
        let err = server
            .start()
            .await
            .expect_err("DoH start without TLS must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("DoH requires TLS"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn test_doh_over_tls_responds_and_plaintext_is_rejected() {
        let mut server = DohServer::new(
            doh_test_config(Some(test_tls_config())),
            Arc::new(EchoHandler),
        );
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let mut query = Message::new(0x1234, MessageType::Query, OpCode::Query);
        query.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let wire = serialize_message(&query).unwrap();
        let http_request = format!(
            "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );

        // A TLS client verifying the test certificate through a root store
        // receives a DoH response over the encrypted stream.
        let tcp_stream = TcpStream::connect(addr).await.unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(&Certificate(pem_to_der(
                TEST_CERT_PEM,
                "-----BEGIN CERTIFICATE-----",
                "-----END CERTIFICATE-----",
            )))
            .unwrap();
        let client_config = Arc::new(
            ClientConfig::builder()
                .with_safe_defaults()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp_stream).await.unwrap();
        tls_stream.write_all(http_request.as_bytes()).await.unwrap();
        tls_stream.write_all(&wire).await.unwrap();
        tls_stream.flush().await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), tls_stream.read_to_end(&mut raw))
            .await
            .expect("timed out reading DoH-over-TLS response")
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "expected HTTP 200 over TLS, got: {text}"
        );
        let split = text.find("\r\n\r\n").expect("HTTP header terminator");
        let response = parse_message(&raw[split + 4..]).unwrap();
        assert_eq!(response.metadata.id, 0x1234);
        assert_eq!(response.metadata.message_type, MessageType::Response);

        // The same request in plaintext must not be served: the TLS
        // handshake fails and the connection is dropped with no HTTP
        // response.
        let mut plain_stream = TcpStream::connect(addr).await.unwrap();
        let mut plain_request = http_request.into_bytes();
        plain_request.extend_from_slice(&wire);
        // The server drops the connection after the failed handshake, so
        // write errors here are expected and irrelevant to the assertion.
        let _ = plain_stream.write_all(&plain_request).await;
        let _ = plain_stream.flush().await;
        let mut raw_plain = Vec::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            plain_stream.read_to_end(&mut raw_plain),
        )
        .await;
        let text_plain = String::from_utf8_lossy(&raw_plain);
        assert!(
            !text_plain.starts_with("HTTP/"),
            "plaintext DoH must not be served, got: {text_plain}"
        );

        server.stop().await.unwrap();
    }
}
