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
    /// Reserved for `application/dns-json`. JSON is not implemented, so
    /// such requests are answered with an explicit 501 instead of a fake
    /// `{}` body; wire-format requests are always served as
    /// `application/dns-message` regardless of this flag.
    pub enable_json: bool,
    /// TLS config built by `build_server_config_tokio` (same builder family
    /// as DoT). Required: `None` makes `bind`/`start` fail fast instead of
    /// silently serving DNS over plaintext HTTP. There is no plaintext mode.
    pub tls_config: Option<Arc<ServerConfig>>,
    /// Max concurrently pending requests per client subnet (IPv4 /24,
    /// IPv6 /64); excess requests get a small REFUSED. 0 = unlimited.
    pub max_pending_per_subnet: usize,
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

        let limiter = crate::guard::PendingLimiter::new(config.max_pending_per_subnet);

        let handle = tokio::spawn(async move {
            let config_for_service = config.clone();
            let service = service_fn(move |req: Request<IncomingBody>| {
                let handler = handler.clone();
                let config = config_for_service.clone();
                let limiter = limiter.clone();

                async move { handle_doh_request(req, handler, config, limiter).await }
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
    limiter: Arc<crate::guard::PendingLimiter>,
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

    // JSON (application/dns-json) is not implemented. Refuse it explicitly
    // with 501 instead of returning a fake `{}` body with HTTP 200. This
    // check must not affect wire-format requests: `enable_json` used to make
    // every DoH response a `{}` JSON body.
    if wants_doh_json(&req, config.enable_json) {
        warn!("DoH JSON (application/dns-json) requested but not implemented; refusing");
        return Ok(json_not_implemented_response());
    }

    // Parse DNS query from request
    let request_msg = match parse_doh_request(req).await {
        Ok(msg) => msg,
        Err(e) => {
            warn!("Failed to parse DoH request: {}", e);
            let error_resp = build_error_response(
                &Message::new(0, MessageType::Response, OpCode::Query),
                ResponseCode::FormErr,
            );
            return Ok(build_doh_response(&error_resp));
        }
    };

    // Validate query
    if !is_valid_query(&request_msg) {
        warn!("Invalid DNS query in DoH request");
        let error_resp = build_error_response(&request_msg, ResponseCode::FormErr);
        return Ok(build_doh_response(&error_resp));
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

    // Handle request (ANY and over-limit pending requests are refused
    // inside handle_guarded, before the handler runs)
    let response = crate::guard::handle_guarded(&handler, &limiter, request).await;

    // Build DoH response (always wire format)
    Ok(build_doh_response(&response.message))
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

async fn parse_doh_request(req: Request<IncomingBody>) -> anyhow::Result<Message> {
    let method = req.method().clone();
    let uri_query = req.uri().query().map(|q| q.to_string());

    let body_bytes = req.into_body().collect().await?.to_bytes();

    if method == hyper::Method::GET {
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

/// True only when JSON was explicitly enabled and the client asked for it,
/// either as the request body type or as the accepted response type.
fn wants_doh_json(req: &Request<IncomingBody>, enable_json: bool) -> bool {
    if !enable_json {
        return false;
    }
    ["content-type", "accept"].iter().any(|name| {
        req.headers()
            .get(*name)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("dns-json"))
    })
}

/// Explicit refusal for `application/dns-json`: the server never serializes
/// JSON, so it must not answer 200 with a placeholder body.
fn json_not_implemented_response() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::NOT_IMPLEMENTED)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::from(
            "application/dns-json is not implemented; use application/dns-message",
        ))
        .expect("static DoH JSON refusal response is valid")
}

fn build_doh_response(response: &Message) -> Response<Full<Bytes>> {
    match serialize_message(response) {
        Ok(data) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/dns-message")
            .body(Full::from(data))
            .expect("static DoH wire response headers are valid"),
        Err(err) => {
            error!("Failed to serialize DoH response: {err}");
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Full::from("failed to serialize DNS response"))
                .expect("static DoH serialization error response is valid")
        }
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
    use base64::engine::general_purpose::STANDARD as b64_engine;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::rustls::{Certificate, ClientConfig, PrivateKey, RootCertStore, ServerName};

    // Test-only CA + server certificate chain for "localhost"
    // (EE: SAN DNS:localhost, CA:FALSE, EKU serverAuth, signed by the CA;
    // both valid 2024-01-01..2036-01-01), embedded with the same PEM test
    // pattern as the DoT/DoQ server tests. The EE certificate must not be
    // a CA certificate (webpki rejects CaUsedAsEndEntity), so the client
    // trusts the CA through a root store and the server presents EE+CA.
    const TEST_CA_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDJDCCAgygAwIBAgIUYvnsNa9sJGfmU36cTL/u13D6vhEwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNU0FOQUQgVGVzdCBDQTAeFw0yNDAxMDEwMDAwMDBaFw0z
NjAxMDEwMDAwMDBaMBgxFjAUBgNVBAMMDVNBTkFEIFRlc3QgQ0EwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDDcOHb25woYPFCxAWpBPn9yB0xvVYhcI+e
072G/91MTgVgTG9tFo7HAKzxbhmvf+OsI4Pl1DUWigVrl9hZFI0L0V46+oHW5eDQ
QUq7ZooGV61J0F3n9LNXId/y9vEWBwjXNAHjQOwVSZi1KBPq4/TwbyOnaGALAeRa
PCpzwkTpJrh2QdBzI2fu2DM0FouSxpT2paYJncgGUMlPijeb+pEoiHyLc9Kez5jI
3oBeUHdDkKd2xCk2hvoUSy0E7qG7lm2b9EBS95qkLyPooRflOM2T0JO7H4fk9cao
LCee66BnvfGoyj3Demn3Mti54061LqR4Ck/aye3hNtY9Tm1jS5TtAgMBAAGjZjBk
MBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBRj
d406tWVAC/PRiDd6WiA/INApkDAfBgNVHSMEGDAWgBRjd406tWVAC/PRiDd6WiA/
INApkDANBgkqhkiG9w0BAQsFAAOCAQEALIG15SkGVs8JxHS9q9cPaaOuN+I77jsK
Xaa+5L8P4/PNNvvYymeE1kWkkwzWxltARU6Ns37f9yqH0HL1wLI+oSalqJyo42CD
WQAdT2HYgnswnm+3lVTs0t07kRb4ON2Jzle1JE84oSO5YjsFE6IPGcj24D28ZcO1
UFNnS0/2ylGNSIFP3Ti7gxIOvzNHr6zRxQU38nBdeMxnP4V88pXwcO3ZwOaABNb0
CUnhuNRwFtD7nBPlsX+4LCgJaQ2zWSORgLys5oSlKC3VkLpEVnq5+YtSRQ03E5YX
uw88Fhse95loVxKYpBBjq74RHb+epNscedJTpV8WR3Mwjx492KQnPQ==
-----END CERTIFICATE-----"#;

    const TEST_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDRzCCAi+gAwIBAgIUKEGv0dgaI1jeV8Q4bXd+GwwiHwswDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNU0FOQUQgVGVzdCBDQTAeFw0yNDAxMDEwMDAwMDBaFw0z
NjAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBAMO1M4PMeopq73aIiNp94VeNEwAnRh4hpDAIMuqC
F535JCK9NKSfxhclLRJq+qKJxGlxpS4BRzQZqnaE89Tl9ascYYResBbqyWe35aP+
wPuDX/iKykVDmxLRJfSTrBWQvpsWpNANv0JpOPRFePFiJ074ocxHJVOoR8D29/aW
6UJFra3BSCI7dzutuN1qHW/lC6lDQA6EC9z1tY9KYpAx+upu5CfZb1RYRNa9NFvH
O6vujBALIejQkcDFuqfqr3RiPAJG5sHTnnBs+jzNoqbuf3r5vOKJSDubnBIYWz/L
etBFJlfnkpbmDLaHCw8NtJMIWRXtGoGGnJf7Idaa5qQsYpcCAwEAAaOBjDCBiTAU
BgNVHREEDTALgglsb2NhbGhvc3QwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMC
BaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFAQcdsw9/dnZXK9FS6WF
oY55Z//3MB8GA1UdIwQYMBaAFGN3jTq1ZUAL89GIN3paID8g0CmQMA0GCSqGSIb3
DQEBCwUAA4IBAQCeEMSBgoo4nibB1NW7xJ+WFJ57qbmsVKpG8c1t+/NL4CE9xvuz
brpXyVkmo2Z/2dQ2zPw6rFbmHY82hkBvVCl2SmMZ3L46yGkq7bSulQ5RZ1YzTXKv
iZw2H0mx7SbmXJTeeJnvoGJx6rMI+OltEw0Z/uvDgzfDNn8UVWu1UsPgHRVUoXI8
prslr7T2oyR7wSbGwfyKtzPdtQDoIdCAdivy1uOySLF12ggSknvIb9PS3jltpBrC
VfQMVY0JZ8q0vQ1cy2HNRs6Qo6aQVefay8q+InxzbGP0VIdqyNCGyTKFMxeg025U
PUK22RfkOa5Er3u+c5QKY9WYIG6B1Eh5ouDE
-----END CERTIFICATE-----"#;

    const TEST_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDDtTODzHqKau92
iIjafeFXjRMAJ0YeIaQwCDLqghed+SQivTSkn8YXJS0SavqiicRpcaUuAUc0Gap2
hPPU5fWrHGGEXrAW6slnt+Wj/sD7g1/4ispFQ5sS0SX0k6wVkL6bFqTQDb9CaTj0
RXjxYidO+KHMRyVTqEfA9vf2lulCRa2twUgiO3c7rbjdah1v5QupQ0AOhAvc9bWP
SmKQMfrqbuQn2W9UWETWvTRbxzur7owQCyHo0JHAxbqn6q90YjwCRubB055wbPo8
zaKm7n96+bziiUg7m5wSGFs/y3rQRSZX55KW5gy2hwsPDbSTCFkV7RqBhpyX+yHW
muakLGKXAgMBAAECggEAF8e+zgxcn3vFmSZCACU86myD8IgqfE141oqd1TegMwaA
84+rWTg+KQslYjre4D0pQT7D5BvXpmcFUDLGMLUN7ZAcm/79b+tw3vTOJz00qdsZ
dZPiZsQuOv0a8DsOtULJ8QJcCG6DMkii2QZQCdSeviPL/+HCkVsTTPPgHCB+O2+7
06m9LHz0k6mDhFBh5+fkOqamD/SdK99pCq6DpEXvxTTbDDVXjcrDtbGe56mAZei9
P1ATfwqIOA6Esx8olSJ8CCnehWBUbqiG1Lq/7xc/yhSpwNcDmcCpMwQVeGtLk6SB
cgaf/1gYuiCFHJ24fXjKI4wG0er5EkgktmhikzwQgQKBgQD/i2m1PRfuBc9VRoQR
GgT+lYYh11Hk9G1WhpI6vcWpX1uUz73xgBW8CSrCtz8AzqHQdHOTs8HyVgYLPv8/
948r/aUm4s/d9l75kdrQJMBJG7DwQlkzpjrfPqBZ54DzX8z6YsZ/KZxwHqoQD6TH
D8mcydLWswp7fTq09CmdtUleIQKBgQDEDn0uRD94TXDFhArGWiWHIkM2vD4jjKML
qY5ahnC7Zl1OESKM1m+JBibGIKaTOWs8UvX0+oFTqK8HrTSG0TAJvT8ZdTj4+0GV
V0sOXzsACxYu7UYei8SkcoOVhyilWV0RlGKG8arSreXKt/6c9LoWMR1syRc9lu4Q
Y78oMqz5twKBgQDvBATBQf1J4iFEz4njPQUC4fPtXyn4Di7eSUwoqSth+hD8pTox
0e2CTMi0CxVgueRbxy/7LJzw/0jz595yhChjqwB32Jk4MKIwqB2TpWw8dSwP7N7m
EkrqV/c/X+sat7ZPU2f5tH/f1q6WCyvCDKA0iAkuS5Q4YK8yZVUvb0rKQQKBgBW2
bRKkqErQeL7HItJYxXMzzjHPoyoYty3hd0x7Oxzl90tgBm2Gig+oyL6Eey4u27tw
jKC25X+4XLoC6qBLpoBNnyFYpBie6uJ5KmzLCyO0Fp7X1D4pyHtV21DCCTRWs0Hx
JwA+32Y5sAtFWUNUrw8qHVIg6xv9DRxvj4oKIrH9AoGAVdvlEmTN4J6mK52shLPX
5+jxrG38cRJrVaC9DlW/B8TBW8zds0D4gqehioT70/BV1mVRSvSf0Qeq208Rz8qS
jG1Iutj+OSIe2Ps4vw2KGI/N70INtQpoRvrUkLoA5byPgoQxbQLu59jyrfd6XjXp
HYSgeRujTxTyhqur7chF8RQ=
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
        let ca_der = pem_to_der(
            TEST_CA_CERT_PEM,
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
            .with_single_cert(
                vec![Certificate(cert_der), Certificate(ca_der)],
                PrivateKey(key_der),
            )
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
            max_pending_per_subnet: 256,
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
            max_pending_per_subnet: 256,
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
                TEST_CA_CERT_PEM,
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

    #[tokio::test]
    async fn test_doh_any_query_refused_over_tls() {
        // EchoHandler answers NoError to everything it receives, so a
        // REFUSED response proves the ANY query was refused by the guard
        // before the handler ran.
        let mut server = DohServer::new(
            doh_test_config(Some(test_tls_config())),
            Arc::new(EchoHandler),
        );
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let mut query = Message::new(0x1235, MessageType::Query, OpCode::Query);
        query.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            hickory_proto::rr::RecordType::ANY,
        ));
        let wire = serialize_message(&query).unwrap();
        let http_request = format!(
            "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );

        let tcp_stream = TcpStream::connect(addr).await.unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(&Certificate(pem_to_der(
                TEST_CA_CERT_PEM,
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
            .expect("timed out reading DoH ANY response")
            .unwrap();

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header terminator");
        let response = parse_message(&raw[split + 4..]).unwrap();
        assert_eq!(response.metadata.id, 0x1235);
        assert_eq!(
            response.metadata.response_code,
            hickory_proto::op::ResponseCode::Refused,
            "ANY over DoH must be refused with a small REFUSED response"
        );
        assert!(response.answers.is_empty());

        server.stop().await.unwrap();
    }

    /// Perform one POST over TLS with the given media types and return the
    /// raw HTTP response plus its text form.
    async fn doh_tls_exchange(
        addr: SocketAddr,
        content_type: &str,
        accept: &str,
        body: &[u8],
    ) -> (String, Vec<u8>) {
        let tcp_stream = TcpStream::connect(addr).await.unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(&Certificate(pem_to_der(
                TEST_CA_CERT_PEM,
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

        let http_request = format!(
            "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nAccept: {accept}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls_stream.write_all(http_request.as_bytes()).await.unwrap();
        tls_stream.write_all(body).await.unwrap();
        tls_stream.flush().await.unwrap();

        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), tls_stream.read_to_end(&mut raw))
            .await
            .expect("timed out reading DoH response")
            .unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        (text, raw)
    }

    #[test]
    fn test_doh_json_response_helper_is_explicit_501() {
        let response = json_not_implemented_response();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
    }

    #[tokio::test]
    async fn test_doh_wire_request_with_json_enabled_stays_wire() {
        // Regression: `enable_json: true` used to turn every DoH response,
        // including wire-format requests, into a fake `{}` JSON body.
        let mut config = doh_test_config(Some(test_tls_config()));
        config.enable_json = true;
        let mut server = DohServer::new(config, Arc::new(EchoHandler));
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let mut query = Message::new(0x1236, MessageType::Query, OpCode::Query);
        query.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let wire = serialize_message(&query).unwrap();
        let (text, raw) = doh_tls_exchange(
            addr,
            "application/dns-message",
            "application/dns-message",
            &wire,
        )
        .await;

        assert!(
            text.starts_with("HTTP/1.1 200"),
            "expected HTTP 200, got: {text}"
        );
        let headers = text
            .split("\r\n\r\n")
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            headers.contains("content-type: application/dns-message"),
            "wire request must be answered in wire format, got: {headers}"
        );
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header terminator");
        let response = parse_message(&raw[split + 4..]).unwrap();
        assert_eq!(response.metadata.id, 0x1236);

        server.stop().await.unwrap();
    }

    #[tokio::test]
    async fn test_doh_json_request_refused_explicitly() {
        let mut config = doh_test_config(Some(test_tls_config()));
        config.enable_json = true;
        let mut server = DohServer::new(config, Arc::new(EchoHandler));
        server.bind().await.unwrap();
        let addr = server.local_addr();
        server.start().await.unwrap();

        let (text, raw) = doh_tls_exchange(
            addr,
            "application/dns-message",
            "application/dns-json",
            b"{}",
        )
        .await;

        assert!(
            text.starts_with("HTTP/1.1 501"),
            "JSON must be refused with 501, got: {text}"
        );
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header terminator");
        let headers = text[..split].to_ascii_lowercase();
        assert!(
            !headers.contains("content-type: application/dns-json"),
            "refusal must not claim a JSON response, got: {headers}"
        );
        let body = String::from_utf8_lossy(&raw[split + 4..]);
        assert!(
            body.contains("not implemented"),
            "refusal must say JSON is not implemented, got: {body}"
        );

        server.stop().await.unwrap();
    }
}
