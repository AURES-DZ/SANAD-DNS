//! DoT (DNS over TLS) Server Implementation

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use crate::dns_message::{is_valid_query, parse_message, serialize_message};
use crate::{build_error_response, DnsProtocol, DnsRequest, DnsServer};

/// DoT Server configuration
#[derive(Debug, Clone)]
pub struct DotServerConfig {
    pub bind_addr: SocketAddr,
    pub tls_config: Arc<ServerConfig>,
    pub max_packet_size: usize,
    pub max_connections: usize,
    pub request_timeout: Duration,
    pub keepalive: Option<Duration>,
}

/// DoT DNS Server
pub struct DotServer {
    config: DotServerConfig,
    handler: Arc<dyn crate::RequestHandler>,
    listener: Option<TcpListener>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    worker_handles: Vec<JoinHandle<()>>,
}

impl DotServer {
    pub fn new(config: DotServerConfig, handler: Arc<dyn crate::RequestHandler>) -> Self {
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
            .context("Failed to bind DoT listener")?;

        let local_addr = listener.local_addr()?;
        info!("DoT server listening on {}", local_addr);

        self.listener = Some(listener);
        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsServer for DotServer {
    async fn bind(&mut self) -> Result<()> {
        DotServer::bind(self).await
    }

    async fn start(&mut self) -> Result<()> {
        let listener = self.listener.take().context("Server not bound")?;

        let tls_acceptor = TlsAcceptor::from(self.config.tls_config.clone());
        let handler = self.handler.clone();
        let config = self.config.clone();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("DoT server shutdown requested");
                        break;
                    }
                    result = listener.accept() => {
                        match result {
                            Ok((stream, client_addr)) => {
                                let tls_acceptor = tls_acceptor.clone();
                                let handler = handler.clone();
                                let config = config.clone();

                                tokio::spawn(async move {
                                    // Perform TLS handshake
                                    let tls_stream = match tls_acceptor.accept(stream).await {
                                        Ok(s) => s,
                                        Err(e) => {
                                            warn!("TLS handshake failed from {}: {}", client_addr, e);
                                            return;
                                        }
                                    };

                                    if let Err(e) = handle_dot_connection(tls_stream, client_addr, handler, config).await {
                                        debug!("DoT connection error from {}: {}", client_addr, e);
                                    }
                                });
                            }
                            Err(e) => {
                                error!("DoT accept error: {}", e);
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

        info!("DoT server stopped");
        Ok(())
    }

    fn local_addr(&self) -> SocketAddr {
        self.listener
            .as_ref()
            .map(|l| l.local_addr().unwrap())
            .unwrap_or(self.config.bind_addr)
    }

    fn protocol(&self) -> DnsProtocol {
        DnsProtocol::DoT
    }
}

async fn handle_dot_connection(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    client_addr: SocketAddr,
    handler: Arc<dyn crate::RequestHandler>,
    config: DotServerConfig,
) -> Result<()> {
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
        let mut buf = vec![0u8; msg_len];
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
                send_dot_response(&mut stream, &error_resp).await?;
                continue;
            }
        };

        // Validate query
        if !is_valid_query(&request_msg) {
            warn!("Invalid DNS query from {}", client_addr);
            let error_resp = build_error_response(&request_msg, ResponseCode::FormErr);
            send_dot_response(&mut stream, &error_resp).await?;
            continue;
        }

        // Create request context
        let request = DnsRequest {
            message: request_msg,
            protocol: DnsProtocol::DoT,
            client_addr,
            local_addr: stream.get_ref().0.local_addr().unwrap_or(config.bind_addr),
            tls_verified: true, // TLS verified
            ecs: None,
        };

        // Handle request
        let response = handler.handle(request).await;

        // Send response
        send_dot_response(&mut stream, &response.message).await?;
    }
}

async fn send_dot_response(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    response: &Message,
) -> Result<()> {
    let data = serialize_message(response)?;
    let len = (data.len() as u16).to_be_bytes();

    stream.write_all(&len).await?;
    stream.write_all(&data).await?;
    stream.flush().await?;

    Ok(())
}

impl Drop for DotServer {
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
    use base64::Engine;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio_rustls::rustls::{Certificate, PrivateKey};

    const TEST_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUYYpfvAaxVJs2S87Y0D9B38FwlpQwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMDE1NDIwNFoXDTI2MTIx
MTE1NDIwNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAwaKNTRtius07WoCF74klAsYyScOuaGKDE5NaAgi0eUWT
rPrgv8xQL7dAgEAW3oGWq4uo5shhtjbE9ruCUdlf3exJfbdJmcpycX99dlis09E/
N5IM8pJrJY76phU2kqSsKWjWOD5Aqe+Cbfkn6XmJNXQTt4qDaH9VTpV7RNJcmtL+
nk7Wq40OQ2WzNDEbK1xdhpWbCdYWVGfHkxyeEYkQUlKfa4CnV5QtKzIpZ1JH8mgn
PZn0FSbfGSpbBtiXecxvKM+oKZ4/f6Vkpq2mD/2GBibVBDTt1E/zI+q/KMyU+cFI
oLEafEBSiK6jTezVYLlgr07BDrN/PDzQMbYdxbd+zQIDAQABo1MwUTAdBgNVHQ4E
FgQUa/TEL6fy1an5HVB6+sRnWZg4et4wHwYDVR0jBBgwFoAUa/TEL6fy1an5HVB6
+sRnWZg4et4wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAfrJ8
DH2iUNJV07Wc58XiGSwSFsZk6q8n/IwSrCvZPfCH9sy9mWRJjSf8tLfq9Bb9umwm
zCzi5HMXRPJuZvNCJZkYoK975a2s+9osqhkgTquVQnZrir4eGm7ufZjnsC3N1PAi
wfy6/Mfw6/9DGtF/1nL7jmAnLqlT/bCEuOajT78OUqpG9FRrP2GX/9hZtv2QRwvw
vYNEa4LVTNHIFr+QNshrNUGo+wcrwCmoTLnwcNGSvPr1QnUN/I4jaxGyw3ArsnPa
+uUsnk+5myqJMkhpLzUHmIcyPFlxQ808meyerEO1h4650nRGYR2mT8FL/4hQ6sky
IlzaxcffRbI8iLLIpw==
-----END CERTIFICATE-----"#;

    const TEST_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDBoo1NG2K6zTta
gIXviSUCxjJJw65oYoMTk1oCCLR5RZOs+uC/zFAvt0CAQBbegZari6jmyGG2NsT2
u4JR2V/d7El9t0mZynJxf312WKzT0T83kgzykmsljvqmFTaSpKwpaNY4PkCp74Jt
+SfpeYk1dBO3ioNof1VOlXtE0lya0v6eTtarjQ5DZbM0MRsrXF2GlZsJ1hZUZ8eT
HJ4RiRBSUp9rgKdXlC0rMilnUkfyaCc9mfQVJt8ZKlsG2Jd5zG8oz6gpnj9/pWSm
raYP/YYGJtUENO3UT/Mj6r8ozJT5wUigsRp8QFKIrqNN7NVguWCvTsEOs388PNAx
th3Ft37NAgMBAAECggEAKp7mNbrpqh7a6eKAuJcKEbiA4Kok9T57xf8I0IpMeSYG
qYxGFIl6++m81Y3lyr+g46z3tiaUlVgsVfezaWMsngswqO6DUYnVU2Shv78oeW4l
GUz5Mxpl4aw9QPnJ25DKAUpdXp9bOdxpa93r+lDBUgX1AhEHuCRQ6V1vNtiLwBr/
hspCb82qIgMa3bPQXW8didegjx7KFyhw6fklmOjoQNkvbaV9q/TsWAPmqG3i1c11
DCL+eXQ96kjjPpYeHCSAO2NN/1KPxlVISwtux1J/wP+T3IfhzcFvgABBCDdHNxwg
+JohzuCKduKdls6Y6Z2UCyvlOF325GlE3IeoOrumYQKBgQDpjIcwwiuXsVpZYVA2
1DxBt8ih3SJWCbRC+z8tBt/++m98eA4kzOTdc/CCx4nc33Y7EM7WoG3oDJ4tNNas
j9bnQkNW9wWW8XtTYRA8yQEzHYd2Ei/FxLCg7C4OC8bJ8JehMk5ji7YKiAEZwbxA
w1jbim/13KNXthP0eQBBVz3+rQKBgQDUP8ULT30fWfTMCkxQ02EGwa/4/QK83z/E
vXOLxqaUj9/m13HLXtpyvEvtdD6/kAAix5+YBjAj/xOxJELieaW8OD6Ekmw8nzxQ
L9lajUnd1YIIoM6el8wOUxbLpSkeemcIqlzwjdFz3ogpzSOkzOTU+RKW2yL+B7da
zNAGHtIkoQKBgQC8etbXuLwpjc3WeDyeIyYF+2YFi0scmHRL4iwYEIZRZpb2ooT3
mgvR1LFzOcm+4PCvtl7Ww14veY9l+FCPrv3GYKmr02tFZ9kZbyoFhEpdkCU0WnUH
bDcHh9ObLlHdwzb7tnegyq29TgllWf6tXXmmo9C7YLbKIH12PPjBwsCbeQKBgDLR
LdE+b9uwwv6TPKBha6qddw9rLFuiK/dj0KVXo4yQQfBYBuPFSxILaTZqDZf51z58
gwZ3/NCxgrp3zxfAPmEpKja9g/KjwWIFgsm+aEAXnXGJZs7r0yxe0mdhnM2ySrb1
axkhK1PNpNY1SmJruCIRnFTIFMGzgT/ZJ7k/adrhAoGABxkXJ5sfKAz3rz2qorJ7
Ri2Y6sWU/GxzsitqJXUocK9Bu4bapOSxtYMPX89ewfn2G1yu+SjzLxU91uoBtI6P
YXmP1p23urHSFR4E//dC9z64FUcUraX3kqbX8ZhIagL764q+vWqW67sTD55oZRP5
cK0elFaHPdUyXDK1LUcQWWk=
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

    #[test]
    fn test_dot_server_config() {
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

        let builder = ServerConfig::builder();
        let builder = builder.with_safe_defaults();
        let builder = builder.with_no_client_auth();
        let tls_config = builder
            .with_single_cert(vec![Certificate(cert_der)], PrivateKey(key_der))
            .unwrap();

        let config = DotServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 853),
            tls_config: Arc::new(tls_config),
            max_packet_size: 4096,
            max_connections: 1000,
            request_timeout: Duration::from_secs(10),
            keepalive: Some(Duration::from_secs(30)),
        };

        assert_eq!(config.bind_addr.port(), 853);
    }
}
