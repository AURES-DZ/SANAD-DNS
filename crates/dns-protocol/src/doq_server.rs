//! DoQ (DNS over QUIC) Server Implementation

use anyhow::{Context, Result};
use hickory_proto::op::Message;
use quinn::{Connection, Endpoint, SendStream, ServerConfig as QuinnServerConfig, TransportConfig};
use rustls::ServerConfig as TlsServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::codec::DnsDoqCodec;
use crate::dns_message::is_valid_query;
use crate::{build_error_response, DnsProtocol, DnsRequest, DnsServer};
use hickory_proto::op::ResponseCode;

/// DoQ Server configuration
#[derive(Debug, Clone)]
pub struct DoqServerConfig {
    pub bind_addr: SocketAddr,
    pub tls_config: Arc<TlsServerConfig>,
    pub max_packet_size: usize,
    pub max_connections: usize,
    pub request_timeout: Duration,
    pub idle_timeout: Duration,
    pub keepalive_interval: Duration,
    /// Max concurrently pending requests per client subnet (IPv4 /24,
    /// IPv6 /64); excess requests get a small REFUSED. 0 = unlimited.
    pub max_pending_per_subnet: usize,
}

/// DoQ DNS Server
pub struct DoqServer {
    config: DoqServerConfig,
    handler: Arc<dyn crate::RequestHandler>,
    endpoint: Option<Endpoint>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    worker_handles: Vec<JoinHandle<()>>,
}

impl DoqServer {
    pub fn new(config: DoqServerConfig, handler: Arc<dyn crate::RequestHandler>) -> Self {
        Self {
            config,
            handler,
            endpoint: None,
            shutdown_tx: None,
            worker_handles: Vec::new(),
        }
    }

    pub async fn bind(&mut self) -> Result<()> {
        // Create QUIC server config with rustls crypto
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(self.config.tls_config.clone())
                .context("Failed to create QUIC server config")?;
        let quinn_config = QuinnServerConfig::with_crypto(Arc::new(crypto));

        let mut transport_config = TransportConfig::default();
        transport_config.max_idle_timeout(Some(self.config.idle_timeout.try_into().unwrap()));
        transport_config.keep_alive_interval(Some(self.config.keepalive_interval));

        // Build endpoint with quinn 0.11 API
        let endpoint = Endpoint::server(quinn_config, self.config.bind_addr)
            .context("Failed to create QUIC endpoint")?;

        let local_addr = endpoint.local_addr()?;
        info!("DoQ server listening on {}", local_addr);

        self.endpoint = Some(endpoint);
        Ok(())
    }
}

#[async_trait::async_trait]
impl DnsServer for DoqServer {
    async fn start(&mut self) -> Result<()> {
        let endpoint = self.endpoint.take().context("Server not bound")?;

        let handler = self.handler.clone();
        let config = self.config.clone();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let limiter = crate::guard::PendingLimiter::new(config.max_pending_per_subnet);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("DoQ server shutdown requested");
                        break;
                    }
                    connecting = endpoint.accept() => {
                        if let Some(conn_fut) = connecting {
                            match conn_fut.await {
                                Ok(connection) => {
                                    let handler = handler.clone();
                                    let config = config.clone();
                                    let limiter = limiter.clone();
                                    let client_addr = connection.remote_address();

                                    tokio::spawn(async move {
                                        if let Err(e) = handle_doq_connection(connection, client_addr, handler, config, limiter).await {
                                            debug!("DoQ connection error from {}: {}", client_addr, e);
                                        }
                                    });
                                }
                                Err(e) => {
                                    error!("DoQ connection failed: {}", e);
                                }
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

        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(0u32.into(), b"shutdown");
            endpoint.wait_idle().await;
        }

        for handle in self.worker_handles.drain(..) {
            handle.await?;
        }

        info!("DoQ server stopped");
        Ok(())
    }

    fn local_addr(&self) -> SocketAddr {
        self.endpoint
            .as_ref()
            .map(|e| e.local_addr().unwrap())
            .unwrap_or(self.config.bind_addr)
    }

    fn protocol(&self) -> DnsProtocol {
        DnsProtocol::DoQ
    }
}

async fn handle_doq_connection(
    connection: Connection,
    client_addr: SocketAddr,
    handler: Arc<dyn crate::RequestHandler>,
    config: DoqServerConfig,
    limiter: Arc<crate::guard::PendingLimiter>,
) -> Result<()> {
    loop {
        // Accept bidirectional stream
        let (mut send, mut recv) =
            match tokio::time::timeout(config.request_timeout, connection.accept_bi()).await {
                Ok(Ok(streams)) => streams,
                Ok(Err(e)) => {
                    if e.to_string().contains("ApplicationClosed") {
                        return Ok(()); // Connection closed
                    }
                    return Err(e.into());
                }
                Err(_) => {
                    return Err(anyhow::anyhow!("Accept stream timeout"));
                }
            };

        // Read length prefix
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(config.request_timeout, recv.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => {
                return Ok(()); // Stream closed
            }
            Err(_) => {
                return Err(anyhow::anyhow!("Read length timeout"));
            }
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len > config.max_packet_size {
            return Err(anyhow::anyhow!("Message too large: {}", msg_len));
        }

        // Read message
        let mut buf = vec![0u8; msg_len];
        match tokio::time::timeout(config.request_timeout, recv.read_exact(&mut buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Err(anyhow::anyhow!("Read message timeout")),
        }

        // Parse message
        let request_msg = DnsDoqCodec::decode(&buf)?;

        // Validate query
        if !is_valid_query(&request_msg) {
            warn!("Invalid DNS query from {}", client_addr);
            let error_resp = build_error_response(&request_msg, ResponseCode::FormErr);
            send_doq_response(&mut send, &error_resp).await?;
            continue;
        }

        // Create request context
        let request = DnsRequest {
            message: request_msg,
            protocol: DnsProtocol::DoQ,
            client_addr,
            local_addr: config.bind_addr,
            tls_verified: true, // QUIC provides TLS
            ecs: None,
        };

        // Handle request (ANY and over-limit pending requests are refused
        // inside handle_guarded, before the handler runs)
        let response = crate::guard::handle_guarded(&handler, &limiter, request).await;

        // Send response
        send_doq_response(&mut send, &response.message).await?;

        // Finish stream
        send.finish()?;
    }
}

async fn send_doq_response(send: &mut SendStream, response: &Message) -> Result<()> {
    let data = DnsDoqCodec::encode(response)?;
    send.write_all(&data).await?;
    Ok(())
}

impl Drop for DoqServer {
    fn drop(&mut self) {
        if self.shutdown_tx.is_some() {
            let _ = self.shutdown_tx.take().unwrap().send(());
        }

        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(0u32.into(), b"shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as b64_engine;
    use base64::Engine;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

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
    fn test_doq_server_config() {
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

        let builder = TlsServerConfig::builder();
        let builder = builder.with_no_client_auth();
        let tls_config = builder
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::try_from(key_der).unwrap(),
            )
            .unwrap();

        let config = DoqServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 853),
            tls_config: Arc::new(tls_config),
            max_packet_size: 4096,
            max_connections: 1000,
            request_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(10),
            max_pending_per_subnet: 256,
        };

        assert_eq!(config.bind_addr.port(), 853);
        assert_eq!(config.idle_timeout, Duration::from_secs(30));
    }
}
