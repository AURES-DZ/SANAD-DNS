//! TLS Configuration Builder
//!
//! Converts config-engine TlsConfig to rustls ServerConfig for encrypted DNS protocols.
//! Provides two builders:
//! - build_server_config_tokio: returns tokio_rustls::rustls::ServerConfig (v0.21) for DoT
//! - build_server_config_rustls: returns workspace rustls::ServerConfig (v0.23) for DoH and DoQ

use anyhow::{Context, Result};
use std::fs;
use std::sync::Arc;

use config_engine::config::TlsConfig;

/// Build a tokio_rustls::rustls ServerConfig from config-engine TlsConfig
/// Returns tokio_rustls::rustls::ServerConfig (version 0.21) for use with tokio_rustls::TlsAcceptor (DoT)
pub fn build_server_config_tokio(
    tls_config: &TlsConfig,
) -> Result<Arc<tokio_rustls::rustls::ServerConfig>> {
    if !tls_config.enabled {
        return Err(anyhow::anyhow!("TLS is not enabled in config"));
    }

    let cert_path = tls_config
        .certificate_path
        .as_ref()
        .context("certificate_path is required when TLS is enabled")?;

    let key_path = tls_config
        .private_key_path
        .as_ref()
        .context("private_key_path is required when TLS is enabled")?;

    // Load certificate chain
    let cert_data = fs::read(cert_path)
        .with_context(|| format!("Failed to read certificate file: {}", cert_path))?;

    let cert_pems =
        rustls_pemfile::certs(&mut &cert_data[..]).context("Failed to parse certificate")?;

    let certs: Vec<tokio_rustls::rustls::Certificate> = cert_pems
        .into_iter()
        .map(tokio_rustls::rustls::Certificate)
        .collect();

    if certs.is_empty() {
        return Err(anyhow::anyhow!("No certificates found in {}", cert_path));
    }

    // Load private key
    let key_data = fs::read(key_path)
        .with_context(|| format!("Failed to read private key file: {}", key_path))?;

    let private_key = load_private_key_tokio(&key_data)
        .with_context(|| format!("Failed to parse private key from {}", key_path))?;

    // Build TLS config (without client auth for now, matching dot_server.rs behavior)
    let config = tokio_rustls::rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(certs, private_key)
        .context("Failed to build TLS config with certificate and key")?;

    Ok(Arc::new(config))
}

/// Build a workspace rustls ServerConfig from config-engine TlsConfig
/// Returns rustls::ServerConfig (version 0.23) for use with DoH (hyper) and DoQ (quinn)
pub fn build_server_config_rustls(tls_config: &TlsConfig) -> Result<Arc<rustls::ServerConfig>> {
    if !tls_config.enabled {
        return Err(anyhow::anyhow!("TLS is not enabled in config"));
    }

    let cert_path = tls_config
        .certificate_path
        .as_ref()
        .context("certificate_path is required when TLS is enabled")?;

    let key_path = tls_config
        .private_key_path
        .as_ref()
        .context("private_key_path is required when TLS is enabled")?;

    // Load certificate chain
    let cert_data = fs::read(cert_path)
        .with_context(|| format!("Failed to read certificate file: {}", cert_path))?;

    let cert_pems =
        rustls_pemfile::certs(&mut &cert_data[..]).context("Failed to parse certificate")?;

    let certs: Vec<rustls::pki_types::CertificateDer<'static>> = cert_pems
        .into_iter()
        .map(rustls::pki_types::CertificateDer::from)
        .collect();

    if certs.is_empty() {
        return Err(anyhow::anyhow!("No certificates found in {}", cert_path));
    }

    // Load private key
    let key_data = fs::read(key_path)
        .with_context(|| format!("Failed to read private key file: {}", key_path))?;

    let private_key = load_private_key_rustls(&key_data)
        .with_context(|| format!("Failed to parse private key from {}", key_path))?;

    // Build TLS config
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, private_key)
        .context("Failed to build TLS config with certificate and key")?;

    Ok(Arc::new(config))
}

/// Load private key for tokio_rustls (v0.21)
fn load_private_key_tokio(key_data: &[u8]) -> Result<tokio_rustls::rustls::PrivateKey> {
    // Try PKCS#8 first (PEM)
    if let Ok(keys) = rustls_pemfile::pkcs8_private_keys(&mut &key_data[..]) {
        if let Some(key) = keys.into_iter().next() {
            return Ok(tokio_rustls::rustls::PrivateKey(key));
        }
    }

    // Try PKCS#1 (RSA) PEM
    if let Ok(keys) = rustls_pemfile::rsa_private_keys(&mut &key_data[..]) {
        if let Some(key) = keys.into_iter().next() {
            return Ok(tokio_rustls::rustls::PrivateKey(key));
        }
    }

    // Try EC private keys
    if let Ok(keys) = rustls_pemfile::ec_private_keys(&mut &key_data[..]) {
        if let Some(key) = keys.into_iter().next() {
            return Ok(tokio_rustls::rustls::PrivateKey(key));
        }
    }

    // Try DER format
    let key: Vec<u8> = key_data.to_vec();
    Ok(tokio_rustls::rustls::PrivateKey(key))
}

/// Load private key for workspace rustls (v0.23)
fn load_private_key_rustls(key_data: &[u8]) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    // Try PKCS#8 first (PEM)
    if let Ok(keys) = rustls_pemfile::pkcs8_private_keys(&mut &key_data[..]) {
        if let Some(key) = keys.into_iter().next() {
            return Ok(rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(key),
            ));
        }
    }

    // Try PKCS#1 (RSA) PEM
    if let Ok(keys) = rustls_pemfile::rsa_private_keys(&mut &key_data[..]) {
        if let Some(key) = keys.into_iter().next() {
            return Ok(rustls::pki_types::PrivateKeyDer::Pkcs1(
                rustls::pki_types::PrivatePkcs1KeyDer::from(key),
            ));
        }
    }

    // Try EC private keys
    if let Ok(keys) = rustls_pemfile::ec_private_keys(&mut &key_data[..]) {
        if let Some(key) = keys.into_iter().next() {
            return Ok(rustls::pki_types::PrivateKeyDer::Sec1(
                rustls::pki_types::PrivateSec1KeyDer::from(key),
            ));
        }
    }

    // Try DER format PKCS#8
    #[allow(
        clippy::irrefutable_let_patterns,
        clippy::unnecessary_fallible_conversions
    )]
    if let Ok(key) = rustls::pki_types::PrivatePkcs8KeyDer::try_from(key_data.to_vec()) {
        return Ok(key.into());
    }

    // Try DER format PKCS#1
    #[allow(
        clippy::irrefutable_let_patterns,
        clippy::unnecessary_fallible_conversions
    )]
    if let Ok(key) = rustls::pki_types::PrivatePkcs1KeyDer::try_from(key_data.to_vec()) {
        return Ok(key.into());
    }

    Err(anyhow::anyhow!(
        "Failed to parse private key: unsupported format"
    ))
}
