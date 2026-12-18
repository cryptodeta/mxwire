use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::TlsError;

/// Build a `rustls::ClientConfig` backed by `webpki-roots` and the `ring` crypto provider.
pub fn build_client_config() -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

/// Build a `rustls::ServerConfig` from PEM-encoded certificate chain and private key bytes.
pub fn build_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Config(format!("failed to parse certificate PEM: {e}")))?;

    if certs.is_empty() {
        return Err(TlsError::Config(
            "no certificates found in PEM input".to_string(),
        ));
    }

    let mut key_reader = BufReader::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsError::Config(format!("failed to parse private key PEM: {e}")))?
        .ok_or_else(|| TlsError::Config("no private key found in PEM input".to_string()))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TlsError::Config(format!("invalid TLS cert/key pair: {e}")))?;

    Ok(Arc::new(config))
}

/// Build a `rustls::ServerConfig` from PEM files on disk.
pub fn build_server_config_from_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>, TlsError> {
    let mut cert_bytes = Vec::new();
    std::io::Read::read_to_end(&mut File::open(cert_path)?, &mut cert_bytes)?;
    let mut key_bytes = Vec::new();
    std::io::Read::read_to_end(&mut File::open(key_path)?, &mut key_bytes)?;
    build_server_config_from_pem(&cert_bytes, &key_bytes)
}
