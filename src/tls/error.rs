use thiserror::Error;

/// Errors produced by the TLS, MTA-STS, and DANE policy engine.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("invalid MTA-STS policy: {0}")]
    InvalidMtaStsPolicy(String),

    #[error("invalid MTA-STS DNS record: {0}")]
    InvalidStsDnsRecord(String),

    #[error("invalid DANE TLSA record: {0}")]
    InvalidTlsaRecord(String),

    #[error("invalid TLSRPT DNS record: {0}")]
    InvalidTlsRptRecord(String),

    #[error("X.509 certificate parse error: {0}")]
    X509Parse(String),

    #[error("HTTPS policy fetch error: {0}")]
    HttpFetch(String),

    #[error("DNS lookup error: {0}")]
    Dns(String),

    #[error("TLS configuration error: {0}")]
    Config(String),

    #[error("I/O error reading TLS material: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS policy violation for domain {domain}: {reason}")]
    PolicyViolation { domain: String, reason: String },
}
