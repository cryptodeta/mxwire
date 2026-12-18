use thiserror::Error;

/// Errors produced during SPF, DKIM, or DMARC evaluation.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("DNS lookup failed for {name}: {reason}")]
    DnsLookup { name: String, reason: String },

    #[error("invalid SPF record: {0}")]
    InvalidSpf(String),

    #[error("invalid DKIM key or signature: {0}")]
    InvalidDkim(String),

    #[error("invalid DMARC record: {0}")]
    InvalidDmarc(String),
}
