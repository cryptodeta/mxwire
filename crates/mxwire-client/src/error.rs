use thiserror::Error;

/// Errors produced by outbound SMTP/LMTP delivery and MX resolution.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("connection or command timed out")]
    Timeout,

    #[error("no MX or A/AAAA targets found for domain {0}")]
    NoMxTargets(String),

    #[error("DNS resolution error for {domain}: {reason}")]
    Dns { domain: String, reason: String },

    #[error("TLS error: {0}")]
    Tls(#[from] mxwire_tls::TlsError),

    #[error("DKIM signing error: {0}")]
    Dkim(#[from] mxwire_auth::AuthError),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("transient remote failure ({code}): {message}")]
    TransientRemote { code: u16, message: String },

    #[error("permanent remote failure ({code}): {message}")]
    PermanentRemote { code: u16, message: String },
}
