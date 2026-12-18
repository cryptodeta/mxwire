use thiserror::Error;

/// Errors returned by the outbound SMTP delivery client.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("connection or command timed out")]
    Timeout,

    #[error("SMTP protocol error: {0}")]
    Protocol(#[from] mxwire_proto::ProtoError),

    #[error("TLS error: {0}")]
    Tls(#[from] mxwire_tls::TlsError),

    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),

    #[error("no MX targets found for domain '{0}'")]
    NoMxTargets(String),

    #[error("transient SMTP failure ({code}): {message}")]
    TransientSmtp { code: u16, message: String },

    #[error("permanent SMTP failure ({code}): {message}")]
    PermanentSmtp { code: u16, message: String },
}
