use thiserror::Error;

/// Errors produced by the SMTP server listener and session handler.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("server I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(#[from] crate::tls::TlsError),

    #[error("queue error: {0}")]
    Queue(#[from] crate::queue::QueueError),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("hook error: {0}")]
    Hook(String),

    #[error("internal server error: {0}")]
    Internal(String),
}
