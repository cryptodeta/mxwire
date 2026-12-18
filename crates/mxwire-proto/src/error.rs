use thiserror::Error;

/// Errors produced while parsing or validating SMTP protocol frames and transitions.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    #[error("empty command line")]
    EmptyCommand,

    #[error("command line exceeds maximum length ({max} bytes)")]
    LineTooLong { max: usize },

    #[error("unknown or unsupported SMTP command: {0}")]
    UnknownCommand(String),

    #[error("invalid syntax for command {command}: {reason}")]
    InvalidSyntax {
        command: &'static str,
        reason: String,
    },

    #[error("invalid mailbox path: {0}")]
    InvalidAddress(String),

    #[error("invalid SMTP reply line: {0}")]
    InvalidReply(String),

    #[error("bad command sequence: {0}")]
    BadSequence(String),

    #[error("message size {declared} exceeds limit {limit}")]
    MessageTooLarge { declared: u64, limit: u64 },

    #[error("too many recipients (limit {limit})")]
    TooManyRecipients { limit: usize },

    #[error("TLS is required before issuing this command")]
    TlsRequired,

    #[error("authentication is required before issuing this command")]
    AuthRequired,

    #[error("unsupported AUTH mechanism: {0}")]
    UnsupportedAuthMechanism(String),
}
