use thiserror::Error;
use uuid::Uuid;

/// Errors produced by queue storage and scheduling operations.
#[derive(Debug, Error)]
pub enum QueueError {
    #[error("queued message {0} not found")]
    NotFound(Uuid),

    #[error("queue I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("queue serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("queue backend error: {0}")]
    Backend(String),
}
