use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Lifecycle state of a queued email message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueStatus {
    /// Ready for immediate delivery attempt.
    Active,
    /// Waiting for backoff timer before next retry.
    Deferred,
    /// Currently leased by a delivery worker.
    InFlight,
    /// Successfully delivered to all recipients.
    Delivered,
    /// Permanently failed; DSN bounce generated or ready.
    Bounced,
    /// Administratively held from delivery.
    Held,
    /// Corrupt metadata or missing/unreadable message body.
    Corrupt,
}

/// RFC 3461 Delivery Status Notification (DSN) envelope parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsnMetadata {
    pub envid: Option<String>,
    /// `Some(true)` = `RET=FULL`, `Some(false)` = `RET=HDRS`, `None` = default (`HDRS`).
    pub ret_full: Option<bool>,
    /// Raw `NOTIFY=` value (e.g. `NEVER`, `SUCCESS,FAILURE,DELAY`).
    pub notify: Option<String>,
    /// Raw `ORCPT=` value (e.g. `rfc822;user@example.com`).
    pub orcpt: Option<String>,
}

/// Envelope metadata for a queued email message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedMessage {
    pub id: Uuid,
    /// Reverse-path (empty string for null `<>` bounce sender).
    pub sender: String,
    pub recipients: Vec<String>,
    pub status: QueueStatus,
    pub attempts: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub next_attempt_at: DateTime<Utc>,
    pub size_bytes: u64,
    pub last_error: Option<String>,
    pub client_ip: Option<String>,
    pub auth_user: Option<String>,
    #[serde(default)]
    pub dsn: Option<DsnMetadata>,
}

/// Request payload to enqueue a new message.
#[derive(Debug, Clone)]
pub struct EnqueueRequest {
    pub sender: String,
    pub recipients: Vec<String>,
    pub body: Vec<u8>,
    pub client_ip: Option<String>,
    pub auth_user: Option<String>,
}

/// Aggregate queue statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueStats {
    pub active: usize,
    pub deferred: usize,
    pub in_flight: usize,
    pub delivered: usize,
    pub bounced: usize,
    pub held: usize,
    pub corrupt: usize,
    pub total_bytes: u64,
}
