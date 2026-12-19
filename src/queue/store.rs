use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::queue::{DsnMetadata, EnqueueRequest, QueueError, QueueStats, QueuedMessage};

/// Pluggable durable queue storage backend (local filesystem WAL, PostgreSQL, etc.).
#[async_trait]
pub trait QueueStore: Send + Sync {
    /// Persist a new message atomically and return its queued metadata.
    async fn enqueue(&self, req: EnqueueRequest) -> Result<QueuedMessage, QueueError>;

    /// Persist a new message with RFC 3461 DSN metadata.
    async fn enqueue_with_dsn(
        &self,
        req: EnqueueRequest,
        _dsn: Option<DsnMetadata>,
    ) -> Result<QueuedMessage, QueueError> {
        self.enqueue(req).await
    }

    /// Fetch up to `limit` messages whose `status` is Active/Deferred and `next_attempt_at <= now`.
    async fn fetch_due(
        &self,
        now: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<QueuedMessage>, QueueError>;

    /// Load metadata for a single message.
    async fn get_metadata(&self, id: Uuid) -> Result<QueuedMessage, QueueError>;

    /// Read raw RFC 5322 message bytes for a queued item.
    async fn read_body(&self, id: Uuid) -> Result<Vec<u8>, QueueError>;

    /// Transition a message to `InFlight` (incrementing attempt counter).
    async fn mark_in_flight(&self, id: Uuid) -> Result<QueuedMessage, QueueError>;

    /// Defer a message after a transient failure until `next_attempt_at`.
    async fn mark_deferred(
        &self,
        id: Uuid,
        next_attempt_at: DateTime<Utc>,
        reason: String,
    ) -> Result<QueuedMessage, QueueError>;

    /// Mark a message as permanently delivered.
    async fn mark_delivered(&self, id: Uuid) -> Result<QueuedMessage, QueueError>;

    /// Mark a message as permanently bounced.
    async fn mark_bounced(&self, id: Uuid, reason: String) -> Result<QueuedMessage, QueueError>;

    /// Place a message on administrative hold.
    async fn mark_held(
        &self,
        id: Uuid,
        reason: Option<String>,
    ) -> Result<QueuedMessage, QueueError>;

    /// Release a held message back to `Active` for immediate delivery.
    async fn release_held(&self, id: Uuid) -> Result<QueuedMessage, QueueError>;

    /// Mark a message as corrupt (e.g. missing body or unrecoverable payload).
    async fn mark_corrupt(&self, id: Uuid, reason: String) -> Result<QueuedMessage, QueueError>;

    /// Flush all `Deferred` messages to `Active` with `next_attempt_at = now`.
    async fn flush_deferred(&self) -> Result<usize, QueueError>;

    /// Delete a message's metadata and body from the queue.
    async fn delete(&self, id: Uuid) -> Result<(), QueueError>;

    /// List all queued messages.
    async fn list(&self) -> Result<Vec<QueuedMessage>, QueueError>;

    /// Compute aggregate queue statistics.
    async fn stats(&self) -> Result<QueueStats, QueueError>;

    /// Recover any `InFlight` messages left behind after an unclean crash back to `Active`.
    async fn recover_in_flight(&self) -> Result<usize, QueueError>;
}
