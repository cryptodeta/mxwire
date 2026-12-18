use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::{watch, Semaphore};
use tracing::{error, info, warn};

use crate::{QueueError, QueueStore, QueuedMessage, RetryPolicy};

/// Outcome returned by a `DeliveryHandler` for a single delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    TransientFailure(String),
    PermanentFailure(String),
}

/// Pluggable outbound/local delivery handler invoked by `QueueScheduler`.
#[async_trait]
pub trait DeliveryHandler: Send + Sync + 'static {
    async fn deliver(&self, message: &QueuedMessage, body: &[u8]) -> DeliveryOutcome;
}

/// Pluggable hook invoked when a queued message permanently bounces (5xx or retry expiry),
/// typically used to generate and enqueue an RFC 3464 DSN bounce message.
#[async_trait]
pub trait BounceHandler: Send + Sync + 'static {
    async fn on_bounce(&self, message: &QueuedMessage, reason: &str);
}

/// Default no-op bounce handler.
#[derive(Debug, Default)]
pub struct NoopBounceHandler;

#[async_trait]
impl BounceHandler for NoopBounceHandler {
    async fn on_bounce(&self, _message: &QueuedMessage, _reason: &str) {}
}

/// Asynchronous mail queue worker with bounded concurrency, exponential backoff,
/// and RFC 3464 DSN bounce callback support.
pub struct QueueScheduler<S: QueueStore + 'static, H: DeliveryHandler> {
    store: Arc<S>,
    handler: Arc<H>,
    bounce_handler: Arc<dyn BounceHandler>,
    retry_policy: RetryPolicy,
    poll_interval: Duration,
    max_concurrency: usize,
}

impl<S: QueueStore + 'static, H: DeliveryHandler> std::fmt::Debug for QueueScheduler<S, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueScheduler")
            .field("retry_policy", &self.retry_policy)
            .field("poll_interval", &self.poll_interval)
            .field("max_concurrency", &self.max_concurrency)
            .finish_non_exhaustive()
    }
}

impl<S: QueueStore + 'static, H: DeliveryHandler> QueueScheduler<S, H> {
    pub fn new(
        store: Arc<S>,
        handler: Arc<H>,
        retry_policy: RetryPolicy,
        poll_interval: Duration,
        max_concurrency: usize,
    ) -> Self {
        Self {
            store,
            handler,
            bounce_handler: Arc::new(NoopBounceHandler),
            retry_policy,
            poll_interval,
            max_concurrency: max_concurrency.max(1),
        }
    }

    /// Attach a `BounceHandler` to generate RFC 3464 DSN bounces on permanent failure or retry expiry.
    pub fn with_bounce_handler(mut self, bounce_handler: Arc<dyn BounceHandler>) -> Self {
        self.bounce_handler = bounce_handler;
        self
    }

    /// Process a single batch of due messages (useful for deterministic tests and CLI flushes).
    pub async fn process_due_once(&self) -> Result<usize, QueueError> {
        let now = Utc::now();
        let due = self.store.fetch_due(now, self.max_concurrency).await?;
        let count = due.len();
        if count == 0 {
            return Ok(0);
        }

        let semaphore = Arc::new(Semaphore::new(self.max_concurrency));
        let mut tasks = Vec::with_capacity(count);

        for msg in due {
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            let store = Arc::clone(&self.store);
            let handler = Arc::clone(&self.handler);
            let bounce_handler = Arc::clone(&self.bounce_handler);
            let policy = self.retry_policy.clone();

            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                let id = msg.id;
                let Ok(in_flight) = store.mark_in_flight(id).await else {
                    return;
                };
                let Ok(body) = store.read_body(id).await else {
                    let _ = store
                        .mark_corrupt(id, "message body missing from queue store".to_string())
                        .await;
                    return;
                };

                match handler.deliver(&in_flight, &body).await {
                    DeliveryOutcome::Delivered => {
                        info!(queue_id = %id, "message delivered");
                        let _ = store.mark_delivered(id).await;
                    }
                    DeliveryOutcome::PermanentFailure(reason) => {
                        warn!(queue_id = %id, %reason, "permanent delivery failure; bouncing");
                        if let Ok(bounced) = store.mark_bounced(id, reason.clone()).await {
                            bounce_handler.on_bounce(&bounced, &reason).await;
                        }
                    }
                    DeliveryOutcome::TransientFailure(reason) => {
                        let age_secs = (Utc::now() - in_flight.created_at).num_seconds();
                        if policy.should_bounce(in_flight.attempts, age_secs) {
                            warn!(
                                queue_id = %id,
                                attempts = in_flight.attempts,
                                %reason,
                                "retry limit reached; bouncing"
                            );
                            if let Ok(bounced) = store.mark_bounced(id, reason.clone()).await {
                                bounce_handler.on_bounce(&bounced, &reason).await;
                            }
                        } else {
                            let delay = policy.next_delay(in_flight.attempts);
                            let next_at = Utc::now()
                                + chrono::Duration::from_std(delay)
                                    .unwrap_or_else(|_| chrono::Duration::seconds(60));
                            warn!(
                                queue_id = %id,
                                attempts = in_flight.attempts,
                                next_attempt_at = %next_at,
                                %reason,
                                "transient failure; deferring message"
                            );
                            let _ = store.mark_deferred(id, next_at, reason).await;
                        }
                    }
                }
            }));
        }

        for h in tasks {
            if let Err(e) = h.await {
                error!(error = %e, "queue worker task panicked");
            }
        }
        Ok(count)
    }

    /// Run the scheduler loop until `shutdown` signals `true`.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) -> Result<(), QueueError> {
        let recovered = self.store.recover_in_flight().await?;
        if recovered > 0 {
            info!(
                recovered,
                "recovered in-flight queue messages after restart"
            );
        }

        loop {
            if let Err(e) = self.process_due_once().await {
                error!(error = %e, "queue scheduler tick failed");
            }

            tokio::select! {
                () = tokio::time::sleep(self.poll_interval) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("queue scheduler shutting down");
                        return Ok(());
                    }
                }
            }
        }
    }
}
