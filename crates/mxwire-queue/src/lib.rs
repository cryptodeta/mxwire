//! Persistent, crash-safe asynchronous mail queue and exponential-backoff retry scheduler.

mod error;
mod fs_store;
mod message;
mod retry;
mod scheduler;
mod schema;
mod store;

pub use error::QueueError;
pub use fs_store::FsQueueStore;
pub use message::{EnqueueRequest, QueueStats, QueueStatus, QueuedMessage};
pub use retry::RetryPolicy;
pub use scheduler::{DeliveryHandler, DeliveryOutcome, QueueScheduler};
pub use schema::POSTGRES_SCHEMA_SQL;
pub use store::QueueStore;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;

    use super::*;

    struct FlakyHandler {
        fail_times: u32,
        calls: AtomicU32,
    }

    #[async_trait]
    impl DeliveryHandler for FlakyHandler {
        async fn deliver(&self, _message: &QueuedMessage, _body: &[u8]) -> DeliveryOutcome {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_times {
                DeliveryOutcome::TransientFailure("421 temporary failure".to_string())
            } else {
                DeliveryOutcome::Delivered
            }
        }
    }

    #[tokio::test]
    async fn fs_queue_enqueue_read_recover_and_stats() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsQueueStore::open(dir.path()).await.unwrap();

        let msg = store
            .enqueue(EnqueueRequest {
                sender: "alice@example.com".to_string(),
                recipients: vec!["bob@example.org".to_string()],
                body: b"Subject: Test\r\n\r\nBody".to_vec(),
                client_ip: Some("127.0.0.1".to_string()),
                auth_user: None,
            })
            .await
            .unwrap();

        assert_eq!(msg.status, QueueStatus::Active);
        assert_eq!(
            store.read_body(msg.id).await.unwrap(),
            b"Subject: Test\r\n\r\nBody"
        );

        // Simulate crash while in-flight
        store.mark_in_flight(msg.id).await.unwrap();
        assert_eq!(store.stats().await.unwrap().in_flight, 1);

        let recovered = store.recover_in_flight().await.unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(store.stats().await.unwrap().active, 1);
    }

    #[tokio::test]
    async fn scheduler_defers_and_bounces_according_to_retry_policy() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
        let handler = Arc::new(FlakyHandler {
            fail_times: 5,
            calls: AtomicU32::new(0),
        });

        let policy = RetryPolicy {
            initial_delay_secs: 1,
            max_delay_secs: 10,
            backoff_multiplier: 2.0,
            max_age_secs: 3600,
            max_attempts: 2,
        };
        assert_eq!(policy.next_delay(1), Duration::from_secs(1));
        assert_eq!(policy.next_delay(2), Duration::from_secs(2));
        assert_eq!(policy.next_delay(3), Duration::from_secs(4));

        let msg = store
            .enqueue(EnqueueRequest {
                sender: "a@example.com".to_string(),
                recipients: vec!["b@example.org".to_string()],
                body: b"hello".to_vec(),
                client_ip: None,
                auth_user: None,
            })
            .await
            .unwrap();

        let scheduler = QueueScheduler::new(
            Arc::clone(&store),
            handler,
            policy,
            Duration::from_millis(50),
            4,
        );

        // Attempt 1 -> deferred
        assert_eq!(scheduler.process_due_once().await.unwrap(), 1);
        let after_1 = store.get_metadata(msg.id).await.unwrap();
        assert_eq!(after_1.status, QueueStatus::Deferred);
        assert_eq!(after_1.attempts, 1);

        // Move next_attempt_at into the past and run attempt 2 -> bounced (max_attempts = 2)
        store
            .mark_deferred(
                msg.id,
                chrono::Utc::now() - chrono::Duration::seconds(5),
                "retry".to_string(),
            )
            .await
            .unwrap();
        assert_eq!(scheduler.process_due_once().await.unwrap(), 1);
        let after_2 = store.get_metadata(msg.id).await.unwrap();
        assert_eq!(after_2.status, QueueStatus::Bounced);
        assert_eq!(after_2.attempts, 2);
    }
}
