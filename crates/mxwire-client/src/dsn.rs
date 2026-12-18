use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use mxwire_queue::{BounceHandler, EnqueueRequest, QueueStore, QueuedMessage};
use tracing::{info, warn};

/// Builder for RFC 3464 `multipart/report; report-type=delivery-status` bounce messages.
#[derive(Debug, Clone)]
pub struct DsnReport {
    pub reporting_mta: String,
    pub original_sender: String,
    pub failed_recipient: String,
    pub status_code: String,
    pub diagnostic_code: String,
}

impl DsnReport {
    /// Render a complete RFC 5322 + RFC 3464 bounce email payload.
    pub fn to_rfc5322(&self) -> Vec<u8> {
        let boundary = "mxwire-dsn-boundary-01";
        let now = Utc::now().to_rfc2822();

        let body = [
            format!("From: Mail Delivery Subsystem <MAILER-DAEMON@{}>", self.reporting_mta),
            format!("To: <{}>", self.original_sender),
            format!("Date: {now}"),
            "Subject: Undelivered Mail Returned to Sender".to_string(),
            "Auto-Submitted: auto-replied".to_string(),
            "MIME-Version: 1.0".to_string(),
            format!("Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\""),
            String::new(),
            format!("--{boundary}"),
            "Content-Type: text/plain; charset=utf-8".to_string(),
            String::new(),
            format!("Your message to <{}> could not be delivered.", self.failed_recipient),
            format!("Diagnostic: {}", self.diagnostic_code),
            String::new(),
            format!("--{boundary}"),
            "Content-Type: message/delivery-status".to_string(),
            String::new(),
            format!("Reporting-MTA: dns; {}", self.reporting_mta),
            String::new(),
            format!("Final-Recipient: rfc822; {}", self.failed_recipient),
            "Action: failed".to_string(),
            format!("Status: {}", self.status_code),
            format!("Diagnostic-Code: smtp; {}", self.diagnostic_code),
            String::new(),
            format!("--{boundary}--"),
            String::new(),
        ]
        .join("\r\n");

        body.into_bytes()
    }
}

/// `mxwire_queue::BounceHandler` implementation that generates RFC 3464 DSN bounce messages
/// and enqueues them back into the `QueueStore` with a null `<>` reverse-path (preventing bounce loops).
#[derive(Debug)]
pub struct QueueDsnBounceHandler<S: QueueStore> {
    store: Arc<S>,
    reporting_mta: String,
}

impl<S: QueueStore> QueueDsnBounceHandler<S> {
    pub fn new(store: Arc<S>, reporting_mta: impl Into<String>) -> Self {
        Self {
            store,
            reporting_mta: reporting_mta.into(),
        }
    }
}

#[async_trait]
impl<S: QueueStore + 'static> BounceHandler for QueueDsnBounceHandler<S> {
    async fn on_bounce(&self, message: &QueuedMessage, reason: &str) {
        // RFC 5321 §4.5.5: Never bounce a bounce (null reverse-path <>).
        if message.sender.trim().is_empty() {
            info!(queue_id = %message.id, "skipping DSN for null reverse-path bounce message");
            return;
        }

        let failed_rcpt = message
            .recipients
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        let report = DsnReport {
            reporting_mta: self.reporting_mta.clone(),
            original_sender: message.sender.clone(),
            failed_recipient: failed_rcpt,
            status_code: "5.0.0".to_string(),
            diagnostic_code: reason.to_string(),
        };

        let dsn_body = report.to_rfc5322();
        match self
            .store
            .enqueue(EnqueueRequest {
                sender: String::new(), // null reverse-path <>
                recipients: vec![message.sender.clone()],
                body: dsn_body,
                client_ip: None,
                auth_user: None,
            })
            .await
        {
            Ok(dsn_msg) => {
                info!(
                    original_queue_id = %message.id,
                    dsn_queue_id = %dsn_msg.id,
                    recipient = %message.sender,
                    "enqueued RFC 3464 DSN bounce message"
                );
            }
            Err(e) => {
                warn!(
                    original_queue_id = %message.id,
                    error = %e,
                    "failed to enqueue DSN bounce message"
                );
            }
        }
    }
}
