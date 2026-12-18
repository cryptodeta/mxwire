use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use mxwire_proto::extract_headers;
use mxwire_queue::{BounceHandler, EnqueueRequest, QueueStore, QueuedMessage};
use tracing::{info, warn};

/// RFC 3464 §2.3.3 delivery status action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsnAction {
    Failed,
    Delayed,
    Delivered,
}

impl DsnAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Delayed => "delayed",
            Self::Delivered => "delivered",
        }
    }

    pub fn subject(self) -> &'static str {
        match self {
            Self::Failed => "Undelivered Mail Returned to Sender",
            Self::Delayed => "Delayed Mail (still being retried)",
            Self::Delivered => "Successful Mail Delivery Report",
        }
    }
}

/// Evaluate RFC 3461 `NOTIFY=` parameter (`NEVER`, `SUCCESS`, `FAILURE`, `DELAY`).
/// When `notify_param` is `None`, RFC 3461 defaults to notifying on `Failed` only.
pub fn should_notify(notify_param: Option<&str>, action: DsnAction) -> bool {
    let Some(raw) = notify_param else {
        return action == DsnAction::Failed;
    };
    let tokens: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return action == DsnAction::Failed;
    }
    if tokens.iter().any(|t| t == "NEVER") {
        return false;
    }
    match action {
        DsnAction::Failed => tokens.iter().any(|t| t == "FAILURE"),
        DsnAction::Delayed => tokens.iter().any(|t| t == "DELAY"),
        DsnAction::Delivered => tokens.iter().any(|t| t == "SUCCESS"),
    }
}

/// Extract an RFC 2034 enhanced status code (e.g. `5.1.1`, `4.4.1`, `2.1.5`) from an SMTP
/// diagnostic string, or map the 3-digit SMTP reply code to an appropriate enhanced code.
pub fn extract_enhanced_status(diagnostic: &str, default_code: &str) -> String {
    for token in diagnostic.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',') {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3
            && parts[0].len() == 1
            && matches!(parts[0], "2" | "4" | "5")
            && !parts[1].is_empty()
            && parts[1].len() <= 3
            && parts[1].bytes().all(|b| b.is_ascii_digit())
            && !parts[2].is_empty()
            && parts[2].len() <= 3
            && parts[2].bytes().all(|b| b.is_ascii_digit())
        {
            return token.to_string();
        }
    }

    // Fallback: map common 3-digit SMTP codes to RFC 3463 enhanced status codes.
    let trimmed = diagnostic.trim();
    if trimmed.starts_with("550") {
        return "5.1.1".to_string();
    }
    if trimmed.starts_with("551") {
        return "5.1.6".to_string();
    }
    if trimmed.starts_with("552") {
        return "5.2.2".to_string();
    }
    if trimmed.starts_with("553") {
        return "5.1.3".to_string();
    }
    if trimmed.starts_with("554") {
        return "5.6.0".to_string();
    }
    if trimmed.starts_with("450") || trimmed.starts_with("451") || trimmed.starts_with("421") {
        return "4.4.1".to_string();
    }
    if trimmed.starts_with("452") {
        return "4.2.2".to_string();
    }
    if trimmed.starts_with("250") {
        return "2.0.0".to_string();
    }

    default_code.to_string()
}

/// Builder for RFC 3464 `multipart/report; report-type=delivery-status` DSN messages
/// supporting failure, delay, and success notifications as well as `RET=FULL` / `RET=HDRS`,
/// `ENVID`, and `ORCPT` (RFC 3461).
#[derive(Debug, Clone)]
pub struct DsnReport {
    pub reporting_mta: String,
    pub original_sender: String,
    pub failed_recipient: String,
    pub action: DsnAction,
    pub status_code: String,
    pub diagnostic_code: String,
    pub original_envid: Option<String>,
    pub original_recipient: Option<String>,
    pub original_message: Option<Vec<u8>>,
    pub return_full_message: bool,
}

impl DsnReport {
    /// Construct a failure DSN report with sensible defaults.
    pub fn failure(
        reporting_mta: impl Into<String>,
        original_sender: impl Into<String>,
        failed_recipient: impl Into<String>,
        diagnostic_code: impl Into<String>,
    ) -> Self {
        let diag = diagnostic_code.into();
        let status_code = extract_enhanced_status(&diag, "5.0.0");
        Self {
            reporting_mta: reporting_mta.into(),
            original_sender: original_sender.into(),
            failed_recipient: failed_recipient.into(),
            action: DsnAction::Failed,
            status_code,
            diagnostic_code: diag,
            original_envid: None,
            original_recipient: None,
            original_message: None,
            return_full_message: false,
        }
    }

    /// Render a complete RFC 5322 + RFC 3464 `multipart/report` DSN email payload.
    pub fn to_rfc5322(&self) -> Vec<u8> {
        let boundary = "mxwire-dsn-boundary-01";
        let now = Utc::now().to_rfc2822();

        let human_summary = match self.action {
            DsnAction::Failed => {
                format!(
                    "Your message to <{}> could not be delivered.",
                    self.failed_recipient
                )
            }
            DsnAction::Delayed => format!(
                "Delivery of your message to <{}> has been delayed; retries continue.",
                self.failed_recipient
            ),
            DsnAction::Delivered => {
                format!(
                    "Your message to <{}> was successfully delivered.",
                    self.failed_recipient
                )
            }
        };

        let mut lines = vec![
            format!(
                "From: Mail Delivery Subsystem <MAILER-DAEMON@{}>",
                self.reporting_mta
            ),
            format!("To: <{}>", self.original_sender),
            format!("Date: {now}"),
            format!("Subject: {}", self.action.subject()),
            "Auto-Submitted: auto-replied".to_string(),
            "MIME-Version: 1.0".to_string(),
            format!(
                "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\""
            ),
            String::new(),
            format!("--{boundary}"),
            "Content-Type: text/plain; charset=utf-8".to_string(),
            String::new(),
            human_summary,
            format!("Status: {}", self.status_code),
            format!("Diagnostic: {}", self.diagnostic_code),
            String::new(),
            format!("--{boundary}"),
            "Content-Type: message/delivery-status".to_string(),
            String::new(),
            format!("Reporting-MTA: dns; {}", self.reporting_mta),
        ];

        if let Some(envid) = &self.original_envid {
            lines.push(format!("Original-Envelope-Id: {envid}"));
        }

        lines.push(String::new());
        if let Some(orcpt) = &self.original_recipient {
            lines.push(format!("Original-Recipient: {orcpt}"));
        }
        lines.push(format!(
            "Final-Recipient: rfc822; {}",
            self.failed_recipient
        ));
        lines.push(format!("Action: {}", self.action.as_str()));
        lines.push(format!("Status: {}", self.status_code));
        lines.push(format!("Diagnostic-Code: smtp; {}", self.diagnostic_code));
        lines.push(String::new());

        let mut out = lines.join("\r\n").into_bytes();

        // Part 3 (RFC 3464 §2.1): attach original message (RET=FULL) or headers (RET=HDRS).
        if let Some(orig) = &self.original_message {
            let (content_type, part_bytes) = if self.return_full_message {
                ("message/rfc822", orig.as_slice())
            } else {
                ("text/rfc822-headers", extract_headers(orig))
            };
            out.extend_from_slice(
                format!("--{boundary}\r\nContent-Type: {content_type}\r\n\r\n").as_bytes(),
            );
            out.extend_from_slice(part_bytes);
            if !part_bytes.ends_with(b"\r\n") {
                out.extend_from_slice(b"\r\n");
            }
        }

        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }
}

/// `mxwire_queue::BounceHandler` implementation that generates RFC 3464/3461 DSN messages
/// (failure, delay, and delivery notifications) and enqueues them with a null `<>` reverse-path.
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

    async fn emit_dsn(&self, message: &QueuedMessage, action: DsnAction, reason: &str) {
        // RFC 5321 §4.5.5: Never bounce a bounce (null reverse-path <>).
        if message.sender.trim().is_empty() {
            info!(queue_id = %message.id, "skipping DSN for null reverse-path bounce message");
            return;
        }

        let notify_param = message.dsn.as_ref().and_then(|d| d.notify.as_deref());
        if !should_notify(notify_param, action) {
            return;
        }

        let failed_rcpt = message
            .recipients
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        let default_status = match action {
            DsnAction::Failed => "5.0.0",
            DsnAction::Delayed => "4.4.1",
            DsnAction::Delivered => "2.0.0",
        };
        let status_code = extract_enhanced_status(reason, default_status);
        let original_message = self.store.read_body(message.id).await.ok();
        let return_full = message
            .dsn
            .as_ref()
            .and_then(|d| d.ret_full)
            .unwrap_or(false);

        let report = DsnReport {
            reporting_mta: self.reporting_mta.clone(),
            original_sender: message.sender.clone(),
            failed_recipient: failed_rcpt,
            action,
            status_code,
            diagnostic_code: reason.to_string(),
            original_envid: message.dsn.as_ref().and_then(|d| d.envid.clone()),
            original_recipient: message.dsn.as_ref().and_then(|d| d.orcpt.clone()),
            original_message,
            return_full_message: return_full,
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
                    action = action.as_str(),
                    recipient = %message.sender,
                    "enqueued RFC 3464 DSN report"
                );
            }
            Err(e) => {
                warn!(
                    original_queue_id = %message.id,
                    error = %e,
                    "failed to enqueue DSN report"
                );
            }
        }
    }
}

#[async_trait]
impl<S: QueueStore + 'static> BounceHandler for QueueDsnBounceHandler<S> {
    async fn on_bounce(&self, message: &QueuedMessage, reason: &str) {
        self.emit_dsn(message, DsnAction::Failed, reason).await;
    }

    async fn on_delay(&self, message: &QueuedMessage, reason: &str) {
        self.emit_dsn(message, DsnAction::Delayed, reason).await;
    }

    async fn on_delivered(&self, message: &QueuedMessage) {
        self.emit_dsn(message, DsnAction::Delivered, "250 2.0.0 Delivered")
            .await;
    }
}
