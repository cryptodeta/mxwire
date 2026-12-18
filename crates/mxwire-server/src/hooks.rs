use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use mxwire_queue::{EnqueueRequest, QueueStore};

use crate::ServerError;

/// Metadata about an incoming SMTP transaction passed to hooks and sinks.
#[derive(Debug, Clone)]
pub struct EnvelopeContext {
    pub client_ip: IpAddr,
    pub helo_domain: Option<String>,
    pub tls_active: bool,
    pub auth_user: Option<String>,
    pub reverse_path: String,
    pub forward_paths: Vec<String>,
}

/// Verdict returned by an external anti-spam hook (e.g. `mxshield`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpamVerdict {
    Accept,
    AddHeader { name: String, value: String },
    Reject { code: u16, reason: String },
    TempFail { reason: String },
}

/// Pluggable SASL authenticator for `AUTH PLAIN` / `AUTH LOGIN`.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, username: &str, password: &str) -> Result<bool, ServerError>;
}

/// Pluggable anti-spam inspection hook (designed to connect to `mxshield`).
#[async_trait]
pub trait SpamFilterHook: Send + Sync {
    async fn inspect(
        &self,
        ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError>;
}

/// Pluggable message sink (e.g., `mxwire-queue` or `dovecrate` LMTP local delivery).
#[async_trait]
pub trait MailSink: Send + Sync {
    /// Persist or deliver an accepted message, returning a queue/tracking ID.
    async fn deliver(
        &self,
        ctx: &EnvelopeContext,
        raw_message: Vec<u8>,
    ) -> Result<String, ServerError>;
}

/// Default authenticator that rejects all credentials unless overridden.
#[derive(Debug, Default)]
pub struct RejectAllAuthenticator;

#[async_trait]
impl Authenticator for RejectAllAuthenticator {
    async fn authenticate(&self, _username: &str, _password: &str) -> Result<bool, ServerError> {
        Ok(false)
    }
}

/// Default no-op anti-spam hook that accepts all messages.
#[derive(Debug, Default)]
pub struct NoopSpamFilter;

#[async_trait]
impl SpamFilterHook for NoopSpamFilter {
    async fn inspect(
        &self,
        _ctx: &EnvelopeContext,
        _raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        Ok(SpamVerdict::Accept)
    }
}

/// Built-in `MailSink` that enqueues accepted messages into any `mxwire-queue::QueueStore`.
#[derive(Debug)]
pub struct QueueMailSink<S: QueueStore> {
    store: Arc<S>,
}

impl<S: QueueStore> QueueMailSink<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl<S: QueueStore + 'static> MailSink for QueueMailSink<S> {
    async fn deliver(
        &self,
        ctx: &EnvelopeContext,
        raw_message: Vec<u8>,
    ) -> Result<String, ServerError> {
        let queued = self
            .store
            .enqueue(EnqueueRequest {
                sender: ctx.reverse_path.clone(),
                recipients: ctx.forward_paths.clone(),
                body: raw_message,
                client_ip: Some(ctx.client_ip.to_string()),
                auth_user: ctx.auth_user.clone(),
            })
            .await?;
        Ok(queued.id.to_string())
    }
}
