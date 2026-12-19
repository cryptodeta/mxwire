use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::auth::AuthBackend;
use crate::queue::{EnqueueRequest, QueueStore};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::server::ServerError;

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

/// Verdict returned by an external anti-spam / message filter hook (e.g. `mxshield`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpamVerdict {
    /// Accept the message unchanged.
    Accept,
    /// Accept the message and prepend the specified header.
    AddHeader { name: String, value: String },
    /// Accept into quarantine (prepends `X-Mxwire-Quarantine` header for downstream sieve/folder routing).
    Quarantine { reason: String },
    /// Temporarily reject with 4xx SMTP reply.
    TempFail { reason: String },
    /// Permanently reject with 5xx SMTP reply.
    Reject { code: u16, reason: String },
}

/// Alias for `SpamVerdict` matching the `MessageFilter` naming.
pub type MessageFilterVerdict = SpamVerdict;

/// Pluggable SASL authenticator for `AUTH PLAIN`, `AUTH LOGIN`, and `AUTH CRAM-MD5`.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, username: &str, password: &str) -> Result<bool, ServerError>;

    /// Verify an RFC 2195 `AUTH CRAM-MD5` challenge-response exchange.
    async fn authenticate_cram_md5(
        &self,
        _username: &str,
        _challenge: &str,
        _response_hex: &str,
    ) -> Result<bool, ServerError> {
        Ok(false)
    }

    /// Verify a SASL `XOAUTH2` bearer token for `username`.
    async fn authenticate_xoauth2(
        &self,
        _username: &str,
        _bearer_token: &str,
    ) -> Result<bool, ServerError> {
        Ok(false)
    }

    /// Check whether `auth_user` is authorized to send as `sender` (Postfix `smtpd_sender_login_maps`).
    /// Defaults to case-insensitive exact match.
    async fn owns_sender(&self, auth_user: &str, sender: &str) -> Result<bool, ServerError> {
        Ok(auth_user.trim().eq_ignore_ascii_case(sender.trim()))
    }
}

/// Adapter bridging any `crate::auth::AuthBackend` (e.g., `InMemoryAuthBackend` or `PgAuthBackend`)
/// to the SMTP server `Authenticator` trait.
#[derive(Debug)]
pub struct AuthBackendAdapter<B: AuthBackend> {
    backend: Arc<B>,
}

impl<B: AuthBackend> AuthBackendAdapter<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self { backend }
    }
}

#[async_trait]
impl<B: AuthBackend + 'static> Authenticator for AuthBackendAdapter<B> {
    async fn authenticate(&self, username: &str, password: &str) -> Result<bool, ServerError> {
        self.backend
            .verify_password(username, password)
            .await
            .map_err(|e| ServerError::Internal(e.to_string()))
    }

    async fn authenticate_cram_md5(
        &self,
        username: &str,
        challenge: &str,
        response_hex: &str,
    ) -> Result<bool, ServerError> {
        self.backend
            .verify_cram_md5(username, challenge, response_hex)
            .await
            .map_err(|e| ServerError::Internal(e.to_string()))
    }

    async fn authenticate_xoauth2(
        &self,
        username: &str,
        bearer_token: &str,
    ) -> Result<bool, ServerError> {
        self.backend
            .verify_xoauth2(username, bearer_token)
            .await
            .map_err(|e| ServerError::Internal(e.to_string()))
    }
}

/// Pluggable async anti-spam / content inspection hook (designed to connect to `mxshield`).
#[async_trait]
pub trait SpamFilterHook: Send + Sync {
    async fn inspect(
        &self,
        ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError>;
}

/// Alias for `SpamFilterHook`.
pub trait MessageFilter: SpamFilterHook {}
impl<T: SpamFilterHook + ?Sized> MessageFilter for T {}

/// Real HTTP client adapter for `mxshield` (`POST <base_url>/v1/scan`).
#[derive(Debug, Clone)]
pub struct MxShieldHttpFilter {
    scan_url: String,
    client: reqwest::Client,
    fail_open: bool,
    api_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct MxShieldScanRequest<'a> {
    client_ip: String,
    helo_domain: Option<&'a str>,
    mail_from: &'a str,
    rcpt_to: &'a [String],
    auth_user: Option<&'a str>,
    tls_active: bool,
    raw_message_base64: String,
}

#[derive(Debug, Deserialize)]
struct MxShieldScanResponse {
    action: String,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    header_name: Option<String>,
    #[serde(default)]
    header_value: Option<String>,
    #[serde(default)]
    smtp_code: Option<u16>,
}

impl MxShieldHttpFilter {
    /// Construct a new `mxshield` HTTP filter targeting `<base_url>/v1/scan`.
    pub fn new(
        base_url: &str,
        timeout: Duration,
        fail_open: bool,
        api_token: Option<String>,
    ) -> Result<Self, ServerError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent("mxwire-server/0.2")
            .build()
            .map_err(|e| ServerError::Internal(format!("failed to build HTTP client: {e}")))?;
        let trimmed = base_url.trim_end_matches('/');
        let scan_url = if trimmed.ends_with("/v1/scan") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/v1/scan")
        };
        Ok(Self {
            scan_url,
            client,
            fail_open,
            api_token,
        })
    }
}

#[async_trait]
impl SpamFilterHook for MxShieldHttpFilter {
    async fn inspect(
        &self,
        ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        let payload = MxShieldScanRequest {
            client_ip: ctx.client_ip.to_string(),
            helo_domain: ctx.helo_domain.as_deref(),
            mail_from: &ctx.reverse_path,
            rcpt_to: &ctx.forward_paths,
            auth_user: ctx.auth_user.as_deref(),
            tls_active: ctx.tls_active,
            raw_message_base64: B64.encode(raw_message),
        };

        let mut req = self.client.post(&self.scan_url).json(&payload);
        if let Some(token) = &self.api_token {
            req = req.bearer_auth(token);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                warn!(url = %self.scan_url, error = %e, "mxshield HTTP scan failed");
                if self.fail_open {
                    return Ok(SpamVerdict::Accept);
                }
                return Ok(SpamVerdict::TempFail {
                    reason: "Anti-spam scanner temporarily unavailable".to_string(),
                });
            }
        };

        if !resp.status().is_success() {
            warn!(url = %self.scan_url, status = %resp.status(), "mxshield returned non-2xx");
            if self.fail_open {
                return Ok(SpamVerdict::Accept);
            }
            return Ok(SpamVerdict::TempFail {
                reason: format!("Anti-spam scanner error (HTTP {})", resp.status()),
            });
        }

        let parsed: MxShieldScanResponse = resp
            .json()
            .await
            .map_err(|e| ServerError::Internal(format!("invalid mxshield JSON response: {e}")))?;

        match parsed.action.trim().to_ascii_lowercase().as_str() {
            "accept" | "no_action" | "pass" => Ok(SpamVerdict::Accept),
            "add_header" | "add-header" => Ok(SpamVerdict::AddHeader {
                name: parsed
                    .header_name
                    .unwrap_or_else(|| "X-MxShield-Status".to_string()),
                value: parsed.header_value.unwrap_or_else(|| {
                    parsed
                        .score
                        .map_or_else(|| "Yes".to_string(), |s| format!("Yes, score={s:.2}"))
                }),
            }),
            "quarantine" | "greylist" => Ok(SpamVerdict::Quarantine {
                reason: parsed
                    .reason
                    .unwrap_or_else(|| "Quarantined by mxshield".to_string()),
            }),
            "tempfail" | "soft_reject" | "soft-reject" => Ok(SpamVerdict::TempFail {
                reason: parsed
                    .reason
                    .unwrap_or_else(|| "Temporarily deferred by anti-spam policy".to_string()),
            }),
            "reject" => Ok(SpamVerdict::Reject {
                code: parsed.smtp_code.unwrap_or(550),
                reason: parsed
                    .reason
                    .unwrap_or_else(|| "Message rejected by anti-spam policy".to_string()),
            }),
            other => {
                warn!(action = %other, "unknown mxshield action; defaulting to Accept");
                Ok(SpamVerdict::Accept)
            }
        }
    }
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
            .await
            .map_err(|e| ServerError::Internal(e.to_string()))?;

        Ok(queued.id.to_string())
    }
}
