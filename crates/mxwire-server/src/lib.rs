//! Async Tokio SMTP server supporting ports 25 (MTA), 465 (SMTPS), and 587 (Submission)
//! with pluggable authentication, anti-spam (`mxshield`), and delivery (`dovecrate` / queue) hooks.

mod config;
mod error;
mod hooks;
mod server;
mod session;

pub use config::{ConnectionLimits, ListenerConfig, ListenerMode, ServerConfig};
pub use error::ServerError;
pub use hooks::{
    Authenticator, EnvelopeContext, MailSink, NoopSpamFilter, QueueMailSink,
    RejectAllAuthenticator, SpamFilterHook, SpamVerdict,
};
pub use server::SmtpServer;
