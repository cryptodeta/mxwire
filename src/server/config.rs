use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// TLS transport mode for an SMTP listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerMode {
    /// Plaintext SMTP (no TLS).
    Plain,
    /// Plaintext initially with `STARTTLS` upgrade (ports 25, 587).
    StartTls,
    /// Implicit TLS immediately upon TCP accept (port 465 / SMTPS).
    ImplicitTls,
}

/// Policy for bare LF (`\n` without `\r`) or bare CR (`\r` without `\n`) on the wire.
///
/// Modeled after Postfix `smtpd_forbid_bare_newline` to prevent SMTP smuggling
/// attacks (CVE-2023-51764).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BareNewlinePolicy {
    /// Reject bare LF/CR with `550 5.5.0 Bare LF/CR not allowed (SMTP smuggling protection)`
    /// and immediately close the connection (default).
    #[default]
    Reject,
    /// Normalize bare LF/CR to canonical CRLF (`\r\n`).
    Normalize,
    /// Permit bare LF/CR without modification (legacy interoperability only).
    Allow,
}

/// Configuration for a single bound SMTP listener socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub bind_addr: SocketAddr,
    pub mode: ListenerMode,
    pub require_auth: bool,
    /// Enforce `AUTH` only over TLS (defaults to `true` on `StartTls`/`ImplicitTls` when `None`).
    #[serde(default)]
    pub require_tls_for_auth: Option<bool>,
}

/// Connection and session safety limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionLimits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub session_timeout: Duration,
    pub command_timeout: Duration,
    /// Maximum byte length of a single SMTP command or DATA line (anti-DoS).
    #[serde(default = "default_max_line_len")]
    pub max_line_len: usize,
}

fn default_max_line_len() -> usize {
    16 * 1024
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_connections_per_ip: 32,
            session_timeout: Duration::from_secs(300),
            command_timeout: Duration::from_secs(60),
            max_line_len: default_max_line_len(),
        }
    }
}

/// Sliding-window rate limit configuration for messages per IP and per authenticated user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub window: Duration,
    pub max_messages_per_ip: usize,
    pub max_messages_per_user: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(60),
            max_messages_per_ip: 120,
            max_messages_per_user: 60,
        }
    }
}

/// Top-level SMTP server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub hostname: String,
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub limits: ConnectionLimits,
    pub bare_newline_policy: BareNewlinePolicy,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_string(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            limits: ConnectionLimits::default(),
            bare_newline_policy: BareNewlinePolicy::Reject,
        }
    }
}
