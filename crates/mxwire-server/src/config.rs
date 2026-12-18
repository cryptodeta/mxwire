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

/// Configuration for a single bound SMTP listener socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub bind_addr: SocketAddr,
    pub mode: ListenerMode,
    pub require_auth: bool,
}

/// Connection and session safety limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionLimits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub session_timeout: Duration,
    pub command_timeout: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_connections_per_ip: 32,
            session_timeout: Duration::from_secs(300),
            command_timeout: Duration::from_secs(60),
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_string(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            limits: ConnectionLimits::default(),
        }
    }
}
