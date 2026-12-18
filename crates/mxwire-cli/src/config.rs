use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mxwire_queue::RetryPolicy;
use mxwire_server::{ConnectionLimits, ListenerConfig, ListenerMode, ServerConfig};
use mxwire_tls::TlsSecurityLevel;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct MxwireConfig {
    pub server: ServerSection,
    pub tls: Option<TlsSection>,
    pub listeners: Vec<ListenerSection>,
    pub queue: QueueSection,
    pub outbound: OutboundSection,
    #[serde(default)]
    pub logging: LoggingSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    pub hostname: String,
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub session_timeout_secs: u64,
    pub command_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsSection {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerSection {
    pub bind: SocketAddr,
    pub mode: ListenerMode,
    #[serde(default)]
    pub require_auth: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QueueSection {
    pub data_dir: PathBuf,
    pub poll_interval_secs: u64,
    pub max_concurrency: usize,
    pub initial_retry_secs: u64,
    pub max_retry_secs: u64,
    pub backoff_multiplier: f64,
    pub max_age_secs: u64,
    pub max_attempts: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OutboundSection {
    pub ehlo_domain: String,
    pub connect_timeout_secs: u64,
    pub command_timeout_secs: u64,
    pub tls_level: TlsSecurityLevel,
    pub relay_host: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingSection {
    pub level: String,
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

impl MxwireConfig {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&content)?;
        Ok(cfg)
    }

    pub fn to_server_config(&self) -> ServerConfig {
        ServerConfig {
            hostname: self.server.hostname.clone(),
            max_message_size: self.server.max_message_size,
            max_recipients: self.server.max_recipients,
            limits: ConnectionLimits {
                max_connections: self.server.max_connections,
                max_connections_per_ip: self.server.max_connections_per_ip,
                session_timeout: Duration::from_secs(self.server.session_timeout_secs),
                command_timeout: Duration::from_secs(self.server.command_timeout_secs),
            },
        }
    }

    pub fn to_listener_configs(&self) -> Vec<ListenerConfig> {
        self.listeners
            .iter()
            .map(|l| ListenerConfig {
                bind_addr: l.bind,
                mode: l.mode,
                require_auth: l.require_auth,
            })
            .collect()
    }

    pub fn to_retry_policy(&self) -> RetryPolicy {
        RetryPolicy {
            initial_delay_secs: self.queue.initial_retry_secs,
            max_delay_secs: self.queue.max_retry_secs,
            backoff_multiplier: self.queue.backoff_multiplier,
            max_age_secs: self.queue.max_age_secs,
            max_attempts: self.queue.max_attempts,
        }
    }
}
