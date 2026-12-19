use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::auth::AuthError;

/// Async DNS resolver trait for SPF, DKIM, and DMARC lookups.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, AuthError>;
    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, AuthError>;
    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, AuthError>;
    async fn lookup_mx(&self, name: &str) -> Result<Vec<String>, AuthError>;
}

/// Deterministic in-memory DNS resolver for unit tests and offline policy verification.
#[derive(Debug, Clone, Default)]
pub struct MemoryDnsResolver {
    txt: Arc<RwLock<HashMap<String, Vec<String>>>>,
    a: Arc<RwLock<HashMap<String, Vec<Ipv4Addr>>>>,
    aaaa: Arc<RwLock<HashMap<String, Vec<Ipv6Addr>>>>,
    mx: Arc<RwLock<HashMap<String, Vec<String>>>>,
}

impl MemoryDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn add_txt(&self, name: &str, value: impl Into<String>) {
        self.txt
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(value.into());
    }

    pub async fn add_a(&self, name: &str, addr: Ipv4Addr) {
        self.a
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(addr);
    }

    pub async fn add_aaaa(&self, name: &str, addr: Ipv6Addr) {
        self.aaaa
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(addr);
    }

    pub async fn add_mx(&self, name: &str, exchange: impl Into<String>) {
        self.mx
            .write()
            .await
            .entry(normalize(name))
            .or_default()
            .push(exchange.into());
    }
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[async_trait]
impl DnsResolver for MemoryDnsResolver {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, AuthError> {
        Ok(self
            .txt
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }

    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, AuthError> {
        Ok(self
            .a
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }

    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, AuthError> {
        Ok(self
            .aaaa
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<String>, AuthError> {
        Ok(self
            .mx
            .read()
            .await
            .get(&normalize(name))
            .cloned()
            .unwrap_or_default())
    }
}
