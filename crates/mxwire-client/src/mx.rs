use std::collections::HashMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::ClientError;

/// A candidate mail exchanger target for outbound delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MxTarget {
    pub exchange: String,
    pub preference: u16,
    pub port: u16,
}

impl MxTarget {
    pub fn new(exchange: impl Into<String>, preference: u16, port: u16) -> Self {
        Self {
            exchange: exchange.into(),
            preference,
            port,
        }
    }
}

/// Pluggable async MX routing resolver.
#[async_trait]
pub trait MxResolver: Send + Sync {
    /// Resolve MX targets for `domain`, ordered by ascending preference.
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<MxTarget>, ClientError>;
}

/// Static MX resolver for smarthost relays, split-horizon routing, and integration tests.
#[derive(Debug, Clone, Default)]
pub struct StaticMxResolver {
    routes: HashMap<String, Vec<MxTarget>>,
    default_relay: Option<MxTarget>,
}

impl StaticMxResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_relay(mut self, target: MxTarget) -> Self {
        self.default_relay = Some(target);
        self
    }

    pub fn add_route(&mut self, domain: &str, mut targets: Vec<MxTarget>) {
        targets.sort_by_key(|t| t.preference);
        self.routes.insert(domain.to_ascii_lowercase(), targets);
    }
}

#[async_trait]
impl MxResolver for StaticMxResolver {
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<MxTarget>, ClientError> {
        let key = domain.to_ascii_lowercase();
        if let Some(targets) = self.routes.get(&key) {
            return Ok(targets.clone());
        }
        if let Some(relay) = &self.default_relay {
            return Ok(vec![relay.clone()]);
        }
        Err(ClientError::NoMxTargets(key))
    }
}
