use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::tls::TlsError;

/// MTA-STS enforcement mode (RFC 8461 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StsMode {
    Enforce,
    Testing,
    None,
}

/// Parsed `_mta-sts.<domain>` DNS TXT record (`v=STSv1; id=...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StsDnsRecord {
    pub version: String,
    pub id: String,
}

impl StsDnsRecord {
    /// Parse a DNS TXT record value per RFC 8461 §3.1.
    pub fn parse(txt: &str) -> Result<Self, TlsError> {
        let mut version = None;
        let mut id = None;

        for part in txt.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(TlsError::InvalidStsDnsRecord(format!(
                    "malformed tag '{trimmed}'"
                )));
            };
            match k.trim() {
                "v" => version = Some(v.trim().to_string()),
                "id" => id = Some(v.trim().to_string()),
                _ => {}
            }
        }

        let version = version
            .ok_or_else(|| TlsError::InvalidStsDnsRecord("missing 'v=STSv1' tag".to_string()))?;
        if version != "STSv1" {
            return Err(TlsError::InvalidStsDnsRecord(format!(
                "unsupported version '{version}'"
            )));
        }

        let id = id.filter(|s| !s.is_empty()).ok_or_else(|| {
            TlsError::InvalidStsDnsRecord("missing or empty 'id' tag".to_string())
        })?;

        Ok(Self { version, id })
    }
}

/// Parsed RFC 8461 `/.well-known/mta-sts.txt` policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaStsPolicy {
    pub version: String,
    pub mode: StsMode,
    pub mx_patterns: Vec<String>,
    pub max_age: u64,
}

impl MtaStsPolicy {
    /// Parse an RFC 8461 policy document.
    pub fn parse(input: &str) -> Result<Self, TlsError> {
        let mut version = None;
        let mut mode = None;
        let mut mx_patterns = Vec::new();
        let mut max_age = None;

        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                return Err(TlsError::InvalidMtaStsPolicy(format!(
                    "expected 'key: value', got '{line}'"
                )));
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "version" => {
                    if value != "STSv1" {
                        return Err(TlsError::InvalidMtaStsPolicy(format!(
                            "unsupported version '{value}'"
                        )));
                    }
                    version = Some(value.to_string());
                }
                "mode" => {
                    mode = Some(match value {
                        "enforce" => StsMode::Enforce,
                        "testing" => StsMode::Testing,
                        "none" => StsMode::None,
                        other => {
                            return Err(TlsError::InvalidMtaStsPolicy(format!(
                                "invalid mode '{other}'"
                            )));
                        }
                    });
                }
                "mx" => {
                    if value.is_empty() {
                        return Err(TlsError::InvalidMtaStsPolicy(
                            "empty mx pattern".to_string(),
                        ));
                    }
                    mx_patterns.push(value.to_ascii_lowercase());
                }
                "max_age" => {
                    let parsed = value.parse::<u64>().map_err(|_| {
                        TlsError::InvalidMtaStsPolicy(format!("invalid max_age '{value}'"))
                    })?;
                    max_age = Some(parsed);
                }
                _ => {
                    // RFC 8461 §3.2: ignore unknown extension fields.
                }
            }
        }

        let version = version
            .ok_or_else(|| TlsError::InvalidMtaStsPolicy("missing 'version' field".to_string()))?;
        let mode =
            mode.ok_or_else(|| TlsError::InvalidMtaStsPolicy("missing 'mode' field".to_string()))?;
        let max_age = max_age
            .ok_or_else(|| TlsError::InvalidMtaStsPolicy("missing 'max_age' field".to_string()))?;

        if mode != StsMode::None && mx_patterns.is_empty() {
            return Err(TlsError::InvalidMtaStsPolicy(
                "at least one 'mx' pattern is required when mode is enforce or testing".to_string(),
            ));
        }

        Ok(Self {
            version,
            mode,
            mx_patterns,
            max_age,
        })
    }

    /// Check whether an MX hostname matches any `mx:` pattern in this policy (RFC 8461 §4.1).
    ///
    /// A leading `*.` wildcard matches exactly one DNS label.
    pub fn matches_mx(&self, mx_host: &str) -> bool {
        let host = mx_host.trim_end_matches('.').to_ascii_lowercase();
        self.mx_patterns
            .iter()
            .any(|pattern| mx_pattern_matches(pattern, &host))
    }
}

fn mx_pattern_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim_end_matches('.');
    if let Some(suffix) = pat.strip_prefix("*.") {
        // Must match a single leftmost label + '.' + suffix.
        if let Some(prefix) = host.strip_suffix(suffix) {
            if let Some(label) = prefix.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
        false
    } else {
        pat == host
    }
}

/// Cached MTA-STS policy entry with expiration timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedStsPolicy {
    pub policy: MtaStsPolicy,
    pub policy_id: String,
    pub cached_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl CachedStsPolicy {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// Concurrent in-memory cache for MTA-STS policies.
#[derive(Debug, Clone, Default)]
pub struct MtaStsCache {
    inner: Arc<RwLock<HashMap<String, CachedStsPolicy>>>,
}

impl MtaStsCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a domain's policy using its `max_age` TTL.
    pub async fn insert(&self, domain: &str, policy_id: String, policy: MtaStsPolicy) {
        let now = Utc::now();
        let ttl_secs = i64::try_from(policy.max_age).unwrap_or(i64::MAX / 2);
        let entry = CachedStsPolicy {
            expires_at: now + Duration::seconds(ttl_secs),
            cached_at: now,
            policy_id,
            policy,
        };
        let mut map = self.inner.write().await;
        map.insert(domain.to_ascii_lowercase(), entry);
    }

    /// Retrieve a non-expired cached policy for `domain`.
    pub async fn get(&self, domain: &str) -> Option<CachedStsPolicy> {
        let key = domain.to_ascii_lowercase();
        let now = Utc::now();
        let map = self.inner.read().await;
        map.get(&key).filter(|e| !e.is_expired(now)).cloned()
    }

    /// Evict expired entries and return the number removed.
    pub async fn purge_expired(&self) -> usize {
        let now = Utc::now();
        let mut map = self.inner.write().await;
        let before = map.len();
        map.retain(|_, v| !v.is_expired(now));
        before - map.len()
    }
}
