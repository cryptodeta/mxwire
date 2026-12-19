use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::tls::{
    DnssecStatus, MtaStsCache, MtaStsPolicy, StsMode, TlsError, TlsaLookupResult, TlsaRecord,
};

/// Outbound SMTP TLS security level (modeled after Postfix + postfix-tlspol).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsSecurityLevel {
    /// Plaintext only (never use STARTTLS).
    None,
    /// Opportunistic STARTTLS; fall back to plaintext if unavailable.
    May,
    /// Mandatory TLS encryption; certificate verification optional.
    Encrypt,
    /// DANE-authenticated TLS if TLSA records exist, else opportunistic.
    Dane,
    /// Mandatory DANE-authenticated TLS.
    DaneOnly,
    /// MTA-STS enforced TLS with PKIX verification and MX pattern matching.
    MtaSts,
    /// Mandatory PKIX-verified TLS.
    Verify,
}

/// Source that determined the effective TLS policy for a destination domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsPolicySource {
    Default,
    Dane(Vec<TlsaRecord>),
    MtaSts(MtaStsPolicy),
}

/// Resolved TLS policy to enforce when delivering to a destination domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveTlsPolicy {
    pub domain: String,
    pub level: TlsSecurityLevel,
    pub require_tls: bool,
    pub verify_cert: bool,
    pub source: TlsPolicySource,
}

/// Pluggable async lookup backend for DANE TLSA and MTA-STS policy resolution.
#[async_trait]
pub trait TlsPolicyResolver: Send + Sync {
    /// Resolve DANE TLSA records for `mx_host:port`.
    async fn lookup_tlsa(&self, mx_host: &str, port: u16) -> Result<Vec<TlsaRecord>, TlsError>;

    /// Resolve DNSSEC-validated DANE TLSA records along with their DNSSEC status (RFC 7672 §2.1.1).
    async fn lookup_tlsa_validated(
        &self,
        mx_host: &str,
        port: u16,
    ) -> Result<TlsaLookupResult, TlsError> {
        let records = self.lookup_tlsa(mx_host, port).await?;
        let status = if records.is_empty() {
            DnssecStatus::Insecure
        } else {
            DnssecStatus::Authenticated
        };
        Ok(TlsaLookupResult { status, records })
    }

    /// Resolve an MTA-STS policy for `domain`, if published.
    async fn lookup_mta_sts(
        &self,
        domain: &str,
    ) -> Result<Option<(String, MtaStsPolicy)>, TlsError>;
}

/// Combined TLS policy engine replacing `postfix-tlspol`.
///
/// Resolution order follows RFC 8461 §2:
/// 1. DNSSEC-validated DANE TLSA records take precedence over MTA-STS.
/// 2. If no DANE records exist, consult the MTA-STS cache / resolver.
/// 3. Otherwise fall back to the configured default security level.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    default_level: TlsSecurityLevel,
    sts_cache: MtaStsCache,
}

impl PolicyEngine {
    pub fn new(default_level: TlsSecurityLevel) -> Self {
        Self {
            default_level,
            sts_cache: MtaStsCache::new(),
        }
    }

    pub fn cache(&self) -> &MtaStsCache {
        &self.sts_cache
    }

    /// Resolve the effective outbound TLS policy for `domain` and target `mx_host`.
    pub async fn resolve<R: TlsPolicyResolver>(
        &self,
        resolver: &R,
        domain: &str,
        mx_host: &str,
        port: u16,
    ) -> Result<EffectiveTlsPolicy, TlsError> {
        let domain_lc = domain.to_ascii_lowercase();

        // 1. DANE takes precedence over MTA-STS (RFC 8461 §2 / RFC 7672 §2.1.1).
        let tlsa_res = resolver.lookup_tlsa_validated(mx_host, port).await?;
        match tlsa_res.status {
            DnssecStatus::Bogus => {
                return Err(TlsError::PolicyViolation {
                    domain: domain_lc,
                    reason: format!(
                        "DNSSEC validation failed (Bogus) for TLSA records of {mx_host}:{port}"
                    ),
                });
            }
            DnssecStatus::Authenticated if !tlsa_res.records.is_empty() => {
                return Ok(EffectiveTlsPolicy {
                    domain: domain_lc,
                    level: TlsSecurityLevel::DaneOnly,
                    require_tls: true,
                    verify_cert: true,
                    source: TlsPolicySource::Dane(tlsa_res.records),
                });
            }
            DnssecStatus::Insecure | DnssecStatus::Authenticated => {
                if self.default_level == TlsSecurityLevel::DaneOnly {
                    return Err(TlsError::PolicyViolation {
                        domain: domain_lc,
                        reason: format!(
                            "DANE-only policy requires DNSSEC-authenticated TLSA records for {mx_host}:{port}"
                        ),
                    });
                }
            }
        }

        // 2. Check cached or fresh MTA-STS policy.
        let sts_policy = if let Some(cached) = self.sts_cache.get(&domain_lc).await {
            Some(cached.policy)
        } else if let Some((id, policy)) = resolver.lookup_mta_sts(&domain_lc).await? {
            self.sts_cache.insert(&domain_lc, id, policy.clone()).await;
            Some(policy)
        } else {
            None
        };

        if let Some(policy) = sts_policy {
            match policy.mode {
                StsMode::Enforce => {
                    if !policy.matches_mx(mx_host) {
                        return Err(TlsError::PolicyViolation {
                            domain: domain_lc,
                            reason: format!("MX host '{mx_host}' is not allowed by MTA-STS policy"),
                        });
                    }
                    return Ok(EffectiveTlsPolicy {
                        domain: domain_lc,
                        level: TlsSecurityLevel::MtaSts,
                        require_tls: true,
                        verify_cert: true,
                        source: TlsPolicySource::MtaSts(policy),
                    });
                }
                StsMode::Testing => {
                    return Ok(EffectiveTlsPolicy {
                        domain: domain_lc,
                        level: TlsSecurityLevel::May,
                        require_tls: false,
                        verify_cert: false,
                        source: TlsPolicySource::MtaSts(policy),
                    });
                }
                StsMode::None => {}
            }
        }

        // 3. Fallback to default configured security level.
        let (require_tls, verify_cert) = match self.default_level {
            TlsSecurityLevel::None | TlsSecurityLevel::May | TlsSecurityLevel::Dane => {
                (false, false)
            }
            TlsSecurityLevel::Encrypt => (true, false),
            TlsSecurityLevel::DaneOnly | TlsSecurityLevel::MtaSts | TlsSecurityLevel::Verify => {
                (true, true)
            }
        };

        Ok(EffectiveTlsPolicy {
            domain: domain_lc,
            level: self.default_level,
            require_tls,
            verify_cert,
            source: TlsPolicySource::Default,
        })
    }
}
