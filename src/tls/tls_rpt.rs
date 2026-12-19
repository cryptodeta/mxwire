//! RFC 8460 SMTP TLS Reporting (TLSRPT) DNS policy parser and JSON aggregate report builder.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::tls::TlsError;

/// Parsed `_smtp._tls.<domain>` DNS TXT record (RFC 8460 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRptRecord {
    pub version: String,
    pub rua: Vec<String>,
}

impl TlsRptRecord {
    /// DNS query name for a domain's TLSRPT TXT record.
    pub fn query_name(domain: &str) -> String {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        format!("_smtp._tls.{d}")
    }

    /// Parse an RFC 8460 `_smtp._tls.<domain>` TXT record (e.g. `v=TLSRPTv1; rua=mailto:tlsrpt@example.com`).
    pub fn parse(txt: &str) -> Result<Self, TlsError> {
        let mut version: Option<String> = None;
        let mut rua: Vec<String> = Vec::new();

        for part in txt.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(TlsError::InvalidTlsRptRecord(format!(
                    "malformed tag '{trimmed}'"
                )));
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "v" => {
                    if val != "TLSRPTv1" {
                        return Err(TlsError::InvalidTlsRptRecord(format!(
                            "unsupported TLSRPT version '{val}'"
                        )));
                    }
                    version = Some(val.to_string());
                }
                "rua" => {
                    for uri in val.split(',') {
                        let u = uri.trim();
                        if !(u.starts_with("mailto:") || u.starts_with("https://")) {
                            return Err(TlsError::InvalidTlsRptRecord(format!(
                                "unsupported rua URI scheme '{u}'"
                            )));
                        }
                        rua.push(u.to_string());
                    }
                }
                _ => {
                    // RFC 8460 §3: ignore unknown extension tags.
                }
            }
        }

        let version = version
            .ok_or_else(|| TlsError::InvalidTlsRptRecord("missing v=TLSRPTv1 tag".to_string()))?;
        if rua.is_empty() {
            return Err(TlsError::InvalidTlsRptRecord(
                "missing rua reporting URI".to_string(),
            ));
        }

        Ok(Self { version, rua })
    }
}

/// Policy type reported in an RFC 8460 JSON aggregate report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsRptPolicyType {
    Tlsa,
    Sts,
    NoPolicyFound,
}

/// Failure result types defined in RFC 8460 §4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsRptFailureType {
    StarttlsNotSupported,
    CertificateHostMismatch,
    CertificateExpired,
    CertificateNotTrusted,
    ValidationFailure,
    TlsaInvalid,
    DnssecInvalid,
    DaneRequired,
    StsPolicyFetchError,
    StsPolicyInvalid,
    StsWebpkiInvalid,
}

/// Time window covered by a TLSRPT aggregate report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsRptDateRange {
    pub start_datetime: DateTime<Utc>,
    pub end_datetime: DateTime<Utc>,
}

/// Policy metadata block inside a TLSRPT report entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsRptPolicyMeta {
    pub policy_type: TlsRptPolicyType,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub policy_string: Vec<String>,
    pub policy_domain: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub mx_host: Vec<String>,
}

/// Aggregate session counts for a policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsRptSummary {
    pub total_successful_session_count: u64,
    pub total_failure_session_count: u64,
}

/// Per-failure-type breakdown inside a TLSRPT policy entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsRptFailureDetail {
    pub result_type: TlsRptFailureType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sending_mta_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiving_mx_hostname: Option<String>,
    pub failed_session_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason_code: Option<String>,
}

/// One policy entry inside an RFC 8460 aggregate report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsRptPolicyEntry {
    pub policy: TlsRptPolicyMeta,
    pub summary: TlsRptSummary,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub failure_details: Vec<TlsRptFailureDetail>,
}

/// Full RFC 8460 `application/tlsrpt+json` aggregate report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsRptReport {
    pub organization_name: String,
    pub date_range: TlsRptDateRange,
    pub contact_info: String,
    pub report_id: String,
    pub policies: Vec<TlsRptPolicyEntry>,
}

impl TlsRptReport {
    /// Serialize the report to RFC 8460 JSON (`application/tlsrpt+json`).
    pub fn to_json(&self) -> Result<String, TlsError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| TlsError::Config(format!("failed to serialize TLSRPT report: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PolicyKey {
    domain: String,
    policy_type: TlsRptPolicyType,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FailureKey {
    result_type: TlsRptFailureType,
    sending_mta_ip: Option<String>,
    receiving_mx_hostname: Option<String>,
    failure_reason_code: Option<String>,
}

#[derive(Debug, Default)]
struct Bucket {
    policy_string: Vec<String>,
    mx_hosts: Vec<String>,
    successes: u64,
    failures: HashMap<FailureKey, u64>,
}

/// In-memory aggregator collecting outbound TLS negotiation outcomes for RFC 8460 reporting.
#[derive(Debug, Default)]
pub struct TlsRptCollector {
    buckets: HashMap<PolicyKey, Bucket>,
}

impl TlsRptCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a successful TLS negotiation for `domain`.
    pub fn record_success(
        &mut self,
        domain: &str,
        policy_type: TlsRptPolicyType,
        mx_host: Option<&str>,
        policy_string: Vec<String>,
    ) {
        let key = PolicyKey {
            domain: domain.to_ascii_lowercase(),
            policy_type,
        };
        let bucket = self.buckets.entry(key).or_default();
        if bucket.policy_string.is_empty() && !policy_string.is_empty() {
            bucket.policy_string = policy_string;
        }
        if let Some(mx) = mx_host {
            let mx_lc = mx.to_ascii_lowercase();
            if !bucket.mx_hosts.contains(&mx_lc) {
                bucket.mx_hosts.push(mx_lc);
            }
        }
        bucket.successes = bucket.successes.saturating_add(1);
    }

    /// Record a failed TLS negotiation for `domain`.
    pub fn record_failure(
        &mut self,
        domain: &str,
        policy_type: TlsRptPolicyType,
        result_type: TlsRptFailureType,
        sending_mta_ip: Option<String>,
        receiving_mx_hostname: Option<String>,
        failure_reason_code: Option<String>,
    ) {
        let key = PolicyKey {
            domain: domain.to_ascii_lowercase(),
            policy_type,
        };
        let bucket = self.buckets.entry(key).or_default();
        if let Some(ref mx) = receiving_mx_hostname {
            let mx_lc = mx.to_ascii_lowercase();
            if !bucket.mx_hosts.contains(&mx_lc) {
                bucket.mx_hosts.push(mx_lc);
            }
        }
        let fkey = FailureKey {
            result_type,
            sending_mta_ip,
            receiving_mx_hostname,
            failure_reason_code,
        };
        *bucket.failures.entry(fkey).or_insert(0) += 1;
    }

    /// Build an RFC 8460 aggregate report for `target_domain` over the given time range.
    pub fn build_report(
        &self,
        target_domain: &str,
        organization_name: impl Into<String>,
        contact_info: impl Into<String>,
        report_id: impl Into<String>,
        start_datetime: DateTime<Utc>,
        end_datetime: DateTime<Utc>,
    ) -> TlsRptReport {
        let domain_lc = target_domain.to_ascii_lowercase();
        let mut policies = Vec::new();

        for (key, bucket) in &self.buckets {
            if key.domain != domain_lc {
                continue;
            }
            let total_failure_session_count: u64 = bucket.failures.values().copied().sum();
            let failure_details = bucket
                .failures
                .iter()
                .map(|(fk, &count)| TlsRptFailureDetail {
                    result_type: fk.result_type,
                    sending_mta_ip: fk.sending_mta_ip.clone(),
                    receiving_mx_hostname: fk.receiving_mx_hostname.clone(),
                    failed_session_count: count,
                    failure_reason_code: fk.failure_reason_code.clone(),
                })
                .collect();

            policies.push(TlsRptPolicyEntry {
                policy: TlsRptPolicyMeta {
                    policy_type: key.policy_type,
                    policy_string: bucket.policy_string.clone(),
                    policy_domain: key.domain.clone(),
                    mx_host: bucket.mx_hosts.clone(),
                },
                summary: TlsRptSummary {
                    total_successful_session_count: bucket.successes,
                    total_failure_session_count,
                },
                failure_details,
            });
        }

        TlsRptReport {
            organization_name: organization_name.into(),
            date_range: TlsRptDateRange {
                start_datetime,
                end_datetime,
            },
            contact_info: contact_info.into(),
            report_id: report_id.into(),
            policies,
        }
    }
}
