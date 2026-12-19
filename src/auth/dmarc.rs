use serde::{Deserialize, Serialize};

use crate::auth::{AuthError, DkimResult, DnsResolver, SpfResult};

/// DMARC disposition policy (RFC 7489 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

/// DMARC identifier alignment mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlignmentMode {
    Relaxed,
    Strict,
}

/// Parsed `_dmarc.<domain>` TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcRecord {
    pub policy: DmarcPolicy,
    pub subdomain_policy: Option<DmarcPolicy>,
    pub adkim: AlignmentMode,
    pub aspf: AlignmentMode,
    pub pct: u8,
    pub rua: Vec<String>,
    pub ruf: Vec<String>,
}

impl DmarcRecord {
    /// Parse a `v=DMARC1; ...` TXT record.
    pub fn parse(txt: &str) -> Result<Self, AuthError> {
        let mut version_ok = false;
        let mut policy = None;
        let mut subdomain_policy = None;
        let mut adkim = AlignmentMode::Relaxed;
        let mut aspf = AlignmentMode::Relaxed;
        let mut pct = 100u8;
        let mut rua = Vec::new();
        let mut ruf = Vec::new();

        for part in txt.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            match k {
                "v" => version_ok = v == "DMARC1",
                "p" => policy = Some(parse_policy(v)?),
                "sp" => subdomain_policy = Some(parse_policy(v)?),
                "adkim" => adkim = parse_alignment(v)?,
                "aspf" => aspf = parse_alignment(v)?,
                "pct" => {
                    let parsed = v
                        .parse::<u8>()
                        .map_err(|_| AuthError::InvalidDmarc(format!("invalid pct value '{v}'")))?;
                    pct = parsed.min(100);
                }
                "rua" => rua.extend(v.split(',').map(|s| s.trim().to_string())),
                "ruf" => ruf.extend(v.split(',').map(|s| s.trim().to_string())),
                _ => {}
            }
        }

        if !version_ok {
            return Err(AuthError::InvalidDmarc(
                "missing or invalid 'v=DMARC1' tag".to_string(),
            ));
        }

        let policy = policy
            .ok_or_else(|| AuthError::InvalidDmarc("missing required 'p=' tag".to_string()))?;

        Ok(Self {
            policy,
            subdomain_policy,
            adkim,
            aspf,
            pct,
            rua,
            ruf,
        })
    }
}

/// Final DMARC evaluation verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcEvaluation {
    pub pass: bool,
    pub spf_aligned: bool,
    pub dkim_aligned: bool,
    pub applied_policy: DmarcPolicy,
    pub record: Option<DmarcRecord>,
}

/// Evaluate DMARC for an RFC 5322 `From:` domain given SPF and DKIM results.
pub async fn evaluate_dmarc<R: DnsResolver>(
    resolver: &R,
    header_from_domain: &str,
    mail_from_domain: Option<&str>,
    spf_result: SpfResult,
    dkim_result: &DkimResult,
) -> Result<DmarcEvaluation, AuthError> {
    let from_lc = header_from_domain
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let query = format!("_dmarc.{from_lc}");
    let txts = resolver.lookup_txt(&query).await?;

    let record = txts
        .iter()
        .find(|t| t.trim_start().starts_with("v=DMARC1"))
        .map(|t| DmarcRecord::parse(t))
        .transpose()?;

    let Some(rec) = record else {
        return Ok(DmarcEvaluation {
            pass: false,
            spf_aligned: false,
            dkim_aligned: false,
            applied_policy: DmarcPolicy::None,
            record: None,
        });
    };

    let spf_aligned = spf_result == SpfResult::Pass
        && mail_from_domain.is_some_and(|d| domains_aligned(&from_lc, d, rec.aspf));

    let dkim_aligned = match dkim_result {
        DkimResult::Pass { domain, .. } => domains_aligned(&from_lc, domain, rec.adkim),
        _ => false,
    };

    let pass = spf_aligned || dkim_aligned;
    let applied_policy = if pass { DmarcPolicy::None } else { rec.policy };

    Ok(DmarcEvaluation {
        pass,
        spf_aligned,
        dkim_aligned,
        applied_policy,
        record: Some(rec),
    })
}

/// Check RFC 7489 identifier alignment between `from_domain` and `auth_domain`.
pub fn domains_aligned(from_domain: &str, auth_domain: &str, mode: AlignmentMode) -> bool {
    let a = from_domain.trim_end_matches('.').to_ascii_lowercase();
    let b = auth_domain.trim_end_matches('.').to_ascii_lowercase();
    match mode {
        AlignmentMode::Strict => a == b,
        AlignmentMode::Relaxed => a == b || organizational_domain(&a) == organizational_domain(&b),
    }
}

/// Approximate organizational domain (last two labels) for relaxed alignment.
fn organizational_domain(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() >= 2 {
        format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        domain.to_string()
    }
}

fn parse_policy(v: &str) -> Result<DmarcPolicy, AuthError> {
    match v.to_ascii_lowercase().as_str() {
        "none" => Ok(DmarcPolicy::None),
        "quarantine" => Ok(DmarcPolicy::Quarantine),
        "reject" => Ok(DmarcPolicy::Reject),
        other => Err(AuthError::InvalidDmarc(format!(
            "invalid DMARC policy '{other}'"
        ))),
    }
}

fn parse_alignment(v: &str) -> Result<AlignmentMode, AuthError> {
    match v.to_ascii_lowercase().as_str() {
        "r" => Ok(AlignmentMode::Relaxed),
        "s" => Ok(AlignmentMode::Strict),
        other => Err(AuthError::InvalidDmarc(format!(
            "invalid alignment mode '{other}'"
        ))),
    }
}
