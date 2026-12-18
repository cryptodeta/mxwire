use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::TlsError;

/// DANE TLSA certificate usage field (RFC 6698 §2.1.1 / RFC 7672).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CertUsage {
    /// CA constraint (PKIX-TA).
    PkixTa = 0,
    /// Service certificate constraint (PKIX-EE).
    PkixEe = 1,
    /// Trust anchor assertion (DANE-TA).
    DaneTa = 2,
    /// Domain-issued certificate (DANE-EE) — most common for SMTP.
    DaneEe = 3,
}

impl CertUsage {
    pub fn from_u8(v: u8) -> Result<Self, TlsError> {
        match v {
            0 => Ok(Self::PkixTa),
            1 => Ok(Self::PkixEe),
            2 => Ok(Self::DaneTa),
            3 => Ok(Self::DaneEe),
            other => Err(TlsError::InvalidTlsaRecord(format!(
                "unknown TLSA cert usage {other}"
            ))),
        }
    }
}

/// DANE TLSA selector field (RFC 6698 §2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Selector {
    /// Full DER-encoded X.509 certificate.
    FullCert = 0,
    /// DER-encoded SubjectPublicKeyInfo (SPKI).
    Spki = 1,
}

impl Selector {
    pub fn from_u8(v: u8) -> Result<Self, TlsError> {
        match v {
            0 => Ok(Self::FullCert),
            1 => Ok(Self::Spki),
            other => Err(TlsError::InvalidTlsaRecord(format!(
                "unknown TLSA selector {other}"
            ))),
        }
    }
}

/// DANE TLSA matching type field (RFC 6698 §2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MatchingType {
    /// Exact match of selected bytes.
    Exact = 0,
    /// SHA-256 digest of selected bytes.
    Sha256 = 1,
    /// SHA-512 digest of selected bytes.
    Sha512 = 2,
}

impl MatchingType {
    pub fn from_u8(v: u8) -> Result<Self, TlsError> {
        match v {
            0 => Ok(Self::Exact),
            1 => Ok(Self::Sha256),
            2 => Ok(Self::Sha512),
            other => Err(TlsError::InvalidTlsaRecord(format!(
                "unknown TLSA matching type {other}"
            ))),
        }
    }
}

/// Parsed DANE TLSA DNS record (`_25._tcp.<mx-host> IN TLSA ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsaRecord {
    pub usage: CertUsage,
    pub selector: Selector,
    pub matching_type: MatchingType,
    pub certificate_data: Vec<u8>,
}

impl TlsaRecord {
    /// Parse standard DNS presentation format: `<usage> <selector> <matching_type> <hex_data>`.
    pub fn parse_presentation(input: &str) -> Result<Self, TlsError> {
        let mut parts = input.split_whitespace();
        let usage = parts
            .next()
            .ok_or_else(|| TlsError::InvalidTlsaRecord("missing usage".to_string()))?
            .parse::<u8>()
            .map_err(|_| TlsError::InvalidTlsaRecord("invalid usage integer".to_string()))?;
        let selector = parts
            .next()
            .ok_or_else(|| TlsError::InvalidTlsaRecord("missing selector".to_string()))?
            .parse::<u8>()
            .map_err(|_| TlsError::InvalidTlsaRecord("invalid selector integer".to_string()))?;
        let matching = parts
            .next()
            .ok_or_else(|| TlsError::InvalidTlsaRecord("missing matching type".to_string()))?
            .parse::<u8>()
            .map_err(|_| {
                TlsError::InvalidTlsaRecord("invalid matching type integer".to_string())
            })?;

        let hex_data: String = parts.collect();
        if hex_data.is_empty() {
            return Err(TlsError::InvalidTlsaRecord(
                "missing certificate association data".to_string(),
            ));
        }

        let certificate_data = decode_hex(&hex_data)?;
        let matching_type = MatchingType::from_u8(matching)?;

        match matching_type {
            MatchingType::Sha256 if certificate_data.len() != 32 => {
                return Err(TlsError::InvalidTlsaRecord(format!(
                    "SHA-256 TLSA data must be 32 bytes, got {}",
                    certificate_data.len()
                )));
            }
            MatchingType::Sha512 if certificate_data.len() != 64 => {
                return Err(TlsError::InvalidTlsaRecord(format!(
                    "SHA-512 TLSA data must be 64 bytes, got {}",
                    certificate_data.len()
                )));
            }
            _ => {}
        }

        Ok(Self {
            usage: CertUsage::from_u8(usage)?,
            selector: Selector::from_u8(selector)?,
            matching_type,
            certificate_data,
        })
    }

    /// Compute the DANE digest for the supplied bytes (full DER cert or DER SPKI)
    /// and verify whether it matches this TLSA record.
    pub fn matches_bytes(&self, selected_der: &[u8]) -> bool {
        match self.matching_type {
            MatchingType::Exact => selected_der == self.certificate_data.as_slice(),
            MatchingType::Sha256 => {
                let digest = Sha256::digest(selected_der);
                digest.as_slice() == self.certificate_data.as_slice()
            }
            MatchingType::Sha512 => {
                let digest = Sha512::digest(selected_der);
                digest.as_slice() == self.certificate_data.as_slice()
            }
        }
    }

    /// Format the DNS query name for SMTP DANE lookup (`_<port>._tcp.<mx_host>`).
    pub fn query_name(mx_host: &str, port: u16) -> String {
        let host = mx_host.trim_end_matches('.').to_ascii_lowercase();
        format!("_{port}._tcp.{host}")
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, TlsError> {
    if s.len() % 2 != 0 {
        return Err(TlsError::InvalidTlsaRecord(
            "odd-length hex string".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, TlsError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TlsError::InvalidTlsaRecord(format!(
            "invalid hex character '{}'",
            b as char
        ))),
    }
}
