use std::fmt;

use serde::{Deserialize, Serialize};

/// Supported SASL authentication mechanisms (RFC 4954, RFC 7628).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthMechanism {
    Plain,
    Login,
    CramMd5,
    XOAuth2,
}

impl AuthMechanism {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "PLAIN" => Some(Self::Plain),
            "LOGIN" => Some(Self::Login),
            "CRAM-MD5" => Some(Self::CramMd5),
            "XOAUTH2" => Some(Self::XOAuth2),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::Login => "LOGIN",
            Self::CramMd5 => "CRAM-MD5",
            Self::XOAuth2 => "XOAUTH2",
        }
    }
}

impl fmt::Display for AuthMechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// ESMTP capabilities advertised in `EHLO` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EsmtpExtension {
    /// RFC 2920 command pipelining.
    Pipelining,
    /// RFC 6152 8-bit MIME transport.
    EightBitMime,
    /// RFC 1870 message size declaration (0 means no fixed limit advertised).
    Size(u64),
    /// RFC 3030 binary chunking transfer (`BDAT`).
    Chunking,
    /// RFC 3207 opportunistic/mandatory STARTTLS.
    StartTls,
    /// RFC 4954 SMTP authentication mechanisms.
    Auth(Vec<AuthMechanism>),
    /// RFC 6531 internationalized email (UTF-8 headers & addresses).
    SmtpUtf8,
    /// RFC 3461 delivery status notifications.
    Dsn,
    /// RFC 2034 enhanced status codes (e.g., `2.0.0`).
    EnhancedStatusCodes,
}

impl EsmtpExtension {
    /// Format the extension as an `EHLO` keyword line.
    pub fn to_ehlo_line(&self) -> String {
        match self {
            Self::Pipelining => "PIPELINING".to_string(),
            Self::EightBitMime => "8BITMIME".to_string(),
            Self::Size(0) => "SIZE".to_string(),
            Self::Size(max) => format!("SIZE {max}"),
            Self::Chunking => "CHUNKING".to_string(),
            Self::StartTls => "STARTTLS".to_string(),
            Self::Auth(mechs) => {
                let list = mechs
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("AUTH {list}")
            }
            Self::SmtpUtf8 => "SMTPUTF8".to_string(),
            Self::Dsn => "DSN".to_string(),
            Self::EnhancedStatusCodes => "ENHANCEDSTATUSCODES".to_string(),
        }
    }

    /// Parse a single `EHLO` capability line (after stripping the `250-`/`250 ` prefix).
    pub fn parse_ehlo_line(line: &str) -> Option<Self> {
        let mut parts = line.split_whitespace();
        let keyword = parts.next()?.to_ascii_uppercase();
        match keyword.as_str() {
            "PIPELINING" => Some(Self::Pipelining),
            "8BITMIME" => Some(Self::EightBitMime),
            "SIZE" => {
                let size = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                Some(Self::Size(size))
            }
            "CHUNKING" => Some(Self::Chunking),
            "STARTTLS" => Some(Self::StartTls),
            "AUTH" => {
                let mechs: Vec<AuthMechanism> = parts.filter_map(AuthMechanism::parse).collect();
                if mechs.is_empty() {
                    None
                } else {
                    Some(Self::Auth(mechs))
                }
            }
            "SMTPUTF8" => Some(Self::SmtpUtf8),
            "DSN" => Some(Self::Dsn),
            "ENHANCEDSTATUSCODES" => Some(Self::EnhancedStatusCodes),
            _ => None,
        }
    }
}
