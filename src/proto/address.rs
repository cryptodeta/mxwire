use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::proto::ProtoError;

/// Parsed RFC 5321 mailbox (`local-part@domain`), supporting quoted local-parts
/// and IPv4/IPv6 domain literals (`[192.0.2.1]`, `[IPv6:2001:db8::1]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Mailbox {
    pub local_part: String,
    pub domain: String,
}

impl Mailbox {
    /// Parse a bare `local@domain` mailbox address.
    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        let trimmed = input.trim();
        let Some((local, domain)) = trimmed.rsplit_once('@') else {
            return Err(ProtoError::InvalidAddress(format!(
                "missing '@' in '{trimmed}'"
            )));
        };

        if local.is_empty() || local.len() > 64 {
            return Err(ProtoError::InvalidAddress(format!(
                "invalid local-part length in '{trimmed}'"
            )));
        }

        if domain.is_empty() || domain.len() > 255 {
            return Err(ProtoError::InvalidAddress(format!(
                "invalid domain length in '{trimmed}'"
            )));
        }

        if local.chars().any(char::is_control) || domain.chars().any(char::is_control) {
            return Err(ProtoError::InvalidAddress(
                "control characters are not permitted in mailbox".to_string(),
            ));
        }

        validate_local_part(local)?;
        let normalized_domain = validate_and_normalize_domain(domain)?;

        Ok(Self {
            local_part: local.to_string(),
            domain: normalized_domain,
        })
    }
}

fn validate_local_part(local: &str) -> Result<(), ProtoError> {
    if let Some(rest) = local.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err(ProtoError::InvalidAddress(format!(
                "unterminated quoted local-part '{local}'"
            )));
        };
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Err(ProtoError::InvalidAddress(format!(
                    "unescaped quote in local-part '{local}'"
                )));
            }
        }
        if escaped {
            return Err(ProtoError::InvalidAddress(format!(
                "trailing escape in quoted local-part '{local}'"
            )));
        }
        return Ok(());
    }

    if local.contains(char::is_whitespace) || local.contains('"') {
        return Err(ProtoError::InvalidAddress(format!(
            "invalid characters in unquoted local-part '{local}'"
        )));
    }

    Ok(())
}

fn validate_and_normalize_domain(domain: &str) -> Result<String, ProtoError> {
    if domain.starts_with('[') || domain.ends_with(']') {
        let Some(inner) = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(ProtoError::InvalidAddress(format!(
                "malformed domain literal '{domain}'"
            )));
        };
        if inner
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("IPv6:"))
        {
            let addr_str = &inner[5..];
            let parsed = addr_str.parse::<Ipv6Addr>().map_err(|_| {
                ProtoError::InvalidAddress(format!("invalid IPv6 domain literal '{domain}'"))
            })?;
            return Ok(format!("[IPv6:{parsed}]"));
        }
        let parsed = inner.parse::<Ipv4Addr>().map_err(|_| {
            ProtoError::InvalidAddress(format!("invalid IPv4 domain literal '{domain}'"))
        })?;
        return Ok(format!("[{parsed}]"));
    }

    if domain.contains(char::is_whitespace)
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(ProtoError::InvalidAddress(format!(
            "malformed domain '{domain}'"
        )));
    }

    Ok(domain.to_ascii_lowercase())
}

impl fmt::Display for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local_part, self.domain)
    }
}

/// RFC 5321 reverse-path from `MAIL FROM:<...>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReversePath {
    /// Null reverse-path (`<>`), used for DSNs and bounce messages.
    Null,
    /// Concrete sender mailbox.
    Mailbox(Mailbox),
}

impl ReversePath {
    /// Parse a reverse-path, accepting angle-bracketed `<user@domain>`, `<>`, or bare address.
    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        let trimmed = input.trim();
        let inner = strip_angle_brackets(trimmed)?;
        if inner.is_empty() {
            return Ok(Self::Null);
        }
        Ok(Self::Mailbox(Mailbox::parse(inner)?))
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_mailbox(&self) -> Option<&Mailbox> {
        match self {
            Self::Null => None,
            Self::Mailbox(mb) => Some(mb),
        }
    }
}

impl fmt::Display for ReversePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "<>"),
            Self::Mailbox(mb) => write!(f, "<{mb}>"),
        }
    }
}

/// RFC 5321 forward-path from `RCPT TO:<...>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForwardPath {
    /// Special domain-less `<Postmaster>` address (RFC 5321 §2.3.5).
    Postmaster,
    /// Concrete recipient mailbox.
    Mailbox(Mailbox),
}

impl ForwardPath {
    /// Parse a forward-path (`<user@domain>` or `<Postmaster>`).
    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        let trimmed = input.trim();
        let inner = strip_angle_brackets(trimmed)?;
        if inner.is_empty() {
            return Err(ProtoError::InvalidAddress(
                "forward-path cannot be empty".to_string(),
            ));
        }
        if inner.eq_ignore_ascii_case("postmaster") {
            return Ok(Self::Postmaster);
        }
        Ok(Self::Mailbox(Mailbox::parse(inner)?))
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Postmaster => None,
            Self::Mailbox(mb) => Some(mb.domain.as_str()),
        }
    }
}

impl fmt::Display for ForwardPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Postmaster => write!(f, "<Postmaster>"),
            Self::Mailbox(mb) => write!(f, "<{mb}>"),
        }
    }
}

fn strip_angle_brackets(s: &str) -> Result<&str, ProtoError> {
    if let Some(rest) = s.strip_prefix('<') {
        let inner = rest
            .strip_suffix('>')
            .ok_or_else(|| ProtoError::InvalidAddress(format!("unclosed '<' in path '{s}'")))?;
        // Strip obsolete RFC 5321 source route prefix (@a,@b:user@domain) if present.
        if inner.starts_with('@') {
            if let Some((_, mailbox_part)) = inner.split_once(':') {
                return Ok(mailbox_part);
            }
        }
        Ok(inner)
    } else if s.contains('>') {
        Err(ProtoError::InvalidAddress(format!(
            "unexpected '>' in path '{s}'"
        )))
    } else {
        Ok(s)
    }
}
