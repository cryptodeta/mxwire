use std::fmt::{self, Write};

use crate::proto::ProtoError;

/// RFC 3463 enhanced mail system status code (`class.subject.detail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnhancedStatusCode(pub u8, pub u16, pub u16);

impl fmt::Display for EnhancedStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// An SMTP reply consisting of a 3-digit status code and one or more text lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpReply {
    pub code: u16,
    pub enhanced: Option<EnhancedStatusCode>,
    pub lines: Vec<String>,
}

impl SmtpReply {
    pub fn new(code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            enhanced: None,
            lines: vec![message.into()],
        }
    }

    pub fn with_enhanced(
        code: u16,
        enhanced: EnhancedStatusCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            enhanced: Some(enhanced),
            lines: vec![message.into()],
        }
    }

    pub fn multiline(code: u16, lines: Vec<String>) -> Self {
        Self {
            code,
            enhanced: None,
            lines,
        }
    }

    pub fn service_ready(hostname: &str) -> Self {
        Self::new(220, format!("{hostname} ESMTP mxwire"))
    }

    pub fn closing(hostname: &str) -> Self {
        Self::with_enhanced(221, EnhancedStatusCode(2, 0, 0), format!("{hostname} Bye"))
    }

    pub fn ok(message: impl Into<String>) -> Self {
        Self::with_enhanced(250, EnhancedStatusCode(2, 0, 0), message)
    }

    pub fn start_mail_input() -> Self {
        Self::new(354, "End data with <CR><LF>.<CR><LF>")
    }

    pub fn auth_challenge(b64: impl Into<String>) -> Self {
        Self::new(334, b64)
    }

    pub fn auth_ok() -> Self {
        Self::with_enhanced(
            235,
            EnhancedStatusCode(2, 7, 0),
            "Authentication successful",
        )
    }

    pub fn temp_fail(enhanced: EnhancedStatusCode, message: impl Into<String>) -> Self {
        Self::with_enhanced(451, enhanced, message)
    }

    pub fn perm_fail(code: u16, enhanced: EnhancedStatusCode, message: impl Into<String>) -> Self {
        Self::with_enhanced(code, enhanced, message)
    }

    pub fn is_positive(&self) -> bool {
        (200..400).contains(&self.code)
    }

    pub fn is_transient_negative(&self) -> bool {
        (400..500).contains(&self.code)
    }

    pub fn is_permanent_negative(&self) -> bool {
        (500..600).contains(&self.code)
    }

    /// Encode this reply into RFC 5321 wire format (`250-...\r\n250 ...\r\n`).
    pub fn to_wire(&self) -> String {
        if self.lines.is_empty() {
            return format!("{:03}\r\n", self.code);
        }
        let last_idx = self.lines.len() - 1;
        let mut out = String::new();
        for (idx, line) in self.lines.iter().enumerate() {
            let sep = if idx == last_idx { ' ' } else { '-' };
            if let Some(enh) = self.enhanced {
                let _ = write!(out, "{:03}{sep}{enh} {line}\r\n", self.code);
            } else {
                let _ = write!(out, "{:03}{sep}{line}\r\n", self.code);
            }
        }
        out
    }

    /// Parse a single wire line of an SMTP reply.
    /// Returns `(code, is_continuation, text)`.
    pub fn parse_line(raw: &str) -> Result<(u16, bool, String), ProtoError> {
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.len() < 3 {
            return Err(ProtoError::InvalidReply(line.to_string()));
        }
        let code: u16 = line[..3]
            .parse()
            .map_err(|_| ProtoError::InvalidReply(line.to_string()))?;
        let rest = &line[3..];
        if rest.is_empty() {
            return Ok((code, false, String::new()));
        }
        let sep = rest.as_bytes()[0];
        match sep {
            b'-' => Ok((code, true, rest[1..].to_string())),
            b' ' => Ok((code, false, rest[1..].to_string())),
            _ => Err(ProtoError::InvalidReply(line.to_string())),
        }
    }
}
