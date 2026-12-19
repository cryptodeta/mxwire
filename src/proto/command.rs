use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::proto::{AuthMechanism, ForwardPath, ProtoError, ReversePath};

/// RFC 5321 maximum command line length including CRLF.
pub const MAX_COMMAND_LINE_LEN: usize = 512;

/// Body transfer encoding declared via `BODY=` ESMTP parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BodyType {
    SevenBit,
    EightBitMime,
}

/// DSN `RET=` parameter on `MAIL FROM` (RFC 3461).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DsnReturn {
    Full,
    Hdrs,
}

/// ESMTP parameters attached to `MAIL FROM`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailParams {
    pub size: Option<u64>,
    pub body: Option<BodyType>,
    pub smtp_utf8: bool,
    pub ret: Option<DsnReturn>,
    pub envid: Option<String>,
}

/// ESMTP parameters attached to `RCPT TO`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcptParams {
    pub notify: Option<String>,
    pub orcpt: Option<String>,
}

/// Parsed SMTP / ESMTP client command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpCommand {
    Helo {
        domain: String,
    },
    Ehlo {
        domain: String,
    },
    MailFrom {
        path: ReversePath,
        params: MailParams,
    },
    RcptTo {
        path: ForwardPath,
        params: RcptParams,
    },
    Data,
    Bdat {
        size: u64,
        last: bool,
    },
    Rset,
    Noop(Option<String>),
    Quit,
    Vrfy(String),
    StartTls,
    Auth {
        mechanism: AuthMechanism,
        initial_response: Option<String>,
    },
}

impl SmtpCommand {
    /// Parse a single SMTP command line (with or without trailing CRLF).
    pub fn parse(raw_line: &str) -> Result<Self, ProtoError> {
        if raw_line.len() > MAX_COMMAND_LINE_LEN {
            return Err(ProtoError::LineTooLong {
                max: MAX_COMMAND_LINE_LEN,
            });
        }

        if raw_line.as_bytes().contains(&0) {
            return Err(ProtoError::InvalidSyntax {
                command: "CMD",
                reason: "NUL byte not permitted in SMTP command".to_string(),
            });
        }

        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            return Err(ProtoError::EmptyCommand);
        }

        let (verb, rest) = split_verb(line.trim_start());
        match verb.to_ascii_uppercase().as_str() {
            "HELO" => {
                let domain = rest.trim();
                if domain.is_empty() {
                    return Err(ProtoError::InvalidSyntax {
                        command: "HELO",
                        reason: "missing domain argument".to_string(),
                    });
                }
                Ok(Self::Helo {
                    domain: domain.to_string(),
                })
            }
            "EHLO" => {
                let domain = rest.trim();
                if domain.is_empty() {
                    return Err(ProtoError::InvalidSyntax {
                        command: "EHLO",
                        reason: "missing domain argument".to_string(),
                    });
                }
                Ok(Self::Ehlo {
                    domain: domain.to_string(),
                })
            }
            "MAIL" => parse_mail_from(rest),
            "RCPT" => parse_rcpt_to(rest),
            "DATA" => {
                if !rest.trim().is_empty() {
                    return Err(ProtoError::InvalidSyntax {
                        command: "DATA",
                        reason: "DATA takes no arguments".to_string(),
                    });
                }
                Ok(Self::Data)
            }
            "BDAT" => parse_bdat(rest),
            "RSET" => Ok(Self::Rset),
            "NOOP" => {
                let arg = rest.trim();
                Ok(Self::Noop(if arg.is_empty() {
                    None
                } else {
                    Some(arg.to_string())
                }))
            }
            "QUIT" => Ok(Self::Quit),
            "VRFY" => {
                let arg = rest.trim();
                if arg.is_empty() {
                    return Err(ProtoError::InvalidSyntax {
                        command: "VRFY",
                        reason: "missing argument".to_string(),
                    });
                }
                Ok(Self::Vrfy(arg.to_string()))
            }
            "STARTTLS" => {
                if !rest.trim().is_empty() {
                    return Err(ProtoError::InvalidSyntax {
                        command: "STARTTLS",
                        reason: "STARTTLS takes no arguments".to_string(),
                    });
                }
                Ok(Self::StartTls)
            }
            "AUTH" => parse_auth(rest),
            other => Err(ProtoError::UnknownCommand(other.to_string())),
        }
    }

    /// Serialize the command into an RFC 5321 wire line ending with `\r\n`.
    pub fn to_wire_line(&self) -> String {
        match self {
            Self::Helo { domain } => format!("HELO {domain}\r\n"),
            Self::Ehlo { domain } => format!("EHLO {domain}\r\n"),
            Self::MailFrom { path, params } => {
                let mut out = format!("MAIL FROM:{path}");
                if let Some(size) = params.size {
                    let _ = write!(out, " SIZE={size}");
                }
                if let Some(body) = params.body {
                    let b = match body {
                        BodyType::SevenBit => "7BIT",
                        BodyType::EightBitMime => "8BITMIME",
                    };
                    let _ = write!(out, " BODY={b}");
                }
                if params.smtp_utf8 {
                    out.push_str(" SMTPUTF8");
                }
                if let Some(ret) = params.ret {
                    let r = match ret {
                        DsnReturn::Full => "FULL",
                        DsnReturn::Hdrs => "HDRS",
                    };
                    let _ = write!(out, " RET={r}");
                }
                if let Some(envid) = &params.envid {
                    let _ = write!(out, " ENVID={envid}");
                }
                out.push_str("\r\n");
                out
            }
            Self::RcptTo { path, params } => {
                let mut out = format!("RCPT TO:{path}");
                if let Some(notify) = &params.notify {
                    let _ = write!(out, " NOTIFY={notify}");
                }
                if let Some(orcpt) = &params.orcpt {
                    let _ = write!(out, " ORCPT={orcpt}");
                }
                out.push_str("\r\n");
                out
            }
            Self::Data => "DATA\r\n".to_string(),
            Self::Bdat { size, last: true } => format!("BDAT {size} LAST\r\n"),
            Self::Bdat { size, last: false } => format!("BDAT {size}\r\n"),
            Self::Rset => "RSET\r\n".to_string(),
            Self::Noop(None) => "NOOP\r\n".to_string(),
            Self::Noop(Some(arg)) => format!("NOOP {arg}\r\n"),
            Self::Quit => "QUIT\r\n".to_string(),
            Self::Vrfy(arg) => format!("VRFY {arg}\r\n"),
            Self::StartTls => "STARTTLS\r\n".to_string(),
            Self::Auth {
                mechanism,
                initial_response: None,
            } => format!("AUTH {mechanism}\r\n"),
            Self::Auth {
                mechanism,
                initial_response: Some(resp),
            } => format!("AUTH {mechanism} {resp}\r\n"),
        }
    }
}

fn split_verb(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(idx) => (&line[..idx], line[idx..].trim_start()),
        None => (line, ""),
    }
}

fn strip_keyword_colon<'a>(input: &'a str, keyword: &str) -> Option<&'a str> {
    let trimmed = input.trim_start();
    if !trimmed
        .get(..keyword.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(keyword))
    {
        return None;
    }
    let after_kw = trimmed[keyword.len()..].trim_start();
    after_kw.strip_prefix(':')
}

fn extract_path_and_params(input: &str) -> (&str, &str) {
    let trimmed = input.trim_start();
    if trimmed.starts_with('<') {
        let mut in_quotes = false;
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if in_quotes {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
            } else if ch == '"' {
                in_quotes = true;
            } else if ch == '>' {
                let path = &trimmed[..=idx];
                let rest = trimmed[idx + 1..].trim_start();
                return (path, rest);
            }
        }
        return (trimmed, "");
    }
    if trimmed.starts_with('"') {
        let mut in_quotes = true;
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if in_quotes {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
            } else if ch.is_whitespace() {
                return (&trimmed[..idx], trimmed[idx..].trim_start());
            }
        }
        return (trimmed, "");
    }
    split_verb(trimmed)
}

fn parse_mail_from(rest: &str) -> Result<SmtpCommand, ProtoError> {
    let after_from =
        strip_keyword_colon(rest, "FROM").ok_or_else(|| ProtoError::InvalidSyntax {
            command: "MAIL",
            reason: "expected 'FROM:'".to_string(),
        })?;

    let (path_str, param_str) = extract_path_and_params(after_from);
    if path_str.is_empty() {
        return Err(ProtoError::InvalidSyntax {
            command: "MAIL",
            reason: "missing reverse-path".to_string(),
        });
    }

    let path = ReversePath::parse(path_str)?;
    let mut params = MailParams::default();

    for token in param_str.split_whitespace() {
        if token.eq_ignore_ascii_case("SMTPUTF8") {
            params.smtp_utf8 = true;
            continue;
        }
        let Some((key, val)) = token.split_once('=') else {
            return Err(ProtoError::InvalidSyntax {
                command: "MAIL",
                reason: format!("malformed ESMTP parameter '{token}'"),
            });
        };
        match key.to_ascii_uppercase().as_str() {
            "SIZE" => {
                let sz = val.parse::<u64>().map_err(|_| ProtoError::InvalidSyntax {
                    command: "MAIL",
                    reason: format!("invalid SIZE value '{val}'"),
                })?;
                params.size = Some(sz);
            }
            "BODY" => {
                params.body = Some(match val.to_ascii_uppercase().as_str() {
                    "7BIT" => BodyType::SevenBit,
                    "8BITMIME" => BodyType::EightBitMime,
                    _ => {
                        return Err(ProtoError::InvalidSyntax {
                            command: "MAIL",
                            reason: format!("unsupported BODY value '{val}'"),
                        });
                    }
                });
            }
            "RET" => {
                params.ret = Some(match val.to_ascii_uppercase().as_str() {
                    "FULL" => DsnReturn::Full,
                    "HDRS" => DsnReturn::Hdrs,
                    _ => {
                        return Err(ProtoError::InvalidSyntax {
                            command: "MAIL",
                            reason: format!("invalid RET value '{val}'"),
                        });
                    }
                });
            }
            "ENVID" => {
                params.envid = Some(val.to_string());
            }
            _ => {
                // Ignore unrecognized extension parameters gracefully.
            }
        }
    }

    Ok(SmtpCommand::MailFrom { path, params })
}

fn parse_rcpt_to(rest: &str) -> Result<SmtpCommand, ProtoError> {
    let after_to = strip_keyword_colon(rest, "TO").ok_or_else(|| ProtoError::InvalidSyntax {
        command: "RCPT",
        reason: "expected 'TO:'".to_string(),
    })?;

    let (path_str, param_str) = extract_path_and_params(after_to);
    if path_str.is_empty() {
        return Err(ProtoError::InvalidSyntax {
            command: "RCPT",
            reason: "missing forward-path".to_string(),
        });
    }

    let path = ForwardPath::parse(path_str)?;
    let mut params = RcptParams::default();

    for token in param_str.split_whitespace() {
        let Some((key, val)) = token.split_once('=') else {
            return Err(ProtoError::InvalidSyntax {
                command: "RCPT",
                reason: format!("malformed ESMTP parameter '{token}'"),
            });
        };
        match key.to_ascii_uppercase().as_str() {
            "NOTIFY" => params.notify = Some(val.to_string()),
            "ORCPT" => params.orcpt = Some(val.to_string()),
            _ => {}
        }
    }

    Ok(SmtpCommand::RcptTo { path, params })
}

fn parse_auth(rest: &str) -> Result<SmtpCommand, ProtoError> {
    let mut parts = rest.split_whitespace();
    let mech_str = parts.next().ok_or_else(|| ProtoError::InvalidSyntax {
        command: "AUTH",
        reason: "missing SASL mechanism".to_string(),
    })?;
    let mechanism = AuthMechanism::parse(mech_str)
        .ok_or_else(|| ProtoError::UnsupportedAuthMechanism(mech_str.to_string()))?;
    let initial_response = parts.next().map(ToString::to_string);
    if parts.next().is_some() {
        return Err(ProtoError::InvalidSyntax {
            command: "AUTH",
            reason: "unexpected extra arguments".to_string(),
        });
    }
    Ok(SmtpCommand::Auth {
        mechanism,
        initial_response,
    })
}

fn parse_bdat(rest: &str) -> Result<SmtpCommand, ProtoError> {
    let mut parts = rest.split_whitespace();
    let size_str = parts.next().ok_or_else(|| ProtoError::InvalidSyntax {
        command: "BDAT",
        reason: "missing chunk size".to_string(),
    })?;
    if !size_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidSyntax {
            command: "BDAT",
            reason: format!("invalid chunk size '{size_str}'"),
        });
    }
    let size = size_str
        .parse::<u64>()
        .map_err(|_| ProtoError::InvalidSyntax {
            command: "BDAT",
            reason: format!("chunk size overflow '{size_str}'"),
        })?;
    let last = match parts.next() {
        None => false,
        Some(tok) if tok.eq_ignore_ascii_case("LAST") => true,
        Some(other) => {
            return Err(ProtoError::InvalidSyntax {
                command: "BDAT",
                reason: format!("unexpected BDAT argument '{other}'"),
            });
        }
    };
    if parts.next().is_some() {
        return Err(ProtoError::InvalidSyntax {
            command: "BDAT",
            reason: "unexpected extra arguments".to_string(),
        });
    }
    Ok(SmtpCommand::Bdat { size, last })
}
