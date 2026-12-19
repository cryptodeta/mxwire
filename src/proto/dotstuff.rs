use std::fmt::Write;

/// Detect bare LF (`\n` not preceded by `\r`) or bare CR (`\r` not followed by `\n`)
/// per RFC 5321 §2.3.8 and CVE-2023-51764 (SMTP smuggling protection).
pub fn has_bare_newline(line: &[u8]) -> bool {
    for (i, &b) in line.iter().enumerate() {
        if b == b'\n' && (i == 0 || line[i - 1] != b'\r') {
            return true;
        }
        if b == b'\r' && (i + 1 >= line.len() || line[i + 1] != b'\n') {
            return true;
        }
    }
    false
}

/// Normalize bare CR and bare LF occurrences into canonical CRLF (`\r\n`).
pub fn normalize_line_endings(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len() + 2);
    let mut i = 0;
    while i < line.len() {
        if line[i] == b'\r' {
            if i + 1 < line.len() && line[i + 1] == b'\n' {
                out.extend_from_slice(b"\r\n");
                i += 2;
            } else {
                out.extend_from_slice(b"\r\n");
                i += 1;
            }
        } else if line[i] == b'\n' {
            out.extend_from_slice(b"\r\n");
            i += 1;
        } else {
            out.push(line[i]);
            i += 1;
        }
    }
    out
}

/// RFC 5321 §4.5.2 dot-stuffing for outbound SMTP `DATA` transmission.
///
/// Ensures every line ends with `\r\n`, doubles any leading `.` on a line,
/// and appends the terminating `\r\n.\r\n` sequence.
pub fn dot_stuff(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut at_line_start = true;
    let mut i = 0;

    while i < raw.len() {
        let b = raw[i];
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        if b == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            out.extend_from_slice(b"\r\n");
            i += 2;
            at_line_start = true;
            continue;
        }
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            i += 1;
            at_line_start = true;
            continue;
        }
        out.push(b);
        at_line_start = false;
        i += 1;
    }

    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Remove RFC 5321 §4.5.2 dot-stuffing from a sequence of received `DATA` lines
/// (excluding the final `.` terminator line).
pub fn dot_unstuff_line(line: &[u8]) -> &[u8] {
    if line.starts_with(b"..") {
        &line[1..]
    } else {
        line
    }
}

/// Returns `true` if `line` is the SMTP `DATA` end-of-message marker (`.`).
pub fn is_data_terminator(line: &[u8]) -> bool {
    let stripped = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    stripped == b"."
}

/// Normalize an RFC 5322 message header block (modeled after Postfix `cleanup_message.c`):
///
/// - Preserves existing `Message-ID:` and `Date:` headers untouched.
/// - Synthesizes `Message-ID: <{message_id_token}@{hostname}>\r\n` if absent.
/// - Synthesizes `Date: {rfc2822_date}\r\n` if absent.
/// - Handles both `\r\n\r\n` and `\n\n` header/body separators safely without corrupting binary bodies.
pub fn normalize_message_headers(
    raw: &[u8],
    hostname: &str,
    message_id_token: &str,
    rfc2822_date: &str,
) -> Vec<u8> {
    let header_end = find_header_end(raw).unwrap_or(raw.len());
    let header_slice = &raw[..header_end];

    let mut has_message_id = false;
    let mut has_date = false;

    for line in header_slice.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
            continue;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"Message-ID") {
                has_message_id = true;
            } else if name.eq_ignore_ascii_case(b"Date") {
                has_date = true;
            }
        }
    }

    if has_message_id && has_date {
        return raw.to_vec();
    }

    let mut prefix = String::new();
    if !has_message_id {
        let _ = write!(prefix, "Message-ID: <{message_id_token}@{hostname}>\r\n");
    }
    if !has_date {
        let _ = write!(prefix, "Date: {rfc2822_date}\r\n");
    }

    let mut out = Vec::with_capacity(prefix.len() + raw.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(raw);
    out
}

/// Extract only the RFC 5322 header section (up to the blank line separator) for `RET=HDRS` DSNs.
pub fn extract_headers(raw: &[u8]) -> &[u8] {
    match find_header_end(raw) {
        Some(idx) => &raw[..idx],
        None => raw,
    }
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    for i in 0..raw.len() {
        if i + 3 < raw.len()
            && raw[i] == b'\r'
            && raw[i + 1] == b'\n'
            && raw[i + 2] == b'\r'
            && raw[i + 3] == b'\n'
        {
            return Some(i + 2);
        }
        if i + 1 < raw.len() && raw[i] == b'\n' && raw[i + 1] == b'\n' {
            return Some(i + 1);
        }
    }
    None
}
