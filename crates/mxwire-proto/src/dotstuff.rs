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
