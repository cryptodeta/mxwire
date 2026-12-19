use std::time::Duration;

use crate::proto::{dot_stuff, SmtpReply};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info_span, Instrument};

use crate::client::{ClientError, OutboundMessage};

/// Maximum LMTP reply line length (anti-DoS bound).
const MAX_REPLY_LINE_LEN: usize = 8 * 1024;

/// Per-recipient delivery status returned by an LMTP server after `DATA` (RFC 2033 §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LmtpRecipientStatus {
    pub recipient: String,
    pub code: u16,
    pub message: String,
    pub accepted: bool,
}

/// Aggregate report from an LMTP delivery transaction.
#[derive(Debug, Clone)]
pub struct LmtpDeliveryReport {
    pub target: String,
    pub statuses: Vec<LmtpRecipientStatus>,
}

impl LmtpDeliveryReport {
    /// Returns `true` if every accepted recipient succeeded with a 2xx reply.
    pub fn all_succeeded(&self) -> bool {
        !self.statuses.is_empty() && self.statuses.iter().all(|s| s.accepted)
    }
}

/// Async RFC 2033 LMTP client for local mailbox delivery (e.g. to `dovecrate`).
#[derive(Debug, Clone)]
pub struct LmtpClient {
    lhlo_domain: String,
    connect_timeout: Duration,
    command_timeout: Duration,
}

impl LmtpClient {
    pub fn new(
        lhlo_domain: impl Into<String>,
        connect_timeout: Duration,
        command_timeout: Duration,
    ) -> Self {
        Self {
            lhlo_domain: lhlo_domain.into(),
            connect_timeout,
            command_timeout,
        }
    }

    /// Deliver `msg` to an LMTP server at `addr` (e.g. `127.0.0.1:24`), reading
    /// per-recipient status replies after `DATA` per RFC 2033 §4.2.
    pub async fn deliver(
        &self,
        addr: &str,
        msg: &OutboundMessage,
    ) -> Result<LmtpDeliveryReport, ClientError> {
        let span = info_span!("lmtp_deliver", target = %addr, recipients = msg.rcpt_to.len());
        self.deliver_inner(addr, msg).instrument(span).await
    }

    async fn deliver_inner(
        &self,
        addr: &str,
        msg: &OutboundMessage,
    ) -> Result<LmtpDeliveryReport, ClientError> {
        if msg.rcpt_to.is_empty() {
            return Err(ClientError::Protocol(
                "cannot deliver LMTP message with zero recipients".to_string(),
            ));
        }

        let stream = timeout(self.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| ClientError::Timeout)??;
        let mut reader = BufReader::new(stream);

        // 220 greeting
        let greeting = read_reply(&mut reader, self.command_timeout).await?;
        expect_code(&greeting, 220)?;

        // LHLO
        write_line(
            reader.get_mut(),
            &format!("LHLO {}\r\n", self.lhlo_domain),
            self.command_timeout,
        )
        .await?;
        let lhlo_reply = read_reply(&mut reader, self.command_timeout).await?;
        expect_code(&lhlo_reply, 250)?;

        // MAIL FROM
        let mail_from = format!("MAIL FROM:{}\r\n", msg.mail_from);
        write_line(reader.get_mut(), &mail_from, self.command_timeout).await?;
        let mf_reply = read_reply(&mut reader, self.command_timeout).await?;
        expect_2xx(&mf_reply)?;

        // RCPT TO (track which recipients were accepted by LMTP server)
        let mut accepted_rcpts = Vec::new();
        let mut statuses = Vec::new();

        for rcpt in &msg.rcpt_to {
            let rcpt_str = match rcpt {
                crate::proto::ForwardPath::Postmaster => "postmaster".to_string(),
                crate::proto::ForwardPath::Mailbox(mb) => mb.to_string(),
            };
            write_line(
                reader.get_mut(),
                &format!("RCPT TO:{rcpt}\r\n"),
                self.command_timeout,
            )
            .await?;
            let reply = read_reply(&mut reader, self.command_timeout).await?;
            if (200..300).contains(&reply.code) {
                accepted_rcpts.push(rcpt_str);
            } else {
                statuses.push(LmtpRecipientStatus {
                    recipient: rcpt_str,
                    code: reply.code,
                    message: reply.lines.join(" "),
                    accepted: false,
                });
            }
        }

        if accepted_rcpts.is_empty() {
            let _ = write_line(reader.get_mut(), "QUIT\r\n", self.command_timeout).await;
            return Ok(LmtpDeliveryReport {
                target: addr.to_string(),
                statuses,
            });
        }

        // DATA
        write_line(reader.get_mut(), "DATA\r\n", self.command_timeout).await?;
        let data_reply = read_reply(&mut reader, self.command_timeout).await?;
        expect_code(&data_reply, 354)?;

        let stuffed = dot_stuff(&msg.raw_data);
        timeout(self.command_timeout, async {
            reader.get_mut().write_all(&stuffed).await?;
            if !stuffed.ends_with(b"\r\n") {
                reader.get_mut().write_all(b"\r\n").await?;
            }
            reader.get_mut().write_all(b".\r\n").await?;
            reader.get_mut().flush().await
        })
        .await
        .map_err(|_| ClientError::Timeout)??;

        // RFC 2033 §4.2: LMTP server MUST return exactly one reply per accepted RCPT TO, in order.
        for rcpt in accepted_rcpts {
            let reply = read_reply(&mut reader, self.command_timeout).await?;
            let accepted = (200..300).contains(&reply.code);
            debug!(%rcpt, code = reply.code, accepted, "LMTP recipient status");
            statuses.push(LmtpRecipientStatus {
                recipient: rcpt,
                code: reply.code,
                message: reply.lines.join(" "),
                accepted,
            });
        }

        let _ = write_line(reader.get_mut(), "QUIT\r\n", self.command_timeout).await;
        let _ = read_reply(&mut reader, self.command_timeout).await;

        Ok(LmtpDeliveryReport {
            target: addr.to_string(),
            statuses,
        })
    }
}

async fn write_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &str,
    cmd_timeout: Duration,
) -> Result<(), ClientError> {
    timeout(cmd_timeout, async {
        writer.write_all(data.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| ClientError::Timeout)??;
    Ok(())
}

async fn read_reply<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    cmd_timeout: Duration,
) -> Result<SmtpReply, ClientError> {
    let mut code: u16;
    let mut lines = Vec::new();

    loop {
        let mut buf = Vec::new();
        let n = timeout(cmd_timeout, reader.read_until(b'\n', &mut buf))
            .await
            .map_err(|_| ClientError::Timeout)??;
        if n == 0 {
            return Err(ClientError::Protocol(
                "unexpected EOF from LMTP server".to_string(),
            ));
        }
        if buf.len() > MAX_REPLY_LINE_LEN {
            return Err(ClientError::Protocol(
                "LMTP reply line too long".to_string(),
            ));
        }
        let line = String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if line.len() < 3 {
            return Err(ClientError::Protocol(format!(
                "malformed LMTP reply: '{line}'"
            )));
        }
        let parsed_code: u16 = line[..3]
            .parse()
            .map_err(|_| ClientError::Protocol(format!("invalid LMTP reply code in '{line}'")))?;
        code = parsed_code;
        let sep = line.as_bytes().get(3).copied().unwrap_or(b' ');
        let text = if line.len() > 4 {
            line[4..].to_string()
        } else {
            String::new()
        };
        lines.push(text);
        if sep != b'-' {
            break;
        }
    }

    Ok(SmtpReply::multiline(code, lines))
}

fn expect_code(reply: &SmtpReply, expected: u16) -> Result<(), ClientError> {
    if reply.code == expected {
        return Ok(());
    }
    let msg = reply.lines.join(" ");
    if (400..500).contains(&reply.code) {
        Err(ClientError::TransientRemote {
            code: reply.code,
            message: msg,
        })
    } else {
        Err(ClientError::PermanentRemote {
            code: reply.code,
            message: msg,
        })
    }
}

fn expect_2xx(reply: &SmtpReply) -> Result<(), ClientError> {
    if (200..300).contains(&reply.code) {
        return Ok(());
    }
    let msg = reply.lines.join(" ");
    if (400..500).contains(&reply.code) {
        Err(ClientError::TransientRemote {
            code: reply.code,
            message: msg,
        })
    } else {
        Err(ClientError::PermanentRemote {
            code: reply.code,
            message: msg,
        })
    }
}
