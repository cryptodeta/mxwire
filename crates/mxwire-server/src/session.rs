use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use mxwire_auth::generate_cram_md5_challenge;
use mxwire_proto::{
    dot_unstuff_line, is_data_terminator, AuthMechanism, EnhancedStatusCode, ForwardPath,
    SessionConfig, SmtpCommand, SmtpReply, SmtpStateMachine, TransitionAction,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info_span, warn, Instrument};
use uuid::Uuid;

use crate::{
    Authenticator, EnvelopeContext, ListenerMode, MailSink, RecipientValidator, RecipientVerdict,
    ServerConfig, SlidingWindowRateLimiter, SpamFilterHook, SpamVerdict,
};

pub struct SessionDeps {
    pub server_config: ServerConfig,
    pub mode: ListenerMode,
    pub require_auth: bool,
    pub require_tls_for_auth: bool,
    pub tls_acceptor: Option<TlsAcceptor>,
    pub authenticator: Arc<dyn Authenticator>,
    pub recipient_validator: Arc<dyn RecipientValidator>,
    pub spam_filter: Arc<dyn SpamFilterHook>,
    pub rate_limiter: Option<Arc<SlidingWindowRateLimiter>>,
    pub sink: Arc<dyn MailSink>,
}

/// Drive a single incoming TCP connection through the SMTP state machine with structured tracing.
pub async fn handle_connection(
    stream: TcpStream,
    peer_ip: IpAddr,
    deps: Arc<SessionDeps>,
    shutdown: watch::Receiver<bool>,
) {
    let session_id = Uuid::new_v4();
    let span = info_span!("smtp_session", %session_id, %peer_ip, mode = ?deps.mode);
    handle_connection_inner(stream, peer_ip, deps, shutdown)
        .instrument(span)
        .await;
}

async fn handle_connection_inner(
    stream: TcpStream,
    peer_ip: IpAddr,
    deps: Arc<SessionDeps>,
    mut shutdown: watch::Receiver<bool>,
) {
    let implicit_tls = deps.mode == ListenerMode::ImplicitTls;
    let tls_available = deps.mode == ListenerMode::StartTls && deps.tls_acceptor.is_some();
    let cmd_timeout = deps.server_config.limits.command_timeout;

    let session_cfg = SessionConfig {
        hostname: deps.server_config.hostname.clone(),
        max_message_size: deps.server_config.max_message_size,
        max_recipients: deps.server_config.max_recipients,
        tls_available,
        allow_auth: true,
        require_auth: deps.require_auth,
        require_tls_for_auth: deps.require_tls_for_auth,
        auth_mechanisms: vec![
            AuthMechanism::Plain,
            AuthMechanism::Login,
            AuthMechanism::CramMd5,
        ],
    };

    let mut sm = SmtpStateMachine::new(session_cfg, implicit_tls);

    if implicit_tls {
        let Some(acceptor) = &deps.tls_acceptor else {
            warn!("implicit TLS listener configured without TLS acceptor");
            return;
        };
        match timeout(cmd_timeout, acceptor.accept(stream)).await {
            Ok(Ok(tls_stream)) => {
                let mut reader = BufReader::new(tls_stream);
                if write_reply(reader.get_mut(), &sm.greeting(), cmd_timeout)
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = run_session_loop(&mut reader, peer_ip, &mut sm, &deps, &mut shutdown).await;
            }
            Ok(Err(e)) => {
                debug!(error = %e, "implicit TLS handshake failed");
            }
            Err(_) => {
                debug!("implicit TLS handshake timed out");
            }
        }
        return;
    }

    let mut reader = BufReader::new(stream);
    if write_reply(reader.get_mut(), &sm.greeting(), cmd_timeout)
        .await
        .is_err()
    {
        return;
    }

    match run_session_loop(&mut reader, peer_ip, &mut sm, &deps, &mut shutdown).await {
        LoopExit::UpgradeTls => {
            let Some(acceptor) = &deps.tls_acceptor else {
                return;
            };
            let tcp = reader.into_inner();
            match timeout(cmd_timeout, acceptor.accept(tcp)).await {
                Ok(Ok(tls_stream)) => {
                    sm.on_tls_established();
                    let mut tls_reader = BufReader::new(tls_stream);
                    let _ =
                        run_session_loop(&mut tls_reader, peer_ip, &mut sm, &deps, &mut shutdown)
                            .await;
                }
                Ok(Err(e)) => {
                    debug!(error = %e, "STARTTLS handshake failed");
                }
                Err(_) => {
                    debug!("STARTTLS handshake timed out");
                }
            }
        }
        LoopExit::Done => {}
    }
}

enum LoopExit {
    Done,
    UpgradeTls,
}

async fn run_session_loop<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    shutdown: &mut watch::Receiver<bool>,
) -> LoopExit
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cmd_timeout = deps.server_config.limits.command_timeout;
    let max_line = deps.server_config.limits.max_line_len;
    let mut resolved_recipients: Vec<String> = Vec::new();

    loop {
        if *shutdown.borrow() {
            let _ = write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 2, 1), "Server shutting down"),
                cmd_timeout,
            )
            .await;
            return LoopExit::Done;
        }

        let raw_line = match read_bounded_line(reader, max_line, cmd_timeout).await {
            Ok(Some(buf)) => buf,
            Ok(None) => return LoopExit::Done,
            Err(ReadLineError::TooLong) => {
                if write_reply(
                    reader.get_mut(),
                    &SmtpReply::perm_fail(
                        500,
                        EnhancedStatusCode(5, 5, 2),
                        "Command line too long",
                    ),
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
                continue;
            }
            Err(ReadLineError::Timeout) => {
                let _ = write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(
                        EnhancedStatusCode(4, 4, 2),
                        "Session idle timeout exceeded",
                    ),
                    cmd_timeout,
                )
                .await;
                return LoopExit::Done;
            }
            Err(ReadLineError::Io(e)) => {
                debug!(error = %e, "socket read error");
                return LoopExit::Done;
            }
        };

        let line = String::from_utf8_lossy(&raw_line);
        let cmd = match SmtpCommand::parse(&line) {
            Ok(c) => c,
            Err(err) => {
                if write_reply(
                    reader.get_mut(),
                    &SmtpStateMachine::error_reply(&err),
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
                continue;
            }
        };

        // Reset resolved recipient cache on new transaction or RSET/EHLO/HELO
        if matches!(
            cmd,
            SmtpCommand::MailFrom { .. }
                | SmtpCommand::Rset
                | SmtpCommand::Ehlo { .. }
                | SmtpCommand::Helo { .. }
        ) {
            resolved_recipients.clear();
        }

        // Validate recipient with RecipientValidator hook before mutating the state machine.
        if let SmtpCommand::RcptTo { ref path, .. } = cmd {
            if let Some(tx) = sm.transaction() {
                let rcpt_str = match path {
                    ForwardPath::Postmaster => "postmaster".to_string(),
                    ForwardPath::Mailbox(mb) => mb.to_string(),
                };
                let ctx = EnvelopeContext {
                    client_ip: peer_ip,
                    helo_domain: sm.client_domain().map(ToString::to_string),
                    tls_active: sm.tls_active(),
                    auth_user: sm.authenticated_user().map(ToString::to_string),
                    reverse_path: tx
                        .reverse_path
                        .as_mailbox()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    forward_paths: resolved_recipients.clone(),
                };
                match deps
                    .recipient_validator
                    .validate_recipient(&ctx, &rcpt_str)
                    .await
                {
                    Ok(RecipientVerdict::Accept(targets)) => {
                        resolved_recipients.extend(targets);
                    }
                    Ok(RecipientVerdict::Reject { code, reason }) => {
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::perm_fail(code, EnhancedStatusCode(5, 1, 1), reason),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                    Ok(RecipientVerdict::TempFail { reason }) => {
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), reason),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                    Err(e) => {
                        warn!(error = %e, "recipient validator error");
                        if write_reply(
                            reader.get_mut(),
                            &SmtpReply::temp_fail(
                                EnhancedStatusCode(4, 3, 0),
                                "Temporary recipient validation failure",
                            ),
                            cmd_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return LoopExit::Done;
                        }
                        continue;
                    }
                }
            }
        }

        match sm.handle_command(cmd) {
            TransitionAction::Reply(reply) => {
                if write_reply(reader.get_mut(), &reply, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::StartTls(reply) => {
                if write_reply(reader.get_mut(), &reply, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
                return LoopExit::UpgradeTls;
            }
            TransitionAction::BeginAuth {
                mechanism,
                initial_response,
            } => {
                if handle_auth(
                    reader,
                    sm,
                    deps,
                    mechanism,
                    initial_response,
                    max_line,
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::ReceiveData(reply) => {
                if write_reply(reader.get_mut(), &reply, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
                if handle_data(
                    reader,
                    peer_ip,
                    sm,
                    deps,
                    &mut resolved_recipients,
                    max_line,
                    cmd_timeout,
                )
                .await
                .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::Close(reply) => {
                let _ = write_reply(reader.get_mut(), &reply, cmd_timeout).await;
                return LoopExit::Done;
            }
        }
    }
}

async fn handle_auth<S>(
    reader: &mut BufReader<S>,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    mechanism: AuthMechanism,
    initial_response: Option<String>,
    max_line: usize,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match mechanism {
        AuthMechanism::Plain => {
            let b64 = if let Some(resp) = initial_response {
                resp
            } else {
                write_reply(
                    reader.get_mut(),
                    &SmtpReply::auth_challenge(""),
                    cmd_timeout,
                )
                .await?;
                read_trimmed_line(reader, max_line, cmd_timeout).await?
            };
            let Some((username, password)) = decode_sasl_plain(&b64) else {
                return write_invalid_sasl(reader.get_mut(), cmd_timeout).await;
            };
            finish_password_auth(reader.get_mut(), sm, deps, username, &password, cmd_timeout).await
        }
        AuthMechanism::Login => {
            let user_b64 = if let Some(resp) = initial_response {
                resp
            } else {
                write_reply(
                    reader.get_mut(),
                    &SmtpReply::auth_challenge("VXNlcm5hbWU6"),
                    cmd_timeout,
                )
                .await?;
                read_trimmed_line(reader, max_line, cmd_timeout).await?
            };
            write_reply(
                reader.get_mut(),
                &SmtpReply::auth_challenge("UGFzc3dvcmQ6"),
                cmd_timeout,
            )
            .await?;
            let pass_b64 = read_trimmed_line(reader, max_line, cmd_timeout).await?;
            let Some((username, password)) = decode_sasl_login(&user_b64, &pass_b64) else {
                return write_invalid_sasl(reader.get_mut(), cmd_timeout).await;
            };
            finish_password_auth(reader.get_mut(), sm, deps, username, &password, cmd_timeout).await
        }
        AuthMechanism::CramMd5 => {
            let challenge = generate_cram_md5_challenge(&deps.server_config.hostname);
            let challenge_b64 = B64.encode(challenge.as_bytes());
            write_reply(
                reader.get_mut(),
                &SmtpReply::auth_challenge(challenge_b64),
                cmd_timeout,
            )
            .await?;
            let resp_b64 = read_trimmed_line(reader, max_line, cmd_timeout).await?;
            let Some((username, digest_hex)) = decode_cram_md5_response(&resp_b64) else {
                return write_invalid_sasl(reader.get_mut(), cmd_timeout).await;
            };
            match deps
                .authenticator
                .authenticate_cram_md5(&username, &challenge, &digest_hex)
                .await
            {
                Ok(true) => {
                    sm.on_auth_succeeded(username);
                    write_reply(reader.get_mut(), &SmtpReply::auth_ok(), cmd_timeout).await
                }
                Ok(false) => write_auth_failed(reader.get_mut(), cmd_timeout).await,
                Err(_) => write_auth_temp_fail(reader.get_mut(), cmd_timeout).await,
            }
        }
    }
}

async fn finish_password_auth<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    username: String,
    password: &str,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    match deps.authenticator.authenticate(&username, password).await {
        Ok(true) => {
            sm.on_auth_succeeded(username);
            write_reply(writer, &SmtpReply::auth_ok(), cmd_timeout).await
        }
        Ok(false) => write_auth_failed(writer, cmd_timeout).await,
        Err(_) => write_auth_temp_fail(writer, cmd_timeout).await,
    }
}

async fn write_invalid_sasl<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    write_reply(
        writer,
        &SmtpReply::perm_fail(
            501,
            EnhancedStatusCode(5, 5, 2),
            "Invalid base64 SASL payload",
        ),
        cmd_timeout,
    )
    .await
}

async fn write_auth_failed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    write_reply(
        writer,
        &SmtpReply::perm_fail(
            535,
            EnhancedStatusCode(5, 7, 8),
            "Authentication credentials invalid",
        ),
        cmd_timeout,
    )
    .await
}

async fn write_auth_temp_fail<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    write_reply(
        writer,
        &SmtpReply::temp_fail(
            EnhancedStatusCode(4, 7, 0),
            "Temporary authentication backend failure",
        ),
        cmd_timeout,
    )
    .await
}

async fn handle_data<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    resolved_recipients: &mut Vec<String>,
    max_line: usize,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let max_size = usize::try_from(deps.server_config.max_message_size).unwrap_or(usize::MAX);
    let mut body = Vec::new();
    let mut oversized = false;

    loop {
        let line_buf = match read_bounded_line(reader, max_line, cmd_timeout).await {
            Ok(Some(buf)) => buf,
            Ok(None) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF during DATA",
                ));
            }
            Err(ReadLineError::TooLong) => {
                oversized = true;
                continue;
            }
            Err(ReadLineError::Timeout) => {
                return write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(EnhancedStatusCode(4, 4, 2), "DATA timeout"),
                    cmd_timeout,
                )
                .await;
            }
            Err(ReadLineError::Io(e)) => return Err(e),
        };

        if is_data_terminator(&line_buf) {
            break;
        }

        let unstuffed = dot_unstuff_line(&line_buf);
        if body.len().saturating_add(unstuffed.len()) > max_size {
            oversized = true;
        } else if !oversized {
            body.extend_from_slice(unstuffed);
        }
    }

    let Some(tx) = sm.finish_data() else {
        resolved_recipients.clear();
        return write_reply(
            reader.get_mut(),
            &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Missing transaction state"),
            cmd_timeout,
        )
        .await;
    };

    if oversized {
        resolved_recipients.clear();
        return write_reply(
            reader.get_mut(),
            &SmtpReply::perm_fail(
                552,
                EnhancedStatusCode(5, 3, 4),
                "Message size exceeds fixed maximum message size",
            ),
            cmd_timeout,
        )
        .await;
    }

    // Check sliding-window rate limiter (per-IP & per-user)
    if let Some(limiter) = &deps.rate_limiter {
        if let Err(reason) = limiter
            .check_and_record(peer_ip, sm.authenticated_user())
            .await
        {
            resolved_recipients.clear();
            return write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 7, 1), reason),
                cmd_timeout,
            )
            .await;
        }
    }

    let forward_paths = if resolved_recipients.is_empty() {
        tx.forward_paths
            .iter()
            .map(|p| match p {
                ForwardPath::Postmaster => "postmaster".to_string(),
                ForwardPath::Mailbox(mb) => mb.to_string(),
            })
            .collect()
    } else {
        let mut out = std::mem::take(resolved_recipients);
        out.sort();
        out.dedup();
        out
    };

    let ctx = EnvelopeContext {
        client_ip: peer_ip,
        helo_domain: sm.client_domain().map(ToString::to_string),
        tls_active: sm.tls_active(),
        auth_user: sm.authenticated_user().map(ToString::to_string),
        reverse_path: tx
            .reverse_path
            .as_mailbox()
            .map(ToString::to_string)
            .unwrap_or_default(),
        forward_paths,
    };

    match deps.spam_filter.inspect(&ctx, &body).await {
        Ok(SpamVerdict::Accept) => {}
        Ok(SpamVerdict::AddHeader { name, value }) => {
            let mut prefixed = format!("{name}: {value}\r\n").into_bytes();
            prefixed.extend_from_slice(&body);
            body = prefixed;
        }
        Ok(SpamVerdict::Quarantine { reason }) => {
            let mut prefixed = format!("X-Mxwire-Quarantine: {reason}\r\n").into_bytes();
            prefixed.extend_from_slice(&body);
            body = prefixed;
        }
        Ok(SpamVerdict::Reject { code, reason }) => {
            return write_reply(
                reader.get_mut(),
                &SmtpReply::perm_fail(code, EnhancedStatusCode(5, 7, 1), reason),
                cmd_timeout,
            )
            .await;
        }
        Ok(SpamVerdict::TempFail { reason }) => {
            return write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 7, 1), reason),
                cmd_timeout,
            )
            .await;
        }
        Err(e) => {
            warn!(error = %e, "anti-spam hook error");
            return write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(
                    EnhancedStatusCode(4, 3, 0),
                    "Temporary anti-spam filter failure",
                ),
                cmd_timeout,
            )
            .await;
        }
    }

    // Prepend RFC 5321 / RFC 8601 Received trace header
    let received_header = build_received_header(&deps.server_config.hostname, &ctx);
    let mut final_body = Vec::with_capacity(received_header.len() + body.len());
    final_body.extend_from_slice(received_header.as_bytes());
    final_body.extend_from_slice(&body);

    match deps.sink.deliver(&ctx, final_body).await {
        Ok(queue_id) => {
            write_reply(
                reader.get_mut(),
                &SmtpReply::ok(format!("Queued as {queue_id}")),
                cmd_timeout,
            )
            .await
        }
        Err(e) => {
            warn!(error = %e, "mail sink delivery error");
            write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Temporary queue failure"),
                cmd_timeout,
            )
            .await
        }
    }
}

fn build_received_header(hostname: &str, ctx: &EnvelopeContext) -> String {
    let helo = ctx.helo_domain.as_deref().unwrap_or("unknown");
    let proto = match (ctx.tls_active, ctx.auth_user.is_some()) {
        (true, true) => "ESMTPSA",
        (true, false) => "ESMTPS",
        (false, true) => "ESMTPA",
        (false, false) => "ESMTP",
    };
    let now = Utc::now();
    let rfc2822 = now.to_rfc2822();
    let iso8601 = now.to_rfc3339();
    let trace_id = Uuid::new_v4();
    format!(
        "Received: from {helo} ([{ip}])\r\n\tby {hostname} (mxwire) with {proto} id {trace_id}\r\n\t({iso8601}); {rfc2822}\r\n",
        ip = ctx.client_ip,
    )
}

enum ReadLineError {
    TooLong,
    Timeout,
    Io(std::io::Error),
}

/// Read a single `\n`-terminated line with a strict upper bound to prevent memory exhaustion DoS.
async fn read_bounded_line<S>(
    reader: &mut BufReader<S>,
    max_len: usize,
    cmd_timeout: Duration,
) -> Result<Option<Vec<u8>>, ReadLineError>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut too_long = false;

    loop {
        let avail = match timeout(cmd_timeout, reader.fill_buf()).await {
            Ok(Ok(buf)) => buf,
            Ok(Err(e)) => return Err(ReadLineError::Io(e)),
            Err(_) => return Err(ReadLineError::Timeout),
        };

        if avail.is_empty() {
            if out.is_empty() && !too_long {
                return Ok(None);
            }
            return if too_long {
                Err(ReadLineError::TooLong)
            } else {
                Ok(Some(out))
            };
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=pos];
            if !too_long && out.len().saturating_add(chunk.len()) <= max_len {
                out.extend_from_slice(chunk);
            } else {
                too_long = true;
            }
            let consumed = pos + 1;
            reader.consume(consumed);
            return if too_long {
                Err(ReadLineError::TooLong)
            } else {
                Ok(Some(out))
            };
        }

        let len = avail.len();
        if !too_long && out.len().saturating_add(len) <= max_len {
            out.extend_from_slice(avail);
        } else {
            too_long = true;
        }
        reader.consume(len);
    }
}

async fn read_trimmed_line<S>(
    reader: &mut BufReader<S>,
    max_line: usize,
    cmd_timeout: Duration,
) -> std::io::Result<String>
where
    S: AsyncRead + Unpin,
{
    match read_bounded_line(reader, max_line, cmd_timeout).await {
        Ok(Some(buf)) => Ok(String::from_utf8_lossy(&buf).trim().to_string()),
        Ok(None) => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "EOF during AUTH",
        )),
        Err(ReadLineError::TooLong) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "AUTH line exceeds maximum length",
        )),
        Err(ReadLineError::Timeout) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "AUTH timeout",
        )),
        Err(ReadLineError::Io(e)) => Err(e),
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &SmtpReply,
    cmd_timeout: Duration,
) -> std::io::Result<()> {
    timeout(cmd_timeout, async {
        writer.write_all(reply.to_wire().as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write reply timeout"))?
}

fn decode_sasl_plain(b64: &str) -> Option<(String, String)> {
    let bytes = B64.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let user = String::from_utf8(parts[1].to_vec()).ok()?;
    let pass = String::from_utf8(parts[2].to_vec()).ok()?;
    Some((user, pass))
}

fn decode_sasl_login(user_b64: &str, pass_b64: &str) -> Option<(String, String)> {
    let user = String::from_utf8(B64.decode(user_b64.trim()).ok()?).ok()?;
    let pass = String::from_utf8(B64.decode(pass_b64.trim()).ok()?).ok()?;
    Some((user, pass))
}

fn decode_cram_md5_response(b64: &str) -> Option<(String, String)> {
    let raw = String::from_utf8(B64.decode(b64.trim()).ok()?).ok()?;
    let (user, digest) = raw.trim().rsplit_once(' ')?;
    if user.is_empty() || digest.is_empty() {
        return None;
    }
    Some((user.to_string(), digest.to_string()))
}
