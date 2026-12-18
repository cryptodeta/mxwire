use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mxwire_proto::{
    dot_unstuff_line, is_data_terminator, AuthMechanism, EnhancedStatusCode, SessionConfig,
    SmtpCommand, SmtpReply, SmtpStateMachine, TransitionAction,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::{
    Authenticator, EnvelopeContext, ListenerMode, MailSink, ServerConfig, SpamFilterHook,
    SpamVerdict,
};

pub struct SessionDeps {
    pub server_config: ServerConfig,
    pub mode: ListenerMode,
    pub require_auth: bool,
    pub tls_acceptor: Option<TlsAcceptor>,
    pub authenticator: Arc<dyn Authenticator>,
    pub spam_filter: Arc<dyn SpamFilterHook>,
    pub sink: Arc<dyn MailSink>,
}

/// Drive a single incoming TCP connection through the SMTP state machine.
pub async fn handle_connection(stream: TcpStream, peer_ip: IpAddr, deps: Arc<SessionDeps>) {
    let implicit_tls = deps.mode == ListenerMode::ImplicitTls;
    let tls_available = deps.mode == ListenerMode::StartTls && deps.tls_acceptor.is_some();

    let session_cfg = SessionConfig {
        hostname: deps.server_config.hostname.clone(),
        max_message_size: deps.server_config.max_message_size,
        max_recipients: deps.server_config.max_recipients,
        tls_available,
        allow_auth: true,
        require_auth: deps.require_auth,
        require_tls_for_auth: deps.mode != ListenerMode::Plain && deps.tls_acceptor.is_some(),
        auth_mechanisms: vec![AuthMechanism::Plain, AuthMechanism::Login],
    };

    let mut sm = SmtpStateMachine::new(session_cfg, implicit_tls);

    if implicit_tls {
        let Some(acceptor) = &deps.tls_acceptor else {
            warn!(%peer_ip, "implicit TLS listener configured without TLS acceptor");
            return;
        };
        match acceptor.accept(stream).await {
            Ok(tls_stream) => {
                let mut reader = BufReader::new(tls_stream);
                if write_reply(reader.get_mut(), &sm.greeting()).await.is_err() {
                    return;
                }
                let _ = run_session_loop(&mut reader, peer_ip, &mut sm, &deps).await;
            }
            Err(e) => {
                debug!(%peer_ip, error = %e, "implicit TLS handshake failed");
            }
        }
        return;
    }

    let mut reader = BufReader::new(stream);
    if write_reply(reader.get_mut(), &sm.greeting()).await.is_err() {
        return;
    }

    match run_session_loop(&mut reader, peer_ip, &mut sm, &deps).await {
        LoopExit::UpgradeTls => {
            let Some(acceptor) = &deps.tls_acceptor else {
                return;
            };
            let tcp = reader.into_inner();
            match acceptor.accept(tcp).await {
                Ok(tls_stream) => {
                    sm.on_tls_established();
                    let mut tls_reader = BufReader::new(tls_stream);
                    let _ = run_session_loop(&mut tls_reader, peer_ip, &mut sm, &deps).await;
                }
                Err(e) => {
                    debug!(%peer_ip, error = %e, "STARTTLS handshake failed");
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
) -> LoopExit
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cmd_timeout = deps.server_config.limits.command_timeout;
    let mut line = String::new();

    loop {
        line.clear();
        let read_res = timeout(cmd_timeout, reader.read_line(&mut line)).await;
        match read_res {
            Ok(Ok(0)) => return LoopExit::Done, // EOF
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                debug!(%peer_ip, error = %e, "socket read error");
                return LoopExit::Done;
            }
            Err(_) => {
                let _ = write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(
                        EnhancedStatusCode(4, 4, 2),
                        "Session idle timeout exceeded",
                    ),
                )
                .await;
                return LoopExit::Done;
            }
        }

        let cmd = match SmtpCommand::parse(&line) {
            Ok(c) => c,
            Err(err) => {
                if write_reply(reader.get_mut(), &SmtpStateMachine::error_reply(&err))
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
                continue;
            }
        };

        match sm.handle_command(cmd) {
            TransitionAction::Reply(reply) => {
                if write_reply(reader.get_mut(), &reply).await.is_err() {
                    return LoopExit::Done;
                }
            }
            TransitionAction::StartTls(reply) => {
                if write_reply(reader.get_mut(), &reply).await.is_err() {
                    return LoopExit::Done;
                }
                return LoopExit::UpgradeTls;
            }
            TransitionAction::BeginAuth {
                mechanism,
                initial_response,
            } => {
                if handle_auth(reader, sm, deps, mechanism, initial_response, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::ReceiveData(reply) => {
                if write_reply(reader.get_mut(), &reply).await.is_err() {
                    return LoopExit::Done;
                }
                if handle_data(reader, peer_ip, sm, deps, cmd_timeout)
                    .await
                    .is_err()
                {
                    return LoopExit::Done;
                }
            }
            TransitionAction::Close(reply) => {
                let _ = write_reply(reader.get_mut(), &reply).await;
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
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let credentials = match mechanism {
        AuthMechanism::Plain => {
            let b64 = if let Some(resp) = initial_response {
                resp
            } else {
                write_reply(reader.get_mut(), &SmtpReply::auth_challenge("")).await?;
                read_trimmed_line(reader, cmd_timeout).await?
            };
            decode_sasl_plain(&b64)
        }
        AuthMechanism::Login => {
            let user_b64 = if let Some(resp) = initial_response {
                resp
            } else {
                // "Username:" in base64
                write_reply(reader.get_mut(), &SmtpReply::auth_challenge("VXNlcm5hbWU6")).await?;
                read_trimmed_line(reader, cmd_timeout).await?
            };
            // "Password:" in base64
            write_reply(reader.get_mut(), &SmtpReply::auth_challenge("UGFzc3dvcmQ6")).await?;
            let pass_b64 = read_trimmed_line(reader, cmd_timeout).await?;
            decode_sasl_login(&user_b64, &pass_b64)
        }
    };

    let Some((username, password)) = credentials else {
        return write_reply(
            reader.get_mut(),
            &SmtpReply::perm_fail(
                501,
                EnhancedStatusCode(5, 5, 2),
                "Invalid base64 SASL payload",
            ),
        )
        .await;
    };

    match deps.authenticator.authenticate(&username, &password).await {
        Ok(true) => {
            sm.on_auth_succeeded(username);
            write_reply(reader.get_mut(), &SmtpReply::auth_ok()).await
        }
        Ok(false) => {
            write_reply(
                reader.get_mut(),
                &SmtpReply::perm_fail(
                    535,
                    EnhancedStatusCode(5, 7, 8),
                    "Authentication credentials invalid",
                ),
            )
            .await
        }
        Err(_) => {
            write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(
                    EnhancedStatusCode(4, 7, 0),
                    "Temporary authentication backend failure",
                ),
            )
            .await
        }
    }
}

async fn handle_data<S>(
    reader: &mut BufReader<S>,
    peer_ip: IpAddr,
    sm: &mut SmtpStateMachine,
    deps: &SessionDeps,
    cmd_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let max_size = usize::try_from(deps.server_config.max_message_size).unwrap_or(usize::MAX);
    let mut body = Vec::new();
    let mut line_buf = Vec::new();
    let mut oversized = false;

    loop {
        line_buf.clear();
        let n = match timeout(cmd_timeout, reader.read_until(b'\n', &mut line_buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return write_reply(
                    reader.get_mut(),
                    &SmtpReply::temp_fail(EnhancedStatusCode(4, 4, 2), "DATA timeout"),
                )
                .await;
            }
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF during DATA",
            ));
        }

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
        return write_reply(
            reader.get_mut(),
            &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Missing transaction state"),
        )
        .await;
    };

    if oversized {
        return write_reply(
            reader.get_mut(),
            &SmtpReply::perm_fail(
                552,
                EnhancedStatusCode(5, 3, 4),
                "Message size exceeds fixed maximum message size",
            ),
        )
        .await;
    }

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
        forward_paths: tx
            .forward_paths
            .iter()
            .map(|p| match p {
                mxwire_proto::ForwardPath::Postmaster => "postmaster".to_string(),
                mxwire_proto::ForwardPath::Mailbox(mb) => mb.to_string(),
            })
            .collect(),
    };

    match deps.spam_filter.inspect(&ctx, &body).await {
        Ok(SpamVerdict::Accept) => {}
        Ok(SpamVerdict::AddHeader { name, value }) => {
            let mut prefixed = format!("{name}: {value}\r\n").into_bytes();
            prefixed.extend_from_slice(&body);
            body = prefixed;
        }
        Ok(SpamVerdict::Reject { code, reason }) => {
            return write_reply(
                reader.get_mut(),
                &SmtpReply::perm_fail(code, EnhancedStatusCode(5, 7, 1), reason),
            )
            .await;
        }
        Ok(SpamVerdict::TempFail { reason }) => {
            return write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 7, 1), reason),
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
            )
            .await;
        }
    }

    match deps.sink.deliver(&ctx, body).await {
        Ok(queue_id) => {
            write_reply(
                reader.get_mut(),
                &SmtpReply::ok(format!("Queued as {queue_id}")),
            )
            .await
        }
        Err(e) => {
            warn!(error = %e, "mail sink delivery error");
            write_reply(
                reader.get_mut(),
                &SmtpReply::temp_fail(EnhancedStatusCode(4, 3, 0), "Temporary queue failure"),
            )
            .await
        }
    }
}

async fn read_trimmed_line<S>(
    reader: &mut BufReader<S>,
    cmd_timeout: Duration,
) -> std::io::Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut line = String::new();
    match timeout(cmd_timeout, reader.read_line(&mut line)).await {
        Ok(Ok(0)) => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "EOF during AUTH",
        )),
        Ok(Ok(_)) => Ok(line.trim().to_string()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "AUTH timeout",
        )),
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &SmtpReply,
) -> std::io::Result<()> {
    writer.write_all(reply.to_wire().as_bytes()).await?;
    writer.flush().await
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
