use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mxwire_proto::{
    dot_stuff, EsmtpExtension, ForwardPath, MailParams, RcptParams, ReversePath, SmtpCommand,
    SmtpReply,
};
use mxwire_tls::{build_client_config, TlsSecurityLevel};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::debug;

use crate::{ClientError, MxResolver, MxTarget};

/// Optional SASL PLAIN credentials for authenticated relay/submission.
#[derive(Debug, Clone)]
pub struct AuthCredentials {
    pub username: String,
    pub password: String,
}

/// Outbound SMTP client configuration.
#[derive(Debug, Clone)]
pub struct ClientConfigOptions {
    pub ehlo_domain: String,
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    pub tls_level: TlsSecurityLevel,
    pub auth: Option<AuthCredentials>,
}

impl Default for ClientConfigOptions {
    fn default() -> Self {
        Self {
            ehlo_domain: "localhost".to_string(),
            connect_timeout: Duration::from_secs(30),
            command_timeout: Duration::from_secs(60),
            tls_level: TlsSecurityLevel::May,
            auth: None,
        }
    }
}

/// An outbound email envelope + RFC 5322 payload.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    pub mail_from: ReversePath,
    pub rcpt_to: Vec<ForwardPath>,
    pub raw_data: Vec<u8>,
}

/// Successful delivery receipt returned by the remote MTA.
#[derive(Debug, Clone)]
pub struct DeliveryReport {
    pub target: MxTarget,
    pub tls_used: bool,
    pub response_code: u16,
    pub response_message: String,
}

/// Async outbound SMTP delivery client.
#[derive(Debug, Clone)]
pub struct SmtpClient {
    options: ClientConfigOptions,
    tls_config: Arc<ClientConfig>,
}

impl SmtpClient {
    pub fn new(options: ClientConfigOptions) -> Result<Self, ClientError> {
        let tls_config = build_client_config()?;
        Ok(Self {
            options,
            tls_config,
        })
    }

    pub fn with_tls_config(options: ClientConfigOptions, tls_config: Arc<ClientConfig>) -> Self {
        Self {
            options,
            tls_config,
        }
    }

    /// Resolve MX records for `recipient_domain` and attempt delivery in preference order.
    pub async fn deliver_via_mx<R: MxResolver>(
        &self,
        resolver: &R,
        recipient_domain: &str,
        message: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        let targets = resolver.resolve_mx(recipient_domain).await?;
        if targets.is_empty() {
            return Err(ClientError::NoMxTargets(recipient_domain.to_string()));
        }

        let mut last_err = None;
        for target in targets {
            match self.deliver_to_target(&target, message).await {
                Ok(report) => return Ok(report),
                Err(err @ ClientError::PermanentSmtp { .. }) => return Err(err),
                Err(err) => {
                    debug!(mx = %target.exchange, error = %err, "MX attempt failed; trying next");
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ClientError::NoMxTargets(recipient_domain.to_string())))
    }

    /// Deliver a message directly to a specific `MxTarget` (`host:port`).
    pub async fn deliver_to_target(
        &self,
        target: &MxTarget,
        message: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError> {
        let addr = format!("{}:{}", target.exchange, target.port);
        let stream = timeout(self.options.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ClientError::Timeout)??;

        let mut reader = BufReader::new(stream);
        let greeting = read_reply(&mut reader, self.options.command_timeout).await?;
        ensure_positive(&greeting)?;

        let exts = send_ehlo(
            &mut reader,
            &self.options.ehlo_domain,
            self.options.command_timeout,
        )
        .await?;

        let server_supports_starttls = exts.contains(&EsmtpExtension::StartTls);
        let require_tls = matches!(
            self.options.tls_level,
            TlsSecurityLevel::Encrypt
                | TlsSecurityLevel::DaneOnly
                | TlsSecurityLevel::MtaSts
                | TlsSecurityLevel::Verify
        );
        let try_tls = self.options.tls_level != TlsSecurityLevel::None && server_supports_starttls;

        if require_tls && !server_supports_starttls {
            return Err(ClientError::TlsHandshake(format!(
                "TLS required by policy {:?}, but {} does not advertise STARTTLS",
                self.options.tls_level, target.exchange
            )));
        }

        if try_tls {
            send_cmd(
                &mut reader,
                &SmtpCommand::StartTls,
                self.options.command_timeout,
            )
            .await?;
            let tls_reply = read_reply(&mut reader, self.options.command_timeout).await?;
            ensure_positive(&tls_reply)?;

            let tcp = reader.into_inner();
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let server_name = ServerName::try_from(target.exchange.clone())
                .map_err(|e| ClientError::TlsHandshake(e.to_string()))?;
            let tls_stream = timeout(
                self.options.connect_timeout,
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|e| ClientError::TlsHandshake(e.to_string()))?;

            let mut tls_reader = BufReader::new(tls_stream);
            // RFC 3207 §4.2: re-issue EHLO over TLS.
            let _ = send_ehlo(
                &mut tls_reader,
                &self.options.ehlo_domain,
                self.options.command_timeout,
            )
            .await?;
            return self
                .complete_transaction(&mut tls_reader, target, true, message)
                .await;
        }

        self.complete_transaction(&mut reader, target, false, message)
            .await
    }

    async fn complete_transaction<S>(
        &self,
        reader: &mut BufReader<S>,
        target: &MxTarget,
        tls_used: bool,
        message: &OutboundMessage,
    ) -> Result<DeliveryReport, ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Some(creds) = &self.options.auth {
            let mut plain = Vec::new();
            plain.push(0);
            plain.extend_from_slice(creds.username.as_bytes());
            plain.push(0);
            plain.extend_from_slice(creds.password.as_bytes());
            let cmd = SmtpCommand::Auth {
                mechanism: mxwire_proto::AuthMechanism::Plain,
                initial_response: Some(B64.encode(plain)),
            };
            send_cmd(reader, &cmd, self.options.command_timeout).await?;
            let reply = read_reply(reader, self.options.command_timeout).await?;
            ensure_positive(&reply)?;
        }

        let mail_cmd = SmtpCommand::MailFrom {
            path: message.mail_from.clone(),
            params: MailParams::default(),
        };
        send_cmd(reader, &mail_cmd, self.options.command_timeout).await?;
        ensure_positive(&read_reply(reader, self.options.command_timeout).await?)?;

        for rcpt in &message.rcpt_to {
            let rcpt_cmd = SmtpCommand::RcptTo {
                path: rcpt.clone(),
                params: RcptParams::default(),
            };
            send_cmd(reader, &rcpt_cmd, self.options.command_timeout).await?;
            ensure_positive(&read_reply(reader, self.options.command_timeout).await?)?;
        }

        send_cmd(reader, &SmtpCommand::Data, self.options.command_timeout).await?;
        let data_ready = read_reply(reader, self.options.command_timeout).await?;
        ensure_positive(&data_ready)?;

        let stuffed = dot_stuff(&message.raw_data);
        timeout(self.options.command_timeout, async {
            reader.get_mut().write_all(&stuffed).await?;
            reader.get_mut().flush().await
        })
        .await
        .map_err(|_| ClientError::Timeout)??;

        let final_reply = read_reply(reader, self.options.command_timeout).await?;
        ensure_positive(&final_reply)?;

        let _ = send_cmd(reader, &SmtpCommand::Quit, self.options.command_timeout).await;
        let _ = read_reply(reader, self.options.command_timeout).await;

        Ok(DeliveryReport {
            target: target.clone(),
            tls_used,
            response_code: final_reply.code,
            response_message: final_reply.lines.join(" "),
        })
    }
}

async fn send_ehlo<S>(
    reader: &mut BufReader<S>,
    domain: &str,
    cmd_timeout: Duration,
) -> Result<Vec<EsmtpExtension>, ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cmd = SmtpCommand::Ehlo {
        domain: domain.to_string(),
    };
    send_cmd(reader, &cmd, cmd_timeout).await?;
    let reply = read_reply(reader, cmd_timeout).await?;
    ensure_positive(&reply)?;
    Ok(reply
        .lines
        .iter()
        .skip(1)
        .filter_map(|l| EsmtpExtension::parse_ehlo_line(l))
        .collect())
}

async fn send_cmd<S>(
    reader: &mut BufReader<S>,
    cmd: &SmtpCommand,
    cmd_timeout: Duration,
) -> Result<(), ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let wire = cmd.to_wire_line();
    timeout(cmd_timeout, async {
        reader.get_mut().write_all(wire.as_bytes()).await?;
        reader.get_mut().flush().await
    })
    .await
    .map_err(|_| ClientError::Timeout)??;
    Ok(())
}

async fn read_reply<S>(
    reader: &mut BufReader<S>,
    cmd_timeout: Duration,
) -> Result<SmtpReply, ClientError>
where
    S: AsyncRead + Unpin,
{
    let mut code;
    let mut lines = Vec::new();
    let mut buf = String::new();

    loop {
        buf.clear();
        let n = timeout(cmd_timeout, reader.read_line(&mut buf))
            .await
            .map_err(|_| ClientError::Timeout)??;
        if n == 0 {
            return Err(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "remote MTA closed connection",
            )));
        }
        let (line_code, cont, text) = SmtpReply::parse_line(&buf)?;
        code = line_code;
        lines.push(text);
        if !cont {
            break;
        }
    }

    Ok(SmtpReply::multiline(code, lines))
}

fn ensure_positive(reply: &SmtpReply) -> Result<(), ClientError> {
    if reply.is_positive() {
        return Ok(());
    }
    let message = reply.lines.join(" ");
    if reply.is_transient_negative() {
        Err(ClientError::TransientSmtp {
            code: reply.code,
            message,
        })
    } else {
        Err(ClientError::PermanentSmtp {
            code: reply.code,
            message,
        })
    }
}
