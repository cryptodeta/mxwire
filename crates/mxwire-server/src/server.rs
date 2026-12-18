use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mxwire_proto::{EnhancedStatusCode, SmtpReply};
use rustls::ServerConfig as RustlsServerConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::session::{handle_connection, SessionDeps};
use crate::{
    Authenticator, ListenerConfig, MailSink, NoopSpamFilter, RejectAllAuthenticator, ServerConfig,
    ServerError, SpamFilterHook,
};

/// Async Tokio SMTP server with connection limiting and graceful shutdown.
pub struct SmtpServer {
    config: ServerConfig,
    tls_acceptor: Option<TlsAcceptor>,
    authenticator: Arc<dyn Authenticator>,
    spam_filter: Arc<dyn SpamFilterHook>,
    sink: Arc<dyn MailSink>,
}

impl std::fmt::Debug for SmtpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpServer")
            .field("config", &self.config)
            .field("tls_enabled", &self.tls_acceptor.is_some())
            .finish_non_exhaustive()
    }
}

impl SmtpServer {
    pub fn new(config: ServerConfig, sink: Arc<dyn MailSink>) -> Self {
        Self {
            config,
            tls_acceptor: None,
            authenticator: Arc::new(RejectAllAuthenticator),
            spam_filter: Arc::new(NoopSpamFilter),
            sink,
        }
    }

    pub fn with_tls(mut self, tls_config: Arc<RustlsServerConfig>) -> Self {
        self.tls_acceptor = Some(TlsAcceptor::from(tls_config));
        self
    }

    pub fn with_authenticator(mut self, auth: Arc<dyn Authenticator>) -> Self {
        self.authenticator = auth;
        self
    }

    pub fn with_spam_filter(mut self, filter: Arc<dyn SpamFilterHook>) -> Self {
        self.spam_filter = filter;
        self
    }

    /// Bind a listener socket and return both the `TcpListener` and its resolved `SocketAddr`.
    pub async fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), ServerError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok((listener, local_addr))
    }

    /// Serve incoming SMTP connections on `listener` until `shutdown` signals `true`.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        listener_cfg: ListenerConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), ServerError> {
        let local_addr = listener.local_addr()?;
        info!(
            %local_addr,
            mode = ?listener_cfg.mode,
            require_auth = listener_cfg.require_auth,
            "mxwire SMTP listener started"
        );

        let global_sem = Arc::new(Semaphore::new(self.config.limits.max_connections));
        let ip_conn_counts: Arc<Mutex<HashMap<IpAddr, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let max_per_ip = self.config.limits.max_connections_per_ip;

        let deps = Arc::new(SessionDeps {
            server_config: self.config.clone(),
            mode: listener_cfg.mode,
            require_auth: listener_cfg.require_auth,
            tls_acceptor: self.tls_acceptor.clone(),
            authenticator: Arc::clone(&self.authenticator),
            spam_filter: Arc::clone(&self.spam_filter),
            sink: Arc::clone(&self.sink),
        });

        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    let (mut stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, "TCP accept error");
                            continue;
                        }
                    };
                    let peer_ip = peer_addr.ip();

                    let Ok(permit) = global_sem.clone().try_acquire_owned() else {
                        let reply = SmtpReply::temp_fail(
                            EnhancedStatusCode(4, 3, 2),
                            "Too many concurrent connections",
                        );
                        let _ = stream.write_all(reply.to_wire().as_bytes()).await;
                        continue;
                    };

                    {
                        let mut counts = ip_conn_counts.lock().await;
                        let entry = counts.entry(peer_ip).or_insert(0);
                        if *entry >= max_per_ip {
                            drop(counts);
                            let reply = SmtpReply::temp_fail(
                                EnhancedStatusCode(4, 3, 2),
                                "Too many connections from your IP",
                            );
                            let _ = stream.write_all(reply.to_wire().as_bytes()).await;
                            continue;
                        }
                        *entry += 1;
                    }

                    let deps = Arc::clone(&deps);
                    let ip_counts_clone = Arc::clone(&ip_conn_counts);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_connection(stream, peer_ip, deps).await;
                        let mut counts = ip_counts_clone.lock().await;
                        if let Some(c) = counts.get_mut(&peer_ip) {
                            *c = c.saturating_sub(1);
                            if *c == 0 {
                                counts.remove(&peer_ip);
                            }
                        }
                    });
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!(%local_addr, "mxwire SMTP listener shutting down");
                        return Ok(());
                    }
                }
            }
        }
    }
}
