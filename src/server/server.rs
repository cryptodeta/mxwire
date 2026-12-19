use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::proto::{EnhancedStatusCode, SmtpReply};
use rustls::ServerConfig as RustlsServerConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::server::session::{handle_connection, SessionDeps};
use crate::server::{
    AcceptAllRecipientValidator, Authenticator, BareNewlinePolicy, ConnectionGuard,
    ConnectionGuardConfig, ConnectionRejectReason, Greylister, ListenerConfig, ListenerMode,
    MailSink, NoopSpamFilter, RecipientValidator, RejectAllAuthenticator, ServerConfig,
    ServerError, ServerMetrics, SlidingWindowRateLimiter, SpamFilterHook,
};

/// Async Tokio SMTP server with connection limiting, virtual routing, rate limiting,
/// SMTP smuggling protection, Prometheus metrics, and graceful connection draining on shutdown.
pub struct SmtpServer {
    config: ServerConfig,
    tls_acceptor: Option<TlsAcceptor>,
    authenticator: Arc<dyn Authenticator>,
    recipient_validator: Arc<dyn RecipientValidator>,
    spam_filter: Arc<dyn SpamFilterHook>,
    rate_limiter: Option<Arc<SlidingWindowRateLimiter>>,
    greylister: Option<Arc<Greylister>>,
    connection_guard: Arc<ConnectionGuard>,
    metrics: Arc<ServerMetrics>,
    pregreet_delay: Duration,
    enforce_sender_login_match: bool,
    sink: Arc<dyn MailSink>,
}

impl std::fmt::Debug for SmtpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpServer")
            .field("config", &self.config)
            .field("tls_enabled", &self.tls_acceptor.is_some())
            .field("rate_limiter_enabled", &self.rate_limiter.is_some())
            .finish_non_exhaustive()
    }
}

impl SmtpServer {
    pub fn new(config: ServerConfig, sink: Arc<dyn MailSink>) -> Self {
        let guard_cfg = ConnectionGuardConfig {
            max_connections_per_ip: config.limits.max_connections_per_ip.max(1),
            ..ConnectionGuardConfig::default()
        };
        Self {
            config,
            tls_acceptor: None,
            authenticator: Arc::new(RejectAllAuthenticator),
            recipient_validator: Arc::new(AcceptAllRecipientValidator),
            spam_filter: Arc::new(NoopSpamFilter),
            rate_limiter: None,
            greylister: None,
            connection_guard: Arc::new(ConnectionGuard::new(guard_cfg)),
            metrics: Arc::new(ServerMetrics::new()),
            pregreet_delay: Duration::ZERO,
            enforce_sender_login_match: false,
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

    pub fn with_recipient_validator(mut self, validator: Arc<dyn RecipientValidator>) -> Self {
        self.recipient_validator = validator;
        self
    }

    pub fn with_spam_filter(mut self, filter: Arc<dyn SpamFilterHook>) -> Self {
        self.spam_filter = filter;
        self
    }

    pub fn with_rate_limiter(mut self, limiter: Arc<SlidingWindowRateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Enable triplet greylisting for unauthenticated inbound MX traffic.
    pub fn with_greylister(mut self, greylister: Arc<Greylister>) -> Self {
        self.greylister = Some(greylister);
        self
    }

    /// Configure a custom per-IP connection concurrency/rate limiter and AUTH tarpit guard.
    pub fn with_connection_guard(mut self, guard: Arc<ConnectionGuard>) -> Self {
        self.connection_guard = guard;
        self
    }

    /// Attach a shared `ServerMetrics` registry for `/metrics` and `/healthz` observability.
    pub fn with_metrics(mut self, metrics: Arc<ServerMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Access the server's shared `ServerMetrics` handle.
    pub fn metrics(&self) -> Arc<ServerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Override the bare-newline (SMTP smuggling protection) policy.
    pub fn with_bare_newline_policy(mut self, policy: BareNewlinePolicy) -> Self {
        self.config.bare_newline_policy = policy;
        self
    }

    /// Enable Postscreen-style pre-greeting talker detection with the given banner delay.
    pub fn with_pregreet_delay(mut self, delay: Duration) -> Self {
        self.pregreet_delay = delay;
        self
    }

    /// Enforce Postfix-style `reject_sender_login_mismatch` for authenticated sessions.
    pub fn with_enforce_sender_login_match(mut self, enforce: bool) -> Self {
        self.enforce_sender_login_match = enforce;
        self
    }

    /// Bind a listener socket and return both the `TcpListener` and its resolved `SocketAddr`.
    pub async fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), ServerError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok((listener, local_addr))
    }

    /// Run the accept loop on `listener` until `shutdown` becomes `true`, then drain active sessions.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        listener_cfg: ListenerConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), ServerError> {
        let local_addr = listener.local_addr()?;
        if listener_cfg.mode == ListenerMode::ImplicitTls && self.tls_acceptor.is_none() {
            return Err(ServerError::Config(
                "implicit TLS listener requires TLS configuration".to_string(),
            ));
        }

        let require_tls_for_auth = listener_cfg.require_tls_for_auth.unwrap_or(matches!(
            listener_cfg.mode,
            ListenerMode::StartTls | ListenerMode::ImplicitTls
        ));

        let deps = Arc::new(SessionDeps {
            server_config: self.config.clone(),
            mode: listener_cfg.mode,
            require_auth: listener_cfg.require_auth,
            require_tls_for_auth,
            tls_acceptor: self.tls_acceptor.clone(),
            authenticator: Arc::clone(&self.authenticator),
            recipient_validator: Arc::clone(&self.recipient_validator),
            spam_filter: Arc::clone(&self.spam_filter),
            rate_limiter: self.rate_limiter.clone(),
            greylister: self.greylister.clone(),
            connection_guard: Arc::clone(&self.connection_guard),
            metrics: Arc::clone(&self.metrics),
            pregreet_delay: self.pregreet_delay,
            enforce_sender_login_match: self.enforce_sender_login_match,
            sink: Arc::clone(&self.sink),
        });

        let max_conns = self.config.limits.max_connections.max(1);
        let global_sem = Arc::new(Semaphore::new(max_conns));
        let mut active_tasks = JoinSet::new();

        info!(
            %local_addr,
            mode = ?listener_cfg.mode,
            require_auth = listener_cfg.require_auth,
            require_tls_for_auth,
            bare_newline_policy = ?self.config.bare_newline_policy,
            "mxwire SMTP listener started"
        );

        loop {
            while active_tasks.try_join_next().is_some() {}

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

                    // Global connection cap
                    let Ok(permit) = Arc::clone(&global_sem).try_acquire_owned() else {
                        let reply = SmtpReply::temp_fail(
                            EnhancedStatusCode(4, 3, 2),
                            "Server busy: connection limit reached",
                        );
                        let _ = timeout(Duration::from_secs(5), stream.write_all(reply.to_wire().as_bytes())).await;
                        continue;
                    };

                    // Per-IP concurrency & connect-rate guard (RAII permit)
                    let ip_permit = match self.connection_guard.try_acquire(peer_ip) {
                        Ok(p) => p,
                        Err(ConnectionRejectReason::MaxConcurrencyExceeded) => {
                            let reply = SmtpReply::temp_fail(
                                EnhancedStatusCode(4, 3, 2),
                                "Too many connections from your IP",
                            );
                            let _ = timeout(Duration::from_secs(5), stream.write_all(reply.to_wire().as_bytes())).await;
                            continue;
                        }
                        Err(ConnectionRejectReason::ConnectRateExceeded) => {
                            let reply = SmtpReply::temp_fail(
                                EnhancedStatusCode(4, 7, 1),
                                "Connection rate limit exceeded for your IP",
                            );
                            let _ = timeout(Duration::from_secs(5), stream.write_all(reply.to_wire().as_bytes())).await;
                            continue;
                        }
                    };

                    let deps = Arc::clone(&deps);
                    let session_shutdown = shutdown.clone();
                    active_tasks.spawn(async move {
                        let _global_permit = permit;
                        let _ip_permit = ip_permit;
                        handle_connection(stream, peer_ip, deps, session_shutdown).await;
                    });
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!(%local_addr, active = active_tasks.len(), "mxwire SMTP listener draining connections");
                        let _ = timeout(Duration::from_secs(10), async {
                            while active_tasks.join_next().await.is_some() {}
                        }).await;
                        info!(%local_addr, "mxwire SMTP listener stopped");
                        return Ok(());
                    }
                }
            }
        }
    }
}
