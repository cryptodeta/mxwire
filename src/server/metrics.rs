use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, info};

use crate::server::ServerError;

/// Lock-free Prometheus and health-check metrics for `SmtpServer`.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    messages_accepted: AtomicU64,
    messages_rejected: AtomicU64,
    messages_deferred: AtomicU64,
    smuggling_rejections: AtomicU64,
    auth_failures: AtomicU64,
    auth_successes: AtomicU64,
    tls_handshakes_total: AtomicU64,
    tls_handshakes_failed: AtomicU64,
    queue_depth: AtomicU64,
}

/// Snapshot of all server counters for programmatic inspection and `/healthz` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    pub active_connections: u64,
    pub total_connections: u64,
    pub messages_accepted: u64,
    pub messages_rejected: u64,
    pub messages_deferred: u64,
    pub smuggling_rejections: u64,
    pub auth_failures: u64,
    pub auth_successes: u64,
    pub tls_handshakes_total: u64,
    pub tls_handshakes_failed: u64,
    pub queue_depth: u64,
}

#[derive(Debug, Serialize)]
struct HealthzPayload<'a> {
    status: &'a str,
    hostname: &'a str,
    #[serde(flatten)]
    metrics: MetricsSnapshot,
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_connection_open(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_connection_close(&self) {
        let mut cur = self.active_connections.load(Ordering::Relaxed);
        while let Err(next) = self.active_connections.compare_exchange_weak(
            cur,
            cur.saturating_sub(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }

    pub fn inc_messages_accepted(&self) {
        self.messages_accepted.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_messages_rejected(&self) {
        self.messages_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_messages_deferred(&self) {
        self.messages_deferred.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_smuggling_rejections(&self) {
        self.smuggling_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_auth_failures(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_auth_successes(&self) {
        self.auth_successes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tls_handshake_ok(&self) {
        self.tls_handshakes_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tls_handshake_failed(&self) {
        self.tls_handshakes_total.fetch_add(1, Ordering::Relaxed);
        self.tls_handshakes_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_queue_depth(&self, depth: u64) {
        self.queue_depth.store(depth, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            messages_accepted: self.messages_accepted.load(Ordering::Relaxed),
            messages_rejected: self.messages_rejected.load(Ordering::Relaxed),
            messages_deferred: self.messages_deferred.load(Ordering::Relaxed),
            smuggling_rejections: self.smuggling_rejections.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
            tls_handshakes_total: self.tls_handshakes_total.load(Ordering::Relaxed),
            tls_handshakes_failed: self.tls_handshakes_failed.load(Ordering::Relaxed),
            queue_depth: self.queue_depth.load(Ordering::Relaxed),
        }
    }

    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP mxwire_active_connections Current number of active SMTP connections.\n             # TYPE mxwire_active_connections gauge\n             mxwire_active_connections {}\n             # HELP mxwire_connections_total Total SMTP connections accepted.\n             # TYPE mxwire_connections_total counter\n             mxwire_connections_total {}\n             # HELP mxwire_messages_accepted_total Total messages accepted into queue/sink.\n             # TYPE mxwire_messages_accepted_total counter\n             mxwire_messages_accepted_total {}\n             # HELP mxwire_messages_rejected_total Total messages permanently rejected (5xx).\n             # TYPE mxwire_messages_rejected_total counter\n             mxwire_messages_rejected_total {}\n             # HELP mxwire_messages_deferred_total Total messages temporarily deferred (4xx).\n             # TYPE mxwire_messages_deferred_total counter\n             mxwire_messages_deferred_total {}\n             # HELP mxwire_smuggling_rejections_total Total connections rejected for bare LF/CR SMTP smuggling.\n             # TYPE mxwire_smuggling_rejections_total counter\n             mxwire_smuggling_rejections_total {}\n             # HELP mxwire_auth_failures_total Total failed SMTP AUTH attempts.\n             # TYPE mxwire_auth_failures_total counter\n             mxwire_auth_failures_total {}\n             # HELP mxwire_auth_successes_total Total successful SMTP AUTH attempts.\n             # TYPE mxwire_auth_successes_total counter\n             mxwire_auth_successes_total {}\n             # HELP mxwire_tls_handshakes_total Total TLS handshakes attempted (STARTTLS + SMTPS).\n             # TYPE mxwire_tls_handshakes_total counter\n             mxwire_tls_handshakes_total {}\n             # HELP mxwire_tls_handshakes_failed_total Total failed TLS handshakes.\n             # TYPE mxwire_tls_handshakes_failed_total counter\n             mxwire_tls_handshakes_failed_total {}\n             # HELP mxwire_queue_depth Current number of messages pending in the spool queue.\n             # TYPE mxwire_queue_depth gauge\n             mxwire_queue_depth {}",
            s.active_connections,
            s.total_connections,
            s.messages_accepted,
            s.messages_rejected,
            s.messages_deferred,
            s.smuggling_rejections,
            s.auth_failures,
            s.auth_successes,
            s.tls_handshakes_total,
            s.tls_handshakes_failed,
            s.queue_depth,
        );
        out
    }

    /// Render `/healthz` JSON response payload.
    pub fn render_healthz_json(&self, hostname: &str) -> String {
        let payload = HealthzPayload {
            status: "ok",
            hostname,
            metrics: self.snapshot(),
        };
        serde_json::to_string(&payload).unwrap_or_else(|_| r#"{"status":"ok"}"#.to_string())
    }
}

/// Lightweight HTTP/1.1 observability server exposing `/healthz` (JSON) and `/metrics` (Prometheus).
#[derive(Debug, Clone)]
pub struct ObservabilityServer {
    hostname: String,
    metrics: Arc<ServerMetrics>,
}

impl ObservabilityServer {
    pub fn new(hostname: impl Into<String>, metrics: Arc<ServerMetrics>) -> Self {
        Self {
            hostname: hostname.into(),
            metrics,
        }
    }

    pub async fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), ServerError> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok((listener, local))
    }

    pub async fn serve(
        self,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), ServerError> {
        let local_addr = listener.local_addr()?;
        info!(%local_addr, "mxwire observability HTTP server listening (/healthz, /metrics)");

        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    let (stream, _) = match accept_res {
                        Ok(pair) => pair,
                        Err(e) => {
                            debug!(error = %e, "observability accept error");
                            continue;
                        }
                    };
                    let srv = self.clone();
                    tokio::spawn(async move {
                        let _ = handle_http_request(stream, &srv).await;
                    });
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!(%local_addr, "mxwire observability HTTP server stopped");
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn handle_http_request(stream: TcpStream, srv: &ObservabilityServer) -> std::io::Result<()> {
    let io_timeout = Duration::from_secs(5);
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = timeout(io_timeout, reader.read_line(&mut req_line))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "http read timeout"))??;
    if n == 0 {
        return Ok(());
    }

    // Drain request headers up to empty line (bounded to 64 headers)
    for _ in 0..64 {
        let mut hdr = String::new();
        let read_res = timeout(io_timeout, reader.read_line(&mut hdr)).await;
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(_)) if hdr == "\r\n" || hdr == "\n" => break,
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
        }
    }

    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let (status_line, content_type, body) = if method != "GET" && method != "HEAD" {
        (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "Method Not Allowed\n".to_string(),
        )
    } else {
        match path {
            "/healthz" => (
                "200 OK",
                "application/json",
                srv.metrics.render_healthz_json(&srv.hostname),
            ),
            "/metrics" => (
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                srv.metrics.render_prometheus(),
            ),
            _ => (
                "404 Not Found",
                "text/plain; charset=utf-8",
                "Not Found\n".to_string(),
            ),
        }
    };

    let response = if method == "HEAD" {
        format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
    } else {
        format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };

    let stream = reader.get_mut();
    timeout(io_timeout, async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "http write timeout"))?
}
