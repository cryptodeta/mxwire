use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Configuration for per-IP connection concurrency, connection rate limiting,
/// and progressive AUTH failure tarpit delays.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionGuardConfig {
    /// Maximum simultaneous open TCP connections allowed from a single IP.
    pub max_connections_per_ip: usize,
    /// Sliding window duration for per-IP connection rate limiting.
    pub connect_rate_window: Duration,
    /// Maximum new TCP connections accepted from a single IP within `connect_rate_window`.
    pub max_connects_per_ip_per_window: usize,
    /// Base tarpit delay applied on the first AUTH failure (doubles on each subsequent failure).
    pub auth_tarpit_base_delay: Duration,
    /// Maximum cap on progressive AUTH tarpit delay.
    pub auth_tarpit_max_delay: Duration,
    /// Window after which an IP's AUTH failure streak expires.
    pub auth_failure_window: Duration,
    /// Maximum failed AUTH attempts permitted within a single SMTP session before disconnect.
    pub max_auth_failures_per_session: u32,
}

impl Default for ConnectionGuardConfig {
    fn default() -> Self {
        Self {
            max_connections_per_ip: 32,
            connect_rate_window: Duration::from_secs(60),
            max_connects_per_ip_per_window: 120,
            auth_tarpit_base_delay: Duration::from_millis(250),
            auth_tarpit_max_delay: Duration::from_secs(8),
            auth_failure_window: Duration::from_secs(300),
            max_auth_failures_per_session: 5,
        }
    }
}

/// Reason a new TCP connection was rejected by `ConnectionGuard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRejectReason {
    /// Active concurrent connection cap for this IP was reached.
    MaxConcurrencyExceeded,
    /// Per-IP connection rate limit within the sliding window was exceeded.
    ConnectRateExceeded,
}

#[derive(Debug, Default)]
struct GuardState {
    active_by_ip: HashMap<IpAddr, usize>,
    connect_times: HashMap<IpAddr, VecDeque<Instant>>,
    auth_failures: HashMap<IpAddr, (u32, Instant)>,
}

/// Thread-safe per-IP connection concurrency limiter, connection rate limiter,
/// and progressive AUTH failure tarpit controller.
#[derive(Debug)]
pub struct ConnectionGuard {
    config: ConnectionGuardConfig,
    state: Arc<Mutex<GuardState>>,
}

/// RAII permit representing one active connection slot for an IP address.
/// Automatically releases the slot when dropped.
#[derive(Debug)]
pub struct IpConnectionPermit {
    ip: IpAddr,
    state: Arc<Mutex<GuardState>>,
}

impl Drop for IpConnectionPermit {
    fn drop(&mut self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(count) = guard.active_by_ip.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.active_by_ip.remove(&self.ip);
            }
        }
    }
}

impl ConnectionGuard {
    pub fn new(config: ConnectionGuardConfig) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(GuardState::default())),
        }
    }

    pub fn config(&self) -> &ConnectionGuardConfig {
        &self.config
    }

    /// Attempt to acquire a connection permit for `ip`.
    /// Enforces both active concurrency and sliding-window connection rate limits.
    pub fn try_acquire(&self, ip: IpAddr) -> Result<IpConnectionPermit, ConnectionRejectReason> {
        let now = Instant::now();
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let active = guard.active_by_ip.get(&ip).copied().unwrap_or(0);
        if active >= self.config.max_connections_per_ip {
            return Err(ConnectionRejectReason::MaxConcurrencyExceeded);
        }

        if self.config.max_connects_per_ip_per_window > 0
            && !self.config.connect_rate_window.is_zero()
        {
            let window = self.config.connect_rate_window;
            let q = guard.connect_times.entry(ip).or_default();
            while q.front().is_some_and(|&t| now.duration_since(t) >= window) {
                q.pop_front();
            }
            if q.len() >= self.config.max_connects_per_ip_per_window {
                return Err(ConnectionRejectReason::ConnectRateExceeded);
            }
            q.push_back(now);
        }

        *guard.active_by_ip.entry(ip).or_insert(0) += 1;

        Ok(IpConnectionPermit {
            ip,
            state: Arc::clone(&self.state),
        })
    }

    /// Record an authentication failure from `ip` and return `(failure_count, tarpit_delay)`.
    /// Delay grows exponentially: `min(base * 2^(count - 1), max_delay)`.
    pub fn record_auth_failure(&self, ip: IpAddr) -> (u32, Duration) {
        let now = Instant::now();
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let count = match guard.auth_failures.get_mut(&ip) {
            Some((cnt, last)) if now.duration_since(*last) < self.config.auth_failure_window => {
                *cnt = cnt.saturating_add(1);
                *last = now;
                *cnt
            }
            _ => {
                guard.auth_failures.insert(ip, (1, now));
                1
            }
        };

        let delay = compute_tarpit_delay(
            self.config.auth_tarpit_base_delay,
            self.config.auth_tarpit_max_delay,
            count,
        );
        (count, delay)
    }

    /// Reset the AUTH failure streak for `ip` after a successful authentication.
    pub fn record_auth_success(&self, ip: IpAddr) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.auth_failures.remove(&ip);
    }

    /// Return the current number of active connections tracked for `ip`.
    pub fn active_connections_for_ip(&self, ip: IpAddr) -> usize {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.active_by_ip.get(&ip).copied().unwrap_or(0)
    }

    /// Return the current AUTH failure count tracked for `ip` within the failure window.
    pub fn auth_failures_for_ip(&self, ip: IpAddr) -> u32 {
        let now = Instant::now();
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        match guard.auth_failures.get(&ip) {
            Some((cnt, last)) if now.duration_since(*last) < self.config.auth_failure_window => {
                *cnt
            }
            _ => 0,
        }
    }
}

fn compute_tarpit_delay(base: Duration, max_delay: Duration, failure_count: u32) -> Duration {
    if base.is_zero() || max_delay.is_zero() || failure_count == 0 {
        return Duration::ZERO;
    }
    let shift = failure_count.saturating_sub(1).min(20);
    let factor = 1u32 << shift;
    let scaled = base.saturating_mul(factor);
    scaled.min(max_delay)
}
