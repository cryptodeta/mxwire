use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;

use crate::server::RateLimitConfig;

/// Thread-safe sliding-window rate limiter supporting per-IP and per-authenticated-user quotas.
#[derive(Debug, Clone)]
pub struct SlidingWindowRateLimiter {
    config: RateLimitConfig,
    ip_windows: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    user_windows: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl SlidingWindowRateLimiter {
    /// Create a new sliding-window rate limiter with the given configuration.
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            ip_windows: Arc::new(Mutex::new(HashMap::new())),
            user_windows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Record and check a message submission against the per-IP and (optional) per-user limits.
    /// Returns `Ok(())` if permitted, or `Err(reason)` if rate-limited.
    pub async fn check_and_record(
        &self,
        ip: IpAddr,
        auth_user: Option<&str>,
    ) -> Result<(), String> {
        let now = Instant::now();
        let window = self.config.window;

        {
            let mut map = self.ip_windows.lock().await;
            let q = map.entry(ip).or_default();
            while q.front().is_some_and(|&t| now.duration_since(t) >= window) {
                q.pop_front();
            }
            if q.len() >= self.config.max_messages_per_ip {
                return Err(format!(
                    "Rate limit exceeded for IP {ip} ({} msgs/{:?})",
                    self.config.max_messages_per_ip, window
                ));
            }
            q.push_back(now);
        }

        if let Some(user) = auth_user {
            let key = user.to_ascii_lowercase();
            let mut map = self.user_windows.lock().await;
            let q = map.entry(key.clone()).or_default();
            while q.front().is_some_and(|&t| now.duration_since(t) >= window) {
                q.pop_front();
            }
            if q.len() >= self.config.max_messages_per_user {
                return Err(format!(
                    "Rate limit exceeded for user {key} ({} msgs/{:?})",
                    self.config.max_messages_per_user, window
                ));
            }
            q.push_back(now);
        }

        Ok(())
    }
}
