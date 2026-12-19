//! Triplet greylisting (`(client_ip_prefix, sender, recipient)`) for inbound MX spam mitigation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

/// Configuration for triplet greylisting.
#[derive(Debug, Clone)]
pub struct GreylistConfig {
    /// Minimum delay before a retrying sender is accepted (e.g., 5 minutes in production).
    pub min_delay: Duration,
    /// Maximum window after first sighting in which a retry is recognized.
    pub retry_window: Duration,
    /// How long a passed triplet remains whitelisted.
    pub whitelist_ttl: Duration,
}

impl Default for GreylistConfig {
    fn default() -> Self {
        Self {
            min_delay: Duration::from_secs(300),
            retry_window: Duration::from_secs(4 * 3600),
            whitelist_ttl: Duration::from_secs(36 * 24 * 3600),
        }
    }
}

/// Outcome of a greylisting check on `RCPT TO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreylistVerdict {
    Pass,
    Defer(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TripletKey {
    ip_prefix: String,
    sender: String,
    recipient: String,
}

#[derive(Debug, Clone)]
enum TripletState {
    Pending { first_seen: Instant },
    Passed { expires_at: Instant },
}

/// Thread-safe triplet greylister.
#[derive(Debug, Clone)]
pub struct Greylister {
    config: GreylistConfig,
    entries: Arc<Mutex<HashMap<TripletKey, TripletState>>>,
}

impl Greylister {
    pub fn new(config: GreylistConfig) -> Self {
        Self {
            config,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Evaluate a `(client_ip, sender, recipient)` triplet.
    pub async fn check(&self, ip: IpAddr, sender: &str, recipient: &str) -> GreylistVerdict {
        let now = Instant::now();
        let key = TripletKey {
            ip_prefix: ip_subnet_prefix(ip),
            sender: sender.trim().to_ascii_lowercase(),
            recipient: recipient.trim().to_ascii_lowercase(),
        };

        let mut map = self.entries.lock().await;
        match map.get(&key).cloned() {
            Some(TripletState::Passed { expires_at }) if now <= expires_at => GreylistVerdict::Pass,
            Some(TripletState::Pending { first_seen }) => {
                let elapsed = now.saturating_duration_since(first_seen);
                if elapsed >= self.config.min_delay && elapsed <= self.config.retry_window {
                    map.insert(
                        key,
                        TripletState::Passed {
                            expires_at: now + self.config.whitelist_ttl,
                        },
                    );
                    return GreylistVerdict::Pass;
                }
                if elapsed < self.config.min_delay {
                    return GreylistVerdict::Defer(
                        "Greylisted, please try again later".to_string(),
                    );
                }
                // Retry window expired: reset pending timer.
                map.insert(key, TripletState::Pending { first_seen: now });
                GreylistVerdict::Defer("Greylisted, please try again later".to_string())
            }
            _ => {
                map.insert(key, TripletState::Pending { first_seen: now });
                GreylistVerdict::Defer("Greylisted, please try again later".to_string())
            }
        }
    }
}

fn ip_subnet_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            )
        }
    }
}
