use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Exponential-backoff retry policy for deferred mail delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Delay after the first transient failure (default: 60s).
    pub initial_delay_secs: u64,
    /// Upper cap on retry interval (default: 4h).
    pub max_delay_secs: u64,
    /// Multiplier per attempt (default: 2.0).
    pub backoff_multiplier: f64,
    /// Maximum age of a queued message before permanent bounce (default: 5 days).
    pub max_age_secs: u64,
    /// Maximum delivery attempts before permanent bounce (default: 20).
    pub max_attempts: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            initial_delay_secs: 60,
            max_delay_secs: 14_400,
            backoff_multiplier: 2.0,
            max_age_secs: 432_000,
            max_attempts: 20,
        }
    }
}

impl RetryPolicy {
    /// Compute the next backoff delay after `attempts` failed deliveries (1-indexed).
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn next_delay(&self, attempts: u32) -> Duration {
        let exp = attempts.saturating_sub(1).min(30);
        let mult = self
            .backoff_multiplier
            .powi(i32::try_from(exp).unwrap_or(30));
        let secs = (self.initial_delay_secs as f64 * mult).round() as u64;
        Duration::from_secs(secs.min(self.max_delay_secs).max(1))
    }

    /// Return `true` if the message has exceeded retry limits and must be bounced.
    pub fn should_bounce(&self, attempts: u32, age_secs: i64) -> bool {
        attempts >= self.max_attempts
            || u64::try_from(age_secs.max(0)).unwrap_or(u64::MAX) >= self.max_age_secs
    }
}
