//! Async Tokio SMTP server supporting ports 25 (MTA), 465 (SMTPS), and 587 (Submission)
//! with STARTTLS/Implicit TLS, AUTH PLAIN/LOGIN/CRAM-MD5, virtual domain/alias/catch-all routing,
//! sliding-window rate limiting, anti-spam (`mxshield`), and delivery (`dovecrate` / queue) hooks.

mod config;
mod error;
mod hooks;
mod ratelimit;
mod routing;
mod server;
mod session;

pub use config::{ConnectionLimits, ListenerConfig, ListenerMode, RateLimitConfig, ServerConfig};
pub use error::ServerError;
pub use hooks::{
    AuthBackendAdapter, Authenticator, EnvelopeContext, MailSink, MessageFilter,
    MessageFilterVerdict, MxShieldHttpFilter, NoopSpamFilter, QueueMailSink,
    RejectAllAuthenticator, SpamFilterHook, SpamVerdict,
};
pub use ratelimit::SlidingWindowRateLimiter;
pub use routing::{
    AcceptAllRecipientValidator, RecipientValidator, RecipientVerdict, RouteResolution,
    VirtualRouter,
};
pub use server::SmtpServer;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn virtual_router_resolves_mailboxes_aliases_catchall_and_relay() {
        let router = VirtualRouter::new(true);
        router.add_mailbox("alice@example.com").await;
        router.add_mailbox("bob@example.com").await;
        router
            .add_alias(
                "team@example.com",
                vec![
                    "alice@example.com".to_string(),
                    "bob@example.com".to_string(),
                ],
            )
            .await;
        router
            .add_catch_all("example.com", vec!["alice@example.com".to_string()])
            .await;

        assert_eq!(
            router.resolve("alice@example.com", false).await,
            RouteResolution::Local(vec!["alice@example.com".to_string()])
        );
        assert_eq!(
            router.resolve("team@example.com", false).await,
            RouteResolution::Local(vec![
                "alice@example.com".to_string(),
                "bob@example.com".to_string()
            ])
        );
        assert_eq!(
            router.resolve("anything@example.com", false).await,
            RouteResolution::Local(vec!["alice@example.com".to_string()])
        );
        // External domain: rejected unauthenticated, relayed authenticated
        assert!(matches!(
            router.resolve("ext@other.org", false).await,
            RouteResolution::Reject(_)
        ));
        assert_eq!(
            router.resolve("ext@other.org", true).await,
            RouteResolution::Relay("ext@other.org".to_string())
        );
    }

    #[tokio::test]
    async fn sliding_window_rate_limiter_enforces_ip_and_user_quotas() {
        let limiter = SlidingWindowRateLimiter::new(RateLimitConfig {
            window: Duration::from_secs(60),
            max_messages_per_ip: 2,
            max_messages_per_user: 1,
        });
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(limiter.check_and_record(ip, Some("alice")).await.is_ok());
        // User limit (1) exceeded
        assert!(limiter.check_and_record(ip, Some("alice")).await.is_err());
        // Different user hits IP limit (2 -> ok, 3rd -> err)
        assert!(limiter.check_and_record(ip, None).await.is_err());
    }
}
