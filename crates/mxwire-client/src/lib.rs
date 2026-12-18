//! Async outbound SMTP delivery client with MX routing abstraction,
//! STARTTLS / MTA-STS / DANE policy enforcement, and RFC 3464 DSN bounce generation.

mod client;
mod dsn;
mod error;
mod mx;

pub use client::{
    AuthCredentials, ClientConfigOptions, DeliveryReport, OutboundMessage, SmtpClient,
};
pub use dsn::DsnReport;
pub use error::ClientError;
pub use mx::{MxResolver, MxTarget, StaticMxResolver};
