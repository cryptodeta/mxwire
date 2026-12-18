mod config;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use mxwire_auth::DkimKeyPair;
use mxwire_client::{
    ClientConfigOptions, ClientError, MxTarget, OutboundMessage, SmtpClient, StaticMxResolver,
};
use mxwire_proto::{ForwardPath, ReversePath};
use mxwire_queue::{
    DeliveryHandler, DeliveryOutcome, FsQueueStore, QueueScheduler, QueueStore, QueuedMessage,
};
use mxwire_server::{QueueMailSink, SmtpServer};
use mxwire_tls::{build_server_config_from_files, MtaStsPolicy};
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::config::MxwireConfig;

#[derive(Debug, Parser)]
#[command(
    name = "mxwire",
    version,
    about = "Modern async Rust SMTP MTA engine (Mailcow Postfix + postfix-tlspol replacement)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the standalone SMTP server and outbound queue scheduler.
    Serve {
        /// Path to TOML configuration file.
        #[arg(short, long, default_value = "mxwire.toml")]
        config: PathBuf,
    },
    /// Inspect and manage the persistent mail queue.
    Queue {
        #[command(subcommand)]
        action: QueueCommands,
    },
    /// Validate an MTA-STS policy file or inspect TLS policy behavior for a domain.
    CheckTls {
        /// Target recipient domain.
        #[arg(short, long)]
        domain: String,
        /// Optional path to a local mta-sts.txt policy file to parse and validate.
        #[arg(short, long)]
        policy_file: Option<PathBuf>,
        /// Optional MX hostname to test against the policy's mx patterns.
        #[arg(long)]
        mx_host: Option<String>,
    },
    /// Generate and manage DKIM keys.
    Dkim {
        #[command(subcommand)]
        action: DkimCommands,
    },
}

#[derive(Debug, Subcommand)]
enum QueueCommands {
    /// List queued messages and summary statistics.
    List {
        /// Path to queue data directory.
        #[arg(short, long, default_value = "./var/queue")]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum DkimCommands {
    /// Generate a fresh Ed25519 DKIM key pair and print its DNS TXT record.
    Keygen {
        /// Signing domain (d= tag).
        #[arg(short, long)]
        domain: String,
        /// DKIM selector (s= tag).
        #[arg(short, long, default_value = "mail")]
        selector: String,
    },
}

struct RelayDeliveryHandler {
    client: SmtpClient,
    resolver: StaticMxResolver,
}

#[async_trait]
impl DeliveryHandler for RelayDeliveryHandler {
    async fn deliver(&self, message: &QueuedMessage, body: &[u8]) -> DeliveryOutcome {
        let mail_from = if message.sender.is_empty() {
            ReversePath::Null
        } else {
            match ReversePath::parse(&message.sender) {
                Ok(p) => p,
                Err(e) => return DeliveryOutcome::PermanentFailure(e.to_string()),
            }
        };

        let mut rcpt_to = Vec::with_capacity(message.recipients.len());
        for r in &message.recipients {
            match ForwardPath::parse(r) {
                Ok(p) => rcpt_to.push(p),
                Err(e) => return DeliveryOutcome::PermanentFailure(e.to_string()),
            }
        }

        let target_domain = rcpt_to
            .first()
            .and_then(ForwardPath::domain)
            .unwrap_or("localhost")
            .to_string();

        let outbound = OutboundMessage {
            mail_from,
            rcpt_to,
            raw_data: body.to_vec(),
        };

        match self
            .client
            .deliver_via_mx(&self.resolver, &target_domain, &outbound)
            .await
        {
            Ok(_) => DeliveryOutcome::Delivered,
            Err(ClientError::PermanentSmtp { code, message }) => {
                DeliveryOutcome::PermanentFailure(format!("{code} {message}"))
            }
            Err(e) => DeliveryOutcome::TransientFailure(e.to_string()),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve { config } => {
            let cfg = MxwireConfig::load(&config)?;
            init_tracing(&cfg.logging.level);

            let store = Arc::new(FsQueueStore::open(&cfg.queue.data_dir).await?);
            let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

            let mut server = SmtpServer::new(cfg.to_server_config(), sink);
            if let Some(tls) = &cfg.tls {
                let rustls_cfg = build_server_config_from_files(&tls.cert_path, &tls.key_path)?;
                server = server.with_tls(rustls_cfg);
            }
            let server = Arc::new(server);

            let mut resolver = StaticMxResolver::new();
            if let Some(relay) = &cfg.outbound.relay_host {
                let (host, port) = parse_host_port(relay, 25);
                resolver = resolver.with_default_relay(MxTarget::new(host, 10, port));
            }
            let client = SmtpClient::new(ClientConfigOptions {
                ehlo_domain: cfg.outbound.ehlo_domain.clone(),
                connect_timeout: Duration::from_secs(cfg.outbound.connect_timeout_secs),
                command_timeout: Duration::from_secs(cfg.outbound.command_timeout_secs),
                tls_level: cfg.outbound.tls_level,
                auth: None,
            })?;
            let handler = Arc::new(RelayDeliveryHandler { client, resolver });
            let scheduler = Arc::new(QueueScheduler::new(
                Arc::clone(&store),
                handler,
                cfg.to_retry_policy(),
                Duration::from_secs(cfg.queue.poll_interval_secs),
                cfg.queue.max_concurrency,
            ));

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let mut tasks = Vec::new();

            for lcfg in cfg.to_listener_configs() {
                let (listener, _) = SmtpServer::bind(lcfg.bind_addr).await?;
                let srv = Arc::clone(&server);
                let rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = srv.serve(listener, lcfg, rx).await {
                        tracing::error!(error = %e, "SMTP listener exited with error");
                    }
                }));
            }

            let sched_rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) = scheduler.run(sched_rx).await {
                    tracing::error!(error = %e, "queue scheduler exited with error");
                }
            }));

            info!("mxwire daemon running (press Ctrl+C to stop)");
            tokio::signal::ctrl_c().await?;
            info!("received shutdown signal");
            let _ = shutdown_tx.send(true);
            for t in tasks {
                let _ = t.await;
            }
        }
        Commands::Queue { action } => match action {
            QueueCommands::List { dir } => {
                let store = FsQueueStore::open(&dir).await?;
                let stats = store.stats().await?;
                let items = store.list().await?;
                println!(
                    "Queue: active={} deferred={} in_flight={} delivered={} bounced={} held={} total_bytes={}",
                    stats.active,
                    stats.deferred,
                    stats.in_flight,
                    stats.delivered,
                    stats.bounced,
                    stats.held,
                    stats.total_bytes
                );
                for item in items {
                    println!(
                        "{}  {:?}  attempts={}  from=<{}>  to={}  size={}B",
                        item.id,
                        item.status,
                        item.attempts,
                        item.sender,
                        item.recipients.join(","),
                        item.size_bytes
                    );
                }
            }
        },
        Commands::CheckTls {
            domain,
            policy_file,
            mx_host,
        } => {
            println!("Domain: {domain}");
            println!("Expected MTA-STS DNS TXT: _mta-sts.{domain}");
            println!("Expected MTA-STS HTTPS:   https://mta-sts.{domain}/.well-known/mta-sts.txt");
            if let Some(mx) = &mx_host {
                println!(
                    "Expected DANE TLSA query: {}",
                    mxwire_tls::TlsaRecord::query_name(mx, 25)
                );
            }
            if let Some(path) = policy_file {
                let raw = std::fs::read_to_string(&path)?;
                let policy = MtaStsPolicy::parse(&raw)?;
                println!("Parsed MTA-STS policy:");
                println!("  version: {}", policy.version);
                println!("  mode:    {:?}", policy.mode);
                println!("  max_age: {}s", policy.max_age);
                println!("  mx:      {}", policy.mx_patterns.join(", "));
                if let Some(mx) = &mx_host {
                    println!("  matches '{mx}': {}", policy.matches_mx(mx));
                }
            }
        }
        Commands::Dkim { action } => match action {
            DkimCommands::Keygen { domain, selector } => {
                let pair = DkimKeyPair::generate();
                println!("Generated Ed25519 DKIM key pair (RFC 8463)");
                println!();
                println!("Private key (keep secret, base64 32-byte seed):");
                println!("{}", pair.secret_base64());
                println!();
                println!("Publish DNS TXT record:");
                println!(
                    "{selector}._domainkey.{domain}. IN TXT \"{}\"",
                    pair.dns_txt_record()
                );
            }
        },
    }

    Ok(())
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn parse_host_port(spec: &str, default_port: u16) -> (String, u16) {
    if let Some((host, port_str)) = spec.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (spec.to_string(), default_port)
}
