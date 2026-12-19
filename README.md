# mxwire

[![Crates.io](https://img.shields.io/crates/v/mxwire.svg)](https://crates.io/crates/mxwire)
[![Docs.rs](https://docs.rs/mxwire/badge.svg)](https://docs.rs/mxwire)
[![CI](https://github.com/foisalislambd/mxwire/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxwire/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**mxwire** is a fast, modern, async Rust SMTP Mail Transfer Agent (MTA) built with `#![forbid(unsafe_code)]`. It handles inbound MX reception, authenticated client submission, persistent disk-backed mail queuing with exponential backoff, outbound MX and LMTP delivery, DKIM signing (Ed25519 & RSA), and strict transport security via MTA-STS and DANE.

## Highlights

- **Full SMTP/ESMTP stack** — inbound MX (port 25), implicit TLS submission (port 465), and STARTTLS submission (port 587) with SASL PLAIN/LOGIN, PIPELINING, 8BITMIME, and SMTPUTF8.
- **Reliable delivery & queue** — crash-safe filesystem queue, bounce/DSN generation, per-sender relay routing, and direct LMTP handoff to local mail stores.
- **Modern email security** — native Rustls TLS, MTA-STS policy fetching & enforcement, DANE TLSA verification, Ed25519/RSA DKIM signing, sliding-window rate limits, and optional HTTP/Milter spam filtering with **mxshield**.

## Quick Start

### 1. Install via Cargo

Available on [crates.io/crates/mxwire](https://crates.io/crates/mxwire):

```bash
cargo install mxwire
```

### 2. Run with Docker

```bash
docker pull ghcr.io/foisalislambd/mxwire:latest
docker run -d --name mxwire \
  -p 25:25 -p 465:465 -p 587:587 -p 8081:8081 \
  -v $(pwd)/mxwire.example.toml:/etc/mxwire/mxwire.toml:ro \
  -v mxwire_queue:/var/lib/mxwire/queue \
  ghcr.io/foisalislambd/mxwire:latest
```

### 3. Build from Source

```bash
git clone https://github.com/foisalislambd/mxwire.git
cd mxwire
cargo build --release
./target/release/mxwire --help
```

## Easy Usage & Configuration Guide

Copy the sample config and customize your hostname and domains:

```bash
cp mxwire.example.toml mxwire.toml
```

Minimal `mxwire.toml`:

```toml
hostname = "mail.example.com"
queue_dir = "./var/queue"
local_domains = ["example.com"]

[listeners]
smtp_bind = "0.0.0.0:25"
smtps_bind = "0.0.0.0:465"
submission_bind = "0.0.0.0:587"
observability_bind = "0.0.0.0:8081"
```

### Common CLI Commands

```bash
# Start the SMTP/Submission server and outbound queue scheduler
mxwire serve --config mxwire.toml

# Inspect, flush, or delete messages in the persistent mail queue
mxwire queue list --dir ./var/queue
mxwire queue flush --dir ./var/queue
mxwire queue delete --dir ./var/queue --id <MESSAGE-UUID>

# Generate a DKIM keypair (ed25519 or rsa) and print its DNS TXT record
mxwire dkim keygen --domain example.com --selector mail --alg ed25519

# Validate a domain's MTA-STS policy (live DNS/HTTPS or local file)
mxwire test-mta-sts --domain example.com
```

### Ports & Endpoints

| Port / Path | Purpose |
| :--- | :--- |
| `25` | Inbound SMTP / MX reception (STARTTLS) |
| `465` | Implicit TLS client submission (SMTPS) |
| `587` | Authenticated client submission (STARTTLS) |
| `8081` | Observability HTTP server (`GET /healthz`, `GET /metrics`) |

## The Mailox Suite

Mailox is built as five focused, standalone Rust engines that work seamlessly together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
