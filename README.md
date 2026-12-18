# mxwire

**mxwire** is a modern, memory-safe, asynchronous SMTP Mail Transfer Agent (MTA) and TLS policy engine written in pure Rust.

It is the core SMTP engine of the **[Mailox](https://github.com/foisalislambd/mailox)** mail suite — designed as a clean, drop-in Rust replacement for **Mailcow's `postfix-mailcow` + `postfix-tlspol-mailcow`** containers — while remaining completely modular so any Rust developer or operator can use its crates or standalone binary independently.

## Why mxwire?

- **Zero unsafe code** (`#![forbid(unsafe_code)]`) across the entire workspace.
- **Single-digit megabyte memory footprint** compared to multi-process C MTAs + separate TLS policy sidecars.
- **Built-in MTA-STS & DANE policy engine** (`mxwire-tls`) replacing `postfix-tlspol` natively in-process.
- **Library-first monorepo**: embed `mxwire-proto`, `mxwire-tls`, `mxwire-auth`, `mxwire-queue`, `mxwire-server`, or `mxwire-client` directly in your own Rust service, or run the standalone `mxwire` CLI daemon.
- **Pluggable hooks**: native async trait boundaries for anti-spam (`mxshield`), local/LMTP delivery (`dovecrate`), authentication, DNS, and durable queue storage (local crash-safe filesystem WAL or PostgreSQL).

## Architecture Overview

```text
                        ┌──────────────────────────────────────────────┐
   Inbound SMTP         │               mxwire-server                  │
  (25 / 465 / 587) ───► │  Tokio Listeners ─► mxwire-proto FSM         │
                        │       │                  │                   │
                        │   rustls TLS        AUTH PLAIN/LOGIN         │
                        │                          │                   │
                        │              SpamFilterHook (mxshield)       │
                        │                          │                   │
                        │          MailSink (mxwire-queue / LMTP)      │
                        └──────────────────────────┼───────────────────┘
                                                   ▼
                        ┌──────────────────────────────────────────────┐
                        │               mxwire-queue                   │
                        │  FsQueueStore (atomic tmp+fsync+rename)      │
                        │  PostgreSQL schema (FOR UPDATE SKIP LOCKED)  │
                        │  QueueScheduler (exponential backoff / DSN)  │
                        └──────────────────────────┼───────────────────┘
                                                   │
                                                   ▼
                        ┌──────────────────────────────────────────────┐
                        │               mxwire-client                  │
                        │  MX Routing ─► mxwire-tls (DANE > MTA-STS)   │
                        │  STARTTLS / rustls ─► Remote MTA / Relay     │
                        │  RFC 3464 DSN Bounce Generator               │
                        └──────────────────────────────────────────────┘
```

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `mxwire-proto` | RFC 5321/5322/4954/3207 SMTP parser, ESMTP extensions (`PIPELINING`, `8BITMIME`, `SIZE`, `STARTTLS`, `AUTH`, `SMTPUTF8`, `DSN`), dot-stuffing codec, and pure state machine. |
| `mxwire-tls` | `rustls` TLS config builders, MTA-STS (RFC 8461) policy parser/cache, DANE TLSA (RFC 7672) record & digest verification, and DANE-over-MTA-STS policy engine. |
| `mxwire-auth` | SPF (RFC 7208), DKIM Ed25519 (RFC 6376 / RFC 8463) signing & verification, and DMARC (RFC 7489) alignment & policy evaluator over an async `DnsResolver` trait. |
| `mxwire-queue` | Crash-safe persistent mail queue (`FsQueueStore`), `QueueStore` trait, exponential-backoff `QueueScheduler`, and PostgreSQL reference schema. |
| `mxwire-server` | Async Tokio SMTP server for ports 25, 465 (implicit TLS), and 587 (STARTTLS submission) with per-IP/global connection limits and pluggable hooks. |
| `mxwire-client` | Async outbound SMTP delivery client with MX resolution abstraction, STARTTLS/MTA-STS/DANE enforcement, and RFC 3464 bounce generation. |
| `mxwire-cli` | Standalone `mxwire` MTA daemon and operator CLI (`serve`, `queue list`, `check-tls`, `dkim keygen`). |

## Mailcow Parity Matrix

| Mailcow Component | Feature | mxwire Equivalent | Status |
| --- | --- | --- | --- |
| `postfix-mailcow` | SMTP/ESMTP server (25/465/587) | `mxwire-server` + `mxwire-proto` | Foundation complete |
| `postfix-mailcow` | Mail queue & exponential retries | `mxwire-queue` (`FsQueueStore` + `QueueScheduler`) | Foundation complete |
| `postfix-mailcow` | Outbound MX delivery & DSN bounces | `mxwire-client` | Foundation complete |
| `postfix-mailcow` | Milter / anti-spam hook | `SpamFilterHook` trait (for `mxshield`) | Foundation complete |
| `postfix-mailcow` | LMTP / local mailbox handoff | `MailSink` trait (for `dovecrate`) | Foundation complete |
| `postfix-tlspol-mailcow` | MTA-STS policy parsing & caching | `mxwire-tls::MtaStsPolicy` + `MtaStsCache` | Foundation complete |
| `postfix-tlspol-mailcow` | DANE TLSA verification & precedence | `mxwire-tls::TlsaRecord` + `PolicyEngine` | Foundation complete |

See [docs/mailcow-comparison.md](docs/mailcow-comparison.md) for the full architectural comparison.

## Quickstart

### Build & Test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Run the CLI

```bash
# Generate an Ed25519 DKIM key pair & DNS TXT record
cargo run -p mxwire-cli -- dkim keygen --domain example.com --selector mail

# Inspect queue status
cargo run -p mxwire-cli -- queue list --dir ./var/queue

# Validate an MTA-STS policy file
cargo run -p mxwire-cli -- check-tls --domain example.com --mx-host mx1.example.com

# Start the standalone MTA daemon
cp mxwire.example.toml mxwire.toml
cargo run -p mxwire-cli -- serve --config mxwire.toml
```

## Documentation

- [Architecture & Protocol Design](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [Mailcow Postfix & postfix-tlspol Comparison](docs/mailcow-comparison.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

Dual-licensed under either [MIT](LICENSE) or [Apache-2.0](LICENSE) at your option.
