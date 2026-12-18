# mxwire

**Production-grade async Rust SMTP MTA, LMTP client, and MTA-STS / DANE TLS policy engine** — designed as the modern Rust replacement for Postfix + `postfix-tlspol` inside the [Mailox](https://github.com/foisalislambd/mailox) mail suite, and usable standalone as a library or daemon.

- **Memory-safe**: `#![forbid(unsafe_code)]` across the entire workspace, zero `unwrap()`/`expect()`/`panic!` in production paths.
- **Zero-copy / bounded async I/O**: Tokio + `tokio-rustls` (`aws-lc-rs`), bounded anti-DoS line readers, per-read/write timeouts, structured `tracing` spans per session, and graceful `SIGINT`/`SIGTERM` connection draining.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `mxwire-proto` | Pure RFC 5321 / ESMTP command & reply parser, dot-stuffing, `AUTH PLAIN`/`LOGIN`/`CRAM-MD5`, and transport-agnostic state machine |
| `mxwire-tls` | `rustls` TLS config builders, real HTTPS **MTA-STS (RFC 8461)** fetcher & cache, Hickory DNS `_mta-sts`/`TLSA` resolver, and real X.509 SPKI **DANE TLSA (RFC 7672)** verification (`3 1 1`, `3 1 2`, `2 1 1`, `3 0 1`) |
| `mxwire-auth` | SPF (RFC 7208), **DKIM (RFC 6376 / RFC 8463)** signing & verification for both **Ed25519-SHA256** and **RSA-SHA256** (`relaxed/relaxed`), DMARC (RFC 7489), Argon2id password hashing, CRAM-MD5 HMAC, and `InMemoryAuthBackend` / PostgreSQL `sqlx` `PgAuthBackend` (Mailcow-parity `mailboxes` + `app_passwords`) |
| `mxwire-queue` | Crash-safe atomic filesystem queue (`FsQueueStore` / `FsQueue`) with active/deferred/in-flight/held/corrupt/bounced states, exponential backoff `QueueScheduler`, and pluggable `BounceHandler` |
| `mxwire-server` | Async SMTP server for ports **25** (STARTTLS), **587** (Submission, AUTH over TLS), and **465** (Implicit TLS / SMTPS); `AUTH PLAIN`/`LOGIN`/`CRAM-MD5`; `VirtualRouter` (domains, aliases, catch-all); `SlidingWindowRateLimiter` (per-IP & per-user); `Received:` header prepending; `MxShieldHttpFilter` (`/v1/scan`) |
| `mxwire-client` | Outbound SMTP client with **Hickory DNS** MX + A/AAAA fallback, `PIPELINING`, `8BITMIME`, `SIZE`, opportunistic & strict MTA-STS/DANE `STARTTLS`, Implicit TLS, `AUTH`, sender-dependent `SenderRelayMap`, outbound DKIM signing, **LMTP client (RFC 2033)** with per-recipient status, and **RFC 3464 DSN** bounce generator |
| `mxwire-cli` | Standalone `mxwire` daemon & operator CLI (`serve`, `queue list|flush|delete`, `test-mta-sts`, `dkim keygen`) with startup config validation |

## Quick Start

```bash
# Run formatting, clippy, and all unit + live-TCP integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Generate an Ed25519 or RSA-2048 DKIM key pair
cargo run -p mxwire-cli -- dkim keygen --domain example.com --selector mail --alg ed25519
cargo run -p mxwire-cli -- dkim keygen --domain example.com --selector rsa1 --alg rsa

# Inspect / manage the disk queue
cargo run -p mxwire-cli -- queue list --dir ./var/queue
cargo run -p mxwire-cli -- queue flush --dir ./var/queue
cargo run -p mxwire-cli -- queue delete --dir ./var/queue --id <uuid>

# Test MTA-STS policy (live DNS+HTTPS or local file)
cargo run -p mxwire-cli -- test-mta-sts --domain gmail.com

# Run the standalone SMTP MTA daemon
cargo run -p mxwire-cli -- serve --config mxwire.example.toml
```

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration](docs/configuration.md)
- [Mailcow Comparison](docs/mailcow-comparison.md)
