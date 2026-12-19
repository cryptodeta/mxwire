# mxwire

[![CI](https://github.com/foisalislambd/mxwire/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxwire/actions/workflows/ci.yml)
[![Release](https://github.com/foisalislambd/mxwire/actions/workflows/release.yml/badge.svg)](https://github.com/foisalislambd/mxwire/actions/workflows/release.yml)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**Memory-safe Rust SMTP & LMTP Mail Transfer Agent (MTA)** — built as the modern Postfix replacement for the **[Mailox](https://github.com/foisalislambd/mailox)** mail server suite, and fully usable standalone.

---

## Ecosystem Role

| Engine | Role | Replaces |
| --- | --- | --- |
| **[mailox](https://github.com/foisalislambd/mailox)** | Admin Console, API, Webmail, ACME/TLS, Watchdog | Mailcow UI + ACME |
| **[mxwire](https://github.com/foisalislambd/mxwire)** *(this repo)* | SMTP/SMTPS/Submission/LMTP MTA, Queue, DKIM, MTA-STS/DANE | Postfix |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, Attachment Inspector | Rspamd + Olefy |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP, Tantivy FTS | Dovecot |
| **[davbay](https://github.com/foisalislambd/davbay)** | CalDAV & CardDAV Groupware Server | SOGo DAV |

## Capabilities & Supported RFCs

- **SMTP & Submission:** RFC 5321, RFC 5322, RFC 6409 (port 587), RFC 8314 (implicit TLS port 465), `PIPELINING` (RFC 2920), `8BITMIME` (RFC 6152), `SIZE` (RFC 1870), `SMTPUTF8` (RFC 6531), `CHUNKING`/`BDAT` (RFC 3030).
- **Transport Security:** `rustls` (`aws-lc-rs`) STARTTLS & SMTPS, **MTA-STS** (RFC 8461), **DANE/TLSA** (RFC 7672), bare-newline SMTP smuggling protection.
- **Authentication & Signing:** SASL `PLAIN`, `LOGIN`, `CRAM-MD5`, `XOAUTH2` (RFC 4954/4616) backed by Argon2id + PostgreSQL (`mailboxes` & `app_passwords`), outbound **DKIM** signing (Ed25519 & RSA-2048, RFC 6376).
- **Routing, Queue & Delivery:** Crash-safe atomic disk queue, exponential backoff, DSN bounces (RFC 3464), virtual domains/aliases/catch-alls, sender-dependent relayhosts, **LMTP** local delivery (RFC 2033) to `dovecrate`.
- **Abuse Defense & Inspection:** Postscreen pregreet check, greylisting, sliding-window IP/user rate limiting, `mxshield` HTTP (`/v1/scan`) and Milter filter hooks.
- **Observability:** Lock-free Prometheus `/metrics` and JSON `/healthz` HTTP listener.

## Workspace Crates

| Crate | Description |
| --- | --- |
| `src/proto/` | SMTP command parser, state machine, ESMTP extensions, dot-stuffing & header normalization |
| `src/tls/` | `rustls` TLS config, MTA-STS policy fetcher/verifier, DANE/TLSA verifier |
| `src/auth/` | SASL backends (in-memory & PostgreSQL Argon2id), Ed25519/RSA DKIM signing |
| `src/queue/` | Crash-safe disk queue, retry scheduler, DSN bounce generator |
| `src/server/` | Multi-port async SMTP server, rate limiting, greylisting, routing, hooks, `/healthz` & `/metrics` |
| `src/client/` | Outbound SMTP & LMTP client, MX lookup, sender-dependent relayhosts |
| `src/main.rs` | `mxwire` daemon & administration CLI |

## Install

```bash
cargo install mxwire
```

## Quick Start

### Docker (GHCR)

```bash
docker pull ghcr.io/foisalislambd/mxwire:latest
docker run -d --name mxwire \
  -p 25:25 -p 465:465 -p 587:587 -p 8081:8081 \
  -v $(pwd)/mxwire.toml:/etc/mxwire/mxwire.toml:ro \
  -v mxwire-queue:/var/lib/mxwire/queue \
  ghcr.io/foisalislambd/mxwire:latest
```

### Build from Source

```bash
cargo build --release --locked --bin mxwire
cp mxwire.example.toml mxwire.toml

# Generate a DKIM signing keypair (ed25519 or rsa)
./target/release/mxwire dkim generate --domain example.com --selector mail --algorithm ed25519

# Check a remote domain's MTA-STS policy
./target/release/mxwire test-mta-sts --domain gmail.com

# Inspect the disk queue
./target/release/mxwire queue list --data-dir ./var/queue

# Start the SMTP/Submission MTA daemon
./target/release/mxwire serve --config mxwire.toml
```

## Ports & Endpoints

| Port | Protocol / Endpoint | Purpose |
| --- | --- | --- |
| `25/tcp` | SMTP (+ opportunistic STARTTLS) | Inbound internet MTA |
| `587/tcp` | Submission (+ required STARTTLS & AUTH) | Authenticated client submission |
| `465/tcp` | SMTPS (implicit TLS + AUTH) | Authenticated implicit-TLS submission |
| `8081/tcp` | HTTP `GET /healthz`, `GET /metrics` | Health check (JSON) & Prometheus metrics |

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/check.py --all
```

Live PostgreSQL integration test:

```bash
DATABASE_URL=postgres://mxwire:mxwire@127.0.0.1:5432/mxwire_test \
  cargo test --test pg_live -- --ignored --nocapture
```

## Releases

Releases are driven by root `VERSION.md` (strict `X.Y.Z` semver). Pushing to `main` with a version strictly greater than the latest `vX.Y.Z` tag triggers `.github/workflows/release.yml` to run the full quality gate, publish `ghcr.io/foisalislambd/mxwire`, and create a GitHub Release with release tarball and `SHA256SUMS.txt`. Equal or lower versions skip cleanly. Workspace crates (`src/auth/`, `src/proto/`, `src/queue/`, `src/tls/`, `src/server/`, `src/client/`, `src/main.rs`) are also published to [crates.io](https://crates.io) automatically using GitHub Trusted Publishing (OIDC via `rust-lang/crates-io-auth-action@v1`).

## Documentation

- [Operations Guide](docs/OPERATIONS.md) — configuration, metrics, Docker/systemd deployment, troubleshooting
- [Architecture](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [Mailcow / Postfix Comparison](docs/mailcow-comparison.md)
- [Agent & Contributor Guide](AGENTS.md)
