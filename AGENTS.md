# AGENTS.md — mxwire

Guide for AI coding agents and contributors working on **mxwire** (the Rust SMTP/LMTP MTA engine of the Mailox suite).

## 1. Role in the Mailox Suite

`mxwire` is one of five standalone repositories in the Mailox mail server ecosystem:

- **[mailox](https://github.com/foisalislambd/mailox)** — Main suite, Admin API/UI, Webmail, ACME/TLS, Watchdog, Docker Compose orchestration.
- **[mxwire](https://github.com/foisalislambd/mxwire)** *(this repo)* — Memory-safe Rust SMTP/LMTP MTA (replaces Postfix): inbound port 25, authenticated submission 587/465, MTA-STS, DANE/TLSA, DKIM signing, disk queue, virtual routing, Milter/mxshield hooks.
- **[mxshield](https://github.com/foisalislambd/mxshield)** — Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, OLE2/OOXML/PDF attachment inspection, ClamAV & Milter engine (replaces Rspamd + Olefy).
- **[dovecrate](https://github.com/foisalislambd/dovecrate)** — IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP, Tantivy FTS mail store (replaces Dovecot).
- **[davbay](https://github.com/foisalislambd/davbay)** — CalDAV & CardDAV server (replaces SOGo DAV).

## 2. Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/mxwire-proto` | RFC 5321/5322 SMTP command parser, FSM, ESMTP extensions (`PIPELINING`, `8BITMIME`, `SIZE`, `SMTPUTF8`, `CHUNKING`/`BDAT`), dot-stuffing, header normalization, bare-newline smuggling guard. |
| `crates/mxwire-tls` | `rustls` (aws-lc-rs) STARTTLS & implicit TLS (SMTPS), MTA-STS (RFC 8461) policy fetcher/cache, DANE/TLSA (RFC 7672) verification, certificate reload. |
| `crates/mxwire-auth` | SASL (`PLAIN`, `LOGIN`, `CRAM-MD5`, `XOAUTH2`), Argon2id password & app-password verification, `PgAuthBackend` (PostgreSQL), Ed25519 & RSA-2048 DKIM signing (RFC 6376). |
| `crates/mxwire-queue` | Crash-safe atomic disk queue, exponential retry scheduler, DSN bounce generator (RFC 3464), queue inspection/flush/delete. |
| `crates/mxwire-server` | Multi-listener async SMTP server (25/465/587), postscreen pregreet guard, greylisting, sliding-window rate limiter, virtual domain/alias/catch-all router, `mxshield` HTTP & Milter hooks, Prometheus `/metrics` & `/healthz` server. |
| `crates/mxwire-client` | Outbound SMTP & LMTP delivery client, MX resolution (`hickory-resolver`), sender-dependent relayhosts, TLS policy enforcement. |
| `crates/mxwire-cli` | `mxwire` binary: `serve`, `queue`, `dkim`, `test-mta-sts` (`check-tls`). |

## 3. Non-Negotiable Engineering & Security Invariants

1. **Zero `unsafe` code:** `#![forbid(unsafe_code)]` is enforced workspace-wide via `[workspace.lints.rust]`.
2. **No panics in production code:** Zero `unwrap()`, `expect()`, `panic!`, `todo!`, or `unimplemented!` in non-test code. Return typed `thiserror` / `anyhow` errors.
3. **Standalone buildability:** Never add sibling path dependencies (e.g., `../mailox`, `../mxshield`). `mxwire` must build, test, and run cleanly as a standalone repository.
4. **Protocol & CVE hardening:**
   - Strictly reject or normalize bare `\n` / `\r` sequences per `bare_newline_policy = "reject"` to prevent SMTP smuggling (CVE-2023-51764 class).
   - Reset SMTP transaction state on `STARTTLS` (prevent plaintext command injection).
   - Enforce `max_line_len`, `max_message_size`, `max_recipients`, `max_connections`, `max_connections_per_ip`, and session/command timeouts.
   - Never log plaintext passwords, SASL credentials, or DKIM private keys.

## 4. Local Development & Quality Gate

Run all four checks before committing or opening a PR:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/check.py --all
```

Live PostgreSQL integration test (requires a running PostgreSQL instance):

```bash
DATABASE_URL=postgres://mxwire:mxwire@127.0.0.1:5432/mxwire_test \
  cargo test -p mxwire-auth --test pg_live -- --ignored --nocapture
```

## 5. Release Process (`VERSION.md` Strict Semver Rule)

Releases are automated by `.github/workflows/release.yml` on push to `main`:

- **Source of truth:** Root `VERSION.md` contains a single strict `X.Y.Z` semver line (e.g. `0.1.0`) and **must match** `[workspace.package].version` in `Cargo.toml`.
- **Strict bump gate:** If `VERSION.md <= latest vX.Y.Z git tag`, CI logs a skip message and exits cleanly without creating a tag, GitHub Release, or GHCR image.
- **Never create git tags manually.** To cut a new release, bump `VERSION.md` and `Cargo.toml` together in a PR/commit to `main`.
- **crates.io Trusted Publishing (OIDC):** `.github/workflows/release.yml` authenticates via `rust-lang/crates-io-auth-action@v1` (`id-token: write`) with no long-lived API token secret and publishes all workspace crates in topological order (`mxwire-auth` -> `mxwire-proto` -> `mxwire-queue` -> `mxwire-tls` -> `mxwire-server` -> `mxwire-client` -> `mxwire-cli`). Keep internal `[workspace.dependencies]` versions in sync with `VERSION.md`.

## 6. Porting & Progress Honesty Rules

1. **`FEATURES.tsv` is the single source of truth** for capability tracking. Never hand-edit `PROGRESS.md` — regenerate it with `python3 tools/progress.py`.
2. **Never mark a feature `done` without real Rust implementation AND passing test(s)** verifying it.
3. **Never delete or shrink tests** to pass `tools/check.py --all`.
4. **Update docs when changing behavior:** Keep `README.md`, `mxwire.example.toml`, and `docs/OPERATIONS.md` accurate to actual CLI flags, config keys, ports, and metrics.
