# Mailcow (`postfix-mailcow` + `postfix-tlspol-mailcow`) vs. `mxwire`

In Mailcow (`mailcow-dockerized`), SMTP transport and outbound TLS enforcement are split across two containers:

1. **`postfix-mailcow`** — Postfix (C, multi-daemon process tree: `master`, `smtpd`, `smtp`, `qmgr`, `cleanup`, `bounce`, `pickup`) configured via dozens of `main.cf`/`master.cf` templates and MySQL/MariaDB lookup maps.
2. **`postfix-tlspol-mailcow`** — A separate Go daemon queried by Postfix over a TCP socket map to resolve DANE TLSA and MTA-STS policies.

## How `mxwire` Replaces Both

| Dimension | Mailcow (`postfix` + `postfix-tlspol`) | `mxwire` (Rust) |
| --- | --- | --- |
| Language & Memory Safety | C (Postfix) + Go (`postfix-tlspol`) | 100% safe Rust (`#![forbid(unsafe_code)]`) |
| Concurrency Model | Multi-process fork/prefork daemons | Single async Tokio runtime |
| TLS Implementation | OpenSSL | `rustls` (pure Rust TLS + `ring`) |
| Outbound TLS Policy | Separate `postfix-tlspol` container + socketmap IPC | In-process `mxwire-tls::PolicyEngine` (DANE > MTA-STS) |
| Queue Durability | Filesystem spool directories (`incoming`, `active`, `deferred`) | Atomic `FsQueueStore` (tmp + fsync + rename) + PostgreSQL `SKIP LOCKED` schema |
| Anti-Spam Integration | Milter protocol over TCP to Rspamd | Async `SpamFilterHook` trait (in-process or RPC to `mxshield`) |
| Local Delivery | LMTP over TCP to Dovecot | Async `MailSink` trait (in-process or LMTP to `dovecrate`) |
| Configuration | `main.cf` + `master.cf` + SQL map files | Single strongly-typed `mxwire.toml` |
| Reuse by External Apps | Monolithic daemon only | Reusable crates on Cargo + standalone `mxwire` binary |

## Migration Philosophy

`mxwire` intentionally keeps the battle-tested protocol semantics of Postfix + `postfix-tlspol`:
- **DANE takes precedence over MTA-STS** when DNSSEC-validated TLSA records are published.
- **Submission (465/587) vs. MX (25)** listeners are configured explicitly with independent TLS and `AUTH` requirements.
- **Crash-safe queueing** ensures accepted mail is never lost on power loss or restart.
