# mxwire Architecture

This document details the internal architecture of `mxwire`, its SMTP protocol state machine, crash-safe queue durability model, and TLS/MTA-STS/DANE security pipeline.

## 1. Crate Dependency Graph

```text
mxwire-cli
 ├── mxwire-server
 │    ├── mxwire-proto
 │    ├── mxwire-queue
 │    └── mxwire-tls
 ├── mxwire-client
 │    ├── mxwire-proto
 │    └── mxwire-tls
 └── mxwire-auth
```

Every protocol and policy layer is decoupled from concrete I/O and databases via async traits (`DnsResolver`, `TlsPolicyResolver`, `QueueStore`, `MxResolver`, `Authenticator`, `SpamFilterHook`, `MailSink`). This keeps unit tests deterministic and allows the parent `mailox` suite to wire PostgreSQL, Valkey/Redis, `mxshield`, and `dovecrate` directly in-process.

## 2. SMTP State Machine (`mxwire-proto`)

`SmtpStateMachine` is a pure, transport-agnostic RFC 5321 state machine:

```text
Connected ──(HELO/EHLO)──► Greeted ──(MAIL FROM)──► MailTransaction ──(RCPT TO)──► Recipients ──(DATA)──► Data
    ▲                         │                           │                           │                    │
    │                         └─────────(RSET)────────────┴───────────(RSET)──────────┘                    │
    │                                                                                                      │
    └───────────────────────────────(STARTTLS resets session per RFC 3207 §4.2)────────────────────────────┘
```

Key invariants enforced:
- `STARTTLS` clears all prior session state (`client_domain`, active transaction) and returns the FSM to `Connected`, requiring a fresh `EHLO` over TLS per RFC 3207 §4.2.
- `AUTH` is suppressed in `EHLO` and rejected with `538 5.7.11` when `require_tls_for_auth` is enabled and TLS is not yet active.
- `MAIL FROM` validates declared `SIZE=` against `max_message_size` immediately (`552 5.3.4`) before accepting message data.
- `DATA` enforces RFC 5321 §4.5.2 dot-unstuffing and hard payload size caps during streaming.

## 3. Queue Durability & Crash Recovery (`mxwire-queue`)

`FsQueueStore` guarantees zero partial writes and clean crash recovery on POSIX filesystems:

1. **Body-first atomic persistence**: Raw RFC 5322 bytes are written to `<root>/tmp/<uuid>.tmp`, flushed with `sync_all()`, and atomically renamed to `<root>/body/<id>.eml`.
2. **Metadata commit**: Envelope metadata (`QueuedMessage`) is serialized as JSON, synced in `tmp/`, and atomically renamed to `<root>/meta/<id>.json`. A crash prior to metadata rename leaves no dangling queue entry.
3. **Startup recovery**: On boot, `QueueScheduler::run` invokes `store.recover_in_flight()` to reset any messages left in `InFlight` state back to `Active`.
4. **Exponential backoff & bounce**: Transient `4xx`/network failures defer delivery using `initial_delay * backoff_multiplier^(attempt - 1)` capped at `max_delay`. Exceeding `max_attempts` or `max_age` transitions the item to `Bounced`.
5. **PostgreSQL scaling**: `mxwire_queue::POSTGRES_SCHEMA_SQL` defines a `mxwire_queue` table indexed on `(next_attempt_at) WHERE status IN ('active', 'deferred')` for `FOR UPDATE SKIP LOCKED` multi-worker deployments in `mailox`.

## 4. TLS, MTA-STS, and DANE Security Model (`mxwire-tls`)

`PolicyEngine` replaces Mailcow's separate `postfix-tlspol` Go daemon with an in-process Rust policy resolver:

1. **DANE TLSA precedence (RFC 7672 / RFC 8461 §2)**: If DNSSEC-validated TLSA records exist at `_<port>._tcp.<mx_host>`, DANE takes precedence over MTA-STS and enforces `TlsSecurityLevel::DaneOnly`.
2. **MTA-STS evaluation (RFC 8461)**: If no DANE records exist, the engine consults `MtaStsCache` (respecting `max_age` TTL). Under `mode: enforce`, the target MX hostname must match at least one `mx:` pattern (single-label `*.` wildcard rules per RFC 8461 §4.1), and PKIX-verified TLS is mandatory.
3. **Default fallback**: Domains without DANE or MTA-STS fall back to the operator's configured default security level (typically `may` or `mta_sts`).

## 5. Email Authentication (`mxwire-auth`)

- **SPF (RFC 7208)**: Evaluates `ip4`, `ip6`, `a`, `mx`, `include`, `redirect`, and `all` with strict enforcement of the 10-DNS-lookup limit (`MAX_SPF_DNS_LOOKUPS = 10`).
- **DKIM (RFC 6376 / RFC 8463)**: Generates Ed25519 keys, computes `relaxed/relaxed` canonicalization and SHA-256 body hashes, signs and verifies `DKIM-Signature` headers.
- **DMARC (RFC 7489)**: Parses `_dmarc.<domain>` policies, evaluates strict (`s`) and relaxed (`r`) identifier alignment for SPF and DKIM, and computes the effective disposition (`none`, `quarantine`, `reject`).
