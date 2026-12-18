# mxwire Configuration Reference

`mxwire` is configured via a single TOML file (see [`mxwire.example.toml`](../mxwire.example.toml)).

## `[server]`

| Key | Type | Description |
| --- | --- | --- |
| `hostname` | string | FQDN advertised in the `220` banner and `EHLO` responses. |
| `max_message_size` | integer | Maximum accepted message size in bytes (advertised via `SIZE`). |
| `max_recipients` | integer | Maximum `RCPT TO` addresses per transaction. |
| `max_connections` | integer | Global concurrent TCP connection cap. |
| `max_connections_per_ip` | integer | Per-client IP concurrent connection cap. |
| `session_timeout_secs` | integer | Overall session timeout in seconds. |
| `command_timeout_secs` | integer | Per-command / `DATA` line read idle timeout in seconds. |

## `[tls]` (optional)

| Key | Type | Description |
| --- | --- | --- |
| `cert_path` | path | PEM-encoded certificate chain (`fullchain.pem`). |
| `key_path` | path | PEM-encoded private key (`privkey.pem`). |

When `[tls]` is configured, `STARTTLS` is advertised on `starttls` listeners and `implicit_tls` listeners (port 465) perform a TLS handshake immediately upon accept.

## `[[listeners]]`

Repeat this table for each bound socket (e.g., ports 25, 465, 587):

| Key | Type | Description |
| --- | --- | --- |
| `bind` | socket addr | Bind address, e.g. `"0.0.0.0:25"` or `"127.0.0.1:2525"`. |
| `mode` | enum | `"plain"`, `"starttls"`, or `"implicit_tls"`. |
| `require_auth` | bool | Require `AUTH` before `MAIL FROM` (typically `true` on 465/587, `false` on 25). |

## `[queue]`

| Key | Type | Description |
| --- | --- | --- |
| `data_dir` | path | Directory for `FsQueueStore` (`meta/`, `body/`, `tmp/`). |
| `poll_interval_secs` | integer | How frequently `QueueScheduler` scans for due messages. |
| `max_concurrency` | integer | Maximum concurrent outbound delivery workers. |
| `initial_retry_secs` | integer | Delay after the first transient failure. |
| `max_retry_secs` | integer | Cap on exponential retry interval. |
| `backoff_multiplier` | float | Exponential multiplier per retry attempt. |
| `max_age_secs` | integer | Maximum queue lifetime before generating a permanent bounce. |
| `max_attempts` | integer | Maximum delivery attempts before permanent bounce. |

## `[outbound]`

| Key | Type | Description |
| --- | --- | --- |
| `ehlo_domain` | string | Domain sent in outbound `EHLO` commands. |
| `connect_timeout_secs` | integer | TCP/TLS connect timeout. |
| `command_timeout_secs` | integer | Outbound SMTP command/reply timeout. |
| `tls_level` | enum | Default TLS policy: `"none"`, `"may"`, `"encrypt"`, `"dane"`, `"dane_only"`, `"mta_sts"`, `"verify"`. |
| `relay_host` | string (optional) | Optional smarthost relay (`"host:port"`). |

## `[logging]`

| Key | Type | Description |
| --- | --- | --- |
| `level` | string | `tracing` filter directive (`"info"`, `"debug"`, `"mxwire_server=debug,info"`). Overridden by `RUST_LOG`. |
