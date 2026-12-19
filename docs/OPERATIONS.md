# mxwire Operations Guide

Production deployment, configuration, observability, and troubleshooting guide for `mxwire`.

## 1. Configuration & Environment Variables

`mxwire` is configured via a TOML file passed to `mxwire serve --config /etc/mxwire/mxwire.toml` (see [`mxwire.example.toml`](../mxwire.example.toml)).

### Key Configuration Sections

| Section | Purpose |
| --- | --- |
| `[server]` | `hostname`, `max_message_size`, `max_recipients`, `max_connections`, `max_connections_per_ip`, `session_timeout_secs`, `command_timeout_secs`, `max_line_len`, `bare_newline_policy` (`"reject"` recommended) |
| `[tls]` | `cert_path` (PEM fullchain) and `key_path` (PEM private key) |
| `[[listeners]]` | Repeatable listener blocks (`bind`, `mode` = `start_tls` / `implicit_tls`, `require_auth`, `require_tls_for_auth`) |
| `[queue]` | `data_dir`, `poll_interval_secs`, `max_concurrency`, `initial_retry_secs`, `max_retry_secs`, `backoff_multiplier`, `max_age_secs`, `max_attempts` |
| `[outbound]` | `ehlo_domain`, `tls_level` (`"mta_sts"`, `"dane"`, `"opportunistic"`), optional `relay_host` & `[[outbound.sender_relays]]` |
| `[lmtp]` | `target_addr` (e.g. `dovecrate:24`) and `local_domains` |
| `[auth]` | `database_url` for PostgreSQL `mailboxes` + `app_passwords` |
| `[routing]` | `virtual_domains`, `mailboxes`, `aliases`, `catch_alls`, `allow_authenticated_relay` |
| `[mxshield]` | `base_url` (e.g. `http://mxshield:11333`), `timeout_secs`, `fail_open` |
| `[dkim]` | `domain`, `selector`, `algorithm` (`ed25519` or `rsa`), `key_path` |
| `[rate_limit]` | `window_secs`, `max_messages_per_ip`, `max_messages_per_user` |
| `[observability]` | `bind` address for `/healthz` and `/metrics` (default `0.0.0.0:8081`) |

### Environment Variables

| Variable | Description |
| --- | --- |
| `RUST_LOG` | Tracing filter override (e.g. `info,mxwire_server=debug`). Overrides `[logging].level`. |
| `DATABASE_URL` | Used by `cargo test -p mxwire-auth --test pg_live -- --ignored` for live PostgreSQL integration testing. |

## 2. Network Ports

| Port | Direction | Protocol | Notes |
| --- | --- | --- | --- |
| `25/tcp` | Inbound & Outbound | SMTP + STARTTLS | Public MX port; ensure reverse DNS (PTR) matches `[outbound].ehlo_domain`. |
| `587/tcp` | Inbound | Submission + STARTTLS | Requires TLS + SASL AUTH. |
| `465/tcp` | Inbound | SMTPS (Implicit TLS) | Requires implicit TLS + SASL AUTH. |
| `8081/tcp` | Internal | HTTP | `/healthz` and `/metrics`. Do **not** expose publicly. |

## 3. Health Checks & Prometheus Metrics

### Health Check

```bash
curl -fsS http://127.0.0.1:8081/healthz
```

Returns HTTP `200 OK` with JSON status and active counters.

### Prometheus Metrics (`GET /metrics`)

| Metric | Type | Description |
| --- | --- | --- |
| `mxwire_active_connections` | gauge | Current number of active SMTP connections |
| `mxwire_connections_total` | counter | Total SMTP connections accepted |
| `mxwire_messages_accepted_total` | counter | Total messages accepted into queue/sink |
| `mxwire_messages_rejected_total` | counter | Total messages permanently rejected (5xx) |
| `mxwire_messages_deferred_total` | counter | Total messages temporarily deferred (4xx) |
| `mxwire_smuggling_attempts_total` | counter | Bare-newline / SMTP smuggling attempts blocked |

## 4. Deployment

### Docker

The official image runs as unprivileged user `mxwire` (UID `10001`) with a built-in `HEALTHCHECK` on `http://127.0.0.1:8081/healthz`:

```bash
docker run -d --name mxwire --restart unless-stopped \
  -p 25:25 -p 465:465 -p 587:587 -p 127.0.0.1:8081:8081 \
  -v /etc/mxwire/mxwire.toml:/etc/mxwire/mxwire.toml:ro \
  -v /etc/mailox/tls:/etc/mxwire/tls:ro \
  -v /var/lib/mxwire/queue:/var/lib/mxwire/queue \
  ghcr.io/foisalislambd/mxwire:latest
```

### systemd

```ini
[Unit]
Description=mxwire SMTP/LMTP MTA
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=mxwire
Group=mxwire
ExecStart=/usr/local/bin/mxwire serve --config /etc/mxwire/mxwire.toml
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mxwire/queue

[Install]
WantedBy=multi-user.target
```

## 5. Troubleshooting

- **Port 25/465/587 permission denied:** Grant `CAP_NET_BIND_SERVICE` (systemd) or map host ports via Docker.
- **Messages stuck in queue:** Inspect queue state with `mxwire queue list --data-dir /var/lib/mxwire/queue` and check outbound port 25 connectivity and DNS/MTA-STS policy via `mxwire test-mta-sts --domain <target>`.
- **`mxshield` unreachable:** Check `[mxshield].base_url` and `fail_open` setting; confirm `curl http://<mxshield>:11333/v1/health` returns 200.
- **TLS handshake failures:** Verify `cert_path` and `key_path` are readable by UID `10001` (`mxwire`) and contain valid PEM certificates.
