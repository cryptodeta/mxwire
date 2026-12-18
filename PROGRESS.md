# mxwire — Porting & Capability Progress

**Headline Progress: `57.9%`** (`82.8` / `143` weighted capability points)

- **Verified Tests:** `28` passed, `0` failed (`cargo test --workspace`)
- **Features:** `21` active (`6` done, `2` via_crate, `9` partial, `4` todo) · `0` excluded (`na`)
- **Credit Rules:** `done` = 100%, `via_crate` = 100%, `partial` = 40%, `todo` = 0%, `na` = excluded
- **Last Updated:** 2026-12-18 20:05 UTC+6

## Subsystem Breakdown

| Subsystem | Features | Weight | Done | Via Crate | Partial | Todo | Progress |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `smtpd` | 6 | 36 | 2 | 0 | 3 | 1 | **57.8%** |
| `auth` | 1 | 7 | 0 | 0 | 1 | 0 | **40.0%** |
| `tls` | 4 | 29 | 1 | 1 | 1 | 1 | **64.1%** |
| `dns` | 1 | 6 | 0 | 1 | 0 | 0 | **100.0%** |
| `client` | 3 | 22 | 2 | 0 | 1 | 0 | **78.2%** |
| `queue` | 3 | 24 | 1 | 0 | 2 | 0 | **62.5%** |
| `routing` | 2 | 11 | 0 | 0 | 1 | 1 | **21.8%** |
| `milter` | 1 | 8 | 0 | 0 | 0 | 1 | **0.0%** |

## Capability Matrix

| Feature | Subsystem | Wt | Status | RFC | Upstream Reference | Rust File | Tests |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `smtp_command_parser_fsm` | `smtpd` | 8 | `done` | RFC 5321 | `reference/postfix/postfix/src/smtpd/smtpd.c` | `crates/mxwire-proto/src/command.rs,crates/mxwire-proto/src/state.rs` | `state_machine_full_transaction_and_starttls_reset,parse_ehlo_and_mail_from_with_esmtp_params,parse_null_reverse_path_and_postmaster` |
| `smtp_pipelining_8bitmime_size` | `smtpd` | 6 | `partial` | RFC 2920,RFC 6152,RFC 1870 | `reference/postfix/postfix/src/smtpd/smtpd.c` | `crates/mxwire-proto/src/extension.rs,crates/mxwire-proto/src/state.rs,crates/mxwire-server/src/session.rs` | `parse_ehlo_and_mail_from_with_esmtp_params` |
| `smtp_chunking_bdat` | `smtpd` | 5 | `todo` | RFC 3030 | `reference/postfix/postfix/src/smtpd/smtpd.c` | - | - |
| `smtp_dot_stuffing_headers` | `smtpd` | 5 | `partial` | RFC 5321,RFC 5322 | `reference/postfix/postfix/src/cleanup/cleanup_message.c` | `crates/mxwire-proto/src/dotstuff.rs,crates/mxwire-server/src/session.rs` | `dot_stuff_and_unstuff_roundtrip` |
| `smtp_submission_ports` | `smtpd` | 6 | `done` | RFC 6409,RFC 8314 | `reference/postfix/postfix/src/master` | `crates/mxwire-server/src/server.rs,crates/mxwire-server/src/config.rs,crates/mxwire-cli/src/config.rs` | `e2e_starttls_auth_plain_login_cram_md5_and_queueing,e2e_implicit_tls_smtps_465_submission` |
| `smtp_sasl_auth` | `auth` | 7 | `partial` | RFC 4954,RFC 4616 | `reference/postfix/postfix/src/smtpd/smtpd_sasl_proto.c,reference/postfix/postfix/src/xsasl` | `crates/mxwire-server/src/session.rs,crates/mxwire-auth/src/auth_backend.rs` | `e2e_starttls_auth_plain_login_cram_md5_and_queueing,argon2id_app_passwords_and_cram_md5_auth_backend` |
| `smtp_postscreen_greylist` | `smtpd` | 6 | `partial` | RFC 5321 | `reference/postfix/postfix/src/postscreen,reference/postfix/postfix/src/anvil` | `crates/mxwire-server/src/server.rs,crates/mxwire-server/src/ratelimit.rs` | `sliding_window_rate_limiter_enforces_ip_and_user_quotas` |
| `smtp_starttls_smtps` | `tls` | 7 | `via_crate` | RFC 3207,RFC 8314 | `reference/postfix/postfix/src/tls,reference/postfix/postfix/src/smtpd/smtpd.c` | `crates/mxwire-server/src/session.rs,crates/mxwire-tls/src/config.rs` | `e2e_starttls_auth_plain_login_cram_md5_and_queueing,e2e_implicit_tls_smtps_465_submission,build_rustls_client_and_server_configs` |
| `mta_sts_policy_fetch_enforce` | `tls` | 8 | `done` | RFC 8461 | `reference/postfix/postfix/src/smtp/smtp_tls_policy.c` | `crates/mxwire-tls/src/mta_sts.rs,crates/mxwire-tls/src/fetcher.rs,crates/mxwire-tls/src/policy.rs` | `parse_mta_sts_policy_and_match_wildcards,parse_sts_dns_record,policy_engine_rejects_mismatched_mta_sts_mx,policy_engine_prefers_dane_over_mta_sts` |
| `dane_tlsa_verification` | `tls` | 9 | `partial` | RFC 7672,RFC 6698 | `reference/postfix/postfix/src/tls/tls_dane.c` | `crates/mxwire-tls/src/dane.rs,crates/mxwire-tls/src/fetcher.rs,crates/mxwire-tls/src/config.rs` | `dane_tlsa_parse_and_verify_sha256,dane_tlsa_spki_3_1_1_and_3_1_2_and_2_1_1_against_real_x509,build_dane_and_opportunistic_client_configs` |
| `tls_rpt_reporting` | `tls` | 5 | `todo` | RFC 8460 | `reference/postfix/postfix/src/tls` | - | - |
| `dns_mx_a_aaaa_resolution` | `dns` | 6 | `via_crate` | RFC 5321 | `reference/postfix/postfix/src/dns/dns_lookup.c` | `crates/mxwire-client/src/mx.rs` | `e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation` |
| `outbound_smtp_client` | `client` | 8 | `partial` | RFC 5321 | `reference/postfix/postfix/src/smtp/smtp_proto.c,reference/postfix/postfix/src/smtp/smtp_connect.c` | `crates/mxwire-client/src/client.rs` | `e2e_dkim_outbound_signing_ed25519_and_rsa_over_live_smtp,e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation` |
| `lmtp_local_delivery_client` | `client` | 6 | `done` | RFC 2033 | `reference/postfix/postfix/src/smtp/smtp_proto.c` | `crates/mxwire-client/src/lmtp.rs` | `e2e_live_lmtp_local_delivery_with_per_recipient_status` |
| `dkim_outbound_signing` | `client` | 8 | `done` | RFC 6376,RFC 8463 | `reference/postfix/postfix/src/cleanup` | `crates/mxwire-auth/src/dkim.rs,crates/mxwire-client/src/client.rs` | `dkim_ed25519_sign_verify_and_tamper_detection,dkim_rsa_sha256_sign_verify_and_tamper_detection,e2e_dkim_outbound_signing_ed25519_and_rsa_over_live_smtp` |
| `persistent_disk_spool` | `queue` | 9 | `done` | RFC 5321 | `reference/postfix/postfix/src/qmgr/qmgr_active.c` | `crates/mxwire-queue/src/fs_store.rs,crates/mxwire-queue/src/message.rs` | `fs_queue_enqueue_hold_flush_corrupt_recover_and_stats` |
| `queue_scheduler_retry_backoff` | `queue` | 8 | `partial` | RFC 5321 | `reference/postfix/postfix/src/qmgr` | `crates/mxwire-queue/src/scheduler.rs,crates/mxwire-queue/src/retry.rs` | `scheduler_defers_and_bounces_with_bounce_handler` |
| `dsn_bounce_ndr_generation` | `queue` | 7 | `partial` | RFC 3464,RFC 3461 | `reference/postfix/postfix/src/bounce/bounce_notify_service.c` | `crates/mxwire-client/src/dsn.rs` | `e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation,scheduler_defers_and_bounces_with_bounce_handler` |
| `address_rewriting_aliases` | `routing` | 6 | `partial` | RFC 5321 | `reference/postfix/postfix/src/trivial-rewrite` | `crates/mxwire-server/src/routing.rs,crates/mxwire-client/src/mx.rs` | `virtual_router_resolves_mailboxes_aliases_catchall_and_relay` |
| `milter_v6_client` | `milter` | 8 | `todo` | Milter v6 | `reference/postfix/postfix/src/milter/milter8.c` | - | - |
| `srs_forwarding_rewrite` | `routing` | 5 | `todo` | SRS | `reference/postfix/postfix/src/cleanup` | - | - |
