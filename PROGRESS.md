# mxwire — Porting & Capability Progress

**Headline Progress: `100.0%`** (`143.0` / `143` weighted capability points)

- **Verified Tests:** `53` passed, `0` failed (`cargo test --workspace`)
- **Features:** `21` active (`19` done, `2` via_crate, `0` partial, `0` todo) · `0` excluded (`na`)
- **Credit Rules:** `done` = 100%, `via_crate` = 100%, `partial` = 40%, `todo` = 0%, `na` = excluded
- **Last Updated:** 2026-12-19 16:08 UTC+6

## Subsystem Breakdown

| Subsystem | Features | Weight | Done | Via Crate | Partial | Todo | Progress |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `smtpd` | 6 | 36 | 6 | 0 | 0 | 0 | **100.0%** |
| `auth` | 1 | 7 | 1 | 0 | 0 | 0 | **100.0%** |
| `tls` | 4 | 29 | 3 | 1 | 0 | 0 | **100.0%** |
| `dns` | 1 | 6 | 0 | 1 | 0 | 0 | **100.0%** |
| `client` | 3 | 22 | 3 | 0 | 0 | 0 | **100.0%** |
| `queue` | 3 | 24 | 3 | 0 | 0 | 0 | **100.0%** |
| `routing` | 2 | 11 | 2 | 0 | 0 | 0 | **100.0%** |
| `milter` | 1 | 8 | 1 | 0 | 0 | 0 | **100.0%** |

## Capability Matrix

| Feature | Subsystem | Wt | Status | RFC | Upstream Reference | Rust File | Tests |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `smtp_command_parser_fsm` | `smtpd` | 8 | `done` | RFC 5321 | `reference/postfix/postfix/src/smtpd/smtpd.c` | `src/proto/command.rs,src/proto/state.rs` | `state_machine_full_transaction_and_starttls_reset,parse_ehlo_and_mail_from_with_esmtp_params,parse_null_reverse_path_and_postmaster` |
| `smtp_pipelining_8bitmime_size` | `smtpd` | 6 | `done` | RFC 2920,RFC 6152,RFC 1870 | `reference/postfix/postfix/src/smtpd/smtpd.c` | `src/proto/extension.rs,src/proto/state.rs,src/server/session.rs` | `e2e_pipelining_8bitmime_smtputf8_and_size,parse_ehlo_and_mail_from_with_esmtp_params` |
| `smtp_chunking_bdat` | `smtpd` | 5 | `done` | RFC 3030 | `reference/postfix/postfix/src/smtpd/smtpd.c` | `src/proto/command.rs,src/proto/state.rs,src/server/session.rs` | `parse_bdat_and_xoauth2_and_chunking_fsm,e2e_chunking_bdat_binary_transfer` |
| `smtp_dot_stuffing_headers` | `smtpd` | 5 | `done` | RFC 5321,RFC 5322 | `reference/postfix/postfix/src/cleanup/cleanup_message.c` | `src/proto/dotstuff.rs,src/server/session.rs` | `dot_stuff_and_unstuff_roundtrip,normalize_headers_adds_missing_message_id_and_date,e2e_chunking_bdat_binary_transfer` |
| `smtp_submission_ports` | `smtpd` | 6 | `done` | RFC 6409,RFC 8314 | `reference/postfix/postfix/src/master` | `src/server/server.rs,src/server/config.rs,src/config.rs` | `e2e_starttls_auth_plain_login_cram_md5_and_queueing,e2e_implicit_tls_smtps_465_submission` |
| `smtp_sasl_auth` | `auth` | 7 | `done` | RFC 4954,RFC 4616 | `reference/postfix/postfix/src/smtpd/smtpd_sasl_proto.c,reference/postfix/postfix/src/xsasl` | `src/server/session.rs,src/auth/auth_backend.rs` | `e2e_starttls_auth_plain_login_cram_md5_and_queueing,argon2id_app_passwords_and_cram_md5_auth_backend,xoauth2_payload_parse_and_backend_verification,e2e_xoauth2_and_sender_login_mismatch` |
| `smtp_postscreen_greylist` | `smtpd` | 6 | `done` | RFC 5321 | `reference/postfix/postfix/src/postscreen,reference/postfix/postfix/src/anvil` | `src/server/server.rs,src/server/ratelimit.rs,src/server/greylist.rs,src/server/session.rs` | `sliding_window_rate_limiter_enforces_ip_and_user_quotas,greylister_defers_first_attempt_and_passes_retry_after_delay,e2e_postscreen_pregreet_and_greylisting` |
| `smtp_starttls_smtps` | `tls` | 7 | `via_crate` | RFC 3207,RFC 8314 | `reference/postfix/postfix/src/tls` | `src/tls/config.rs,src/server/session.rs` | `build_rustls_client_and_server_configs,e2e_starttls_auth_plain_login_cram_md5_and_queueing,e2e_implicit_tls_smtps_465_submission` |
| `mta_sts_policy_fetch_enforce` | `tls` | 8 | `done` | RFC 8461 | `reference/postfix/postfix/src/tls` | `src/tls/mta_sts.rs,src/tls/fetcher.rs,src/tls/policy.rs` | `parse_mta_sts_policy_and_match_wildcards,parse_sts_dns_record,policy_engine_rejects_mismatched_mta_sts_mx` |
| `dane_tlsa_verification` | `tls` | 9 | `done` | RFC 7672,RFC 6698 | `reference/postfix/postfix/src/tls/tls_dane.c` | `src/tls/dane.rs,src/tls/fetcher.rs,src/tls/policy.rs,src/tls/config.rs` | `dane_tlsa_parse_and_verify_sha256,dane_tlsa_spki_3_1_1_and_3_1_2_and_2_1_1_against_real_x509,build_dane_and_opportunistic_client_configs,dane_dnssec_status_enforces_authenticated_ignores_insecure_fails_bogus` |
| `tls_rpt_reporting` | `tls` | 5 | `done` | RFC 8460 | `reference/postfix/postfix/src/tls` | `src/tls/tls_rpt.rs,src/tls/fetcher.rs` | `tls_rpt_parse_and_aggregate_report_json` |
| `dns_mx_a_aaaa_resolution` | `dns` | 6 | `via_crate` | RFC 5321 | `reference/postfix/postfix/src/dns` | `src/client/mx.rs` | `e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation` |
| `outbound_smtp_client` | `client` | 8 | `done` | RFC 5321 | `reference/postfix/postfix/src/smtp/smtp_proto.c,reference/postfix/postfix/src/smtp/smtp_connect.c` | `src/client/client.rs` | `e2e_dkim_outbound_signing_ed25519_and_rsa_over_live_smtp,e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation,e2e_outbound_smtp_connection_pooling` |
| `lmtp_local_delivery_client` | `client` | 6 | `done` | RFC 2033 | `reference/postfix/postfix/src/smtp/lmtp_params.c` | `src/client/lmtp.rs` | `e2e_live_lmtp_local_delivery_with_per_recipient_status` |
| `dkim_outbound_signing` | `client` | 8 | `done` | RFC 6376,RFC 8463 | `reference/postfix/postfix/src/cleanup` | `src/auth/dkim.rs,src/client/client.rs` | `dkim_ed25519_sign_verify_and_tamper_detection,dkim_rsa_sha256_sign_verify_and_tamper_detection,e2e_dkim_outbound_signing_ed25519_and_rsa_over_live_smtp` |
| `persistent_disk_spool` | `queue` | 9 | `done` | RFC 5321 | `reference/postfix/postfix/src/qmgr` | `src/queue/fs_store.rs,src/queue/message.rs` | `fs_queue_enqueue_hold_flush_corrupt_recover_and_stats` |
| `queue_scheduler_retry_backoff` | `queue` | 8 | `done` | RFC 5321 | `reference/postfix/postfix/src/qmgr` | `src/queue/scheduler.rs,src/queue/retry.rs` | `scheduler_defers_and_bounces_with_bounce_handler,scheduler_enforces_per_domain_concurrency_limit` |
| `dsn_bounce_ndr_generation` | `queue` | 7 | `done` | RFC 3464,RFC 3461 | `reference/postfix/postfix/src/bounce/bounce_notify_service.c` | `src/client/dsn.rs,src/queue/message.rs` | `e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation,scheduler_defers_and_bounces_with_bounce_handler,e2e_dsn_full_hdrs_delay_success_and_notify_never` |
| `address_rewriting_aliases` | `routing` | 6 | `done` | RFC 5321 | `reference/postfix/postfix/src/trivial-rewrite` | `src/server/routing.rs,src/client/mx.rs` | `virtual_router_resolves_mailboxes_aliases_catchall_and_relay,transport_map_precedence_and_rules` |
| `milter_v6_client` | `milter` | 8 | `done` | Milter v6 | `reference/postfix/postfix/src/milter/milter8.c` | `src/server/milter.rs` | `e2e_milter_v6_addheader_and_reject` |
| `srs_forwarding_rewrite` | `routing` | 5 | `done` | SRS | `reference/postfix/postfix/src/cleanup` | `src/server/srs.rs` | `srs0_and_srs1_forward_reverse_expiry_and_key_rotation` |
