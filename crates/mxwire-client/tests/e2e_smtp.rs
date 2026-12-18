use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mxwire_auth::{
    compute_cram_md5_digest, verify_dkim, DkimKeyPair, DkimResult, DkimSigner, InMemoryAuthBackend,
    MemoryDnsResolver, RsaDkimKeyPair,
};
use mxwire_client::{
    AuthCredentials, ClientConfigOptions, ClientError, LmtpClient, MxTarget, OutboundMessage,
    QueueDsnBounceHandler, SmtpClient, StaticMxResolver,
};
use mxwire_proto::{ForwardPath, ReversePath};
use mxwire_queue::{
    BounceHandler, DeliveryHandler, DeliveryOutcome, EnqueueRequest, FsQueueStore, QueueScheduler,
    QueueStatus, QueueStore, QueuedMessage, RetryPolicy,
};
use mxwire_server::{
    AuthBackendAdapter, EnvelopeContext, ListenerConfig, ListenerMode, MxShieldHttpFilter,
    QueueMailSink, ServerConfig, ServerError, SmtpServer, SpamFilterHook, SpamVerdict,
    VirtualRouter,
};
use mxwire_tls::{build_client_config_with_roots, build_server_config_from_pem, TlsSecurityLevel};
use rustls::RootCertStore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn make_localhost_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_tls = build_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client_tls = build_client_config_with_roots(roots).unwrap();
    (server_tls, client_tls)
}

#[tokio::test]
async fn e2e_starttls_auth_plain_login_cram_md5_and_queueing() {
    let (server_tls, client_tls) = make_localhost_tls();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth_backend = Arc::new(InMemoryAuthBackend::new());
    auth_backend
        .add_user("alice@example.com", "super-secret", true)
        .await
        .unwrap();

    let router = Arc::new(VirtualRouter::new(true));
    router.add_mailbox("bob@example.org").await;

    let server = Arc::new(
        SmtpServer::new(
            ServerConfig {
                hostname: "mx.test.local".to_string(),
                ..ServerConfig::default()
            },
            sink,
        )
        .with_tls(server_tls)
        .with_authenticator(Arc::new(AuthBackendAdapter::new(auth_backend)))
        .with_recipient_validator(router),
    );

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::StartTls,
            require_auth: true,
            require_tls_for_auth: Some(true),
        },
        shutdown_rx,
    ));

    // 1. Verify AUTH is NOT advertised before STARTTLS, and CRAM-MD5 works after STARTTLS
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 "));

        reader
            .get_mut()
            .write_all(b"EHLO client.test\r\n")
            .await
            .unwrap();
        let mut ehlo_lines = Vec::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            ehlo_lines.push(line.clone());
            if line.starts_with("250 ") {
                break;
            }
        }
        assert!(ehlo_lines.iter().any(|l| l.contains("STARTTLS")));
        assert!(
            !ehlo_lines.iter().any(|l| l.contains("AUTH ")),
            "AUTH must not be advertised before STARTTLS on submission port"
        );

        // Upgrade via STARTTLS
        reader.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 "));

        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&client_tls));
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls_stream = connector
            .connect(server_name, reader.into_inner())
            .await
            .unwrap();
        let mut tls_reader = BufReader::new(tls_stream);

        // Re-EHLO after STARTTLS
        tls_reader
            .get_mut()
            .write_all(b"EHLO client.test\r\n")
            .await
            .unwrap();
        loop {
            line.clear();
            tls_reader.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }

        // Test AUTH CRAM-MD5
        tls_reader
            .get_mut()
            .write_all(b"AUTH CRAM-MD5\r\n")
            .await
            .unwrap();
        line.clear();
        tls_reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("334 "));
        let challenge_b64 = line[4..].trim();
        let challenge = String::from_utf8(B64.decode(challenge_b64).unwrap()).unwrap();
        let digest = compute_cram_md5_digest(&challenge, "super-secret");
        let resp_b64 = B64.encode(format!("alice@example.com {digest}"));
        tls_reader
            .get_mut()
            .write_all(format!("{resp_b64}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        tls_reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("235 "),
            "expected 235 after CRAM-MD5, got {line}"
        );

        tls_reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    }

    // 2. Test SmtpClient with STARTTLS + AUTH PLAIN
    let client = SmtpClient::with_tls_config(
        ClientConfigOptions {
            ehlo_domain: "client.test".to_string(),
            tls_level: TlsSecurityLevel::Verify,
            auth: Some(AuthCredentials {
                username: "alice@example.com".to_string(),
                password: "super-secret".to_string(),
            }),
            ..ClientConfigOptions::default()
        },
        Arc::clone(&client_tls),
    );

    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: STARTTLS\r\n\r\nHello secure world!\r\n".to_vec(),
    };

    let target = MxTarget::new("localhost", 10, addr.port());
    let report = client.deliver_to_target(&target, &msg).await.unwrap();
    assert!(report.tls_used);
    assert_eq!(report.response_code, 250);

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let body = String::from_utf8(store.read_body(queued[0].id).await.unwrap()).unwrap();
    assert!(body.starts_with("Received: from client.test"));
    assert!(body.contains("ESMTPSA"));
    assert!(body.contains("Hello secure world!"));

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2e_implicit_tls_smtps_465_submission() {
    let (server_tls, client_tls) = make_localhost_tls();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let auth_backend = Arc::new(InMemoryAuthBackend::new());
    auth_backend
        .add_user("sender@example.com", "pw-465", false)
        .await
        .unwrap();

    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink)
            .with_tls(server_tls)
            .with_authenticator(Arc::new(AuthBackendAdapter::new(auth_backend))),
    );

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::ImplicitTls,
            require_auth: true,
            require_tls_for_auth: Some(true),
        },
        shutdown_rx,
    ));

    let client = SmtpClient::with_tls_config(
        ClientConfigOptions {
            ehlo_domain: "mua.test".to_string(),
            tls_level: TlsSecurityLevel::Verify,
            auth: Some(AuthCredentials {
                username: "sender@example.com".to_string(),
                password: "pw-465".to_string(),
            }),
            ..ClientConfigOptions::default()
        },
        client_tls,
    );

    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<sender@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<dest@example.org>").unwrap()],
        raw_data: b"Subject: SMTPS 465\r\n\r\nImplicit TLS payload\r\n".to_vec(),
    };

    let report = client
        .deliver_to_target_implicit_tls(&MxTarget::new("localhost", 0, addr.port()), &msg)
        .await
        .unwrap();
    assert!(report.tls_used);
    assert_eq!(report.response_code, 250);
    assert_eq!(store.list().await.unwrap().len(), 1);

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();
}

struct MockRuleFilter;

#[async_trait]
impl SpamFilterHook for MockRuleFilter {
    async fn inspect(
        &self,
        _ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        let text = String::from_utf8_lossy(raw_message);
        if text.contains("VIAGRA-SPAM") {
            Ok(SpamVerdict::Reject {
                code: 550,
                reason: "Blocked by anti-spam rule".to_string(),
            })
        } else {
            Ok(SpamVerdict::AddHeader {
                name: "X-MxShield-Score".to_string(),
                value: "0.1 (clean)".to_string(),
            })
        }
    }
}

#[tokio::test]
async fn e2e_message_filter_reject_add_header_and_mxshield_http_adapter() {
    // Part A: Reject + AddHeader hook
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(
        SmtpServer::new(ServerConfig::default(), sink).with_spam_filter(Arc::new(MockRuleFilter)),
    );

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::Plain,
            require_auth: false,
            require_tls_for_auth: Some(false),
        },
        shutdown_rx,
    ));

    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "sender.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();
    let target = MxTarget::new("127.0.0.1", 10, addr.port());

    let spam_msg = OutboundMessage {
        mail_from: ReversePath::parse("<spammer@evil.test>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<victim@example.org>").unwrap()],
        raw_data: b"Subject: Buy\r\n\r\nVIAGRA-SPAM\r\n".to_vec(),
    };
    let err = client
        .deliver_to_target(&target, &spam_msg)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::PermanentRemote { code: 550, .. }
    ));

    let clean_msg = OutboundMessage {
        mail_from: ReversePath::parse("<friend@good.test>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<victim@example.org>").unwrap()],
        raw_data: b"Subject: Hi\r\n\r\nLegitimate message\r\n".to_vec(),
    };
    client.deliver_to_target(&target, &clean_msg).await.unwrap();
    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    let body = String::from_utf8(store.read_body(queued[0].id).await.unwrap()).unwrap();
    assert!(body.contains("X-MxShield-Score: 0.1 (clean)"));

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();

    // Part B: Live HTTP test for MxShieldHttpFilter against a minimal local TCP HTTP server
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let mock_http = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
        let json = r#"{"action":"quarantine","reason":"suspicious macro"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let shield = MxShieldHttpFilter::new(
        &format!("http://{http_addr}"),
        Duration::from_secs(5),
        false,
        None,
    )
    .unwrap();
    let ctx = EnvelopeContext {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        helo_domain: Some("test".to_string()),
        tls_active: false,
        auth_user: None,
        reverse_path: "a@b.com".to_string(),
        forward_paths: vec!["c@d.com".to_string()],
    };
    let verdict = shield
        .inspect(&ctx, b"Subject: Test\r\n\r\nHello")
        .await
        .unwrap();
    assert_eq!(
        verdict,
        SpamVerdict::Quarantine {
            reason: "suspicious macro".to_string()
        }
    );
    mock_http.await.unwrap();
}

#[tokio::test]
async fn e2e_dkim_outbound_signing_ed25519_and_rsa_over_live_smtp() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));
    let server = Arc::new(SmtpServer::new(ServerConfig::default(), sink));

    let (listener, addr) = SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(Arc::clone(&server).serve(
        listener,
        ListenerConfig {
            bind_addr: addr,
            mode: ListenerMode::Plain,
            require_auth: false,
            require_tls_for_auth: Some(false),
        },
        shutdown_rx,
    ));

    let dns = MemoryDnsResolver::new();
    let ed_key = DkimKeyPair::generate();
    dns.add_txt("ed1._domainkey.example.com", ed_key.dns_txt_record())
        .await;

    let rsa_key = RsaDkimKeyPair::generate(1024).unwrap();
    dns.add_txt(
        "rsa1._domainkey.example.com",
        rsa_key.dns_txt_record().unwrap(),
    )
    .await;

    let target = MxTarget::new("127.0.0.1", 10, addr.port());
    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Signed\r\n\r\nDKIM body\r\n".to_vec(),
    };

    // Ed25519 signed delivery
    let ed_client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mx.example.com".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap()
    .with_dkim_signer(Arc::new(DkimSigner::new("example.com", "ed1", ed_key)));
    ed_client.deliver_to_target(&target, &msg).await.unwrap();

    // RSA-SHA256 signed delivery
    let rsa_client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mx.example.com".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap()
    .with_dkim_signer(Arc::new(DkimSigner::new("example.com", "rsa1", rsa_key)));
    rsa_client.deliver_to_target(&target, &msg).await.unwrap();

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 2);

    let mut verified_selectors = Vec::new();
    for item in queued {
        let raw = store.read_body(item.id).await.unwrap();
        match verify_dkim(&dns, &raw).await {
            DkimResult::Pass { domain, selector } => {
                assert_eq!(domain, "example.com");
                verified_selectors.push(selector);
            }
            other => panic!("expected DKIM Pass, got {other:?}"),
        }
    }
    verified_selectors.sort();
    assert_eq!(verified_selectors, vec!["ed1", "rsa1"]);

    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap().unwrap();
}

struct LiveSmtpDeliveryHandler {
    client: SmtpClient,
    resolver: StaticMxResolver,
}

#[async_trait]
impl DeliveryHandler for LiveSmtpDeliveryHandler {
    async fn deliver(&self, message: &QueuedMessage, body: &[u8]) -> DeliveryOutcome {
        let mail_from = if message.sender.is_empty() {
            ReversePath::Null
        } else {
            ReversePath::parse(&format!("<{}>", message.sender)).unwrap()
        };
        let rcpts = message
            .recipients
            .iter()
            .map(|r| ForwardPath::parse(&format!("<{r}>")).unwrap())
            .collect();
        let dom = message.recipients[0].split_once('@').unwrap().1;
        let outbound = OutboundMessage {
            mail_from,
            rcpt_to: rcpts,
            raw_data: body.to_vec(),
        };
        match self
            .client
            .deliver_via_mx(&self.resolver, dom, &outbound)
            .await
        {
            Ok(_) => DeliveryOutcome::Delivered,
            Err(ClientError::PermanentRemote { code, message }) => {
                DeliveryOutcome::PermanentFailure(format!("{code} {message}"))
            }
            Err(e) => DeliveryOutcome::TransientFailure(e.to_string()),
        }
    }
}

#[tokio::test]
async fn e2e_queue_outbound_delivery_and_5xx_dsn_bounce_generation() {
    // Live mock remote SMTP server that accepts good@remote.test and 550-rejects bad@remote.test
    let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_addr = remote_listener.local_addr().unwrap();

    let mock_remote = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = remote_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 mock.remote.test ESMTP\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            let mut in_data = false;
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        reader
                            .get_mut()
                            .write_all(b"250 2.0.0 OK delivered\r\n")
                            .await
                            .unwrap();
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    reader
                        .get_mut()
                        .write_all(b"250-mock.remote.test\r\n250 8BITMIME\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") {
                    reader
                        .get_mut()
                        .write_all(b"250 2.1.0 OK\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("RCPT TO") {
                    if upper.contains("BAD@REMOTE.TEST") {
                        reader
                            .get_mut()
                            .write_all(b"550 5.1.1 User unknown\r\n")
                            .await
                            .unwrap();
                    } else {
                        reader
                            .get_mut()
                            .write_all(b"250 2.1.5 OK\r\n")
                            .await
                            .unwrap();
                    }
                } else if upper.starts_with("DATA") {
                    in_data = true;
                    reader
                        .get_mut()
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("QUIT") {
                    reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                }
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());

    let ok_msg = store
        .enqueue(EnqueueRequest {
            sender: "alice@local.test".to_string(),
            recipients: vec!["good@remote.test".to_string()],
            body: b"Subject: Good\r\n\r\nHello\r\n".to_vec(),
            client_ip: None,
            auth_user: None,
        })
        .await
        .unwrap();

    let bad_msg = store
        .enqueue(EnqueueRequest {
            sender: "alice@local.test".to_string(),
            recipients: vec!["bad@remote.test".to_string()],
            body: b"Subject: Bad\r\n\r\nWill bounce\r\n".to_vec(),
            client_ip: None,
            auth_user: None,
        })
        .await
        .unwrap();

    let mut resolver = StaticMxResolver::new();
    resolver.add_route(
        "remote.test",
        vec![MxTarget::new("127.0.0.1", 10, remote_addr.port())],
    );
    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mx.local.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();

    let handler = Arc::new(LiveSmtpDeliveryHandler { client, resolver });
    let bounce_handler: Arc<dyn BounceHandler> = Arc::new(QueueDsnBounceHandler::new(
        Arc::clone(&store),
        "mx.local.test",
    ));

    let sched = QueueScheduler::new(
        Arc::clone(&store),
        handler,
        RetryPolicy::default(),
        Duration::from_millis(50),
        4,
    )
    .with_bounce_handler(bounce_handler);

    assert_eq!(sched.process_due_once().await.unwrap(), 2);
    assert_eq!(
        store.get_metadata(ok_msg.id).await.unwrap().status,
        QueueStatus::Delivered
    );
    assert_eq!(
        store.get_metadata(bad_msg.id).await.unwrap().status,
        QueueStatus::Bounced
    );

    // Verify RFC 3464 DSN bounce was enqueued for alice@local.test with null <> sender
    let all = store.list().await.unwrap();
    let dsn = all
        .iter()
        .find(|m| m.sender.is_empty() && m.recipients == vec!["alice@local.test"])
        .expect("DSN bounce message should be enqueued");
    let dsn_raw = String::from_utf8(store.read_body(dsn.id).await.unwrap()).unwrap();
    assert!(dsn_raw.contains("multipart/report; report-type=delivery-status"));
    assert!(dsn_raw.contains("Final-Recipient: rfc822; bad@remote.test"));
    assert!(dsn_raw.contains("550"));

    mock_remote.await.unwrap();
}

#[tokio::test]
async fn e2e_live_lmtp_local_delivery_with_per_recipient_status() {
    let lmtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lmtp_addr = lmtp_listener.local_addr().unwrap();

    let mock_lmtp = tokio::spawn(async move {
        let (stream, _) = lmtp_listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"220 dovecrate.local LMTP ready\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        let mut in_data = false;
        let mut rcpts: Vec<String> = Vec::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            if in_data {
                if line == ".\r\n" {
                    in_data = false;
                    // RFC 2033: one status reply per accepted RCPT TO
                    for r in &rcpts {
                        if r.contains("quota@local.test") {
                            reader
                                .get_mut()
                                .write_all(b"552 5.2.2 Mailbox quota exceeded\r\n")
                                .await
                                .unwrap();
                        } else {
                            reader
                                .get_mut()
                                .write_all(b"250 2.1.5 Delivered to INBOX\r\n")
                                .await
                                .unwrap();
                        }
                    }
                }
                continue;
            }
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("LHLO") {
                reader
                    .get_mut()
                    .write_all(b"250-dovecrate.local\r\n250 ENHANCEDSTATUSCODES\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("MAIL FROM") {
                reader
                    .get_mut()
                    .write_all(b"250 2.1.0 OK\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("RCPT TO") {
                rcpts.push(line.to_ascii_lowercase());
                reader
                    .get_mut()
                    .write_all(b"250 2.1.5 OK\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("DATA") {
                in_data = true;
                reader
                    .get_mut()
                    .write_all(b"354 Go ahead\r\n")
                    .await
                    .unwrap();
            } else if upper.starts_with("QUIT") {
                reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                break;
            }
        }
    });

    let lmtp = LmtpClient::new(
        "mx.local.test",
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<sender@example.com>").unwrap(),
        rcpt_to: vec![
            ForwardPath::parse("<alice@local.test>").unwrap(),
            ForwardPath::parse("<quota@local.test>").unwrap(),
        ],
        raw_data: b"Subject: LMTP\r\n\r\nHello dovecrate!\r\n".to_vec(),
    };

    let report = lmtp.deliver(&lmtp_addr.to_string(), &msg).await.unwrap();
    assert!(!report.all_succeeded());
    assert_eq!(report.statuses.len(), 2);
    assert!(report.statuses[0].accepted);
    assert_eq!(report.statuses[0].code, 250);
    assert!(!report.statuses[1].accepted);
    assert_eq!(report.statuses[1].code, 552);

    mock_lmtp.await.unwrap();
}
