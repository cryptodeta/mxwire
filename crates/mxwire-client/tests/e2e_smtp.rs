use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use mxwire_client::{
    ClientConfigOptions, ClientError, DsnReport, MxTarget, OutboundMessage, SmtpClient,
    StaticMxResolver,
};
use mxwire_proto::{ForwardPath, ReversePath};
use mxwire_queue::{FsQueueStore, QueueStore};
use mxwire_server::{
    EnvelopeContext, ListenerConfig, ListenerMode, QueueMailSink, ServerConfig, ServerError,
    SmtpServer, SpamFilterHook, SpamVerdict,
};
use mxwire_tls::TlsSecurityLevel;
use tokio::sync::watch;

struct KeywordRejectFilter;

#[async_trait]
impl SpamFilterHook for KeywordRejectFilter {
    async fn inspect(
        &self,
        _ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        let text = String::from_utf8_lossy(raw_message);
        if text.contains("XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X") {
            return Ok(SpamVerdict::Reject {
                code: 550,
                reason: "Blocked by mxshield GTUBE rule".to_string(),
            });
        }
        Ok(SpamVerdict::Accept)
    }
}

#[tokio::test]
async fn end_to_end_localhost_smtp_delivery_and_spam_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
    let sink = Arc::new(QueueMailSink::new(Arc::clone(&store)));

    let server_cfg = ServerConfig {
        hostname: "mx.local.test".to_string(),
        ..ServerConfig::default()
    };
    let server =
        Arc::new(SmtpServer::new(server_cfg, sink).with_spam_filter(Arc::new(KeywordRejectFilter)));

    let (listener, local_addr) =
        SmtpServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
    let listener_cfg = ListenerConfig {
        bind_addr: local_addr,
        mode: ListenerMode::Plain,
        require_auth: false,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn({
        let server = Arc::clone(&server);
        async move { server.serve(listener, listener_cfg, shutdown_rx).await }
    });

    let mut mx = StaticMxResolver::new();
    mx.add_route(
        "example.org",
        vec![MxTarget::new("127.0.0.1", 10, local_addr.port())],
    );

    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "sender.local.test".to_string(),
        tls_level: TlsSecurityLevel::None,
        ..ClientConfigOptions::default()
    })
    .unwrap();

    // 1. Valid email with leading dot line to verify dot-stuffing round-trip
    let raw_body =
        b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: E2E\r\n\r\n.Hello from mxwire!\r\n"
            .to_vec();
    let msg = OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: raw_body.clone(),
    };

    let report = client
        .deliver_via_mx(&mx, "example.org", &msg)
        .await
        .unwrap();
    assert_eq!(report.response_code, 250);
    assert!(!report.tls_used);

    let queued = store.list().await.unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].sender, "alice@example.com");
    assert_eq!(queued[0].recipients, vec!["bob@example.org"]);
    assert_eq!(store.read_body(queued[0].id).await.unwrap(), raw_body);

    // 2. GTUBE spam message rejected with 550 by pluggable anti-spam hook
    let spam = OutboundMessage {
        mail_from: ReversePath::parse("<spammer@bad.test>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: b"Subject: Spam\r\n\r\nXJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\r\n".to_vec(),
    };
    let err = client
        .deliver_via_mx(&mx, "example.org", &spam)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::PermanentSmtp { code: 550, .. }));

    // Verify DSN bounce generation for permanent failure
    let dsn = DsnReport {
        reporting_mta: "mx.local.test".to_string(),
        original_sender: "spammer@bad.test".to_string(),
        failed_recipient: "bob@example.org".to_string(),
        status_code: "5.7.1".to_string(),
        diagnostic_code: err.to_string(),
    };
    let bounce_text = String::from_utf8(dsn.to_rfc5322()).unwrap();
    assert!(bounce_text.contains("report-type=delivery-status"));
    assert!(bounce_text.contains("Status: 5.7.1"));

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}
