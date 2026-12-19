use mxwire::proto::{
    dot_stuff, dot_unstuff_line, has_bare_newline, normalize_line_endings,
    normalize_message_headers, BodyType, ForwardPath, Mailbox, ReversePath, SessionConfig,
    SmtpCommand, SmtpStateMachine,
};

#[test]
fn real_world_client_interop_quirks() {
    // Mixed-case commands and extensions + extra spaces around FROM:/TO:
    let cmd = SmtpCommand::parse(
        "mAiL   fRoM :   <Alice@Example.COM>   sIzE=512   bOdY=8bItMiMe   sMtPuTf8\r\n",
    )
    .unwrap();
    match cmd {
        SmtpCommand::MailFrom { path, params } => {
            assert_eq!(path.to_string(), "<Alice@example.com>");
            assert_eq!(params.size, Some(512));
            assert_eq!(params.body, Some(BodyType::EightBitMime));
            assert!(params.smtp_utf8);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Empty MAIL FROM:<> bounce envelope with extra spaces and ESMTP params
    let bounce = SmtpCommand::parse("MAIL FROM:  <>  SIZE=128\r\n").unwrap();
    assert!(matches!(
        bounce,
        SmtpCommand::MailFrom {
            path: ReversePath::Null,
            ..
        }
    ));

    // Quoted local-parts (spaces, escaped quotes, angle bracket inside quotes)
    let quoted =
        SmtpCommand::parse(r#"RCPT TO: <"john > \"doe\""@example.com> NOTIFY=FAILURE"#).unwrap();
    match quoted {
        SmtpCommand::RcptTo { path, params } => {
            assert_eq!(path.domain(), Some("example.com"));
            assert_eq!(params.notify.as_deref(), Some("FAILURE"));
        }
        other => panic!("unexpected: {other:?}"),
    }

    // IPv4 and IPv6 domain literals
    let v4 = Mailbox::parse("postmaster@[192.0.2.1]").unwrap();
    assert_eq!(v4.local_part, "postmaster");
    assert_eq!(v4.domain, "[192.0.2.1]");

    let v6 = Mailbox::parse("ops@[IPv6:2001:db8::1]").unwrap();
    assert_eq!(v6.local_part, "ops");
    assert_eq!(v6.domain, "[IPv6:2001:db8::1]");

    // Invalid domain literals rejected cleanly
    assert!(Mailbox::parse("user@[999.0.0.1]").is_err());
    assert!(Mailbox::parse("user@[IPv6:not-an-ipv6]").is_err());
    assert!(Mailbox::parse("user@[192.0.2.1").is_err());
    assert!(Mailbox::parse("user@bad..domain.com").is_err());
}

#[test]
fn bare_newline_detection_and_normalization() {
    assert!(!has_bare_newline(b"EHLO client.test\r\n"));
    assert!(!has_bare_newline(b".\r\n"));
    assert!(has_bare_newline(b"EHLO client.test\n"));
    assert!(has_bare_newline(b"body\r.\n"));
    assert!(has_bare_newline(b"\n.\n"));
    assert!(has_bare_newline(b"foo\rbar\r\n"));
    assert!(has_bare_newline(b"trailing\r"));

    assert_eq!(
        normalize_line_endings(b"line1\nline2\rline3\r\n"),
        b"line1\r\nline2\r\nline3\r\n"
    );
}

#[test]
fn adversarial_oversized_nul_and_malformed_commands() {
    // Oversized command lines (>512, >998, >64KB)
    for len in [513, 1000, 65_536] {
        let huge = format!("EHLO {}\r\n", "a".repeat(len));
        assert!(SmtpCommand::parse(&huge).is_err());
    }

    // NUL bytes in commands and addresses
    assert!(SmtpCommand::parse("EHLO foo\0bar\r\n").is_err());
    assert!(SmtpCommand::parse("MAIL FROM:<a\0b@example.com>\r\n").is_err());
    assert!(Mailbox::parse("a\0b@example.com").is_err());

    // Malformed BDAT sizes
    for bad in [
        "BDAT",
        "BDAT -1",
        "BDAT abc LAST",
        "BDAT 999999999999999999999999999999999 LAST",
        "BDAT 100 NOTLAST",
        "BDAT 100 LAST EXTRA",
    ] {
        assert!(
            SmtpCommand::parse(bad).is_err(),
            "expected error for: {bad}"
        );
    }

    // Unclosed quotes / angle brackets
    assert!(Mailbox::parse("\"unterminated@example.com").is_err());
    assert!(ReversePath::parse("<alice@example.com").is_err());
    assert!(ForwardPath::parse("alice@example.com>").is_err());
}

#[test]
#[allow(clippy::cast_possible_truncation)]
fn deterministic_fuzz_corpus_zero_panics() {
    let seeds: &[&[u8]] = &[
        b"",
        b"\r\n",
        b"\n",
        b"\r",
        b"\0\0\0",
        b"MAIL FROM:<\"a\\\"b\"@example.com> SIZE=0\r\n",
        b"RCPT TO:<user@[IPv6:::1]>\r\n",
        b"BDAT 18446744073709551615 LAST\r\n",
        b"AUTH PLAIN ===not-base64===\r\n",
        b"DATA extra\r\n",
        b"STARTTLS extra\r\n",
        b"..\r\n.\n\r.\r\n",
        b"Subject: test\n\nbody",
        b"\xff\xfe\xfd\x00\x01",
    ];

    let mut state: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut sm = SmtpStateMachine::new(SessionConfig::default(), false);

    for i in 0..1024usize {
        let base = seeds[i % seeds.len()];
        let mut mutated = base.to_vec();
        let ops = (next_u64() % 6) as usize;
        for _ in 0..ops {
            let b = (next_u64() & 0xff) as u8;
            if !mutated.is_empty() && (next_u64() & 1) == 0 {
                let idx = (next_u64() as usize) % mutated.len();
                mutated[idx] = b;
            } else if mutated.len() < 1200 {
                mutated.push(b);
            }
        }

        let _ = has_bare_newline(&mutated);
        let _ = normalize_line_endings(&mutated);
        let _ = dot_stuff(&mutated);
        let _ = dot_unstuff_line(&mutated);
        let _ =
            normalize_message_headers(&mutated, "mx.test", "id", "Thu, 01 Jan 1970 00:00:00 +0000");

        let s = String::from_utf8_lossy(&mutated);
        let _ = Mailbox::parse(&s);
        let _ = ReversePath::parse(&s);
        let _ = ForwardPath::parse(&s);
        if let Ok(cmd) = SmtpCommand::parse(&s) {
            let _ = sm.handle_command(cmd);
        }
    }
}
