//! Integration tests for JWZ+DSU threading, RFC 5322 deliverability linting, and local rules.

use chrono::{TimeZone, Utc};
use ecclesiamail_core::{
    AccountId, AutomationEngine, CanonicalMessageId, ComposedDraft, DraftAttachment, EmailAddress,
    LintCode, LintError, MAX_REFERENCES_TAIL_IDS, MailboxId, MessageFlags, MessageId,
    MessageRecord, RFC5322_MAX_LINE_OCTETS, Rule, RuleAction, RuleCondition, RuleId, RuleMatchMode,
    SUBJECT_MERGE_WINDOW_MS, SenderDecision, StreamCategory, ThreadGraph, ThreadId,
    ThreadableHeader, build_and_lint_rfc5322, canonical_message_id, normalize_subject,
};

fn make_header(
    id: &str,
    canonical: &str,
    in_reply_to: Option<&str>,
    refs: &[&str],
    subject: &str,
    participants: &[&str],
    date_ms: i64,
) -> ThreadableHeader {
    ThreadableHeader {
        message_id: MessageId::new(id),
        canonical_msg_id: CanonicalMessageId::new(canonical),
        in_reply_to: in_reply_to.map(str::to_owned),
        references: refs.iter().map(|s| (*s).to_owned()).collect(),
        subject: subject.to_owned(),
        from: participants.first().copied().unwrap_or_default().to_owned(),
        participants: participants.iter().map(|s| (*s).to_owned()).collect(),
        date_ms,
    }
}

#[test]
fn normalize_subject_handles_multilingual_prefixes_and_counts() {
    assert_eq!(
        normalize_subject("Re: Quarterly Roadmap"),
        "Quarterly Roadmap"
    );
    assert_eq!(
        normalize_subject("Re[2]: Fwd: Aw: Sv: Odp: Budget Review"),
        "Budget Review"
    );
    assert_eq!(
        normalize_subject("RE(4):   [Fwd:  WG:  Antw:   Launch Plan ] "),
        "Launch Plan"
    );
    assert_eq!(normalize_subject("回复: 转发: 项目进度"), "项目进度");
    assert_eq!(normalize_subject("Re: Fwd:"), "");
}

#[test]
fn canonical_message_id_synthesizes_deterministic_sha256_fallback() {
    let explicit = canonical_message_id(
        Some(" <abc123@example.org> "),
        "alice@example.org",
        1_700_000_000_000,
        "Hello",
    );
    assert_eq!(explicit.as_str(), "abc123@example.org");

    let synth_a = canonical_message_id(None, "Alice@Example.ORG", 1_700_000_000_000, "Re: Hello");
    let synth_b =
        canonical_message_id(Some("   "), "alice@example.org", 1_700_000_000_000, "Hello");
    assert_eq!(synth_a, synth_b);
    assert!(synth_a.as_str().starts_with("synth:"));
    assert_eq!(synth_a.as_str().len(), "synth:".len() + 64);
}

#[test]
fn jwz_breaks_reference_cycle_at_newest_timestamp() {
    // Malformed cycle: m1 (t=100) -> m3 (t=300) -> m2 (t=200) -> m1 (t=100)
    let headers = vec![
        make_header(
            "m1",
            "id1@example.org",
            Some("<id3@example.org>"),
            &["<id3@example.org>"],
            "Cycle Subject",
            &["a@example.org", "b@example.org"],
            100,
        ),
        make_header(
            "m2",
            "id2@example.org",
            Some("<id1@example.org>"),
            &["<id1@example.org>"],
            "Re: Cycle Subject",
            &["b@example.org", "a@example.org"],
            200,
        ),
        make_header(
            "m3",
            "id3@example.org",
            Some("<id2@example.org>"),
            &["<id2@example.org>"],
            "Re: Cycle Subject",
            &["a@example.org", "b@example.org"],
            300,
        ),
    ];

    let graph = ThreadGraph::build(&headers);
    assert_eq!(graph.cycle_breaks(), 1);
    assert_eq!(graph.clusters().len(), 1);
    assert_eq!(graph.clusters()[0].message_ids.len(), 3);

    // Newest node (id3, t=300) must have its parent link severed to break the cycle.
    let node3 = graph
        .node(&CanonicalMessageId::new("id3@example.org"))
        .expect("node 3 present");
    assert!(
        node3.parent.is_none(),
        "cycle must be broken at newest message"
    );

    let node2 = graph
        .node(&CanonicalMessageId::new("id2@example.org"))
        .expect("node 2 present");
    assert_eq!(
        node2.parent.as_ref().map(CanonicalMessageId::as_str),
        Some("id1@example.org")
    );
}

#[test]
fn subject_merge_requires_14_day_window_and_participant_overlap() {
    let day0 = 1_700_000_000_000i64;
    let day10 = day0 + 10 * 24 * 60 * 60 * 1_000;
    let day15 = day0 + SUBJECT_MERGE_WINDOW_MS + 1_000;

    let headers = vec![
        // Anchor message
        make_header(
            "m1",
            "id1@example.org",
            None,
            &[],
            "Weekly Sync",
            &["alice@example.org", "bob@example.org"],
            day0,
        ),
        // Within 14 days AND shares bob@example.org -> MUST merge with m1
        make_header(
            "m2",
            "id2@example.org",
            None,
            &[],
            "Re: Weekly Sync",
            &["bob@example.org", "carol@example.org"],
            day10,
        ),
        // Within 14 days BUT completely disjoint participants -> MUST NOT merge
        make_header(
            "m3",
            "id3@example.org",
            None,
            &[],
            "Weekly Sync",
            &["dave@other.org", "erin@other.org"],
            day0 + 3_600_000,
        ),
        // Shares alice@example.org BUT > 14 days after both m1 and m2 -> MUST NOT merge
        make_header(
            "m4",
            "id4@example.org",
            None,
            &[],
            "Re: Weekly Sync",
            &["alice@example.org", "bob@example.org"],
            day15 + 11 * 24 * 60 * 60 * 1_000,
        ),
    ];

    let graph = ThreadGraph::build(&headers);
    assert_eq!(graph.clusters().len(), 3);
    assert_eq!(
        graph.thread_for_message(&MessageId::new("m1")),
        graph.thread_for_message(&MessageId::new("m2"))
    );
    assert_ne!(
        graph.thread_for_message(&MessageId::new("m1")),
        graph.thread_for_message(&MessageId::new("m3"))
    );
    assert_ne!(
        graph.thread_for_message(&MessageId::new("m1")),
        graph.thread_for_message(&MessageId::new("m4"))
    );
}

#[test]
fn rfc5322_linter_enforces_line_length_multipart_domain_msgid_and_attachment_warning() {
    let long_subject = "Project EcclesiaMail Deliverability Verification With An Exceptionally Long Subject Line That Exceeds Seventy Eight Characters Easily";
    let long_body = "Hi team,\n\nPlease find attached the quarterly summary document.\n\n"
        .to_owned()
        + &"A".repeat(140)
        + "\n> Quoted line with attached file mention";

    let draft = ComposedDraft {
        from: EmailAddress::new(Some("Grace Hopper"), "grace@ecclesiamail.example"),
        to: vec![EmailAddress::new(
            Some("Ada Lovelace"),
            "ada@analytical.example",
        )],
        cc: vec![EmailAddress::bare("team@ecclesiamail.example")],
        bcc: vec![EmailAddress::bare("secret@hidden.example")],
        reply_to: None,
        subject: long_subject.to_owned(),
        body_plain: Some(long_body),
        body_html: None,
        in_reply_to: Some("parent-01@analytical.example".to_owned()),
        references: vec![
            "root-00@analytical.example".to_owned(),
            "parent-01@analytical.example".to_owned(),
        ],
        attachments: Vec::new(),
        timestamp_utc: Some(Utc.with_ymd_and_hms(2026, 12, 22, 18, 30, 0).unwrap()),
        extra_headers: vec![("X-Priority".to_owned(), "3".to_owned())],
    };

    let linted = build_and_lint_rfc5322(&draft).expect("valid draft lints cleanly");

    // Domain-only CSPRNG Message-ID ending with sender domain.
    assert!(linted.message_id.starts_with('<'));
    assert!(linted.message_id.ends_with("@ecclesiamail.example>"));
    assert_eq!(
        linted.message_id.len(),
        1 + 32 + 1 + "ecclesiamail.example".len() + 1
    );

    // Valid RFC 2822 Date header present.
    assert!(
        linted
            .raw_rfc5322
            .contains("Date: Tue, 22 Dec 2026 18:30:00 +0000\r\n")
    );

    // Mandatory multipart/alternative with both text/plain and text/html.
    assert!(linted.raw_rfc5322.contains("multipart/alternative"));
    assert!(
        linted
            .raw_rfc5322
            .contains("Content-Type: text/plain; charset=\"utf-8\"")
    );
    assert!(
        linted
            .raw_rfc5322
            .contains("Content-Type: text/html; charset=\"utf-8\"")
    );

    // Bcc must never leak into wire headers.
    assert!(!linted.raw_rfc5322.contains("secret@hidden.example"));

    // Every single line in the serialized RFC 5322 payload must be <= 78 octets.
    for (idx, line) in linted.raw_rfc5322.split("\r\n").enumerate() {
        assert!(
            line.len() <= RFC5322_MAX_LINE_OCTETS,
            "line {idx} exceeded 78 octets ({}): {line:?}",
            line.len()
        );
    }

    // Forgotten-attachment warning and synthesized HTML info must fire.
    assert!(
        linted
            .warnings
            .iter()
            .any(|w| w.code == LintCode::ForgottenAttachmentMention)
    );
    assert!(
        linted
            .warnings
            .iter()
            .any(|w| w.code == LintCode::SynthesizedHtmlPart)
    );
}

#[test]
fn rfc5322_linter_blocks_header_injection_and_supports_attachments() {
    let bad_draft = ComposedDraft {
        from: EmailAddress::bare("sender@example.org"),
        to: vec![EmailAddress::bare("rcpt@example.org")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: None,
        subject: "Bad\r\nBcc: attacker@evil.example".to_owned(),
        body_plain: Some("hi".to_owned()),
        body_html: Some("<p>hi</p>".to_owned()),
        in_reply_to: None,
        references: Vec::new(),
        attachments: Vec::new(),
        timestamp_utc: None,
        extra_headers: Vec::new(),
    };
    assert!(matches!(
        build_and_lint_rfc5322(&bad_draft),
        Err(LintError::HeaderInjection(_))
    ));

    let with_attachment = ComposedDraft {
        from: EmailAddress::bare("sender@example.org"),
        to: vec![EmailAddress::bare("rcpt@example.org")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: None,
        subject: "Invoice attached".to_owned(),
        body_plain: Some("Please find attached the invoice.".to_owned()),
        body_html: Some("<p>Please find attached the invoice.</p>".to_owned()),
        in_reply_to: None,
        references: Vec::new(),
        attachments: vec![DraftAttachment {
            filename: "invoice.pdf".to_owned(),
            content_type: "application/pdf".to_owned(),
            bytes: vec![0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37],
        }],
        timestamp_utc: None,
        extra_headers: Vec::new(),
    };

    let linted = build_and_lint_rfc5322(&with_attachment).expect("attachment draft builds");
    assert!(linted.raw_rfc5322.contains("multipart/mixed"));
    assert!(linted.raw_rfc5322.contains("filename=\"invoice.pdf\""));
    assert!(
        !linted
            .warnings
            .iter()
            .any(|w| w.code == LintCode::ForgottenAttachmentMention)
    );
    for line in linted.raw_rfc5322.split("\r\n") {
        assert!(line.len() <= RFC5322_MAX_LINE_OCTETS);
    }
}

#[test]
fn automation_engine_respects_priority_and_stop_processing() {
    let msg = MessageRecord {
        id: MessageId::new("msg-1"),
        account_id: AccountId::new("acct-1"),
        thread_id: ThreadId::new("thr-1"),
        canonical_msg_id: CanonicalMessageId::new("msg-1@billing.example"),
        subject: "Monthly Receipt #4421".to_owned(),
        from: EmailAddress::new(Some("Billing"), "receipts@billing.example"),
        to: vec![EmailAddress::bare("user@ecclesiamail.example")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        in_reply_to: None,
        references: Vec::new(),
        date_ms: 1_700_000_000_000,
        received_ms: 1_700_000_000_100,
        snippet: "Thank you for your payment".to_owned(),
        body_plain: Some("Thank you for your payment.".to_owned()),
        body_html: None,
        raw_blob_hash: None,
        size_bytes: 2048,
        flags: MessageFlags::empty(),
        stream_category: StreamCategory::All,
        sender_decision: SenderDecision::Allowed,
        attachments: Vec::new(),
    };

    let rules = vec![
        Rule {
            id: RuleId::new("r-low-priority"),
            name: "Should be skipped after stop".to_owned(),
            enabled: true,
            priority: 20,
            match_mode: RuleMatchMode::All,
            conditions: vec![RuleCondition::SubjectContains("receipt".to_owned())],
            actions: vec![RuleAction::AddFlags(MessageFlags::FLAGGED)],
        },
        Rule {
            id: RuleId::new("r-high-priority"),
            name: "Classify billing receipts".to_owned(),
            enabled: true,
            priority: 5,
            match_mode: RuleMatchMode::All,
            conditions: vec![
                RuleCondition::FromDomainEquals("billing.example".to_owned()),
                RuleCondition::SubjectContains("receipt".to_owned()),
            ],
            actions: vec![
                RuleAction::SetStreamCategory(StreamCategory::Receipts),
                RuleAction::AddMailboxLabel(MailboxId::new("mb-finance")),
                RuleAction::AddFlags(MessageFlags::SEEN),
                RuleAction::StopProcessing,
            ],
        },
    ];

    let engine = AutomationEngine::new(rules);
    let outcome = engine.evaluate(&msg, &[]);

    assert!(outcome.stopped_early);
    assert_eq!(
        outcome.matched_rule_ids,
        vec![RuleId::new("r-high-priority")]
    );
    assert_eq!(outcome.stream_category, Some(StreamCategory::Receipts));
    assert_eq!(outcome.add_labels, vec![MailboxId::new("mb-finance")]);
    assert!(outcome.flags_to_add.contains(MessageFlags::SEEN));
    assert!(!outcome.flags_to_add.contains(MessageFlags::FLAGGED));
}

fn minimal_valid_draft() -> ComposedDraft {
    ComposedDraft {
        from: EmailAddress::new(Some("Sender"), "sender@example.org"),
        to: vec![EmailAddress::new(Some("Recipient"), "rcpt@example.org")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: None,
        subject: "Clean Subject".to_owned(),
        body_plain: Some("Hello".to_owned()),
        body_html: Some("<p>Hello</p>".to_owned()),
        in_reply_to: None,
        references: Vec::new(),
        attachments: Vec::new(),
        timestamp_utc: Some(Utc.with_ymd_and_hms(2026, 12, 22, 18, 30, 0).unwrap()),
        extra_headers: Vec::new(),
    }
}

#[test]
fn rfc5322_linter_rejects_crlf_and_nul_in_every_header_field() {
    for bad in ["ok\r\nBcc: evil@attacker.example", "ok\nevil", "ok\0evil"] {
        // From display_name and address
        let mut d = minimal_valid_draft();
        d.from.display_name = Some(bad.to_owned());
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        let mut d = minimal_valid_draft();
        d.from.address = format!("a{bad}@example.org");
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        // To display_name and address
        let mut d = minimal_valid_draft();
        d.to = vec![EmailAddress::new(Some(bad), "rcpt@example.org")];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));
        let mut d = minimal_valid_draft();
        d.to = vec![EmailAddress::bare(format!("rcpt{bad}@example.org"))];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        // Cc display_name and address
        let mut d = minimal_valid_draft();
        d.cc = vec![EmailAddress::new(Some(bad), "cc@example.org")];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));
        let mut d = minimal_valid_draft();
        d.cc = vec![EmailAddress::bare(format!("cc{bad}@example.org"))];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        // Bcc display_name and address
        let mut d = minimal_valid_draft();
        d.bcc = vec![EmailAddress::new(Some(bad), "bcc@example.org")];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));
        let mut d = minimal_valid_draft();
        d.bcc = vec![EmailAddress::bare(format!("bcc{bad}@example.org"))];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        // Reply-To display_name and address
        let mut d = minimal_valid_draft();
        d.reply_to = Some(EmailAddress::new(Some(bad), "reply@example.org"));
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));
        let mut d = minimal_valid_draft();
        d.reply_to = Some(EmailAddress::bare(format!("reply{bad}@example.org")));
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        // Subject, In-Reply-To, References, Extra headers, Attachment metadata
        let mut d = minimal_valid_draft();
        d.subject = bad.to_owned();
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        let mut d = minimal_valid_draft();
        d.in_reply_to = Some(bad.to_owned());
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        let mut d = minimal_valid_draft();
        d.references = vec![bad.to_owned()];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        let mut d = minimal_valid_draft();
        d.extra_headers = vec![("X-Custom".to_owned(), bad.to_owned())];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));

        let mut d = minimal_valid_draft();
        d.attachments = vec![DraftAttachment {
            filename: bad.to_owned(),
            content_type: "application/pdf".to_owned(),
            bytes: vec![1, 2, 3],
        }];
        assert!(matches!(
            build_and_lint_rfc5322(&d),
            Err(LintError::HeaderInjection(_))
        ));
    }
}

#[test]
fn rfc5322_linter_never_rfc2047_encodes_structured_headers_and_uses_rfc2231_for_filenames() {
    let long_addr =
        "very-long-mailbox-local-part-exceeding-seventy-eight-octets-1234567890@sub.example.org";
    let long_msgid = "extremely-long-message-identifier-exceeding-78-octets-abcdef01234567890123456789@example.org";

    let draft = ComposedDraft {
        from: EmailAddress::new(Some("Élodie Müller"), "elodie@example.org"),
        to: vec![EmailAddress::new(Some("محمد العلي"), long_addr)],
        cc: vec![EmailAddress::bare("team@example.org")],
        bcc: Vec::new(),
        reply_to: None,
        subject: "Quartalsbericht - Überblick".to_owned(),
        body_plain: Some("Attached report.".to_owned()),
        body_html: Some("<p>Attached report.</p>".to_owned()),
        in_reply_to: Some(long_msgid.to_owned()),
        references: vec![long_msgid.to_owned()],
        attachments: vec![DraftAttachment {
            filename: "rapport_financier_annuel_2026_édition_complète_vérifiée.pdf".to_owned(),
            content_type: "application/pdf".to_owned(),
            bytes: vec![0x25, 0x50, 0x44, 0x46],
        }],
        timestamp_utc: Some(Utc.with_ymd_and_hms(2026, 12, 22, 18, 30, 0).unwrap()),
        extra_headers: Vec::new(),
    };

    let linted = build_and_lint_rfc5322(&draft).expect("lint succeeds");
    let raw = &linted.raw_rfc5322;

    // Angle-bracketed addr-spec MUST remain raw (never RFC 2047 encoded), while display name IS encoded.
    assert!(raw.contains(&format!("<{long_addr}>")));
    assert!(raw.contains("<elodie@example.org>"));
    assert!(raw.contains("=?UTF-8?B?"));

    // Structured Message-ID, In-Reply-To, References, Content-Type, Content-Disposition MUST NOT
    // contain RFC 2047 encoded-words.
    assert!(raw.contains(&format!("<{long_msgid}>")));
    for section_hdr in [
        "Message-ID:",
        "In-Reply-To:",
        "References:",
        "Content-Type:",
        "Content-Disposition:",
    ] {
        let mut lines = raw.split("\r\n").peekable();
        while let Some(line) = lines.next() {
            if line.starts_with(section_hdr) {
                let mut unfolded = line.to_owned();
                while let Some(&next) = lines.peek() {
                    if next.starts_with(' ') || next.starts_with('\t') {
                        unfolded.push_str(next);
                        lines.next();
                    } else {
                        break;
                    }
                }
                assert!(
                    !unfolded.contains("=?UTF-8?"),
                    "structured header must never use RFC 2047: {unfolded}"
                );
            }
        }
    }

    // Non-ASCII long attachment filename uses RFC 2231 `filename*0*=UTF-8''...`
    assert!(
        raw.contains("filename*0*=UTF-8''") || raw.contains("filename*=UTF-8''"),
        "expected RFC 2231 filename parameter in Content-Disposition"
    );
}

#[test]
fn angle_bracket_normalization_eliminates_double_brackets_and_caps_references_and_strips_bcc() {
    let mut refs = Vec::new();
    for i in 0..35 {
        // Mix malformed single-sided and double angle brackets.
        let raw_id = match i % 4 {
            0 => format!("<ref-{i:02}@example.org"),
            1 => format!("ref-{i:02}@example.org>"),
            2 => format!("<<ref-{i:02}@example.org>>"),
            _ => format!("  ref-{i:02}@example.org  "),
        };
        refs.push(raw_id);
    }

    let draft = ComposedDraft {
        from: EmailAddress::bare("sender@example.org"),
        to: vec![EmailAddress::bare("rcpt@example.org")],
        cc: Vec::new(),
        bcc: vec![EmailAddress::new(Some("Hidden"), "hidden-bcc@example.org")],
        reply_to: None,
        subject: "Deep thread".to_owned(),
        body_plain: Some("Reply body".to_owned()),
        body_html: Some("<p>Reply body</p>".to_owned()),
        in_reply_to: Some("<parent-missing-close@example.org".to_owned()),
        references: refs,
        attachments: Vec::new(),
        timestamp_utc: Some(Utc.with_ymd_and_hms(2026, 12, 22, 18, 30, 0).unwrap()),
        extra_headers: vec![
            ("Bcc".to_owned(), "extra-bcc@example.org".to_owned()),
            (
                "Resent-Bcc".to_owned(),
                "extra-resent-bcc@example.org".to_owned(),
            ),
        ],
    };

    let linted = build_and_lint_rfc5322(&draft).expect("lints cleanly");
    let raw = &linted.raw_rfc5322;

    // Never produces `<<...` or `...>>`.
    assert!(!raw.contains("<<"), "double opening angle bracket leaked");
    assert!(!raw.contains(">>"), "double closing angle bracket leaked");
    assert!(raw.contains("In-Reply-To: <parent-missing-close@example.org>\r\n"));

    // Extract unfolded References header and verify root + 20 most recent IDs = 21 total.
    let mut lines = raw.split("\r\n").peekable();
    let mut unfolded_refs = String::new();
    while let Some(line) = lines.next() {
        if let Some(rest) = line.strip_prefix("References:") {
            unfolded_refs.push_str(rest.trim());
            while let Some(&next) = lines.peek() {
                if next.starts_with(' ') || next.starts_with('\t') {
                    unfolded_refs.push(' ');
                    unfolded_refs.push_str(next.trim());
                    lines.next();
                } else {
                    break;
                }
            }
            break;
        }
    }
    let ref_ids: Vec<&str> = unfolded_refs.split_ascii_whitespace().collect();
    assert_eq!(ref_ids.len(), 1 + MAX_REFERENCES_TAIL_IDS);
    assert_eq!(ref_ids[0], "<ref-00@example.org>");
    assert_eq!(ref_ids[1], "<ref-15@example.org>");
    assert_eq!(ref_ids[MAX_REFERENCES_TAIL_IDS], "<ref-34@example.org>");

    // Bcc must never leak into raw_rfc5322 from either `bcc` or `extra_headers`.
    assert!(!raw.to_ascii_lowercase().contains("bcc:"));
    assert!(!raw.contains("hidden-bcc@example.org"));
    assert!(!raw.contains("extra-bcc@example.org"));
    assert!(!raw.contains("extra-resent-bcc@example.org"));

    // Threading `canonical_message_id` also strips one-sided and double angle brackets cleanly.
    assert_eq!(
        canonical_message_id(Some("<unclosed@example.org"), "a@b.c", 1, "S").as_str(),
        "unclosed@example.org"
    );
    assert_eq!(
        canonical_message_id(Some("<<doubled@example.org>>"), "a@b.c", 1, "S").as_str(),
        "doubled@example.org"
    );
}

#[test]
fn mailbox_role_spam_and_message_flags_roundtrip_cleanly() {
    use std::str::FromStr as _;

    use ecclesiamail_core::MailboxRole;

    assert_eq!(MailboxRole::Spam.as_str(), "spam");
    assert_eq!(MailboxRole::Spam.to_string(), "spam");
    assert_eq!(MailboxRole::from_str("spam"), Ok(MailboxRole::Spam));
    let json = serde_json::to_string(&MailboxRole::Spam).expect("serialize spam role");
    assert_eq!(json, "\"spam\"");
    assert_eq!(
        serde_json::from_str::<MailboxRole>(&json).expect("deserialize spam role"),
        MailboxRole::Spam
    );

    let mut flags = MessageFlags::empty();
    assert!(flags.is_empty());
    flags |= MessageFlags::SEEN | MessageFlags::FLAGGED;
    assert!(flags.is_seen());
    assert!(flags.is_flagged());
    assert!(!flags.is_deleted());
    flags.insert(MessageFlags::ENCRYPTED);
    assert!(flags.contains(MessageFlags::SEEN | MessageFlags::ENCRYPTED));
    flags.remove(MessageFlags::FLAGGED);
    assert!(!flags.is_flagged());
    assert_eq!(
        flags.difference(MessageFlags::SEEN),
        MessageFlags::ENCRYPTED
    );
    // Undefined upper bits are truncated safely.
    let truncated = MessageFlags::from_bits_truncate(u32::MAX);
    assert_eq!(truncated.bits(), (1 << 12) - 1);
}
