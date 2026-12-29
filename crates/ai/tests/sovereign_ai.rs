//! Integration tests for consent-gated sovereign AI classifiers, Follow-Up Guard, Voice Profile,
//! NL-to-Tantivy query compilation, air-gapped BYOK enforcement, and 30-second SLM idle unload.

use std::path::PathBuf;

use chrono::{Duration, NaiveDate, TimeZone, Utc};
use ecclesiamail_ai::{
    AiError, AiPrivacyMode, AuthVerdict, ByokClient, ByokConsentToken, ByokOperation, ByokProvider,
    ByokRequest, DEFAULT_IDLE_UNLOAD_MS, FollowUpConfig, FollowUpGuard, FollowUpUrgency,
    MIN_DESKTOP_RAM_BYTES, MessageSignals, RiskLevel, SentSnapshot, SlmError, SlmPackManager,
    SlmState, ToneBand, VerifiedSlmPack, VoiceProfile, classify_stream, compile_nl_query,
    extract_deadlines_and_actions, score_spam_phishing,
};
use ecclesiamail_core::{MessageId, StreamCategory, ThreadId};

#[test]
fn byok_enforces_strict_air_gap_by_default_and_redacts_secrets() {
    let secret = "sk-test-super-secret-key-9999";
    let mut client = ByokClient::new(ByokProvider::OpenAi, secret.to_owned());
    let debug_text = format!("{client:?}");
    assert!(
        !debug_text.contains(secret),
        "Debug output must redact API keys"
    );

    let req = ByokRequest {
        operation: ByokOperation::Summarize,
        model: "gpt-4o-mini".to_owned(),
        system_prompt: "Summarize concisely.".to_owned(),
        user_prompt: "Thread content".to_owned(),
        max_tokens: 128,
    };

    // Default AirGapped refuses before touching network.
    assert_eq!(
        client.prepare_call(&req),
        Err(AiError::AirGapBlocked(AiPrivacyMode::AirGapped))
    );

    // LocalSlmPackOnly also refuses cloud calls.
    client = client.with_privacy_policy(AiPrivacyMode::LocalSlmPackOnly, None);
    assert_eq!(
        client.prepare_call(&req),
        Err(AiError::AirGapBlocked(AiPrivacyMode::LocalSlmPackOnly))
    );

    // Explicit mode without consent token refuses.
    client = client.with_privacy_policy(AiPrivacyMode::ByokWithExplicitConsent, None);
    assert!(matches!(
        client.prepare_call(&req),
        Err(AiError::ConsentRequired { .. })
    ));

    // Consent granted only for DraftAssist still refuses Summarize.
    let partial_consent = ByokConsentToken {
        provider: ByokProvider::OpenAi,
        granted_at_ms: 1_700_000_000_000,
        allowed_operations: vec![ByokOperation::DraftAssist],
        active: true,
    };
    client = client.with_privacy_policy(
        AiPrivacyMode::ByokWithExplicitConsent,
        Some(partial_consent),
    );
    assert!(matches!(
        client.prepare_call(&req),
        Err(AiError::ConsentRequired { .. })
    ));

    // Matching active consent prepares an HTTPS call cleanly.
    let full_consent = ByokConsentToken {
        provider: ByokProvider::OpenAi,
        granted_at_ms: 1_700_000_000_000,
        allowed_operations: vec![ByokOperation::Summarize],
        active: true,
    };
    client = client.with_privacy_policy(AiPrivacyMode::ByokWithExplicitConsent, Some(full_consent));
    let prepared = client.prepare_call(&req).expect("consented call prepares");
    assert!(prepared.url.starts_with("https://"));

    // Revoking immediately restores AirGapped posture.
    client.revoke_consent();
    assert_eq!(
        client.prepare_call(&req),
        Err(AiError::AirGapBlocked(AiPrivacyMode::AirGapped))
    );
}

#[test]
fn classifiers_score_phishing_categorize_streams_and_extract_deadlines() {
    let phish = MessageSignals {
        from_address: "security@bank-alerts.example".to_owned(),
        reply_to: Some("collector@evil-drop.invalid".to_owned()),
        subject: "Account suspended - verify your account".to_owned(),
        body_plain: "Urgent: confirm your identity immediately or lose access.".to_owned(),
        body_urls: vec!["https://xn--pypal-4ve.com/login".to_owned()],
        attachment_names: vec!["statement.pdf.exe".to_owned()],
        auth: AuthVerdict::default(),
        ..MessageSignals::default()
    };
    let verdict = score_spam_phishing(&phish);
    assert_eq!(verdict.level, RiskLevel::HighRiskPhishing);
    assert!(verdict.score >= 80);

    let receipt = MessageSignals {
        from_address: "billing@airline.example".to_owned(),
        subject: "Your Boarding Pass and E-Ticket".to_owned(),
        body_plain: "Flight confirmation attached.".to_owned(),
        auth: AuthVerdict {
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
        },
        ..MessageSignals::default()
    };
    let stream = classify_stream(&receipt);
    assert_eq!(stream.category, StreamCategory::Receipts);
    assert!(stream.is_ticket_or_receipt);

    let (deadlines, actions) = extract_deadlines_and_actions(
        "Please review the updated contract and send comments by Friday. Could you confirm receipt?",
    );
    assert_eq!(deadlines.len(), 1);
    assert!(deadlines[0].phrase.to_ascii_lowercase().contains("friday"));
    assert_eq!(actions.len(), 2);
    assert!(actions[0].has_deadline);
}

#[test]
fn follow_up_guard_detects_overdue_unanswered_commitments() {
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let guard = FollowUpGuard::new(FollowUpConfig::default());

    let snapshots = vec![
        SentSnapshot {
            message_id: MessageId::new("m1"),
            thread_id: ThreadId::new("t1"),
            recipient: "sarah@example.com".to_owned(),
            subject: "Q4 Contract Sign-Off".to_owned(),
            body_plain: "Please confirm the revised figures by Friday.".to_owned(),
            sent_at: now - Duration::hours(96),
            has_reply: false,
        },
        SentSnapshot {
            message_id: MessageId::new("m2"),
            thread_id: ThreadId::new("t2"),
            recipient: "alex@example.com".to_owned(),
            subject: "Replied thread".to_owned(),
            body_plain: "Can you send the deck?".to_owned(),
            sent_at: now - Duration::hours(120),
            has_reply: true,
        },
        SentSnapshot {
            message_id: MessageId::new("m3"),
            thread_id: ThreadId::new("t3"),
            recipient: "sam@example.com".to_owned(),
            subject: "FYI update".to_owned(),
            body_plain: "Sharing the weekly build notes for reference.".to_owned(),
            sent_at: now - Duration::hours(100),
            has_reply: false,
        },
    ];

    let alerts = guard.evaluate(&snapshots, now);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].thread_id, ThreadId::new("t1"));
    assert_eq!(alerts[0].urgency, FollowUpUrgency::High);
}

#[test]
fn voice_profile_captures_local_sent_style() {
    let formal_corpus = [
        "Dear Dr. Okafor,\n\nThank you for sending the finalized proposal documents for the upcoming review cycle. We will circulate our detailed observations before the committee convenes.\n\nKind regards,\nAbel",
        "Dear Committee,\n\nPlease find the revised governance schedule attached for your review prior to Monday's formal session.\n\nKind regards,\nAbel",
    ];
    let profile = VoiceProfile::from_sent_corpus(&formal_corpus);
    assert_eq!(profile.sample_count, 2);
    assert_eq!(profile.preferred_greeting.as_deref(), Some("Dear"));
    assert_eq!(profile.preferred_signoff.as_deref(), Some("Kind regards"));
    assert_eq!(profile.tone, ToneBand::FormalExecutive);
    assert!(profile.format_style_guidance().contains("Kind regards"));
}

#[test]
fn nl_query_compiles_natural_language_into_tantivy_predicates() {
    let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
    let compiled = compile_nl_query("invoices from Sarah last month with PDF", today);
    assert_eq!(compiled.from, vec!["sarah"]);
    assert!(compiled.has_attachment);
    assert_eq!(compiled.after_date, NaiveDate::from_ymd_opt(2026, 11, 1));
    assert_eq!(compiled.before_date, NaiveDate::from_ymd_opt(2026, 12, 1));
    assert_eq!(
        compiled.tantivy_query,
        "from:sarah has:attachment after:2026-11-01 before:2026-12-01 invoices pdf"
    );

    let unread_recent = compile_nl_query("show me unread messages to bob last 7 days", today);
    assert_eq!(unread_recent.to, vec!["bob"]);
    assert_eq!(unread_recent.is_unread, Some(true));
    assert_eq!(
        unread_recent.after_date,
        NaiveDate::from_ymd_opt(2026, 12, 16)
    );
}

#[test]
fn slm_pack_enforces_16gb_ram_gate_and_30s_idle_auto_unload() {
    let verified_pack = VerifiedSlmPack {
        pack_id: "local-slm-q4".to_owned(),
        version: "0.1.0".to_owned(),
        verified_sha256_hex: "a".repeat(64),
        weights_path: PathBuf::from("packs/local-slm-q4.gguf"),
        estimated_ram_bytes: 2_200_000_000,
    };

    // 8 GiB machine is refused.
    let mut low_ram = SlmPackManager::new(8 * 1024 * 1024 * 1024);
    assert!(matches!(
        low_ram.load(&verified_pack, 1_000),
        Err(SlmError::InsufficientSystemRam { .. })
    ));

    // Unverified digest is refused even on a 32 GiB workstation.
    let mut manager = SlmPackManager::new(MIN_DESKTOP_RAM_BYTES * 2);
    let mut bad_pack = verified_pack.clone();
    bad_pack.verified_sha256_hex = "not-a-digest".to_owned();
    assert!(matches!(
        manager.load(&bad_pack, 1_000),
        Err(SlmError::UnverifiedPack(_))
    ));

    // Valid verified pack loads and stays resident until 30s idle.
    manager
        .load(&verified_pack, 1_000)
        .expect("loads on 32 GiB");
    assert_eq!(manager.resident_bytes(), 2_200_000_000);
    assert!(!manager.evict_if_idle(1_000 + DEFAULT_IDLE_UNLOAD_MS - 1));
    assert!(matches!(manager.state(), SlmState::Loaded { .. }));

    // Touch resets countdown; 30s after touch triggers automatic unload back to 0 bytes.
    manager.touch(20_000).expect("touch succeeds");
    assert!(!manager.evict_if_idle(49_999));
    assert!(manager.evict_if_idle(50_000));
    assert_eq!(manager.state(), &SlmState::Unloaded);
    assert_eq!(manager.resident_bytes(), 0);
}

#[test]
fn byok_validate_endpoint_rejects_userinfo_host_spoofing_and_enforces_loopback() {
    let req = ByokRequest {
        operation: ByokOperation::Summarize,
        model: "llama3.2".to_owned(),
        system_prompt: "Summarize.".to_owned(),
        user_prompt: "Hello.".to_owned(),
        max_tokens: 64,
    };

    let ollama_consent = ByokConsentToken {
        provider: ByokProvider::OllamaLocal,
        granted_at_ms: 1_700_000_000_000,
        allowed_operations: vec![ByokOperation::Summarize],
        active: true,
    };

    // Userinfo spoofing against Ollama loopback check must be rejected.
    for spoofed in [
        "http://localhost:11434@attacker.example/api/chat",
        "http://127.0.0.1:11434@attacker.example/api/chat",
        "http://user:pass@localhost:11434/api/chat",
        "http://attacker.example:11434/api/chat",
        "ftp://localhost:11434/api/chat",
    ] {
        let client = ByokClient::new(ByokProvider::OllamaLocal, String::new())
            .with_endpoint(spoofed)
            .with_privacy_policy(
                AiPrivacyMode::ByokWithExplicitConsent,
                Some(ollama_consent.clone()),
            );
        assert!(
            matches!(client.prepare_call(&req), Err(AiError::InsecureEndpoint(_))),
            "Ollama endpoint {spoofed:?} must be rejected"
        );
    }

    // Valid loopback Ollama endpoints (IPv4, localhost, IPv6) succeed.
    for valid_local in [
        "http://127.0.0.1:11434/api/chat",
        "http://localhost:11434/api/chat",
        "http://[::1]:11434/api/chat",
        "https://localhost:11434/api/chat",
    ] {
        let client = ByokClient::new(ByokProvider::OllamaLocal, String::new())
            .with_endpoint(valid_local)
            .with_privacy_policy(
                AiPrivacyMode::ByokWithExplicitConsent,
                Some(ollama_consent.clone()),
            );
        assert!(
            client.prepare_call(&req).is_ok(),
            "valid loopback Ollama endpoint {valid_local:?} should succeed"
        );
    }

    let remote_consent = ByokConsentToken {
        provider: ByokProvider::OpenAi,
        granted_at_ms: 1_700_000_000_000,
        allowed_operations: vec![ByokOperation::Summarize],
        active: true,
    };

    // Remote providers must reject embedded credentials, non-HTTPS, and malformed URLs.
    for bad_remote in [
        "https://user:pass@api.example.com/v1",
        "https://user@api.example.com/v1",
        "http://api.example.com/v1",
        "https://api.example.com/v1 extra",
    ] {
        let client = ByokClient::new(ByokProvider::OpenAi, "sk-test-valid".to_owned())
            .with_endpoint(bad_remote)
            .with_privacy_policy(
                AiPrivacyMode::ByokWithExplicitConsent,
                Some(remote_consent.clone()),
            );
        assert!(
            matches!(client.prepare_call(&req), Err(AiError::InsecureEndpoint(_))),
            "remote endpoint {bad_remote:?} must be rejected"
        );
    }
}
