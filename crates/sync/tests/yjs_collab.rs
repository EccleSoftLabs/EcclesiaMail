//! Integration tests for E2EE Yjs (`yrs`) live shared drafting convergence,
//! tampered/cross-draft AAD rejection, and structural exclusion of Team Notes from outbound MIME.

use chrono::{TimeZone as _, Utc};
use ecclesiamail_sync::SyncError;
use ecclesiamail_sync::collab::{SharedDraftSession, TeamNotesStore};

#[test]
fn yjs_e2ee_concurrent_draft_convergence_and_aad_integrity() {
    let shared_key = [0x42u8; 32];
    let wrong_key = [0x99u8; 32];
    let now = Utc.with_ymd_and_hms(2026, 12, 22, 15, 0, 0).unwrap();

    // Two offline teammates edit the same shared draft concurrently
    let alice = SharedDraftSession::new("draft-q4-board", 101, 1);
    let bob = SharedDraftSession::new("draft-q4-board", 202, 1);

    alice.insert_subject(0, "Q4 Board Memo");
    alice.insert_body(0, "Dear Board,\n");

    // Sync initial state Alice -> Bob via E2EE Yjs frame
    let init_frame = alice
        .export_encrypted_delta(None, "alice@team.org", &shared_key, now)
        .expect("alice exports encrypted state");

    // Ciphertext must never contain plaintext draft words
    assert!(
        !init_frame.ciphertext_b64.contains("Board"),
        "E2EE CRDT ciphertext leaked plaintext"
    );

    // Wrong key fails authentication
    assert!(matches!(
        bob.apply_encrypted_delta(&init_frame, &wrong_key),
        Err(SyncError::Crypto(_))
    ));

    // Different draft_id fails AAD scope validation
    let other_draft = SharedDraftSession::new("draft-other", 303, 1);
    assert!(matches!(
        other_draft.apply_encrypted_delta(&init_frame, &shared_key),
        Err(SyncError::Crypto(_))
    ));

    // Legitimate peer decrypts and applies initial state
    bob.apply_encrypted_delta(&init_frame, &shared_key)
        .expect("bob applies initial frame");
    assert_eq!(bob.subject_text(), "Q4 Board Memo");

    // Concurrent edits while disconnected
    let sv_alice = alice.encode_state_vector();
    let sv_bob = bob.encode_state_vector();

    alice.insert_body(alice.body_text().len() as u32, "Revenue grew 32%.\n");
    bob.insert_body(bob.body_text().len() as u32, "Margin expanded 4%.\n");

    let delta_from_alice = alice
        .export_encrypted_delta(Some(&sv_bob), "alice@team.org", &shared_key, now)
        .expect("alice delta");
    let delta_from_bob = bob
        .export_encrypted_delta(Some(&sv_alice), "bob@team.org", &shared_key, now)
        .expect("bob delta");

    // Apply in opposite orders on both peers and verify exact CRDT convergence
    bob.apply_encrypted_delta(&delta_from_alice, &shared_key)
        .expect("bob merges alice");
    alice
        .apply_encrypted_delta(&delta_from_bob, &shared_key)
        .expect("alice merges bob");

    assert_eq!(alice.body_text(), bob.body_text());
    assert!(alice.body_text().contains("Revenue grew 32%."));
    assert!(alice.body_text().contains("Margin expanded 4%."));
}

#[test]
fn team_notes_can_never_leak_into_serialized_outbound_rfc5322_mime() {
    let now = Utc.with_ymd_and_hms(2026, 12, 22, 16, 0, 0).unwrap();
    let draft = SharedDraftSession::new("draft-client-bid", 1, 1);
    draft.insert_subject(0, "Enterprise Proposal");
    draft.insert_body(0, "Please find our finalized terms below.");

    let mut team_notes = TeamNotesStore::new();
    let confidential_canary = "INTERNAL_TEAM_NOTE_DO_NOT_DISCLOSE_FLOOR_PRICE_42K";
    let added = team_notes.add_note(
        "draft-client-bid",
        "cfo@team.org",
        confidential_canary,
        vec!["ceo@team.org".to_owned()],
        now,
    );
    assert_eq!(team_notes.notes_for_scope("draft-client-bid").len(), 1);
    assert_eq!(added.content, confidential_canary);

    // Export outbound snapshot and serialize to RFC 5322 MIME
    let snapshot =
        draft.export_outbound_snapshot("ceo@team.org", vec!["buyer@external.org".to_owned()]);
    let raw_mime = snapshot
        .to_rfc5322_bytes("<bid1@team.org>", now)
        .expect("clean draft serialized");
    let mime_str = String::from_utf8(raw_mime).expect("valid utf8");

    assert!(mime_str.contains("Subject: Enterprise Proposal"));
    assert!(mime_str.contains("Please find our finalized terms below."));
    assert!(
        !mime_str.contains(confidential_canary),
        "Team Note leaked into outbound RFC 5322 message!"
    );
    assert!(
        !mime_str.contains("cfo@team.org"),
        "Internal Team Note author leaked into outbound RFC 5322 message!"
    );
}

#[test]
fn outbound_draft_snapshot_rejects_crlf_nul_header_injection_and_encodes_utf8_subject() {
    let now = Utc.with_ymd_and_hms(2026, 12, 22, 16, 0, 0).unwrap();
    let draft = SharedDraftSession::new("draft-sec", 7, 1);
    draft.insert_subject(0, "Quarterly Update\r\nBcc: spy@evil.example");
    draft.insert_body(0, "Safe body");

    let poisoned_subj =
        draft.export_outbound_snapshot("ceo@team.org", vec!["buyer@external.org".to_owned()]);
    assert!(matches!(
        poisoned_subj.to_rfc5322_bytes("<id1@team.org>", now),
        Err(SyncError::InvalidInput(_))
    ));

    let clean_draft = SharedDraftSession::new("draft-utf8", 8, 1);
    clean_draft.insert_subject(0, "R\u{00E9}sum\u{00E9} & Q4 Review");
    clean_draft.insert_body(0, "Line 1\nLine 2");

    // Reject CR/LF/NUL in From, To, Message-ID
    let bad_from = clean_draft
        .export_outbound_snapshot("ceo@team.org\r\nBcc: a@b.com", vec!["ok@b.com".to_owned()]);
    assert!(bad_from.to_rfc5322_bytes("<id@team.org>", now).is_err());

    let bad_to = clean_draft.export_outbound_snapshot(
        "ceo@team.org",
        vec!["ok@b.com\nReply-To: evil@b.com".to_owned()],
    );
    assert!(bad_to.to_rfc5322_bytes("<id@team.org>", now).is_err());

    let ok_snap =
        clean_draft.export_outbound_snapshot("ceo@team.org", vec!["buyer@external.org".to_owned()]);
    assert!(ok_snap.to_rfc5322_bytes("<id@team.org\0>", now).is_err());

    let raw = ok_snap
        .to_rfc5322_bytes("id99@team.org", now)
        .expect("valid UTF-8 draft serialized");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("Message-ID: <id99@team.org>\r\n"));
    assert!(text.contains("Subject: =?UTF-8?B?"));
    assert!(!text.to_ascii_lowercase().contains("\r\nbcc:"));
    assert!(text.contains("Line 1\r\nLine 2\r\n"));
}
