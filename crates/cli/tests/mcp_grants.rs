//! Tests for permission-gated `ecclesiamail-mcp` tool grants and hardened zero-knowledge relay.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ecclesiamail_cli::{
    EncryptedCrdtFrame, LocalMailStore, McpErrorCode, McpMessageRecord, McpServer, McpTool,
    PermissionGrantTable, PersistedGrantFile, RelayEnvelope, RelayError, RelayRequest,
    RelayResponse, UidNextWake, ZeroKnowledgeRelay, validate_bind_policy,
};
use ecclesiamail_core::{
    AccountId, AccountRecord, CanonicalMessageId, EmailAddress, MailboxId, MailboxLink,
    MailboxRecord, MailboxRole, MessageFlags, MessageId, MessageRecord, ProviderKind,
    SenderDecision, StreamCategory, ThreadId,
};
use ecclesiamail_crypto::SecretKeyBytes;
use ecclesiamail_store::VaultPool;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn blind_hash(label: &str) -> String {
    let digest = Sha256::digest(label.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn mcp_denies_mail_send_by_default_and_enforces_settings_grant_file() {
    let mut store = LocalMailStore::new("abel@ecclesiamail.example");
    store.messages.push(McpMessageRecord {
        id: "msg-1".to_owned(),
        from: "sarah@example.com".to_owned(),
        to: "abel@ecclesiamail.example".to_owned(),
        subject: "Q4 Budget Invoice".to_owned(),
        body: "Attached is the approved Q4 invoice.".to_owned(),
    });

    // Default deny_all refuses every tool including mail.send.
    let mut server = McpServer::new(PermissionGrantTable::deny_all(), store);
    assert!(!server.grants().is_granted(McpTool::MailSend));

    let send_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "mail.send",
            "arguments": {
                "to": "sarah@example.com",
                "subject": "Re: Q4 Budget Invoice",
                "body": "Approved."
            }
        }
    });
    let resp = server.handle_value(&send_req);
    assert_eq!(
        resp["error"]["code"].as_i64(),
        Some(McpErrorCode::PermissionDenied as i64)
    );
    assert!(server.store().drafts.is_empty());

    // Settings grant file with allow_search=true, allow_send=false grants search while denying send.
    let dir = tempdir().expect("temp dir");
    let grant_path = dir.path().join("mcp_grants.json");
    let persisted = PersistedGrantFile {
        grant_version: 1,
        allow_search: true,
        allow_read: true,
        allow_draft: false,
        allow_send: false,
    };
    std::fs::write(
        &grant_path,
        serde_json::to_string_pretty(&persisted).expect("serialize grant file"),
    )
    .expect("write grant file");

    let loaded = PermissionGrantTable::load_from_grant_file(&grant_path).expect("load grant file");
    assert!(loaded.is_granted(McpTool::MailSearch));
    assert!(loaded.is_granted(McpTool::MailRead));
    assert!(!loaded.is_granted(McpTool::MailDraft));
    assert!(!loaded.is_granted(McpTool::MailSend));

    server.grants_mut().grant(McpTool::MailSearch);
    let search_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "mail.search",
            "arguments": { "query": "invoice" }
        }
    });
    let search_resp = server.handle_value(&search_req);
    assert_eq!(
        search_resp["result"]["matches"].as_array().map(Vec::len),
        Some(1)
    );

    // Explicitly granting mail.send allows RFC 5322 linted dispatch.
    server.grants_mut().grant(McpTool::MailSend);
    let allowed = server.handle_value(&send_req);
    assert_eq!(
        allowed["result"]["status"],
        Value::String("queued_for_send".to_owned())
    );
    assert_eq!(server.store().drafts.len(), 1);
    assert!(server.store().drafts[0].sent);

    // Revoking mail.send immediately restores denial.
    server.grants_mut().revoke(McpTool::MailSend);
    let revoked = server.handle_value(&send_req);
    assert_eq!(
        revoked["error"]["code"].as_i64(),
        Some(McpErrorCode::PermissionDenied as i64)
    );
}

#[test]
fn zero_knowledge_relay_enforces_auth_bind_policy_uid_sanity_and_opaque_ciphertexts() {
    // Non-loopback bind without bearer token is refused; loopback or authenticated remote passes.
    assert_eq!(
        validate_bind_policy("0.0.0.0:7443", None),
        Err(RelayError::InsecureBindWithoutAuth)
    );
    assert!(validate_bind_policy("127.0.0.1:7443", None).is_ok());
    assert!(validate_bind_policy("0.0.0.0:7443", Some("s3cr3t-token")).is_ok());

    let mut relay = ZeroKnowledgeRelay::with_auth_token("relay-secret-42");
    let acct = blind_hash("account:1");
    let mbox = blind_hash("mailbox:inbox");
    let room = blind_hash("draft-room:42");

    // Unauthenticated envelope is rejected.
    let unauth = relay.handle_envelope(RelayEnvelope {
        auth_token: Some("wrong-token".to_owned()),
        request: RelayRequest::PollWake {
            account_hash_hex: acct.clone(),
            mailbox_hash_hex: mbox.clone(),
        },
    });
    assert!(matches!(unauth, RelayResponse::Error { .. }));

    // Sentinel u64::MAX wake poisoning attempt is rejected.
    assert_eq!(
        relay.publish_wake(UidNextWake {
            account_hash_hex: acct.clone(),
            mailbox_hash_hex: mbox.clone(),
            uid_next: u64::MAX,
            updated_at_ms: 1_000,
        }),
        Err(RelayError::InvalidUidNext)
    );

    // Raw email address as account hash is rejected.
    assert_eq!(
        relay.publish_wake(UidNextWake {
            account_hash_hex: "alice@example.com".to_owned(),
            mailbox_hash_hex: mbox.clone(),
            uid_next: 10,
            updated_at_ms: 1_000,
        }),
        Err(RelayError::InvalidBlindHash)
    );

    // Authenticated monotonic blind UIDNEXT update succeeds.
    assert_eq!(
        relay.handle_envelope(RelayEnvelope {
            auth_token: Some("relay-secret-42".to_owned()),
            request: RelayRequest::PublishWake {
                wake: UidNextWake {
                    account_hash_hex: acct.clone(),
                    mailbox_hash_hex: mbox.clone(),
                    uid_next: 42,
                    updated_at_ms: 2_000,
                },
            },
        }),
        RelayResponse::WakeAccepted { uid_next: 42 }
    );

    // All-zero nonce or oversized ciphertext is rejected.
    assert_eq!(
        relay.push_frame(EncryptedCrdtFrame {
            room_hash_hex: room.clone(),
            seq: 0,
            nonce_b64: BASE64_STANDARD.encode([0u8; 24]),
            ciphertext_b64: BASE64_STANDARD.encode(b"tiny"),
        }),
        Err(RelayError::InvalidNonce)
    );

    // Valid 24-byte nonce + authenticated ciphertext queues and replays cleanly.
    let valid_frame = EncryptedCrdtFrame {
        room_hash_hex: room.clone(),
        seq: 0,
        nonce_b64: BASE64_STANDARD.encode([7u8; 24]),
        ciphertext_b64: BASE64_STANDARD.encode([0xABu8; 64]),
    };
    assert_eq!(
        relay.handle_envelope(RelayEnvelope {
            auth_token: Some("relay-secret-42".to_owned()),
            request: RelayRequest::PushCrdtFrame { frame: valid_frame },
        }),
        RelayResponse::FrameAccepted { seq: 1 }
    );
    let pulled = relay.handle_envelope(RelayEnvelope {
        auth_token: Some("relay-secret-42".to_owned()),
        request: RelayRequest::PullCrdtFrames {
            room_hash_hex: room,
            since_seq: 0,
        },
    });
    match pulled {
        RelayResponse::Frames { frames } => {
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].seq, 1);
        }
        other => panic!("expected Frames response, got {other:?}"),
    }
}

#[test]
fn mcp_vault_backing_reads_searches_drafts_and_queues_send_mutations() {
    let dir = tempdir().expect("temp dir");
    let db_path = dir.path().join("vault.db");
    let key = SecretKeyBytes::generate();
    let pool = VaultPool::open(&db_path, &key).expect("open vault");

    let account_id = AccountId::new("acc-mcp-test");
    pool.upsert_account(
        &AccountRecord {
            id: account_id.clone(),
            display_name: "Abel".to_owned(),
            email: "abel@ecclesiamail.example".to_owned(),
            provider: ProviderKind::LocalOnly,
            is_default: true,
            created_at_ms: 1_770_000_000_000,
        },
        None,
    )
    .expect("upsert account");

    let inbox_id = MailboxId::new("mb-inbox");
    let drafts_id = MailboxId::new("mb-drafts");
    let outbox_id = MailboxId::new("mb-outbox");
    for (id, name, role) in [
        (&inbox_id, "Inbox", MailboxRole::Inbox),
        (&drafts_id, "Drafts", MailboxRole::Drafts),
        (&outbox_id, "Outbox", MailboxRole::Outbox),
    ] {
        pool.upsert_mailbox(&MailboxRecord {
            id: id.clone(),
            account_id: account_id.clone(),
            name: name.to_owned(),
            remote_name: name.to_owned(),
            role,
            uid_validity: Some(1),
            highest_mod_seq: Some(1),
            total_count: 0,
            unread_count: 0,
        })
        .expect("upsert mailbox");
    }

    let msg_id = MessageId::new("msg-vault-42");
    let msg = MessageRecord {
        id: msg_id.clone(),
        account_id: account_id.clone(),
        thread_id: ThreadId::new("thr-vault-42"),
        canonical_msg_id: CanonicalMessageId::new("<vault-42@example.org>"),
        subject: "Board Audit Schedule".to_owned(),
        from: EmailAddress::new(Some("Elena".to_owned()), "elena@example.org".to_owned()),
        to: vec![EmailAddress::bare("abel@ecclesiamail.example")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        in_reply_to: None,
        references: Vec::new(),
        date_ms: 1_770_000_005_000,
        received_ms: 1_770_000_005_000,
        snippet: "Audit kicks off Monday at 09:00 UTC.".to_owned(),
        body_plain: Some("Audit kicks off Monday at 09:00 UTC.".to_owned()),
        body_html: None,
        raw_blob_hash: None,
        size_bytes: 128,
        flags: MessageFlags::SEEN,
        stream_category: StreamCategory::All,
        sender_decision: SenderDecision::Allowed,
        attachments: Vec::new(),
    };
    pool.upsert_message_with_labels(
        &msg,
        &[MailboxLink {
            message_id: msg_id.clone(),
            mailbox_id: inbox_id,
            remote_uid: Some(42),
            mod_seq: Some(1),
        }],
    )
    .expect("upsert message");

    let mut grants = PermissionGrantTable::read_only();
    grants.grant(McpTool::MailDraft);
    let mut server = McpServer::with_vault(grants, LocalMailStore::new(""), pool);
    assert_eq!(server.store().account_address, "abel@ecclesiamail.example");

    // Live search and read hit encrypted VaultPool directly.
    let search_resp = server.handle_value(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "mail.search",
            "arguments": { "query": "monday" }
        }
    }));
    let matches = search_resp["result"]["matches"]
        .as_array()
        .expect("matches array");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["id"], "msg-vault-42");

    let read_resp = server.handle_value(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "mail.read",
            "arguments": { "id": "msg-vault-42" }
        }
    }));
    assert_eq!(read_resp["result"]["subject"], "Board Audit Schedule");

    // mail.draft persists a real draft MessageRecord into VaultPool.
    let draft_resp = server.handle_value(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "mail.draft",
            "arguments": {
                "to": "elena@example.org",
                "subject": "Re: Board Audit Schedule",
                "body": "Confirmed for 09:00 UTC."
            }
        }
    }));
    assert_eq!(draft_resp["result"]["status"], "draft_saved");
    assert_eq!(draft_resp["result"]["persisted_to_vault"], true);
    let vault_ref = server.vault().expect("vault attached");
    assert_eq!(
        vault_ref
            .count_messages_for_account(&account_id)
            .expect("count messages"),
        2
    );

    // mail.send stays denied until explicitly granted; once granted it enqueues a real send mutation.
    let send_req = json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {
            "name": "mail.send",
            "arguments": {
                "to": "elena@example.org",
                "subject": "Audit Confirmation",
                "body": "Ready for Monday."
            }
        }
    });
    let denied = server.handle_value(&send_req);
    assert_eq!(
        denied["error"]["code"].as_i64(),
        Some(McpErrorCode::PermissionDenied as i64)
    );

    server.grants_mut().grant(McpTool::MailSend);
    let queued = server.handle_value(&send_req);
    assert_eq!(queued["result"]["status"], "queued_for_send");
    assert_eq!(queued["result"]["persisted_to_vault"], true);

    let due = server
        .vault()
        .expect("vault attached")
        .lease_due_mutations(&account_id, i64::MAX / 2, 60_000, 10)
        .expect("lease due mutations");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].op_kind, "send");
    let raw_payload = String::from_utf8(due[0].payload.clone()).expect("utf8 rfc5322");
    assert!(raw_payload.contains("Subject: Audit Confirmation"));
}
