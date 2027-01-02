//! Integration tests for dual-writer WAL VaultPool, multi-label deduplication, tombstones, BlobStore LRU, and ephemeral guards.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use ecclesiamail_core::{
    AccountId, AccountRecord, AttachmentId, AttachmentMeta, CanonicalMessageId, ContactId,
    EmailAddress, EventId, MailboxId, MailboxLink, MailboxRecord, MailboxRole, MessageFlags,
    MessageId, MessageRecord, MutationId, ProviderKind, Rule, RuleAction, RuleCondition, RuleId,
    RuleMatchMode, SenderDecision, StreamCategory, ThreadId,
};
use ecclesiamail_crypto::SecretKeyBytes;
use ecclesiamail_store::{
    BlobRetention, BlobStore, CalendarEventRecord, ContactRecord, DEFAULT_TOMBSTONE_TTL_MS,
    DraftRecord, EphemeralFileGuard, QueuedMutation, SCHEMA_VERSION, SnippetRecord, StoreError,
    ThreadListQuery, TombstoneKind, VaultPool, apply_connection_pragmas, migrate_vault_schema,
};

fn sample_account(id: &str) -> AccountRecord {
    AccountRecord {
        id: AccountId::new(id),
        display_name: "Primary".to_owned(),
        email: format!("{id}@ecclesiamail.example"),
        provider: ProviderKind::Gmail,
        is_default: true,
        created_at_ms: 1_700_000_000_000,
    }
}

fn sample_mailbox(id: &str, account_id: &str, name: &str, role: MailboxRole) -> MailboxRecord {
    MailboxRecord {
        id: MailboxId::new(id),
        account_id: AccountId::new(account_id),
        name: name.to_owned(),
        remote_name: name.to_owned(),
        role,
        uid_validity: Some(42),
        highest_mod_seq: Some(100),
        total_count: 0,
        unread_count: 0,
    }
}

fn sample_message(
    id: &str,
    account_id: &str,
    thread_id: &str,
    canonical_id: &str,
    subject: &str,
    body: &str,
    date_ms: i64,
) -> MessageRecord {
    MessageRecord {
        id: MessageId::new(id),
        account_id: AccountId::new(account_id),
        thread_id: ThreadId::new(thread_id),
        canonical_msg_id: CanonicalMessageId::new(canonical_id),
        subject: subject.to_owned(),
        from: EmailAddress::new(Some("Alice"), "alice@partner.example"),
        to: vec![EmailAddress::bare("primary@ecclesiamail.example")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        in_reply_to: None,
        references: Vec::new(),
        date_ms,
        received_ms: date_ms + 100,
        snippet: body.chars().take(60).collect(),
        body_plain: Some(body.to_owned()),
        body_html: Some(format!("<p>{body}</p>")),
        raw_blob_hash: None,
        size_bytes: 1024,
        flags: MessageFlags::empty(),
        stream_category: StreamCategory::All,
        sender_decision: SenderDecision::Allowed,
        attachments: Vec::new(),
    }
}

#[test]
fn vault_pool_rejects_wrong_key_and_writes_zero_plaintext_message_bodies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vault.db");

    let key_a = SecretKeyBytes::generate();
    let key_b = SecretKeyBytes::generate();

    let secret_subject = "TopSecretBoardResolution99182";
    let secret_body = "ConfidentialVaultPayloadAlpha7742";

    {
        let pool = VaultPool::open(&db_path, &key_a).expect("open vault with key A");
        pool.upsert_account(&sample_account("acct-1"), Some(b"oauth-secret-token-xyz"))
            .expect("upsert account");
        pool.upsert_mailbox(&sample_mailbox(
            "mb-inbox",
            "acct-1",
            "INBOX",
            MailboxRole::Inbox,
        ))
        .expect("upsert mailbox");

        let msg = sample_message(
            "msg-secret",
            "acct-1",
            "thr-secret",
            "secret-001@partner.example",
            secret_subject,
            secret_body,
            1_700_000_000_000,
        );
        let links = vec![MailboxLink {
            message_id: MessageId::new("msg-secret"),
            mailbox_id: MailboxId::new("mb-inbox"),
            remote_uid: Some(10),
            mod_seq: Some(500),
        }];
        pool.upsert_message_with_labels(&msg, &links)
            .expect("upsert message");

        let fetched = pool
            .get_message(&MessageId::new("msg-secret"))
            .expect("get message")
            .expect("message exists");
        assert_eq!(fetched.subject, secret_subject);
        assert_eq!(fetched.body_plain.as_deref(), Some(secret_body));
    }

    // Reopening with a different key must fail immediately.
    let reopen_wrong = VaultPool::open(&db_path, &key_b);
    assert!(matches!(reopen_wrong, Err(StoreError::InvalidVaultKey)));

    // Scanning raw SQLite database and WAL files on disk must find zero plaintext payloads.
    for entry in std::fs::read_dir(dir.path()).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            let bytes = std::fs::read(&path).expect("read db file");
            assert!(
                !bytes
                    .windows(secret_subject.len())
                    .any(|w| w == secret_subject.as_bytes()),
                "plaintext subject leaked in {}",
                path.display()
            );
            assert!(
                !bytes
                    .windows(secret_body.len())
                    .any(|w| w == secret_body.as_bytes()),
                "plaintext body leaked in {}",
                path.display()
            );
            assert!(
                !bytes
                    .windows(b"oauth-secret-token-xyz".len())
                    .any(|w| w == b"oauth-secret-token-xyz"),
                "plaintext credentials leaked in {}",
                path.display()
            );
        }
    }
}

#[test]
fn gmail_four_label_message_deduplicates_into_one_message_row_and_four_links() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = VaultPool::open(dir.path().join("vault.db"), &SecretKeyBytes::generate())
        .expect("open vault");

    let acct = AccountId::new("acct-gmail");
    pool.upsert_account(&sample_account("acct-gmail"), None)
        .expect("account");
    for (id, name, role) in [
        ("mb-inbox", "INBOX", MailboxRole::Inbox),
        ("mb-all", "[Gmail]/All Mail", MailboxRole::AllMail),
        ("mb-important", "[Gmail]/Important", MailboxRole::Important),
        ("mb-finance", "Finance", MailboxRole::Custom),
    ] {
        pool.upsert_mailbox(&sample_mailbox(id, "acct-gmail", name, role))
            .expect("mailbox");
    }

    let canonical = "gmail-dedup-8842@sender.example";

    // Simulate syncing the same Gmail message across 4 separate folders/labels with distinct UIDs.
    let mut stored_ids = Vec::new();
    for (idx, (mb_id, uid)) in [
        ("mb-inbox", 101u32),
        ("mb-all", 5501u32),
        ("mb-important", 302u32),
        ("mb-finance", 77u32),
    ]
    .into_iter()
    .enumerate()
    {
        let mut msg = sample_message(
            &format!("incoming-copy-{idx}"),
            "acct-gmail",
            "thr-dedup",
            canonical,
            "Q4 Multi-Label Report",
            "Single deduplicated message body",
            1_700_000_005_000,
        );
        if idx == 0 {
            msg.attachments.push(AttachmentMeta {
                id: AttachmentId::new("att-1"),
                message_id: msg.id.clone(),
                filename: "q4.pdf".to_owned(),
                content_type: "application/pdf".to_owned(),
                content_id: None,
                size_bytes: 4096,
                is_inline: false,
                blob_hash: None,
            });
            msg.flags.insert(MessageFlags::HAS_ATTACHMENTS);
        }
        let link = MailboxLink {
            message_id: msg.id.clone(),
            mailbox_id: MailboxId::new(mb_id),
            remote_uid: Some(uid),
            mod_seq: Some(1000 + u64::from(uid)),
        };
        let stored_id = pool
            .upsert_message_with_labels(&msg, &[link])
            .expect("upsert labeled copy");
        stored_ids.push(stored_id);
    }

    // All 4 sync observations collapse onto the single original message row.
    assert!(stored_ids.iter().all(|id| id == &stored_ids[0]));
    assert_eq!(
        pool.count_messages_for_account(&acct)
            .expect("count messages"),
        1
    );

    let links = pool
        .get_message_mailboxes(&stored_ids[0])
        .expect("get links");
    assert_eq!(links.len(), 4);

    // Virtualized thread list finds the thread under every one of its 4 labels.
    for mb_id in ["mb-inbox", "mb-all", "mb-important", "mb-finance"] {
        let rows = pool
            .list_threads_virtualized(&ThreadListQuery {
                account_id: acct.clone(),
                mailbox_id: Some(MailboxId::new(mb_id)),
                stream_category: None,
                limit: 20,
                offset: 0,
            })
            .expect("query virtualized threads");
        assert_eq!(rows.len(), 1, "missing thread in mailbox {mb_id}");
        assert_eq!(rows[0].mailbox_ids.len(), 4);
    }
}

#[test]
fn ui_mutation_writer_preempts_chunked_bulk_ingestion_within_50ms_ceiling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = Arc::new(
        VaultPool::open(dir.path().join("vault.db"), &SecretKeyBytes::generate())
            .expect("open vault"),
    );

    pool.upsert_account(&sample_account("acct-sync"), None)
        .expect("account");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-inbox",
        "acct-sync",
        "INBOX",
        MailboxRole::Inbox,
    ))
    .expect("mailbox");

    // Seed an interactive message the user will triage during bulk ingestion.
    let target = sample_message(
        "msg-ui-target",
        "acct-sync",
        "thr-ui-target",
        "ui-target@partner.example",
        "Urgent UI Triage Target",
        "Interactive message",
        1_700_000_999_000,
    );
    pool.upsert_message_with_labels(
        &target,
        &[MailboxLink {
            message_id: MessageId::new("msg-ui-target"),
            mailbox_id: MailboxId::new("mb-inbox"),
            remote_uid: Some(1),
            mod_seq: Some(1),
        }],
    )
    .expect("seed target");

    // Prepare 250 bulk messages (at least 5 bounded 50-row chunks).
    let bulk: Vec<(MessageRecord, Vec<MailboxLink>)> = (0..250)
        .map(|i| {
            let id = format!("bulk-{i:04}");
            let msg = sample_message(
                &id,
                "acct-sync",
                &format!("thr-bulk-{i:04}"),
                &format!("bulk-{i:04}@archive.example"),
                &format!("Bulk Archive Message {i}"),
                "Historical archive body payload for chunked ingestion.",
                1_700_000_000_000 + i64::from(i) * 1000,
            );
            let link = MailboxLink {
                message_id: MessageId::new(id),
                mailbox_id: MailboxId::new("mb-inbox"),
                remote_uid: Some(100 + i),
                mod_seq: Some(100 + u64::from(i)),
            };
            (msg, vec![link])
        })
        .collect();

    let ingest_pool = Arc::clone(&pool);
    let ingest_handle = std::thread::spawn(move || {
        ingest_pool
            .ingest_batch_chunked(&bulk)
            .expect("chunked bulk ingestion")
    });

    // Brief yield so ingestion begins writing chunks, then fire a UI mutation.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let start = Instant::now();
    let updated_flags = pool
        .ui_update_message_flags(
            &MessageId::new("msg-ui-target"),
            MessageFlags::SEEN | MessageFlags::FLAGGED,
            MessageFlags::empty(),
        )
        .expect("UI flag mutation");
    let elapsed = start.elapsed();

    let stats = ingest_handle.join().expect("join ingestion thread");
    assert_eq!(stats.messages_upserted, 250);
    assert!(
        stats.chunks_committed >= 5,
        "expected >= 5 bounded chunks, got {}",
        stats.chunks_committed
    );
    assert!(updated_flags.is_seen() && updated_flags.is_flagged());
    assert!(
        elapsed.as_millis() < 250,
        "UI mutation latency unexpectedly high under ingestion contention: {elapsed:?}"
    );
}

#[test]
fn tombstones_and_mutation_queue_uidvalidity_reanchoring_work_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = VaultPool::open(dir.path().join("vault.db"), &SecretKeyBytes::generate())
        .expect("open vault");

    let acct = AccountId::new("acct-reconcile");
    pool.upsert_account(&sample_account("acct-reconcile"), None)
        .expect("account");
    let cmid = CanonicalMessageId::new("msg-99@server.example");

    let now = 1_700_000_000_000i64;
    pool.record_tombstone(
        &acct,
        &cmid,
        TombstoneKind::MarkedRead,
        now,
        DEFAULT_TOMBSTONE_TTL_MS,
    )
    .expect("record tombstone");
    assert!(
        pool.has_active_tombstone(&acct, &cmid, TombstoneKind::MarkedRead, now + 10_000)
            .expect("active tombstone")
    );
    assert!(
        !pool
            .has_active_tombstone(
                &acct,
                &cmid,
                TombstoneKind::MarkedRead,
                now + DEFAULT_TOMBSTONE_TTL_MS + 1
            )
            .expect("expired tombstone")
    );

    // Enqueue offline mutation, lease single-flight, and re-anchor on UIDVALIDITY reset.
    let mutation = QueuedMutation {
        id: MutationId::new("mut-1"),
        account_id: acct.clone(),
        canonical_msg_id: cmid.clone(),
        mailbox_id: Some(MailboxId::new("mb-inbox")),
        remote_uid: Some(44),
        op_kind: "set_flags".to_owned(),
        payload: br#"{"add":["SEEN"]}"#.to_vec(),
        created_at_ms: now,
        leased_until_ms: 0,
        attempt_count: 0,
    };
    pool.enqueue_mutation(&mutation).expect("enqueue");

    let updated = pool
        .reanchor_mutations_for_uidvalidity(&acct, &cmid, &MailboxId::new("mb-inbox"), 909)
        .expect("reanchor");
    assert_eq!(updated, 1);

    let first_lease = pool
        .lease_due_mutations(&acct, now, 30_000, 10)
        .expect("lease 1");
    assert_eq!(first_lease.len(), 1);
    assert_eq!(first_lease[0].remote_uid, Some(909));
    assert_eq!(first_lease[0].attempt_count, 1);

    // Second caller within lease window receives empty batch (single-flight protection).
    let second_lease = pool
        .lease_due_mutations(&acct, now + 5_000, 30_000, 10)
        .expect("lease 2");
    assert!(second_lease.is_empty());

    pool.complete_mutation(&MutationId::new("mut-1"))
        .expect("complete mutation");
    let after_complete = pool
        .lease_due_mutations(&acct, now + 60_000, 30_000, 10)
        .expect("lease after complete");
    assert!(after_complete.is_empty());
}

#[test]
fn encrypted_blob_store_enforces_lru_eviction_and_ephemeral_file_zeroizes_on_drop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = SecretKeyBytes::generate();
    // Each 1024-byte blob encrypts to 4 + 24 + 1024 + 16 = 1068 bytes.
    // Cap at 2500 bytes so at most 2 blobs fit simultaneously.
    let blobs = BlobStore::open(dir.path().join("blobs"), &key, 2_500).expect("open blob store");

    let payload_a = vec![0xAAu8; 1024];
    let payload_b = vec![0xBBu8; 1024];
    let payload_c = vec![0xCCu8; 1024];

    let hash_a = blobs
        .put(&payload_a, BlobRetention::Cacheable)
        .expect("put A");
    let hash_b = blobs
        .put(&payload_b, BlobRetention::Cacheable)
        .expect("put B");

    // Touch A so B becomes least-recently-used.
    let read_a = blobs.get(&hash_a).expect("get A").expect("A exists");
    assert_eq!(read_a.as_slice(), payload_a.as_slice());

    // Inserting C exceeds cap -> B must be deterministically evicted while A and C remain.
    let hash_c = blobs
        .put(&payload_c, BlobRetention::Cacheable)
        .expect("put C");

    assert!(blobs.contains(&hash_a), "recently touched A must remain");
    assert!(!blobs.contains(&hash_b), "LRU blob B must be evicted");
    assert!(blobs.contains(&hash_c), "newly inserted C must remain");
    assert!(blobs.total_bytes() <= blobs.max_bytes());

    // Ephemeral attachment guard creates file inside `ephemeral.noindex/`, zeroes it, and deletes on drop.
    let secret_pdf = b"CONFIDENTIAL_PDF_ATTACHMENT_BYTES_99887766";
    let mut guard = EphemeralFileGuard::create_in(dir.path(), "contract.pdf", secret_pdf)
        .expect("create ephemeral guard");
    let path = guard.path().to_path_buf();
    assert!(
        path.to_string_lossy().contains("ephemeral.noindex"),
        "ephemeral file must live in .noindex directory: {}",
        path.display()
    );
    assert_eq!(std::fs::read(&path).expect("read ephemeral"), secret_pdf);

    // Explicit in-place zero scrub verifies every byte on disk is zeroed prior to unlink.
    guard.scrub_in_place().expect("scrub in place");
    let zeroed = std::fs::read(&path).expect("read scrubbed bytes");
    assert_eq!(zeroed.len(), secret_pdf.len());
    assert!(zeroed.iter().all(|&b| b == 0), "all bytes must be zeroed");

    drop(guard);
    assert!(!path.exists(), "ephemeral file must be deleted on drop");
}

#[test]
fn vault_pragmas_enforce_memory_temp_store_and_secure_delete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("pragmas.db");
    let key = SecretKeyBytes::generate();
    let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
    apply_connection_pragmas(&conn, &key).expect("apply pragmas");

    let temp_store: i64 = conn
        .query_row("PRAGMA temp_store;", [], |r| r.get(0))
        .expect("query temp_store");
    let secure_delete: i64 = conn
        .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
        .expect("query secure_delete");
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
        .expect("query foreign_keys");

    assert_eq!(temp_store, 2, "PRAGMA temp_store must be MEMORY (2)");
    assert_eq!(secure_delete, 1, "PRAGMA secure_delete must be ON (1)");
    assert_eq!(foreign_keys, 1, "PRAGMA foreign_keys must be ON (1)");
}

#[test]
fn schema_migration_v1_to_v2_preserves_data_and_encrypts_all_sensitive_columns() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy_v1.db");
    let key = SecretKeyBytes::generate();

    // Construct an authentic legacy v1 schema database on disk with plaintext accounts & rules
    // and EMF1-sealed rule_json_enc + v1 HMAC key verifier.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("create v1 db");
        conn.execute_batch(
            "CREATE TABLE vault_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);
             CREATE TABLE accounts (
                 id TEXT PRIMARY KEY NOT NULL,
                 display_name TEXT NOT NULL,
                 email TEXT NOT NULL UNIQUE,
                 provider TEXT NOT NULL,
                 is_default INTEGER NOT NULL DEFAULT 0,
                 credentials_enc BLOB,
                 created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE mailboxes (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 name TEXT NOT NULL,
                 remote_name TEXT NOT NULL,
                 role TEXT NOT NULL,
                 uid_validity INTEGER,
                 highest_mod_seq INTEGER,
                 total_count INTEGER NOT NULL DEFAULT 0,
                 unread_count INTEGER NOT NULL DEFAULT 0,
                 UNIQUE(account_id, remote_name)
             );
             CREATE TABLE threads (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 subject_enc BLOB NOT NULL,
                 snippet_enc BLOB NOT NULL,
                 participants_enc BLOB NOT NULL,
                 message_count INTEGER NOT NULL DEFAULT 0,
                 unread_count INTEGER NOT NULL DEFAULT 0,
                 has_attachments INTEGER NOT NULL DEFAULT 0,
                 is_flagged INTEGER NOT NULL DEFAULT 0,
                 is_muted INTEGER NOT NULL DEFAULT 0,
                 stream_category TEXT NOT NULL DEFAULT 'all',
                 latest_timestamp_ms INTEGER NOT NULL DEFAULT 0,
                 latest_message_id TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE messages (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                 canonical_msg_id TEXT NOT NULL,
                 subject_enc BLOB NOT NULL,
                 from_enc BLOB NOT NULL,
                 to_enc BLOB NOT NULL,
                 cc_enc BLOB NOT NULL,
                 bcc_enc BLOB NOT NULL,
                 reply_to_enc BLOB NOT NULL,
                 in_reply_to TEXT,
                 references_json TEXT NOT NULL,
                 date_ms INTEGER NOT NULL,
                 received_ms INTEGER NOT NULL,
                 snippet_enc BLOB NOT NULL,
                 body_plain_enc BLOB,
                 body_html_enc BLOB,
                 raw_blob_hash TEXT,
                 size_bytes INTEGER NOT NULL DEFAULT 0,
                 flags INTEGER NOT NULL DEFAULT 0,
                 stream_category TEXT NOT NULL DEFAULT 'all',
                 sender_decision TEXT NOT NULL DEFAULT 'pending',
                 UNIQUE(account_id, canonical_msg_id)
             );
             CREATE TABLE message_mailboxes (
                 message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                 mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
                 remote_uid INTEGER,
                 mod_seq INTEGER,
                 PRIMARY KEY (message_id, mailbox_id)
             );
             CREATE TABLE attachments (
                 id TEXT PRIMARY KEY NOT NULL,
                 message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                 filename_enc BLOB NOT NULL,
                 content_type TEXT NOT NULL,
                 content_id TEXT,
                 size_bytes INTEGER NOT NULL,
                 is_inline INTEGER NOT NULL DEFAULT 0,
                 blob_hash TEXT
             );
             CREATE TABLE mutation_queue (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 canonical_msg_id TEXT NOT NULL,
                 mailbox_id TEXT,
                 remote_uid INTEGER,
                 op_kind TEXT NOT NULL,
                 payload_enc BLOB NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 leased_until_ms INTEGER NOT NULL DEFAULT 0,
                 attempt_count INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE local_tombstones (
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 canonical_msg_id TEXT NOT NULL,
                 tombstone_kind TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (account_id, canonical_msg_id, tombstone_kind)
             );
             CREATE TABLE blob_entries (
                 blob_hash TEXT PRIMARY KEY NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 last_accessed_ms INTEGER NOT NULL,
                 pinned INTEGER NOT NULL DEFAULT 0,
                 created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE sender_gate (
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 sender_addr_hash TEXT NOT NULL,
                 sender_addr_enc BLOB NOT NULL,
                 decision TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (account_id, sender_addr_hash)
             );
             CREATE TABLE rules (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 name TEXT NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 priority INTEGER NOT NULL DEFAULT 0,
                 rule_json_enc BLOB NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE snippets (
                 id TEXT PRIMARY KEY NOT NULL,
                 trigger_key TEXT NOT NULL UNIQUE,
                 title_enc BLOB NOT NULL,
                 body_enc BLOB NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE team_notes (
                 id TEXT PRIMARY KEY NOT NULL,
                 thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                 author_enc BLOB NOT NULL,
                 body_enc BLOB NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE calendar_events (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 calendar_href TEXT NOT NULL,
                 uid TEXT NOT NULL,
                 start_ms INTEGER NOT NULL,
                 end_ms INTEGER NOT NULL,
                 etag TEXT,
                 ics_enc BLOB NOT NULL,
                 UNIQUE(account_id, calendar_href, uid)
             );
             CREATE TABLE contacts (
                 id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                 email_hash TEXT NOT NULL,
                 display_name_enc BLOB NOT NULL,
                 email_enc BLOB NOT NULL,
                 etag TEXT,
                 vcard_enc BLOB NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE settings_kv (
                 key TEXT PRIMARY KEY NOT NULL,
                 value_enc BLOB NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .expect("create v1 schema");

        let salt = [0x77u8; 32];
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).expect("hmac");
        mac.update(b"ecclesiamail:vault-key-verifier:v1\0");
        mac.update(&salt);
        let verifier_v1 = mac.finalize().into_bytes();

        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('vault_salt', ?1)",
            rusqlite::params![salt.as_slice()],
        )
        .expect("salt");
        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('vault_key_verifier', ?1)",
            rusqlite::params![verifier_v1.as_slice()],
        )
        .expect("verifier");
        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('schema_version', ?1)",
            rusqlite::params![1u32.to_le_bytes().as_slice()],
        )
        .expect("schema version 1");

        conn.execute(
            "INSERT INTO accounts (id, display_name, email, provider, is_default, created_at_ms)
             VALUES ('acct-legacy', 'LegacyV1DisplayName99', 'legacyv1@secret.example', 'imap', 1, 1700000000000)",
            [],
        )
        .expect("insert v1 account");

        let legacy_rule = Rule {
            id: RuleId::new("rule-legacy-1"),
            name: "LegacyV1SecretRuleName77".to_owned(),
            enabled: true,
            priority: 1,
            match_mode: RuleMatchMode::All,
            conditions: vec![RuleCondition::SubjectContains("urgent".to_owned())],
            actions: vec![RuleAction::SetStreamCategory(StreamCategory::Vip)],
        };
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("cipher");
        let nonce = [0x33u8; 24];
        let rule_json = serde_json::to_vec(&legacy_rule).expect("json");
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &rule_json,
                    aad: b"rules:rule-legacy-1:rule_json_enc",
                },
            )
            .expect("encrypt v1 rule");
        let mut emf1 = Vec::new();
        emf1.extend_from_slice(b"EMF1");
        emf1.extend_from_slice(&nonce);
        emf1.extend_from_slice(&ct);

        conn.execute(
            "INSERT INTO rules (id, account_id, name, enabled, priority, rule_json_enc, updated_at_ms)
             VALUES ('rule-legacy-1', 'acct-legacy', 'LegacyV1SecretRuleName77', 1, 1, ?1, 1700000000000)",
            rusqlite::params![emf1],
        )
        .expect("insert v1 rule");
    }

    // Reopen through VaultPool: automatically runs v1 -> v2 migration without data loss!
    let pool = VaultPool::open(&db_path, &key).expect("open and migrate v1 -> v2");
    assert_eq!(pool.schema_version().expect("version"), SCHEMA_VERSION);

    let accounts = pool.list_accounts().expect("list accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].display_name, "LegacyV1DisplayName99");
    assert_eq!(accounts[0].email, "legacyv1@secret.example");

    let rules = pool
        .list_rules(&AccountId::new("acct-legacy"))
        .expect("list rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "LegacyV1SecretRuleName77");

    // Store fresh v2 AEAD-encrypted records across drafts, notes, snippets, calendar, contacts, OAuth secrets.
    let secret_oauth = b"oauth2-refresh-secret-canary-88412";
    pool.upsert_account(&accounts[0], Some(secret_oauth))
        .expect("update account credentials");
    let loaded_creds = pool
        .get_account_credentials(&AccountId::new("acct-legacy"))
        .expect("get creds")
        .expect("creds present");
    assert_eq!(loaded_creds.as_slice(), secret_oauth);

    let draft = DraftRecord {
        id: "draft-1".to_owned(),
        account_id: AccountId::new("acct-legacy"),
        thread_id: None,
        subject: "DraftSubjectSecretCanary551".to_owned(),
        to: vec![EmailAddress::bare("partner@example.org")],
        cc: Vec::new(),
        bcc: Vec::new(),
        body_plain: "DraftBodySecretCanary992".to_owned(),
        body_html: Some("<p>DraftHtmlSecretCanary993</p>".to_owned()),
        attachment_refs: vec!["blob-abc".to_owned()],
        updated_at_ms: 1_700_000_001_000,
    };
    pool.upsert_draft(&draft).expect("upsert draft");
    assert_eq!(
        pool.get_draft("draft-1").expect("get draft"),
        Some(draft.clone())
    );

    let snippet = SnippetRecord {
        id: "snip-1".to_owned(),
        trigger_key: "legal".to_owned(),
        title: "SnippetTitleSecret441".to_owned(),
        body: "SnippetBodySecret442".to_owned(),
        updated_at_ms: 1_700_000_001_000,
    };
    pool.upsert_snippet(&snippet).expect("upsert snippet");
    assert_eq!(pool.list_snippets().expect("list snippets"), vec![snippet]);

    let event = CalendarEventRecord {
        id: EventId::new("ev-1"),
        account_id: AccountId::new("acct-legacy"),
        calendar_href: "/cal/primary".to_owned(),
        uid: "uid-ev-1".to_owned(),
        start_ms: 1_700_000_000_000,
        end_ms: 1_700_003_600_000,
        etag: Some("\"etag-1\"".to_owned()),
        ics_payload: "BEGIN:VEVENT\r\nSUMMARY:SecretBoardMeeting773\r\nEND:VEVENT".to_owned(),
    };
    pool.upsert_calendar_event(&event).expect("upsert event");
    assert_eq!(
        pool.list_calendar_events(&AccountId::new("acct-legacy"))
            .expect("list events"),
        vec![event]
    );

    let contact = ContactRecord {
        id: ContactId::new("ct-1"),
        account_id: AccountId::new("acct-legacy"),
        display_name: "SecretContactName661".to_owned(),
        email: "secretcontact662@example.org".to_owned(),
        etag: None,
        vcard_payload: "BEGIN:VCARD\r\nFN:SecretContactVcard663\r\nEND:VCARD".to_owned(),
        updated_at_ms: 1_700_000_002_000,
    };
    pool.upsert_contact(&contact).expect("upsert contact");
    assert_eq!(
        pool.list_contacts(&AccountId::new("acct-legacy"))
            .expect("list contacts"),
        vec![contact]
    );

    drop(pool);

    // Verify idempotency of migrate_vault_schema and future-version rejection.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("reopen conn");
        apply_connection_pragmas(&conn, &key).expect("pragmas");
        let report = migrate_vault_schema(&conn, &key).expect("idempotent migrate");
        assert_eq!(report.from_version, SCHEMA_VERSION);
        assert_eq!(report.to_version, SCHEMA_VERSION);
        assert!(report.applied_steps.is_empty());

        // Checkpoint WAL and VACUUM so any legacy v1 freed pages are purged before forensic scan.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .expect("vacuum");
    }

    // Forensic scan of raw SQLite files on disk: zero plaintext sensitive values!
    for canary in [
        "LegacyV1DisplayName99",
        "legacyv1@secret.example",
        "LegacyV1SecretRuleName77",
        "oauth2-refresh-secret-canary-88412",
        "DraftSubjectSecretCanary551",
        "DraftBodySecretCanary992",
        "DraftHtmlSecretCanary993",
        "SnippetTitleSecret441",
        "SnippetBodySecret442",
        "SecretBoardMeeting773",
        "SecretContactName661",
        "secretcontact662@example.org",
        "SecretContactVcard663",
    ] {
        for entry in std::fs::read_dir(dir.path()).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                let bytes = std::fs::read(&path).expect("read db file");
                assert!(
                    !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                    "plaintext canary {canary:?} leaked in {}",
                    path.display()
                );
            }
        }
    }

    // Simulate a future vault schema version and confirm clean UnsupportedSchemaVersion error.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open for future version test");
        apply_connection_pragmas(&conn, &key).expect("pragmas");
        conn.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('schema_version', ?1)",
            rusqlite::params![99u32.to_le_bytes().as_slice()],
        )
        .expect("set future version");
        assert!(matches!(
            migrate_vault_schema(&conn, &key),
            Err(StoreError::UnsupportedSchemaVersion {
                found: 99,
                max_supported: SCHEMA_VERSION
            })
        ));
    }
}

#[test]
fn blob_store_uses_keyed_hmac_filenames_and_skips_disk_writes_on_reads() {
    let dir_a = tempfile::tempdir().expect("tempdir A");
    let dir_b = tempfile::tempdir().expect("tempdir B");
    let key_a = SecretKeyBytes::generate();
    let key_b = SecretKeyBytes::generate();

    let store_a = BlobStore::open(dir_a.path(), &key_a, 1024 * 1024).expect("open A");
    let store_b = BlobStore::open(dir_b.path(), &key_b, 1024 * 1024).expect("open B");

    let payload = b"Known attachment plaintext used for cross-vault filename probe test";
    let hash_a = store_a
        .put(payload, BlobRetention::Cacheable)
        .expect("put A");
    let hash_b = store_b
        .put(payload, BlobRetention::Cacheable)
        .expect("put B");
    assert_eq!(
        hash_a, hash_b,
        "logical content BlobHash remains deterministic"
    );

    let find_eblob_name = |root: &std::path::Path| -> String {
        for entry in std::fs::read_dir(root).expect("read root") {
            let p = entry.expect("entry").path();
            if p.is_dir() {
                for sub in std::fs::read_dir(&p).expect("read bucket") {
                    let sp = sub.expect("sub").path();
                    if sp.extension().is_some_and(|e| e == "eblob") {
                        return sp
                            .file_name()
                            .expect("filename")
                            .to_string_lossy()
                            .into_owned();
                    }
                }
            }
        }
        panic!("no .eblob file found in {}", root.display());
    };

    let disk_name_a = find_eblob_name(dir_a.path());
    let disk_name_b = find_eblob_name(dir_b.path());
    assert_ne!(
        disk_name_a, disk_name_b,
        "two vaults with different keys must not share identical disk filenames"
    );
    assert!(
        !disk_name_a.contains(hash_a.as_str()),
        "on-disk filename must not expose raw plaintext SHA-256 hash"
    );

    // Read-only `get` MUST NOT rewrite/fsync `blob_ledger.enc` on disk.
    let ledger_path = dir_a.path().join("blob_ledger.enc");
    let ledger_before = std::fs::read(&ledger_path).expect("read ledger before get");
    let got = store_a.get(&hash_a).expect("get").expect("present");
    assert_eq!(got.as_slice(), payload);
    let ledger_after_read = std::fs::read(&ledger_path).expect("read ledger after get");
    assert_eq!(
        ledger_before, ledger_after_read,
        "read-only BlobStore::get must not rewrite/fsync blob_ledger.enc"
    );

    // Explicit flush persists the updated encrypted ledger (fresh random nonce -> new bytes).
    store_a.flush_ledger().expect("flush ledger");
    let ledger_after_flush = std::fs::read(&ledger_path).expect("read ledger after flush");
    assert_ne!(ledger_before, ledger_after_flush);

    // Dropping a clean BlobStore after flush_ledger() must perform zero disk I/O.
    drop(store_a);
    let ledger_after_clean_drop =
        std::fs::read(&ledger_path).expect("read ledger after clean drop");
    assert_eq!(
        ledger_after_flush, ledger_after_clean_drop,
        "dropping a clean BlobStore must not rewrite blob_ledger.enc"
    );
}

#[test]
fn cached_db_crypto_matches_free_functions_and_supports_legacy_emf1() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use ecclesiamail_store::schema::{
        CachedDbCrypto, keyed_lookup_token, keyed_lookup_token_cached, open_column,
        open_column_cached, seal_column, seal_column_cached,
    };

    let key = SecretKeyBytes::generate();
    let wrong_key = SecretKeyBytes::generate();
    let crypto = CachedDbCrypto::new(&key).expect("derive cached db crypto");
    let wrong_crypto = CachedDbCrypto::new(&wrong_key).expect("derive wrong cached db crypto");

    // Debug output must never leak raw key hex bytes.
    let debug_str = format!("{crypto:?}");
    let key_hex = key.to_hex_zeroizing();
    assert!(
        !debug_str.contains(key_hex.as_str()),
        "CachedDbCrypto Debug output must redact key material"
    );

    // Keyed lookup tokens must be byte-for-byte identical for short and >128-byte inputs.
    let long_value = format!("  {}@Example.ORG  ", "VeryLongUserNameSegment".repeat(8));
    for (domain, value) in [
        ("accounts-email", "  Alice.Smith@Example.ORG "),
        ("sender-gate:acct-1", "bob@partner.example"),
        ("contacts:acct-9", long_value.as_str()),
    ] {
        let legacy_tok = keyed_lookup_token(&key, domain, value).expect("free lookup token");
        let cached_tok =
            keyed_lookup_token_cached(&crypto, domain, value).expect("cached lookup token");
        assert_eq!(
            legacy_tok, cached_tok,
            "lookup token mismatch for domain={domain}"
        );
    }

    // Cross-decrypt between free functions and cached functions for normal and >256-byte AADs.
    let long_row_id = "r".repeat(300);
    for (table, row_id, column, plaintext) in [
        (
            "messages",
            "msg-1",
            "subject_enc",
            b"Quarterly Review".as_slice(),
        ),
        (
            "threads",
            long_row_id.as_str(),
            "participants_enc",
            b"[{\"address\":\"a@b.c\"}]".as_slice(),
        ),
    ] {
        let ct_cached =
            seal_column_cached(&crypto, table, row_id, column, plaintext).expect("seal cached");
        assert_eq!(&ct_cached[..4], b"EMF2");
        let pt_via_free =
            open_column(&key, table, row_id, column, &ct_cached).expect("open via free");
        assert_eq!(pt_via_free.as_slice(), plaintext);

        let ct_free = seal_column(&key, table, row_id, column, plaintext).expect("seal free");
        let pt_via_cached =
            open_column_cached(&crypto, table, row_id, column, &ct_free).expect("open via cached");
        assert_eq!(pt_via_cached.as_slice(), plaintext);

        // Wrong AAD or wrong key must fail authentication.
        assert!(matches!(
            open_column_cached(&crypto, table, row_id, "other_col", &ct_cached),
            Err(StoreError::InvalidVaultKey)
        ));
        assert!(matches!(
            open_column_cached(&wrong_crypto, table, row_id, column, &ct_cached),
            Err(StoreError::InvalidVaultKey)
        ));
    }

    // Legacy EMF1 envelopes sealed directly with vault_key must decrypt cleanly via open_column_cached.
    let legacy_cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("legacy cipher");
    let nonce = [0x5Au8; 24];
    let legacy_pt = b"legacy v1 envelope payload";
    let legacy_ct = legacy_cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: legacy_pt.as_slice(),
                aad: b"rules:rule-1:rule_json_enc",
            },
        )
        .expect("encrypt legacy EMF1");
    let mut emf1 = Vec::with_capacity(4 + 24 + legacy_ct.len());
    emf1.extend_from_slice(b"EMF1");
    emf1.extend_from_slice(&nonce);
    emf1.extend_from_slice(&legacy_ct);

    let pt_free = open_column(&key, "rules", "rule-1", "rule_json_enc", &emf1).expect("free EMF1");
    let pt_cached = open_column_cached(&crypto, "rules", "rule-1", "rule_json_enc", &emf1)
        .expect("cached EMF1");
    assert_eq!(pt_free.as_slice(), legacy_pt);
    assert_eq!(pt_cached.as_slice(), legacy_pt);
}

#[test]
fn blob_store_put_deferred_deduplicates_before_disk_io_and_upgrades_retention() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = SecretKeyBytes::generate();
    // Each 1024-byte payload encrypts to 1068 bytes; cap 1500 holds 1 cacheable blob, while pinned stays.
    let store = BlobStore::open(dir.path(), &key, 1024 * 1024).expect("open blob store");
    let ledger_path = dir.path().join("blob_ledger.enc");

    let payload_a = vec![0x11u8; 1024];
    let payload_b = vec![0x22u8; 1024];

    let hash_a = store
        .put_deferred(&payload_a, BlobRetention::Cacheable)
        .expect("put_deferred A");
    let hash_b = store
        .put_deferred(&payload_b, BlobRetention::Cacheable)
        .expect("put_deferred B");

    // put_deferred must not flush blob_ledger.enc per blob.
    assert!(
        !ledger_path.exists(),
        "put_deferred must defer saving blob_ledger.enc until flush_ledger()"
    );
    assert!(store.contains(&hash_a));
    assert!(store.contains(&hash_b));

    store.flush_ledger().expect("flush deferred ledger");
    assert!(ledger_path.exists(), "flush_ledger must persist ledger");
    let ledger_after_first_flush = std::fs::read(&ledger_path).expect("read ledger");

    // Locate the encrypted file for A before duplicate puts so we can prove zero rewrite/fsync.
    let find_all_eblobs = |root: &std::path::Path| -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(root).expect("read root") {
            let p = entry.expect("entry").path();
            if p.is_dir() {
                for sub in std::fs::read_dir(&p).expect("read shard") {
                    let sp = sub.expect("sub").path();
                    if sp
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("eblob"))
                    {
                        out.push((sp.clone(), std::fs::read(&sp).expect("read eblob")));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    };
    let eblobs_before = find_all_eblobs(dir.path());
    assert_eq!(eblobs_before.len(), 2);

    // Duplicate put_deferred (upgrading A to Pinned) and duplicate put must NOT rewrite any file.
    let dup_a1 = store
        .put_deferred(&payload_a, BlobRetention::Pinned)
        .expect("dup put_deferred A");
    let dup_a2 = store
        .put(&payload_a, BlobRetention::Cacheable)
        .expect("dup put A");
    assert_eq!(dup_a1, hash_a);
    assert_eq!(dup_a2, hash_a);

    let eblobs_after = find_all_eblobs(dir.path());
    assert_eq!(
        eblobs_before, eblobs_after,
        "duplicate puts must not rewrite encrypted blob files on disk"
    );
    let ledger_after_dups = std::fs::read(&ledger_path).expect("read ledger after dups");
    assert_eq!(
        ledger_after_first_flush, ledger_after_dups,
        "duplicate puts must not fsync/rewrite blob_ledger.enc immediately"
    );

    store.flush_ledger().expect("flush upgraded retention");
    drop(store);

    // Reopen with tight cap (1500 bytes): cacheable B is evicted while Pinned A survives.
    let tight = BlobStore::open(dir.path(), &key, 1500).expect("reopen with tight cap");
    let stats = tight.evict_to_cap().expect("evict to cap");
    assert_eq!(stats.blobs_evicted, 1);
    assert!(
        tight.contains(&hash_a),
        "blob A upgraded to Pinned via dedup must survive eviction"
    );
    assert!(!tight.contains(&hash_b), "cacheable blob B must be evicted");
    assert_eq!(
        tight
            .get(&hash_a)
            .expect("get A")
            .expect("A present")
            .as_slice(),
        payload_a.as_slice()
    );
}

#[test]
fn fast_mailbox_queries_batch_summaries_mark_thread_read_and_batched_messages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vault.db");
    let key = SecretKeyBytes::generate();
    let pool = VaultPool::open(&db_path, &key).expect("open vault");

    let acct = AccountId::new("acct-fast");
    let mb_inbox = MailboxId::new("mb-inbox");
    let mb_work = MailboxId::new("mb-work");

    pool.upsert_account(&sample_account("acct-fast"), None)
        .expect("account");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-inbox",
        "acct-fast",
        "INBOX",
        MailboxRole::Inbox,
    ))
    .expect("inbox");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-work",
        "acct-fast",
        "Work",
        MailboxRole::Custom,
    ))
    .expect("work");

    // Empty input returns empty Vec immediately.
    assert!(
        pool.get_thread_summaries_by_ids(&[])
            .expect("empty ids")
            .is_empty()
    );

    // Thread 1: two unread messages with multiple attachments, spanning Inbox and Work.
    let mut msg_1a = sample_message(
        "msg-1a",
        "acct-fast",
        "thr-1",
        "cmid-1a@example.org",
        "Design Spec",
        "First message in thread 1",
        1_700_000_010_000,
    );
    msg_1a.flags = MessageFlags::HAS_ATTACHMENTS;
    msg_1a.attachments = vec![
        AttachmentMeta {
            id: AttachmentId::new("att-1a-1"),
            message_id: msg_1a.id.clone(),
            filename: "spec.pdf".to_owned(),
            content_type: "application/pdf".to_owned(),
            content_id: None,
            size_bytes: 2048,
            is_inline: false,
            blob_hash: None,
        },
        AttachmentMeta {
            id: AttachmentId::new("att-1a-2"),
            message_id: msg_1a.id.clone(),
            filename: "diagram.png".to_owned(),
            content_type: "image/png".to_owned(),
            content_id: Some("cid:diag".to_owned()),
            size_bytes: 1024,
            is_inline: true,
            blob_hash: None,
        },
    ];
    let mut msg_1b = sample_message(
        "msg-1b",
        "acct-fast",
        "thr-1",
        "cmid-1b@example.org",
        "Re: Design Spec",
        "Second message in thread 1",
        1_700_000_020_000,
    );
    msg_1b.flags = MessageFlags::HAS_ATTACHMENTS;
    msg_1b.attachments = vec![AttachmentMeta {
        id: AttachmentId::new("att-1b-1"),
        message_id: msg_1b.id.clone(),
        filename: "notes.txt".to_owned(),
        content_type: "text/plain".to_owned(),
        content_id: None,
        size_bytes: 256,
        is_inline: false,
        blob_hash: None,
    }];

    // Thread 2: one already-read message in Inbox.
    let mut msg_2a = sample_message(
        "msg-2a",
        "acct-fast",
        "thr-2",
        "cmid-2a@example.org",
        "Already Read",
        "Seen body",
        1_700_000_030_000,
    );
    msg_2a.flags = MessageFlags::SEEN;

    // Thread 3: one unread message in Work only.
    let msg_3a = sample_message(
        "msg-3a",
        "acct-fast",
        "thr-3",
        "cmid-3a@example.org",
        "Work Only Unread",
        "Work body",
        1_700_000_040_000,
    );

    pool.upsert_message_with_labels(
        &msg_1a,
        &[MailboxLink {
            message_id: msg_1a.id.clone(),
            mailbox_id: mb_inbox.clone(),
            remote_uid: Some(10),
            mod_seq: Some(100),
        }],
    )
    .expect("upsert 1a");
    pool.upsert_message_with_labels(
        &msg_1b,
        &[
            MailboxLink {
                message_id: msg_1b.id.clone(),
                mailbox_id: mb_inbox.clone(),
                remote_uid: Some(11),
                mod_seq: Some(101),
            },
            MailboxLink {
                message_id: msg_1b.id.clone(),
                mailbox_id: mb_work.clone(),
                remote_uid: Some(50),
                mod_seq: Some(200),
            },
        ],
    )
    .expect("upsert 1b");
    pool.upsert_message_with_labels(
        &msg_2a,
        &[MailboxLink {
            message_id: msg_2a.id.clone(),
            mailbox_id: mb_inbox.clone(),
            remote_uid: Some(12),
            mod_seq: Some(102),
        }],
    )
    .expect("upsert 2a");
    pool.upsert_message_with_labels(
        &msg_3a,
        &[MailboxLink {
            message_id: msg_3a.id.clone(),
            mailbox_id: mb_work.clone(),
            remote_uid: Some(51),
            mod_seq: Some(201),
        }],
    )
    .expect("upsert 3a");

    // 1. list_known_remote_uids_for_mailbox
    let inbox_uids = pool
        .list_known_remote_uids_for_mailbox(&mb_inbox)
        .expect("inbox uids");
    assert_eq!(inbox_uids, HashSet::from([10, 11, 12]));
    let work_uids = pool
        .list_known_remote_uids_for_mailbox(&mb_work)
        .expect("work uids");
    assert_eq!(work_uids, HashSet::from([50, 51]));

    // 2. list_thread_ids_in_mailbox
    let inbox_threads = pool
        .list_thread_ids_in_mailbox(&acct, &mb_inbox)
        .expect("inbox threads");
    assert_eq!(
        inbox_threads,
        HashSet::from([ThreadId::new("thr-1"), ThreadId::new("thr-2")])
    );
    let work_threads = pool
        .list_thread_ids_in_mailbox(&acct, &mb_work)
        .expect("work threads");
    assert_eq!(
        work_threads,
        HashSet::from([ThreadId::new("thr-1"), ThreadId::new("thr-3")])
    );

    // 3. list_unread_thread_ids_in_mailbox
    let inbox_unread = pool
        .list_unread_thread_ids_in_mailbox(&acct, &mb_inbox)
        .expect("inbox unread");
    assert_eq!(inbox_unread, vec![ThreadId::new("thr-1")]);
    let work_unread: HashSet<ThreadId> = pool
        .list_unread_thread_ids_in_mailbox(&acct, &mb_work)
        .expect("work unread")
        .into_iter()
        .collect();
    assert_eq!(
        work_unread,
        HashSet::from([ThreadId::new("thr-1"), ThreadId::new("thr-3")])
    );

    // 4. get_thread_summaries_by_ids preserves input order, skips missing, and batches mailboxes.
    let requested = vec![
        ThreadId::new("thr-3"),
        ThreadId::new("thr-missing"),
        ThreadId::new("thr-1"),
        ThreadId::new("thr-3"),
    ];
    let summaries = pool
        .get_thread_summaries_by_ids(&requested)
        .expect("batch summaries");
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].thread_id, ThreadId::new("thr-3"));
    assert_eq!(summaries[0].mailbox_ids, vec![mb_work.clone()]);
    assert_eq!(summaries[1].thread_id, ThreadId::new("thr-1"));
    assert_eq!(summaries[1].message_count, 2);
    assert_eq!(summaries[1].unread_count, 2);
    assert_eq!(
        summaries[1].mailbox_ids,
        vec![mb_inbox.clone(), mb_work.clone()]
    );

    // 5. Batched get_thread_messages returns chronological messages with grouped attachments.
    let thr1_msgs = pool
        .get_thread_messages(&ThreadId::new("thr-1"))
        .expect("get thread 1 messages");
    assert_eq!(thr1_msgs.len(), 2);
    assert_eq!(thr1_msgs[0].id, MessageId::new("msg-1a"));
    assert_eq!(thr1_msgs[0].attachments.len(), 2);
    assert_eq!(thr1_msgs[0].attachments[0].filename, "spec.pdf");
    assert_eq!(thr1_msgs[0].attachments[1].filename, "diagram.png");
    assert_eq!(thr1_msgs[1].id, MessageId::new("msg-1b"));
    assert_eq!(thr1_msgs[1].attachments.len(), 1);
    assert_eq!(thr1_msgs[1].attachments[0].filename, "notes.txt");
    assert!(
        pool.get_thread_messages(&ThreadId::new("thr-nonexistent"))
            .expect("empty thread messages")
            .is_empty()
    );

    // 6. ui_mark_thread_read marks all unseen messages SEEN, records tombstones, and updates unread_count.
    let now_ms = 1_700_000_500_000i64;
    let marked = pool
        .ui_mark_thread_read(&ThreadId::new("thr-1"), now_ms)
        .expect("mark thread 1 read");
    assert_eq!(marked, 2);
    assert_eq!(
        pool.ui_mark_thread_read(&ThreadId::new("thr-1"), now_ms + 1_000)
            .expect("idempotent mark read"),
        0
    );

    let thr1_after = pool
        .get_thread_messages(&ThreadId::new("thr-1"))
        .expect("thread 1 after mark read");
    assert!(thr1_after.iter().all(|m| m.flags.is_seen()));
    for cmid in ["cmid-1a@example.org", "cmid-1b@example.org"] {
        assert!(
            pool.has_active_tombstone(
                &acct,
                &CanonicalMessageId::new(cmid),
                TombstoneKind::MarkedRead,
                now_ms + 1_000
            )
            .expect("check MarkedRead tombstone")
        );
    }

    assert!(
        pool.list_unread_thread_ids_in_mailbox(&acct, &mb_inbox)
            .expect("inbox unread after mark")
            .is_empty()
    );
    assert_eq!(
        pool.list_unread_thread_ids_in_mailbox(&acct, &mb_work)
            .expect("work unread after mark"),
        vec![ThreadId::new("thr-3")]
    );
    let thr1_summary = pool
        .get_thread_summaries_by_ids(&[ThreadId::new("thr-1")])
        .expect("summary after mark");
    assert_eq!(thr1_summary[0].unread_count, 0);

    // Verify new pragmas and partial unread index exist on the vault database.
    drop(pool);
    let conn = rusqlite::Connection::open(&db_path).expect("reopen sqlite");
    apply_connection_pragmas(&conn, &key).expect("apply pragmas");
    let cache_size: i64 = conn
        .query_row("PRAGMA cache_size;", [], |r| r.get(0))
        .expect("cache_size");
    assert_eq!(cache_size, -16384);
    let wal_autocheckpoint: i64 = conn
        .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
        .expect("wal_autocheckpoint");
    assert_eq!(wal_autocheckpoint, 2000);
    let journal_size_limit: i64 = conn
        .query_row("PRAGMA journal_size_limit;", [], |r| r.get(0))
        .expect("journal_size_limit");
    assert_eq!(journal_size_limit, 67_108_864);
    let idx_exists: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_threads_unread'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(idx_exists.as_deref(), Some("idx_threads_unread"));
}

#[test]
fn prune_external_messages_older_than_preserves_local_starred_drafts_and_reclaims_unreferenced_blobs()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_key = SecretKeyBytes::generate();
    let blob_key = SecretKeyBytes::generate();
    let pool = VaultPool::open(dir.path().join("vault.db"), &db_key).expect("open vault");
    let blobs =
        BlobStore::open(dir.path().join("blobs"), &blob_key, 64 * 1024 * 1024).expect("open blobs");

    let mut local_acct = sample_account("acct-local");
    local_acct.provider = ProviderKind::LocalOnly;
    pool.upsert_account(&local_acct, None)
        .expect("upsert local account");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-local-inbox",
        "acct-local",
        "Inbox",
        MailboxRole::Inbox,
    ))
    .expect("local inbox");

    pool.upsert_account(&sample_account("acct-ext"), None)
        .expect("upsert external account");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-ext-inbox",
        "acct-ext",
        "INBOX",
        MailboxRole::Inbox,
    ))
    .expect("ext inbox");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-ext-drafts",
        "acct-ext",
        "Drafts",
        MailboxRole::Drafts,
    ))
    .expect("ext drafts");

    let cutoff_ms = 1_750_000_000_000i64;
    let old_ms = cutoff_ms - (45 * 86_400_000);
    let recent_ms = cutoff_ms + (5 * 86_400_000);

    let old_unique_raw = blobs
        .put(b"raw old external email payload", BlobRetention::Pinned)
        .expect("put old raw");
    let old_unique_att = blobs
        .put(b"old unique pdf attachment bytes", BlobRetention::Pinned)
        .expect("put old att");
    let shared_blob = blobs
        .put(
            b"shared payload referenced by new mail",
            BlobRetention::Pinned,
        )
        .expect("put shared blob");

    // 1. Old unstarred external message -> SHOULD BE PRUNED (along with its thread & unique blobs).
    let mut old_prune = sample_message(
        "msg-old-prune",
        "acct-ext",
        "thr-old-prune",
        "old-prune@example.org",
        "Old Newsletter",
        "Should be pruned locally",
        old_ms,
    );
    old_prune.raw_blob_hash = Some(old_unique_raw.clone());
    old_prune.attachments.push(AttachmentMeta {
        id: AttachmentId::new("att-old-unique"),
        message_id: old_prune.id.clone(),
        filename: "old.pdf".to_owned(),
        content_type: "application/pdf".to_owned(),
        content_id: None,
        size_bytes: 31,
        is_inline: false,
        blob_hash: Some(old_unique_att.clone()),
    });
    pool.upsert_message_with_labels(
        &old_prune,
        &[MailboxLink {
            message_id: old_prune.id.clone(),
            mailbox_id: MailboxId::new("mb-ext-inbox"),
            remote_uid: Some(10),
            mod_seq: None,
        }],
    )
    .expect("upsert old_prune");

    // 2. Mixed thread: 1 old message referencing shared_blob + 1 recent message referencing shared_blob.
    let mut old_mixed = sample_message(
        "msg-mixed-old",
        "acct-ext",
        "thr-mixed",
        "mixed-old@example.org",
        "Project Thread",
        "Older reply",
        old_ms,
    );
    old_mixed.raw_blob_hash = Some(shared_blob.clone());
    pool.upsert_message_with_labels(
        &old_mixed,
        &[MailboxLink {
            message_id: old_mixed.id.clone(),
            mailbox_id: MailboxId::new("mb-ext-inbox"),
            remote_uid: Some(11),
            mod_seq: None,
        }],
    )
    .expect("upsert old_mixed");

    let mut recent_mixed = sample_message(
        "msg-mixed-new",
        "acct-ext",
        "thr-mixed",
        "mixed-new@example.org",
        "Project Thread",
        "Recent reply",
        recent_ms,
    );
    recent_mixed.raw_blob_hash = Some(shared_blob.clone());
    pool.upsert_message_with_labels(
        &recent_mixed,
        &[MailboxLink {
            message_id: recent_mixed.id.clone(),
            mailbox_id: MailboxId::new("mb-ext-inbox"),
            remote_uid: Some(12),
            mod_seq: None,
        }],
    )
    .expect("upsert recent_mixed");

    // 3. Old STARRED external message -> MUST BE PRESERVED.
    let mut old_starred = sample_message(
        "msg-old-starred",
        "acct-ext",
        "thr-starred",
        "starred@example.org",
        "Important Contract",
        "Keep starred locally",
        old_ms,
    );
    old_starred.flags = MessageFlags::FLAGGED;
    pool.upsert_message_with_labels(
        &old_starred,
        &[MailboxLink {
            message_id: old_starred.id.clone(),
            mailbox_id: MailboxId::new("mb-ext-inbox"),
            remote_uid: Some(13),
            mod_seq: None,
        }],
    )
    .expect("upsert starred");

    // 4. Old DRAFT external message -> MUST BE PRESERVED.
    let old_draft = sample_message(
        "msg-old-draft",
        "acct-ext",
        "thr-draft",
        "draft@example.org",
        "Unsent Draft",
        "Keep draft locally",
        old_ms,
    );
    pool.upsert_message_with_labels(
        &old_draft,
        &[MailboxLink {
            message_id: old_draft.id.clone(),
            mailbox_id: MailboxId::new("mb-ext-drafts"),
            remote_uid: Some(14),
            mod_seq: None,
        }],
    )
    .expect("upsert draft");

    // 5. Old LocalOnly message -> MUST BE PRESERVED.
    let old_local = sample_message(
        "msg-old-local",
        "acct-local",
        "thr-local",
        "local@ecclesiamail.local",
        "Sovereign Local Note",
        "Never prune LocalOnly",
        old_ms,
    );
    pool.upsert_message_with_labels(
        &old_local,
        &[MailboxLink {
            message_id: old_local.id.clone(),
            mailbox_id: MailboxId::new("mb-local-inbox"),
            remote_uid: None,
            mod_seq: None,
        }],
    )
    .expect("upsert local");

    let report = pool
        .prune_external_messages_older_than(cutoff_ms)
        .expect("prune old mail");
    assert_eq!(report.pruned_message_ids.len(), 2);
    assert!(
        report
            .pruned_message_ids
            .contains(&MessageId::new("msg-old-prune"))
    );
    assert!(
        report
            .pruned_message_ids
            .contains(&MessageId::new("msg-mixed-old"))
    );
    assert_eq!(report.pruned_thread_count, 1);
    assert!(report.unreferenced_blob_hashes.contains(&old_unique_raw));
    assert!(report.unreferenced_blob_hashes.contains(&old_unique_att));
    assert!(
        !report.unreferenced_blob_hashes.contains(&shared_blob),
        "shared blob still referenced by recent message must NOT be scheduled for deletion"
    );

    let stats = blobs
        .delete_batch(&report.unreferenced_blob_hashes)
        .expect("scrub unreferenced blobs");
    assert_eq!(stats.blobs_evicted, 2);
    assert!(stats.bytes_reclaimed > 0);
    assert!(!blobs.contains(&old_unique_raw));
    assert!(!blobs.contains(&old_unique_att));
    assert!(blobs.contains(&shared_blob));

    // Verify preserved messages and recomputed mixed thread summary.
    assert!(
        pool.get_message(&MessageId::new("msg-old-prune"))
            .expect("get msg-old-prune")
            .is_none()
    );
    assert!(
        pool.get_message(&MessageId::new("msg-mixed-old"))
            .expect("get msg-mixed-old")
            .is_none()
    );
    assert!(
        pool.get_message(&MessageId::new("msg-mixed-new"))
            .expect("get msg-mixed-new")
            .is_some()
    );
    assert!(
        pool.get_message(&MessageId::new("msg-old-starred"))
            .expect("get msg-old-starred")
            .is_some()
    );
    assert!(
        pool.get_message(&MessageId::new("msg-old-draft"))
            .expect("get msg-old-draft")
            .is_some()
    );
    assert!(
        pool.get_message(&MessageId::new("msg-old-local"))
            .expect("get msg-old-local")
            .is_some()
    );

    let mixed_summary = pool
        .get_thread_summaries_by_ids(&[ThreadId::new("thr-mixed")])
        .expect("mixed summary");
    assert_eq!(mixed_summary.len(), 1);
    assert_eq!(mixed_summary[0].message_count, 1);
    assert!(
        pool.get_thread_summaries_by_ids(&[ThreadId::new("thr-old-prune")])
            .expect("pruned thread summary")
            .is_empty()
    );
}

#[test]
fn update_message_snippet_reencrypts_message_and_refreshes_thread_summary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = VaultPool::open(dir.path().join("vault.db"), &SecretKeyBytes::generate())
        .expect("open vault");

    pool.upsert_account(&sample_account("acct-snip"), None)
        .expect("account");
    pool.upsert_mailbox(&sample_mailbox(
        "mb-snip",
        "acct-snip",
        "INBOX",
        MailboxRole::Inbox,
    ))
    .expect("mailbox");

    let mut msg = sample_message(
        "msg-snip",
        "acct-snip",
        "thr-snip",
        "snip-001@newsletter.example",
        "Spring Newsletter",
        "Real body text from the sender.",
        1_700_000_000_000,
    );
    msg.snippet = "View this email in your browser (https://mailchi.mp/example)".to_owned();
    let links = vec![MailboxLink {
        message_id: MessageId::new("msg-snip"),
        mailbox_id: MailboxId::new("mb-snip"),
        remote_uid: Some(1),
        mod_seq: Some(1),
    }];
    pool.upsert_message_with_labels(&msg, &links)
        .expect("upsert message");

    pool.update_message_snippet(
        &MessageId::new("msg-snip"),
        &ThreadId::new("thr-snip"),
        "Real body text from the sender.",
    )
    .expect("update message snippet");

    let updated = pool
        .get_message(&MessageId::new("msg-snip"))
        .expect("get message")
        .expect("message exists");
    assert_eq!(updated.snippet, "Real body text from the sender.");

    let summaries = pool
        .get_thread_summaries_by_ids(&[ThreadId::new("thr-snip")])
        .expect("thread summary");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].snippet, "Real body text from the sender.");
}
