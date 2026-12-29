//! Integration tests for AES-256-CTR EncryptedVaultDirectory and DualTierSearch.

use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use ecclesiamail_core::{AccountId, MessageId, ThreadId};
use ecclesiamail_crypto::SecretKeyBytes;
use ecclesiamail_store::{
    DEFAULT_CACHE_BLOCKS, DualTierSearch, EncryptedVaultDirectory, IndexedEmailDoc, StoreError,
    VAULT_BLOCK_SIZE,
};
use tantivy::Directory as _;
use tantivy::directory::TerminatingWrite as _;

struct DocFlags {
    is_unread: bool,
    is_flagged: bool,
    has_attachment: bool,
}

fn make_doc(
    id: &str,
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
    date_ms: i64,
    flags: DocFlags,
) -> IndexedEmailDoc {
    IndexedEmailDoc {
        message_id: MessageId::new(id),
        thread_id: ThreadId::new(format!("thr-{id}")),
        account_id: AccountId::new("acct-1"),
        from: from.to_owned(),
        to: to.to_owned(),
        subject: subject.to_owned(),
        body: body.to_owned(),
        date_ms,
        is_unread: flags.is_unread,
        is_flagged: flags.is_flagged,
        has_attachment: flags.has_attachment,
    }
}

fn scan_directory_for_substring(dir: &std::path::Path, needle: &[u8]) -> Option<String> {
    for entry in std::fs::read_dir(dir).expect("read index dir") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            let bytes = std::fs::read(&path).expect("read segment file");
            if bytes.windows(needle.len()).any(|w| w == needle) {
                return Some(path.display().to_string());
            }
        }
    }
    None
}

#[test]
fn vault_directory_writes_zero_plaintext_terms_to_disk_and_survives_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let enc_key = SecretKeyBytes::generate();
    let mac_key = SecretKeyBytes::generate();
    let wrong_key = SecretKeyBytes::generate();

    let canary_subject = "ZirconiumNebulaRoadmap9917";
    let canary_body = "QuantumSovereignVaultCiphertextOnlyToken4429";
    let canary_sender = "cryptographer@sovereignvault.example";

    let ts = Utc
        .with_ymd_and_hms(2026, 6, 15, 12, 0, 0)
        .unwrap()
        .timestamp_millis();

    {
        let vault_dir =
            EncryptedVaultDirectory::open(dir.path(), &enc_key, &mac_key, DEFAULT_CACHE_BLOCKS)
                .expect("open encrypted vault directory");
        let search = DualTierSearch::open_with_debounce(vault_dir, Duration::from_millis(10))
            .expect("open dual-tier search");

        // Live RamDirectory insert is immediately searchable before flush.
        let doc = make_doc(
            "msg-canary",
            canary_sender,
            "architect@ecclesiamail.example",
            canary_subject,
            canary_body,
            ts,
            DocFlags {
                is_unread: true,
                is_flagged: false,
                has_attachment: true,
            },
        );
        search
            .index_document_live(doc)
            .expect("live index canary doc");

        let live_hits = search
            .search("ZirconiumNebulaRoadmap9917", 10)
            .expect("live search");
        assert_eq!(live_hits.len(), 1);
        assert_eq!(live_hits[0].message_id, MessageId::new("msg-canary"));

        // Flush live tier down into encrypted AES-256-CTR segments on disk.
        let flushed = search.flush_live_to_vault().expect("flush to vault");
        assert_eq!(flushed, 1);

        search
            .vault_directory()
            .verify_all_segments()
            .expect("HMAC verification passes for all segments");
    }

    // Raw disk forensic check: ZERO plaintext subject, body, or sender tokens anywhere on disk.
    for needle in [
        "ZirconiumNebulaRoadmap9917",
        "zirconiumnebularoadmap9917",
        "QuantumSovereignVaultCiphertextOnlyToken4429",
        "quantumsovereignvaultciphertextonlytoken4429",
        "sovereignvault",
        "cryptographer",
    ] {
        assert_eq!(
            scan_directory_for_substring(dir.path(), needle.as_bytes()),
            None,
            "plaintext search term {needle:?} leaked onto disk!"
        );
    }

    // Opening with wrong encryption or MAC key must fail immediately.
    assert!(matches!(
        EncryptedVaultDirectory::open(dir.path(), &wrong_key, &mac_key, DEFAULT_CACHE_BLOCKS),
        Err(StoreError::InvalidVaultKey)
    ));
    assert!(matches!(
        EncryptedVaultDirectory::open(dir.path(), &enc_key, &wrong_key, DEFAULT_CACHE_BLOCKS),
        Err(StoreError::InvalidVaultKey)
    ));

    // Reopen with valid keys and verify persisted encrypted search + RAM LRU block cache hits.
    let reopened_dir =
        EncryptedVaultDirectory::open(dir.path(), &enc_key, &mac_key, DEFAULT_CACHE_BLOCKS)
            .expect("reopen encrypted vault dir");
    let reopened = DualTierSearch::open(reopened_dir).expect("reopen search");

    let hits_first = reopened
        .search("QuantumSovereignVaultCiphertextOnlyToken4429", 10)
        .expect("reopened search 1");
    assert_eq!(hits_first.len(), 1);
    assert_eq!(hits_first[0].message_id, MessageId::new("msg-canary"));

    let hits_second = reopened
        .search("ZirconiumNebulaRoadmap9917", 10)
        .expect("reopened search 2");
    assert_eq!(hits_second.len(), 1);
    let stats = reopened.vault_directory().stats();
    assert!(stats.file_count > 0);
    assert!(
        stats.cache_hits > 0,
        "expected RAM LRU block cache hits on repeated queries"
    );
}

#[test]
fn dual_tier_search_supports_field_filters_date_ranges_and_fast_query_latency() {
    let dir = tempfile::tempdir().expect("tempdir");
    let enc_key = SecretKeyBytes::generate();
    let mac_key = SecretKeyBytes::generate();
    let vault_dir =
        EncryptedVaultDirectory::open(dir.path(), &enc_key, &mac_key, DEFAULT_CACHE_BLOCKS)
            .expect("open vault dir");
    let search = DualTierSearch::open(vault_dir).expect("open search");

    let jan_10 = Utc
        .with_ymd_and_hms(2026, 1, 10, 9, 0, 0)
        .unwrap()
        .timestamp_millis();
    let mar_20 = Utc
        .with_ymd_and_hms(2026, 3, 20, 14, 0, 0)
        .unwrap()
        .timestamp_millis();
    let jun_05 = Utc
        .with_ymd_and_hms(2026, 6, 5, 16, 0, 0)
        .unwrap()
        .timestamp_millis();

    let batch = vec![
        make_doc(
            "m-invoice",
            "billing@acme.example",
            "finance@ecclesiamail.example",
            "Q1 Invoice Attached",
            "Please review the quarterly invoice PDF.",
            jan_10,
            DocFlags {
                is_unread: false,
                is_flagged: false,
                has_attachment: true,
            },
        ),
        make_doc(
            "m-roadmap",
            "alice@engineering.example",
            "team@ecclesiamail.example",
            "Architecture Roadmap Review",
            "Discussing encryption and native layout milestones.",
            mar_20,
            DocFlags {
                is_unread: true,
                is_flagged: true,
                has_attachment: false,
            },
        ),
        make_doc(
            "m-launch",
            "alice@engineering.example",
            "release@ecclesiamail.example",
            "Release Checklist",
            "All release gates and installers are verified.",
            jun_05,
            DocFlags {
                is_unread: true,
                is_flagged: false,
                has_attachment: true,
            },
        ),
    ];
    search
        .index_batch_vault(&batch)
        .expect("batch index into encrypted vault");

    // Field filters: from:, to:, subject:, has:attachment, is:unread, after:, before:
    let from_alice_att = search
        .search("from:alice has:attachment is:unread", 10)
        .expect("from+has+unread");
    assert_eq!(from_alice_att.len(), 1);
    assert_eq!(from_alice_att[0].message_id, MessageId::new("m-launch"));

    let to_finance = search
        .search("to:finance subject:invoice", 10)
        .expect("to+subject");
    assert_eq!(to_finance.len(), 1);
    assert_eq!(to_finance[0].message_id, MessageId::new("m-invoice"));

    let spring_only = search
        .search("after:2026-02-01 before:2026-05-01", 10)
        .expect("date range query");
    assert_eq!(spring_only.len(), 1);
    assert_eq!(spring_only[0].message_id, MessageId::new("m-roadmap"));

    // Live deletion hides a vault document immediately before flush.
    search
        .delete_document_live(&MessageId::new("m-invoice"))
        .expect("live delete");
    let after_del = search
        .search("to:finance", 10)
        .expect("search after delete");
    assert!(after_del.is_empty());

    // Measure query latency over encrypted segments.
    let start = Instant::now();
    let hits = search
        .search("from:alice is:flagged", 10)
        .expect("timed query");
    let elapsed = start.elapsed();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].message_id, MessageId::new("m-roadmap"));
    assert!(
        elapsed.as_millis() < 50,
        "encrypted search query latency too slow: {elapsed:?}"
    );
}

#[test]
fn encrypted_vault_directory_supports_multiblock_random_access_and_detects_tampering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let enc_key = SecretKeyBytes::generate();
    let mac_key = SecretKeyBytes::generate();
    let vault_dir =
        EncryptedVaultDirectory::open(dir.path(), &enc_key, &mac_key, DEFAULT_CACHE_BLOCKS)
            .expect("open vault dir");

    // Write a 3.5-block (> 56 KB) synthetic segment spanning 4 AES-256-CTR 16 KB blocks.
    let payload_len = VAULT_BLOCK_SIZE * 3 + 5_123;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from((i * 31 + 17) % 251).expect("byte"))
        .collect();

    let logical = Path::new("segment_multiblock.bin");
    let mut writer = vault_dir.open_write(logical).expect("open_write");
    writer.write_all(&payload).expect("write payload");
    writer.terminate().expect("terminate writer");

    // Cross-block random-access slice reads must match plaintext exactly.
    let handle = vault_dir.get_file_handle(logical).expect("get_file_handle");
    let cross_range = (VAULT_BLOCK_SIZE - 128)..(VAULT_BLOCK_SIZE * 2 + 256);
    let slice_a = handle
        .read_bytes(cross_range.clone())
        .expect("random-access read 1");
    assert_eq!(slice_a.as_slice(), &payload[cross_range.clone()]);

    // Repeat read hits RAM LRU block cache.
    let before_hits = vault_dir.stats().cache_hits;
    let slice_b = handle
        .read_bytes(cross_range.clone())
        .expect("random-access read 2");
    assert_eq!(slice_b.as_slice(), &payload[cross_range]);
    assert!(vault_dir.stats().cache_hits > before_hits);

    // Flip 1 byte in the on-disk `.vseg` file and verify HMAC tamper detection catches it.
    let seg_file = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "vseg"))
        .expect("encrypted .vseg file present");

    let mut raw = std::fs::read(&seg_file).expect("read .vseg");
    let last_idx = raw.len() - 1;
    raw[last_idx] ^= 0x80;
    std::fs::write(&seg_file, &raw).expect("write tampered .vseg");

    assert!(
        matches!(
            vault_dir.verify_all_segments(),
            Err(StoreError::Integrity(_))
        ),
        "tampered segment must fail HMAC verification"
    );
    assert!(
        vault_dir.atomic_read(logical).is_err(),
        "atomic_read must reject tampered segment"
    );
}

#[test]
fn vault_directory_random_access_read_rejects_single_bit_tampering_and_uses_keyed_names() {
    let dir_a = tempfile::tempdir().expect("tempdir A");
    let dir_b = tempfile::tempdir().expect("tempdir B");
    let enc_a = SecretKeyBytes::generate();
    let mac_a = SecretKeyBytes::generate();
    let enc_b = SecretKeyBytes::generate();
    let mac_b = SecretKeyBytes::generate();

    let vdir_a = EncryptedVaultDirectory::open(dir_a.path(), &enc_a, &mac_a, 1).expect("open A");
    let vdir_b = EncryptedVaultDirectory::open(dir_b.path(), &enc_b, &mac_b, 1).expect("open B");

    let logical = Path::new("meta.json");
    let payload_len = VAULT_BLOCK_SIZE * 2 + 1_024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from((i * 19 + 7) % 251).expect("byte"))
        .collect();

    vdir_a.atomic_write(logical, &payload).expect("write A");
    vdir_b.atomic_write(logical, &payload).expect("write B");

    let seg_a = std::fs::read_dir(dir_a.path())
        .expect("read dir A")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "vseg"))
        .expect("vseg A");
    let seg_b = std::fs::read_dir(dir_b.path())
        .expect("read dir B")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "vseg"))
        .expect("vseg B");

    assert_ne!(
        seg_a.file_name(),
        seg_b.file_name(),
        "two vaults with distinct keys must use distinct keyed HMAC segment filenames"
    );

    // Rewriting identical plaintext MUST produce fresh nonces / distinct ciphertext (zero keystream reuse).
    let raw_gen1 = std::fs::read(&seg_a).expect("read gen1");
    vdir_a
        .atomic_write(logical, &payload)
        .expect("rewrite A gen2");
    let raw_gen2 = std::fs::read(&seg_a).expect("read gen2");
    assert_ne!(
        raw_gen1, raw_gen2,
        "rewriting a segment must use fresh per-block AEAD nonces and generation"
    );

    // Flip 1 bit inside block 1 ciphertext on disk and verify random-access `FileHandle::read_bytes`
    // rejects it immediately with InvalidData (without needing `verify_all_segments`).
    let mut tampered = raw_gen2;
    let block1_mid = 48 + (VAULT_BLOCK_SIZE + 40) + 100;
    tampered[block1_mid] ^= 0x01;
    std::fs::write(&seg_a, &tampered).expect("write tampered block 1");

    // Reopen directory (cold cache) and issue random-access read targeting block 1.
    let vdir_reopened =
        EncryptedVaultDirectory::open(dir_a.path(), &enc_a, &mac_a, 1).expect("reopen A");
    let handle = vdir_reopened.get_file_handle(logical).expect("open handle");

    // Block 0 (untampered) still authenticates cleanly, while block 1 fails AEAD authentication immediately!
    let b0 = handle
        .read_bytes(0..64)
        .expect("untampered block 0 reads cleanly");
    assert_eq!(b0.as_slice(), &payload[0..64]);

    let b1_err = handle
        .read_bytes(VAULT_BLOCK_SIZE..(VAULT_BLOCK_SIZE + 128))
        .expect_err("tampered block 1 MUST fail per-block AEAD check on random-access read");
    assert_eq!(b1_err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn dual_tier_flush_preserves_concurrent_live_writes_and_updates() {
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir().expect("tempdir");
    let enc_key = SecretKeyBytes::generate();
    let mac_key = SecretKeyBytes::generate();
    let vault_dir =
        EncryptedVaultDirectory::open(dir.path(), &enc_key, &mac_key, DEFAULT_CACHE_BLOCKS)
            .expect("open vault dir");
    let search = Arc::new(DualTierSearch::open(vault_dir).expect("open dual tier"));

    let t0 = Utc
        .with_ymd_and_hms(2026, 12, 23, 12, 0, 0)
        .unwrap()
        .timestamp_millis();

    // Seed enough pending live documents that the encrypted vault commit takes measurable time.
    for i in 0..40 {
        search
            .index_document_live(make_doc(
                &format!("seed-{i}"),
                "seed@example.org",
                "team@example.org",
                &format!("Seed message {i}"),
                "Initial batch payload for concurrent flush overlap.",
                t0 + i64::from(i),
                DocFlags {
                    is_unread: false,
                    is_flagged: false,
                    has_attachment: false,
                },
            ))
            .expect("seed live doc");
    }

    // Concurrently run `flush_live_to_vault` while another thread continuously indexes new docs
    // and updates `seed-0` with fresh content.
    let barrier = Arc::new(Barrier::new(2));
    let flush_search = Arc::clone(&search);
    let flush_barrier = Arc::clone(&barrier);
    let flusher = std::thread::spawn(move || {
        flush_barrier.wait();
        flush_search.flush_live_to_vault().expect("first flush")
    });

    let live_count = 16usize;
    barrier.wait();
    for i in 0..live_count {
        search
            .index_document_live(make_doc(
                &format!("concurrent-{i}"),
                "live@example.org",
                "team@example.org",
                &format!("Concurrent token zircon{i}"),
                &format!("Written alongside vault flush number {i}."),
                t0 + 1_000 + i64::try_from(i).unwrap_or(0),
                DocFlags {
                    is_unread: true,
                    is_flagged: false,
                    has_attachment: false,
                },
            ))
            .expect("concurrent live index");
    }
    search
        .index_document_live(make_doc(
            "seed-0",
            "seed@example.org",
            "team@example.org",
            "Updated seed zero quartzoverride",
            "Freshly overwritten body while flush was active.",
            t0 + 2_000,
            DocFlags {
                is_unread: true,
                is_flagged: true,
                has_attachment: false,
            },
        ))
        .expect("concurrent update of seed-0");

    let flushed = flusher.join().expect("flusher thread");
    assert!(flushed >= 40, "initial seed batch must be flushed");

    // Every concurrently indexed document and the updated `seed-0` MUST still be searchable
    // immediately after the first flush (never wiped by `delete_all_documents`).
    for i in 0..live_count {
        let hits = search
            .search(&format!("zircon{i}"), 5)
            .expect("search concurrent doc after flush");
        assert!(
            hits.iter()
                .any(|h| h.message_id.as_str() == format!("concurrent-{i}")),
            "concurrent-{i} must survive flush_live_to_vault without data loss"
        );
    }
    let updated_hits = search
        .search("quartzoverride", 5)
        .expect("search updated seed-0");
    assert_eq!(updated_hits.len(), 1);
    assert_eq!(updated_hits[0].message_id.as_str(), "seed-0");

    // A second flush persists any remaining concurrent writes into the vault tier cleanly.
    let _ = search.flush_live_to_vault().expect("second flush");
    for i in 0..live_count {
        let hits = search
            .search(&format!("zircon{i}"), 5)
            .expect("search concurrent doc after second flush");
        assert!(
            hits.iter()
                .any(|h| h.message_id.as_str() == format!("concurrent-{i}")),
            "concurrent-{i} must remain searchable after second flush"
        );
    }
}

#[test]
fn vault_directory_watch_callback_can_resubscribe_reentrantly_without_deadlocking() {
    use std::sync::mpsc;
    use tantivy::directory::WatchCallback;

    let dir = tempfile::tempdir().expect("tempdir");
    let enc_key = SecretKeyBytes::generate();
    let mac_key = SecretKeyBytes::generate();
    let vault_dir =
        EncryptedVaultDirectory::open(dir.path(), &enc_key, &mac_key, DEFAULT_CACHE_BLOCKS)
            .expect("open vault dir");

    let (tx, rx) = mpsc::channel();
    let nested_dir = vault_dir.clone();
    let _outer_handle = vault_dir
        .watch(WatchCallback::new(move || {
            // Re-entering `watch()` from inside the broadcast callback previously deadlocked
            // when `WatchCallbackList` was wrapped in an outer `Mutex`.
            let _nested_handle = nested_dir
                .watch(WatchCallback::new(|| {}))
                .expect("re-entrant watch must not deadlock");
            let _ = tx.send(());
        }))
        .expect("register watch");

    vault_dir
        .atomic_write(Path::new("meta.json"), br#"{"segments":[]}"#)
        .expect("atomic_write meta.json");
    rx.recv_timeout(Duration::from_secs(2))
        .expect("watch callback must run and finish re-entrant watch without deadlocking");
}
