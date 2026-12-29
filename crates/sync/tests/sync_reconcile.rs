//! Integration tests for 3-stage lazy hydration, `HydrationGate` (`5 req/s`, `1.5 GB/day`,
//! `WiFi + AC + Nominal`), `DecoupledImagePreCacher` (`300..=2700 s` CSPRNG jitter),
//! `StateReconciler` (monotonic CRDT latches, `CONDSTORE` retry, 30-day zombie tombstones,
//! `UIDVALIDITY` rollover re-anchoring, single-flight OAuth refresh), and `UndoSendQueue` +
//! tracker-free Smart Send.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{NaiveDate, NaiveTime, TimeZone as _, Utc};
use ecclesiamail_protocols::{
    BoxFuture, EmailAddress, EmailProvider, FlagChange, FlagMutation, FlagSet, IdleEvent, Mailbox,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
};
use ecclesiamail_sync::hydration::{
    HydrationConfig, HydrationCoordinator, Stage1BodyTarget, Stage2Outcome,
};
use ecclesiamail_sync::image_prefetch::{
    BlindImagePipeline, DecoupledImagePreCacher, ImagePrefetchPolicy, MAX_PREFETCH_JITTER_SECS,
    MIN_PREFETCH_JITTER_SECS, PrefetchFuture, TranscodedBlob,
};
use ecclesiamail_sync::outbox::{
    HistoricalReplySample, SendLaterScheduler, SmartSendAdvisor, UndoSendQueue,
};
use ecclesiamail_sync::rate_limit::{
    DAILY_BANDWIDTH_BUDGET_BYTES, DeviceConditions, GateDeferral, HydrationGate,
    HydrationGateConfig, NetworkKind, PowerSource, SyncPriority, ThermalState,
};
use ecclesiamail_sync::reconcile::{
    CachedOAuthToken, FlagLatchEvent, LatchOp, LocalTombstone, MonotonicFlagLatch, QueuedMutation,
    SingleFlightTokenRefresher, StateReconciler, TombstoneAction,
};
use ecclesiamail_sync::{SyncError, SyncResult};
use zeroize::Zeroizing;

fn make_envelope(
    id: &str,
    uid: u64,
    canonical: &str,
    date: chrono::DateTime<Utc>,
) -> MessageEnvelope {
    let mut mboxes = BTreeSet::new();
    mboxes.insert("INBOX".to_owned());
    MessageEnvelope {
        remote_id: id.to_owned(),
        remote_uid: Some(uid),
        canonical_msg_id: canonical.to_owned(),
        remote_thread_id: None,
        mailbox_ids: mboxes,
        from: Some(EmailAddress::new(
            "sender@example.org",
            Some("Sender".to_owned()),
        )),
        to: vec![EmailAddress::new("me@example.org", None)],
        cc: Vec::new(),
        subject: format!("Subject {id}"),
        date,
        snippet: Some("preview".to_owned()),
        flags: FlagSet::new(),
        size_bytes: 2048,
        mod_seq: Some(10),
        in_reply_to: None,
        references: Vec::new(),
        has_attachments: false,
    }
}

struct TestProvider {
    envelopes: Vec<MessageEnvelope>,
    conflict_once: AtomicUsize,
}

impl EmailProvider for TestProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "imap4rev2".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: false,
            supports_server_search: true,
            supports_delegation: false,
            supports_native_send: false,
            max_message_bytes: None,
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let envs = self.envelopes.clone();
        let next = SyncCursor {
            mailbox_id: cursor.mailbox_id.clone(),
            uid_validity: Some(100),
            highest_uid: Some(99),
            highest_mod_seq: Some(25),
            state_token: Some("s2".to_owned()),
        };
        Box::pin(async move {
            Ok(SyncDelta {
                upserted: envs,
                flag_changes: vec![FlagChange {
                    remote_id: "42".to_owned(),
                    remote_uid: Some(42),
                    flags: FlagSet::new().with_flag(MessageFlag::Flagged),
                    mod_seq: Some(25),
                }],
                vanished_ids: Vec::new(),
                next_cursor: next,
                has_more: false,
            })
        })
    }

    fn fetch_message(
        &self,
        _mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
        let env = self
            .envelopes
            .iter()
            .find(|e| e.remote_id == remote_id)
            .cloned();
        Box::pin(async move {
            let envelope = env.ok_or_else(|| ProtocolError::NotFound("missing".to_owned()))?;
            Ok(RawMessage {
                envelope,
                raw_rfc5322: b"Subject: Full Body\r\n\r\nHello world".to_vec(),
            })
        })
    }

    fn apply_flags(
        &self,
        mailbox_id: &str,
        _remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let mailbox = mailbox_id.to_owned();
        let modseq = mutation.unchanged_since_mod_seq;
        Box::pin(async move {
            if self.conflict_once.fetch_add(1, Ordering::SeqCst) == 0 && modseq == Some(10) {
                return Err(ProtocolError::ConditionConflict {
                    mailbox,
                    modified_uids: vec![42],
                });
            }
            assert_eq!(
                modseq,
                Some(25),
                "retry must advance UNCHANGEDSINCE to server modseq 25"
            );
            Ok(())
        })
    }

    fn move_message(
        &self,
        _s: &str,
        _t: &str,
        _ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn append_message(
        &self,
        _m: &str,
        _r: &[u8],
        _f: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        Box::pin(async { Ok("1".to_owned()) })
    }

    fn send_message(&self, _m: &OutboundMessage) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        Box::pin(async { Err(ProtocolError::Unsupported("not used".to_owned())) })
    }

    fn idle_watch(&self, _m: &str, _t: Duration) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        Box::pin(async { Ok(IdleEvent::Timeout) })
    }
}

#[test]
fn hydration_gate_enforces_5_rps_1_5_gb_daily_cap_and_device_guards() {
    let mut gate = HydrationGate::new(HydrationGateConfig::default(), 0);
    let ideal = DeviceConditions::ideal_desktop();

    // 5 requests succeed in the same millisecond; 6th hits <= 5 req/s ceiling
    for _ in 0..5 {
        gate.try_acquire(SyncPriority::Interactive, 1024, ideal, 0)
            .expect("within 5 req/s");
    }
    assert!(matches!(
        gate.try_acquire(SyncPriority::Interactive, 1024, ideal, 0),
        Err(GateDeferral::RateLimitExceeded { .. })
    ));

    // After 200 ms, 1 token refills (5 req/s = 1 req / 200 ms)
    gate.try_acquire(SyncPriority::Interactive, 1024, ideal, 200)
        .expect("refilled after 200 ms");

    // Device guards: Stage 2 bulk backfill blocked on battery, cellular, or Fair/Serious thermal
    let on_battery = DeviceConditions {
        power: PowerSource::Battery,
        ..ideal
    };
    assert!(matches!(
        gate.try_acquire(SyncPriority::BulkBackfill, 1024, on_battery, 1_000),
        Err(GateDeferral::UnsuitableDeviceConditions { .. })
    ));
    let hot = DeviceConditions {
        thermal: ThermalState::Serious,
        ..ideal
    };
    assert!(matches!(
        gate.try_acquire(SyncPriority::BulkBackfill, 1024, hot, 1_000),
        Err(GateDeferral::UnsuitableDeviceConditions { .. })
    ));
    let cellular = DeviceConditions {
        network: NetworkKind::MeteredCellular,
        ..ideal
    };
    assert!(matches!(
        gate.try_acquire(SyncPriority::BulkBackfill, 1024, cellular, 1_000),
        Err(GateDeferral::UnsuitableDeviceConditions { .. })
    ));

    // Rolling 1.5 GB/day bandwidth budget enforcement and 24-hour expiration
    gate.record_transfer_bytes(DAILY_BANDWIDTH_BUDGET_BYTES - 10_000, 2_000);
    assert!(matches!(
        gate.try_acquire(SyncPriority::Interactive, 20_000, ideal, 3_000),
        Err(GateDeferral::DailyBandwidthExhausted { .. })
    ));
    // After 24h + 1ms, the rolling transfer expires and full budget is restored
    gate.try_acquire(SyncPriority::Interactive, 20_000, ideal, 86_402_001)
        .expect("rolling 24h window expired");
}

#[tokio::test]
async fn three_stage_hydration_recent_on_demand_and_throttled_backfill() {
    let now = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap();
    let recent_env = make_envelope(
        "recent-1",
        10,
        "<r1@ex.org>",
        now - chrono::Duration::days(5),
    );
    let older_env = make_envelope("old-1", 2, "<o1@ex.org>", now - chrono::Duration::days(45));
    let provider = TestProvider {
        envelopes: vec![recent_env, older_env],
        conflict_once: AtomicUsize::new(0),
    };

    let mut coord = HydrationCoordinator::new(
        HydrationConfig::default(),
        now,
        now - chrono::Duration::days(90),
    );
    let mut gate = HydrationGate::new(HydrationGateConfig::default(), 0);
    let cursor = SyncCursor {
        mailbox_id: "INBOX".to_owned(),
        ..Default::default()
    };

    // Stage 0 fetches only last 30 days headers under 5s budget
    let report = coord
        .run_stage0_recent_headers(
            &provider,
            &cursor,
            &mut gate,
            DeviceConditions::ideal_desktop(),
            now,
            100,
        )
        .await
        .expect("stage 0 succeeds");
    assert!(report.within_budget);
    assert_eq!(report.recent_envelopes.len(), 1);
    assert_eq!(report.recent_envelopes[0].remote_id, "recent-1");
    assert_eq!(report.deferred_older_count, 1);

    // Stage 1 on-demand body fetch
    let raw = coord
        .fetch_stage1_on_demand_body(
            &provider,
            Stage1BodyTarget {
                mailbox_id: "INBOX",
                remote_id: "recent-1",
                estimated_size_bytes: 2048,
            },
            &mut gate,
            DeviceConditions::ideal_desktop(),
            300,
        )
        .await
        .expect("stage 1 succeeds");
    assert!(String::from_utf8_lossy(&raw.raw_rfc5322).contains("Hello world"));

    // Stage 2 blocked on Battery, succeeds on WiFi + AC + Nominal
    let battery_out = coord
        .run_stage2_backfill_step(
            &provider,
            &cursor,
            &mut gate,
            DeviceConditions {
                power: PowerSource::Battery,
                ..DeviceConditions::ideal_desktop()
            },
            600,
        )
        .await
        .expect("stage 2 returns deferred");
    assert!(matches!(battery_out, Stage2Outcome::Deferred(_)));

    let desktop_out = coord
        .run_stage2_backfill_step(
            &provider,
            &cursor,
            &mut gate,
            DeviceConditions::ideal_desktop(),
            1_000,
        )
        .await
        .expect("stage 2 hydrates historical slice");
    match desktop_out {
        Stage2Outcome::HydratedSlice { envelopes, .. } => {
            assert_eq!(envelopes.len(), 1);
            assert_eq!(envelopes[0].remote_id, "old-1");
        }
        other => panic!("expected HydratedSlice, got {other:?}"),
    }
}

struct MemoryImagePipeline {
    fetched: Mutex<Vec<String>>,
    stored: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl BlindImagePipeline for MemoryImagePipeline {
    fn fetch_via_ohttp(&self, url: &str) -> PrefetchFuture<'_, SyncResult<Vec<u8>>> {
        let u = url.to_owned();
        self.fetched.lock().expect("fetched test lock").push(u);
        Box::pin(async { Ok(b"RAW_PNG_BYTES".to_vec()) })
    }

    fn transcode_pixels(&self, raw_bytes: &[u8]) -> SyncResult<TranscodedBlob> {
        Ok(TranscodedBlob {
            clean_bytes: raw_bytes.to_vec(),
            content_type: "image/png".to_owned(),
        })
    }

    fn store_encrypted_blob(&self, blob_key: &str, blob: &TranscodedBlob) -> SyncResult<()> {
        self.stored
            .lock()
            .expect("stored test lock")
            .insert(blob_key.to_owned(), blob.clean_bytes.clone());
        Ok(())
    }
}

#[tokio::test]
async fn decoupled_image_precacher_enforces_5_to_45_min_csprng_jitter() {
    let mut cacher = DecoupledImagePreCacher::new(ImagePrefetchPolicy::DecoupledBlindPreCache);
    let t0 = Utc.with_ymd_and_hms(2026, 12, 22, 10, 0, 0).unwrap();

    // Schedule 32 URLs and verify every single jitter lies strictly in 300..=2700 s with variance
    let mut jitters = BTreeSet::new();
    for i in 0..32 {
        let url = format!("https://cdn.example.org/banner-{i}.png");
        let job = cacher
            .schedule_url(&url, t0)
            .expect("scheduled")
            .expect("new job");
        assert!(
            (MIN_PREFETCH_JITTER_SECS..=MAX_PREFETCH_JITTER_SECS).contains(&job.jitter_secs),
            "jitter {} out of 300..=2700 s range",
            job.jitter_secs
        );
        jitters.insert(job.jitter_secs);
    }
    assert!(jitters.len() > 5, "CSPRNG jitter must not be constant");

    let pipeline = MemoryImagePipeline {
        fetched: Mutex::new(Vec::new()),
        stored: Mutex::new(BTreeMap::new()),
    };

    // At t0 + 60s (< 5 min minimum), ZERO images may be fetched
    let early = cacher
        .execute_due(
            t0 + chrono::Duration::seconds(60),
            DeviceConditions::ideal_desktop(),
            &pipeline,
        )
        .await
        .expect("early tick");
    assert_eq!(early.cached_count, 0);
    assert!(pipeline.fetched.lock().unwrap().is_empty());

    // At t0 + 2701s (> 45 min maximum), ALL 32 images execute over OHTTP -> transcode -> BlobStore
    let mature = cacher
        .execute_due(
            t0 + chrono::Duration::seconds(2_701),
            DeviceConditions::ideal_desktop(),
            &pipeline,
        )
        .await
        .expect("mature tick");
    assert_eq!(mature.cached_count, 32);
    assert_eq!(mature.remaining_pending, 0);
    assert!(cacher.is_cached("https://cdn.example.org/banner-0.png"));
}

#[tokio::test]
async fn state_reconciler_crdt_latches_tombstones_uidvalidity_condstore_and_singleflight_oauth() {
    // 1. Monotonic CRDT flag latches are commutative, idempotent, and convergent
    let mut laptop = MonotonicFlagLatch::new();
    let mut phone = MonotonicFlagLatch::new();
    let ev_read = FlagLatchEvent {
        flag: MessageFlag::Seen,
        op: LatchOp::Add,
        logical_ts: 100,
        device_id: "phone".to_owned(),
    };
    let ev_star = FlagLatchEvent {
        flag: MessageFlag::Flagged,
        op: LatchOp::Add,
        logical_ts: 110,
        device_id: "laptop".to_owned(),
    };
    phone.record(ev_read.clone());
    phone.record(ev_read.clone()); // idempotent replay
    laptop.record(ev_star.clone());

    let mut merged_ab = laptop.clone();
    merged_ab.merge(&phone);
    let mut merged_ba = phone.clone();
    merged_ba.merge(&laptop);
    assert_eq!(merged_ab.materialize(), merged_ba.materialize());
    assert!(merged_ab.materialize().contains(MessageFlag::Seen));
    assert!(merged_ab.materialize().contains(MessageFlag::Flagged));

    // 2. 30-day local_tombstones suppress zombie unread resurrection and expire after 30 days
    let t0 = Utc.with_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap();
    let mut reconciler = StateReconciler::new();
    reconciler.record_tombstone(LocalTombstone {
        account_id: "acct-1".to_owned(),
        mailbox_id: "INBOX".to_owned(),
        canonical_msg_id: "<zombie@example.org>".to_owned(),
        remote_uid: Some(77),
        action: TombstoneAction::Archived,
        created_at: t0,
        remote_confirmed: false,
    });

    let zombie_env = make_envelope("77", 77, "<zombie@example.org>", t0);
    let fresh_env = make_envelope("78", 78, "<fresh@example.org>", t0);
    let scan = reconciler.filter_zombie_envelopes(
        "acct-1",
        "INBOX",
        vec![zombie_env, fresh_env],
        t0 + chrono::Duration::days(10),
    );
    assert_eq!(scan.visible_envelopes.len(), 1);
    assert_eq!(
        scan.visible_envelopes[0].canonical_msg_id,
        "<fresh@example.org>"
    );
    assert_eq!(scan.suppressed_zombies.len(), 1);
    assert_eq!(scan.suppressed_zombies[0].1, TombstoneAction::Archived);

    reconciler.confirm_tombstone("acct-1", "INBOX", "<zombie@example.org>");
    assert_eq!(
        reconciler.prune_expired_tombstones(t0 + chrono::Duration::days(29)),
        0
    );
    assert_eq!(
        reconciler.prune_expired_tombstones(t0 + chrono::Duration::days(31)),
        1
    );

    // 3. UIDVALIDITY rollover re-anchors queued mutations via canonical_msg_id
    reconciler.enqueue_mutation(QueuedMutation {
        mutation_id: "mut-1".to_owned(),
        account_id: "acct-1".to_owned(),
        mailbox_id: "INBOX".to_owned(),
        expected_uid_validity: 1000,
        remote_uid: 55,
        canonical_msg_id: "<keep@example.org>".to_owned(),
        flag_mutation: FlagMutation {
            add: FlagSet::new().with_flag(MessageFlag::Seen),
            remove: FlagSet::new(),
            unchanged_since_mod_seq: None,
        },
    });
    reconciler.enqueue_mutation(QueuedMutation {
        mutation_id: "mut-orphan".to_owned(),
        account_id: "acct-1".to_owned(),
        mailbox_id: "INBOX".to_owned(),
        expected_uid_validity: 1000,
        remote_uid: 56,
        canonical_msg_id: "<gone@example.org>".to_owned(),
        flag_mutation: FlagMutation {
            add: FlagSet::new().with_flag(MessageFlag::Flagged),
            remove: FlagSet::new(),
            unchanged_since_mod_seq: None,
        },
    });
    let mut new_map = BTreeMap::new();
    new_map.insert("<keep@example.org>".to_owned(), 901);
    let report = reconciler.reanchor_after_uidvalidity_rollover("acct-1", "INBOX", 2000, &new_map);
    assert_eq!(report.reanchored_count, 1);
    assert_eq!(report.orphaned_mutation_ids, vec!["mut-orphan"]);
    assert_eq!(reconciler.queued_mutations()[0].remote_uid, 901);
    assert_eq!(reconciler.queued_mutations()[0].expected_uid_validity, 2000);

    // 4. CONDSTORE UNCHANGEDSINCE retry resolves ConditionConflict seamlessly
    let provider = TestProvider {
        envelopes: Vec::new(),
        conflict_once: AtomicUsize::new(0),
    };
    let mut latch = MonotonicFlagLatch::new();
    latch.record(FlagLatchEvent {
        flag: MessageFlag::Seen,
        op: LatchOp::Add,
        logical_ts: 30,
        device_id: "desktop".to_owned(),
    });
    let cursor = SyncCursor {
        mailbox_id: "INBOX".to_owned(),
        ..Default::default()
    };
    let final_flags = StateReconciler::apply_flags_with_condstore_retry(
        &provider,
        &cursor,
        "42",
        &mut latch,
        Some(10),
        3,
    )
    .await
    .expect("CONDSTORE retry succeeds");
    assert!(final_flags.contains(MessageFlag::Seen));
    assert!(final_flags.contains(MessageFlag::Flagged));

    // 5. Single-flight OAuth token refresh: 12 concurrent tasks trigger EXACTLY 1 refresh
    let refresher = Arc::new(SingleFlightTokenRefresher::new(CachedOAuthToken {
        access_token: Zeroizing::new("expired-tok".to_owned()),
        generation: 1,
        expires_at: t0,
    }));
    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..12 {
        let r = Arc::clone(&refresher);
        let calls = Arc::clone(&upstream_calls);
        handles.push(tokio::spawn(async move {
            r.get_or_refresh(1, move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Ok((
                        "fresh-tok-gen2".to_owned(),
                        Utc::now() + chrono::Duration::hours(1),
                    ))
                }
            })
            .await
        }));
    }
    for h in handles {
        let tok = h.await.unwrap().expect("token obtained");
        assert_eq!(tok.generation, 2);
        assert_eq!(tok.access_token.as_str(), "fresh-tok-gen2");
    }
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);
    assert_eq!(refresher.total_refreshes(), 1);
}

#[test]
fn undo_send_queue_send_later_and_tracker_free_smart_send() {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 22, 10, 0, 0).unwrap();
    let msg = OutboundMessage {
        from: EmailAddress::new("ada@ecclesiamail.org", None),
        recipients: vec![EmailAddress::new("grace@example.org", None)],
        message_id: "<out1@ecclesiamail.org>".to_owned(),
        subject: "Proposal".to_owned(),
        raw_rfc5322: b"Date: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nHi".to_vec(),
        save_to_sent_mailbox: None,
    };

    let mut queue = UndoSendQueue::new();
    // Hold outside 5..=60s rejected
    assert!(matches!(
        queue.enqueue_with_undo(msg.clone(), t0, 2),
        Err(SyncError::InvalidInput(_))
    ));
    assert!(matches!(
        queue.enqueue_with_undo(msg.clone(), t0, 90),
        Err(SyncError::InvalidInput(_))
    ));

    // Enqueue with 30s hold and recall at t0 + 15s
    let id1 = queue
        .enqueue_with_undo(msg.clone(), t0, 30)
        .expect("enqueued");
    assert!(
        queue
            .lease_ready(t0 + chrono::Duration::seconds(15))
            .is_empty()
    );
    let recalled = queue
        .recall(&id1, t0 + chrono::Duration::seconds(15))
        .expect("recalled cleanly");
    assert_eq!(recalled.subject, "Proposal");
    assert!(queue.is_empty());

    // Enqueue with 10s hold, lease at t0 + 10s, verify double-lease and late recall fail
    let id2 = queue
        .enqueue_with_undo(msg.clone(), t0, 10)
        .expect("enqueued 2");
    let leased = queue.lease_ready(t0 + chrono::Duration::seconds(10));
    assert_eq!(leased.len(), 1);
    assert!(
        queue
            .lease_ready(t0 + chrono::Duration::seconds(11))
            .is_empty()
    );
    assert!(matches!(
        queue.recall(&id2, t0 + chrono::Duration::seconds(11)),
        Err(SyncError::Conflict(_))
    ));

    // Recipient-timezone Send Later: 09:00 Tokyo (UTC+9) == 00:00 UTC same day
    let tokyo_utc = SendLaterScheduler::resolve_recipient_local_time(
        NaiveDate::from_ymd_opt(2026, 12, 23).unwrap(),
        NaiveTime::from_hms_opt(9, 0, 0).unwrap(),
        9 * 3600,
    )
    .expect("tokyo time resolved");
    assert_eq!(
        tokyo_utc,
        Utc.with_ymd_and_hms(2026, 12, 23, 0, 0, 0).unwrap()
    );

    // Tracker-free Smart Send: recipient replies cluster around 14:00 UTC-5 (19:00 UTC)
    let ny_offset = -5 * 3600;
    let samples = vec![
        HistoricalReplySample {
            recipient_email: "grace@example.org".to_owned(),
            reply_date_utc: Utc.with_ymd_and_hms(2026, 12, 18, 19, 10, 0).unwrap(),
            recipient_offset_secs: ny_offset,
        },
        HistoricalReplySample {
            recipient_email: "grace@example.org".to_owned(),
            reply_date_utc: Utc.with_ymd_and_hms(2026, 12, 19, 19, 25, 0).unwrap(),
            recipient_offset_secs: ny_offset,
        },
        HistoricalReplySample {
            recipient_email: "grace@example.org".to_owned(),
            reply_date_utc: Utc.with_ymd_and_hms(2026, 12, 21, 19, 45, 0).unwrap(),
            recipient_offset_secs: ny_offset,
        },
    ];
    let rec = SmartSendAdvisor::recommend_for_recipient("grace@example.org", &samples, t0)
        .expect("smart send computed");
    assert_eq!(rec.optimal_local_hour, 14);
    assert_eq!(rec.recipient_offset_secs, ny_offset);
    assert!(rec.next_delivery_utc > t0);
    assert!(rec.confidence > 0.5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_flight_token_refresher_cancellation_and_wakeup_safety() {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();

    // (a) Cancelling a leader future via timeout/select! unblocks waiting followers and lets
    //     a subsequent caller complete the refresh cleanly.
    let refresher = Arc::new(SingleFlightTokenRefresher::new(CachedOAuthToken {
        access_token: Zeroizing::new("expired-gen1".to_owned()),
        generation: 1,
        expires_at: t0,
    }));

    let leader_entered = Arc::new(tokio::sync::Notify::new());
    let leader_entered_tx = Arc::clone(&leader_entered);
    let r_leader = Arc::clone(&refresher);
    let cancelled_leader = tokio::spawn(async move {
        let res = tokio::time::timeout(
            Duration::from_millis(30),
            r_leader.get_or_refresh(1, move || async move {
                leader_entered_tx.notify_one();
                std::future::pending::<SyncResult<(String, chrono::DateTime<Utc>)>>().await
            }),
        )
        .await;
        assert!(res.is_err(), "leader future must time out and be cancelled");
    });

    // Wait until leader definitely owns `in_flight`, then spawn followers that wait on it.
    leader_entered.notified().await;
    let mut followers = Vec::new();
    for i in 0..6 {
        let r_f = Arc::clone(&refresher);
        followers.push(tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(2),
                r_f.get_or_refresh(1, move || async move {
                    Ok((
                        format!("recovered-gen2-by-{i}"),
                        Utc::now() + chrono::Duration::hours(1),
                    ))
                }),
            )
            .await
            .expect("follower must not deadlock after leader cancellation")
        }));
    }

    cancelled_leader.await.expect("leader task joined");
    let mut observed_token: Option<String> = None;
    for f in followers {
        let tok = f
            .await
            .expect("follower task joined")
            .expect("follower obtained recovered token");
        assert_eq!(tok.generation, 2);
        if let Some(prev) = &observed_token {
            assert_eq!(tok.access_token.as_str(), prev.as_str());
        } else {
            observed_token = Some(tok.access_token.as_str().to_owned());
        }
    }
    assert_eq!(refresher.total_refreshes(), 1);

    // Next caller on generation 2 also refreshes cleanly to generation 3.
    let gen3 = tokio::time::timeout(
        Duration::from_secs(2),
        refresher.get_or_refresh(2, || async {
            Ok((
                "fresh-gen3".to_owned(),
                Utc::now() + chrono::Duration::hours(1),
            ))
        }),
    )
    .await
    .expect("subsequent refresh must not hang")
    .expect("gen3 refresh succeeds");
    assert_eq!(gen3.generation, 3);
    assert_eq!(gen3.access_token.as_str(), "fresh-gen3");

    // (b) Leader panic inside `refresh_fn` clears `in_flight` via Drop guard and unblocks followers.
    let panic_entered = Arc::new(tokio::sync::Notify::new());
    let panic_entered_tx = Arc::clone(&panic_entered);
    let r_panic = Arc::clone(&refresher);
    let panicking_leader = tokio::spawn(async move {
        let _ = r_panic
            .get_or_refresh(3, move || async move {
                panic_entered_tx.notify_one();
                tokio::time::sleep(Duration::from_millis(15)).await;
                panic!("simulated upstream refresh panic");
            })
            .await;
    });
    panic_entered.notified().await;
    let r_after_panic = Arc::clone(&refresher);
    let recovered = tokio::time::timeout(
        Duration::from_secs(2),
        r_after_panic.get_or_refresh(3, || async {
            Ok((
                "fresh-gen4-after-panic".to_owned(),
                Utc::now() + chrono::Duration::hours(1),
            ))
        }),
    )
    .await
    .expect("follower must wake after leader panic")
    .expect("refresh recovers after leader panic");
    assert!(panicking_leader.await.is_err());
    assert_eq!(recovered.generation, 4);
    assert_eq!(recovered.access_token.as_str(), "fresh-gen4-after-panic");

    // (c) High-contention zero-delay refresh stress test guarding against lost-wakeup hangs.
    let stress_refresher = Arc::new(SingleFlightTokenRefresher::new(CachedOAuthToken {
        access_token: Zeroizing::new("init".to_owned()),
        generation: 0,
        expires_at: t0,
    }));
    for generation in 0u64..40 {
        let mut round_handles = Vec::new();
        for _ in 0..8 {
            let r = Arc::clone(&stress_refresher);
            round_handles.push(tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_secs(2),
                    r.get_or_refresh(generation, move || async move {
                        tokio::task::yield_now().await;
                        Ok((
                            format!("tok-{}", generation + 1),
                            Utc::now() + chrono::Duration::hours(1),
                        ))
                    }),
                )
                .await
                .expect("concurrent follower must wake without lost-wakeup deadlock")
            }));
        }
        for h in round_handles {
            let tok = h.await.expect("task joined").expect("refresh ok");
            assert_eq!(tok.generation, generation + 1);
        }
    }
    assert_eq!(stress_refresher.total_refreshes(), 40);
}
