//! [`StateReconciler`]: monotonic CRDT flag latches, RFC 7162 `CONDSTORE` conflict retry,
//! 30-day `local_tombstones` zombie-unread prevention, `UIDVALIDITY` rollover re-anchoring via
//! `canonical_msg_id`, and single-flight OAuth2 token refresh mutex preventing duplicate sends.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use ecclesiamail_protocols::{
    EmailProvider, FlagMutation, FlagSet, MessageEnvelope, MessageFlag, ProtocolError, SyncCursor,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::{SyncError, SyncResult};

/// Default retention window for confirmed local tombstones before pruning (30 days).
pub const TOMBSTONE_RETENTION_DAYS: i64 = 30;

/// Operation recorded in a monotonic CRDT flag latch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LatchOp {
    /// Remove flag from the set.
    Remove,
    /// Add flag to the set (wins deterministic ties at identical logical timestamp).
    Add,
}

/// Immutable, idempotent flag event forming a join-semilattice under merge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FlagLatchEvent {
    /// Target normalized flag.
    pub flag: MessageFlag,
    /// Add or remove operation.
    pub op: LatchOp,
    /// Monotonic client/server logical timestamp (milliseconds or Lamport clock).
    pub logical_ts: u64,
    /// Deterministic tie-breaking device identifier.
    pub device_id: String,
}

/// Commutative, associative, idempotent CRDT flag latch state for a single message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonotonicFlagLatch {
    events: BTreeSet<FlagLatchEvent>,
}

impl MonotonicFlagLatch {
    /// Creates an empty flag latch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an idempotent flag mutation event. Replaying identical events is a no-op.
    pub fn record(&mut self, event: FlagLatchEvent) {
        self.events.insert(event);
    }

    /// Merges another [`MonotonicFlagLatch`] into `self` (commutative, associative, idempotent).
    pub fn merge(&mut self, other: &Self) {
        for ev in &other.events {
            self.events.insert(ev.clone());
        }
    }

    /// Evaluates the authoritative materialized [`FlagSet`] by selecting the highest
    /// `(logical_ts, op, device_id)` event per [`MessageFlag`].
    #[must_use]
    pub fn materialize(&self) -> FlagSet {
        let mut latest_per_flag: BTreeMap<MessageFlag, &FlagLatchEvent> = BTreeMap::new();
        for ev in &self.events {
            latest_per_flag
                .entry(ev.flag)
                .and_modify(|curr| {
                    if (ev.logical_ts, ev.op, &ev.device_id)
                        > (curr.logical_ts, curr.op, &curr.device_id)
                    {
                        *curr = ev;
                    }
                })
                .or_insert(ev);
        }

        let mut flags = FlagSet::new();
        for (flag, ev) in latest_per_flag {
            if ev.op == LatchOp::Add {
                flags.standard.insert(flag);
            }
        }
        flags
    }

    /// Returns the total number of distinct events tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns `true` when no events have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Local action recorded in the 30-day tombstone ledger to prevent zombie unread resurrections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TombstoneAction {
    /// Message was archived out of the mailbox locally.
    Archived,
    /// Message was deleted/trashed locally.
    Deleted,
}

/// Persistent local tombstone suppressing re-appearance of locally archived/deleted messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTombstone {
    /// Account identifier.
    pub account_id: String,
    /// Source mailbox identifier where the message was removed (e.g., `"INBOX"`).
    pub mailbox_id: String,
    /// Canonical RFC 5322 `Message-ID` surviving `UIDVALIDITY` resets.
    pub canonical_msg_id: String,
    /// Optional last known remote numeric UID.
    pub remote_uid: Option<u64>,
    /// Archive or Delete action taken locally.
    pub action: TombstoneAction,
    /// UTC timestamp when the tombstone was recorded.
    pub created_at: DateTime<Utc>,
    /// Whether the remote server has confirmed removal.
    pub remote_confirmed: bool,
}

/// Result of filtering a remote mailbox scan through the local tombstone ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TombstoneScanOutcome {
    /// Envelopes permitted to appear in the mailbox (zombies stripped).
    pub visible_envelopes: Vec<MessageEnvelope>,
    /// Suppressed zombie messages requiring remote archive/delete replay.
    pub suppressed_zombies: Vec<(MessageEnvelope, TombstoneAction)>,
}

/// Offline mutation queued while disconnected or awaiting `CONDSTORE` reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedMutation {
    /// Unique mutation identifier.
    pub mutation_id: String,
    /// Account identifier.
    pub account_id: String,
    /// Target mailbox identifier.
    pub mailbox_id: String,
    /// Mailbox `UIDVALIDITY` observed when this mutation was enqueued.
    pub expected_uid_validity: u64,
    /// Last known numeric remote UID (invalidated on `UIDVALIDITY` rollover).
    pub remote_uid: u64,
    /// Canonical RFC 5322 `Message-ID` used to re-anchor after `UIDVALIDITY` rollover.
    pub canonical_msg_id: String,
    /// Pending flag mutation payload.
    pub flag_mutation: FlagMutation,
}

/// Report summarizing a `UIDVALIDITY` rollover re-anchoring pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RolloverReanchorReport {
    /// Number of queued mutations successfully re-anchored to new UIDs.
    pub reanchored_count: usize,
    /// Mutations whose `canonical_msg_id` was no longer present on the server after rollover.
    pub orphaned_mutation_ids: Vec<String>,
}

/// Reconciles local offline mutations, tombstones, `CONDSTORE` retries, and `UIDVALIDITY` rollovers.
#[derive(Debug, Default)]
pub struct StateReconciler {
    tombstones: Vec<LocalTombstone>,
    queued_mutations: Vec<QueuedMutation>,
}

impl StateReconciler {
    /// Creates an empty [`StateReconciler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a local archive or delete tombstone suppressing zombie unread resurrections.
    pub fn record_tombstone(&mut self, tombstone: LocalTombstone) {
        if let Some(existing) = self.tombstones.iter_mut().find(|t| {
            t.account_id == tombstone.account_id
                && t.mailbox_id == tombstone.mailbox_id
                && t.canonical_msg_id == tombstone.canonical_msg_id
        }) {
            *existing = tombstone;
        } else {
            self.tombstones.push(tombstone);
        }
    }

    /// Marks matching tombstones as confirmed by the remote server.
    pub fn confirm_tombstone(
        &mut self,
        account_id: &str,
        mailbox_id: &str,
        canonical_msg_id: &str,
    ) {
        for t in &mut self.tombstones {
            if t.account_id == account_id
                && t.mailbox_id == mailbox_id
                && t.canonical_msg_id == canonical_msg_id
            {
                t.remote_confirmed = true;
            }
        }
    }

    /// Purges tombstones older than 30 days once confirmed on the remote server.
    pub fn prune_expired_tombstones(&mut self, now: DateTime<Utc>) -> usize {
        let ttl = chrono::Duration::days(TOMBSTONE_RETENTION_DAYS);
        let before = self.tombstones.len();
        self.tombstones
            .retain(|t| !(t.remote_confirmed && now.signed_duration_since(t.created_at) >= ttl));
        before - self.tombstones.len()
    }

    /// Filters a server mailbox scan against active tombstones, blocking zombie unread resurrections.
    #[must_use]
    pub fn filter_zombie_envelopes(
        &self,
        account_id: &str,
        mailbox_id: &str,
        scanned: Vec<MessageEnvelope>,
        now: DateTime<Utc>,
    ) -> TombstoneScanOutcome {
        let ttl = chrono::Duration::days(TOMBSTONE_RETENTION_DAYS);
        let mut outcome = TombstoneScanOutcome::default();

        for env in scanned {
            let matched = self.tombstones.iter().find(|t| {
                let not_expired =
                    !t.remote_confirmed || now.signed_duration_since(t.created_at) < ttl;
                not_expired
                    && t.account_id == account_id
                    && t.mailbox_id == mailbox_id
                    && (t.canonical_msg_id == env.canonical_msg_id
                        || (t.remote_uid.is_some() && t.remote_uid == env.remote_uid))
            });

            if let Some(tomb) = matched {
                outcome.suppressed_zombies.push((env, tomb.action));
            } else {
                outcome.visible_envelopes.push(env);
            }
        }

        outcome
    }

    /// Enqueues an offline mutation anchored by both numeric UID and `canonical_msg_id`.
    pub fn enqueue_mutation(&mut self, mutation: QueuedMutation) {
        self.queued_mutations.push(mutation);
    }

    /// Returns a read-only view of all currently queued mutations.
    #[must_use]
    pub fn queued_mutations(&self) -> &[QueuedMutation] {
        &self.queued_mutations
    }

    /// Re-anchors queued offline mutations after an IMAP `UIDVALIDITY` rollover using `canonical_msg_id`.
    ///
    /// Mutations whose `canonical_msg_id` maps to a new UID in `canonical_to_new_uid` are updated
    /// in place with `expected_uid_validity = new_uid_validity` and `remote_uid = new_uid`.
    /// Orphaned mutations whose message no longer exists on the server are removed and reported.
    pub fn reanchor_after_uidvalidity_rollover(
        &mut self,
        account_id: &str,
        mailbox_id: &str,
        new_uid_validity: u64,
        canonical_to_new_uid: &BTreeMap<String, u64>,
    ) -> RolloverReanchorReport {
        let mut report = RolloverReanchorReport::default();
        let mut retained = Vec::with_capacity(self.queued_mutations.len());

        for mut m in self.queued_mutations.drain(..) {
            if m.account_id == account_id
                && m.mailbox_id == mailbox_id
                && m.expected_uid_validity != new_uid_validity
            {
                if let Some(&new_uid) = canonical_to_new_uid.get(&m.canonical_msg_id) {
                    m.remote_uid = new_uid;
                    m.expected_uid_validity = new_uid_validity;
                    report.reanchored_count += 1;
                    retained.push(m);
                } else {
                    report.orphaned_mutation_ids.push(m.mutation_id);
                }
            } else {
                retained.push(m);
            }
        }

        self.queued_mutations = retained;
        report
    }

    /// Applies flag changes using RFC 7162 `CONDSTORE` (`UNCHANGEDSINCE`), automatically fetching
    /// remote delta and merging via [`MonotonicFlagLatch`] on `ConditionConflict` before retrying.
    ///
    /// # Errors
    /// Returns [`SyncError::Conflict`] if conflicts persist beyond `max_retries`, or [`SyncError::Protocol`].
    pub async fn apply_flags_with_condstore_retry(
        provider: &dyn EmailProvider,
        cursor: &SyncCursor,
        remote_id: &str,
        local_latch: &mut MonotonicFlagLatch,
        initial_mod_seq: Option<u64>,
        max_retries: usize,
    ) -> SyncResult<FlagSet> {
        let mut known_mod_seq = initial_mod_seq;
        let ids = vec![remote_id.to_owned()];

        for attempt in 0..=max_retries {
            let desired = local_latch.materialize();
            let mutation = FlagMutation {
                add: desired.clone(),
                remove: FlagSet::new(),
                unchanged_since_mod_seq: known_mod_seq,
            };

            match provider
                .apply_flags(&cursor.mailbox_id, &ids, &mutation)
                .await
            {
                Ok(()) => return Ok(desired),
                Err(ProtocolError::ConditionConflict { .. }) if attempt < max_retries => {
                    let delta = provider.sync_delta(cursor).await?;
                    known_mod_seq = delta.next_cursor.highest_mod_seq;
                    for fc in delta.flag_changes {
                        if fc.remote_id == remote_id {
                            if let Some(ms) = fc.mod_seq {
                                known_mod_seq = Some(ms);
                            }
                            let remote_ts = fc.mod_seq.unwrap_or(0);
                            for flag in fc.flags.standard {
                                local_latch.record(FlagLatchEvent {
                                    flag,
                                    op: LatchOp::Add,
                                    logical_ts: remote_ts,
                                    device_id: "remote-server".to_owned(),
                                });
                            }
                        }
                    }
                }
                Err(ProtocolError::ConditionConflict { mailbox, .. }) => {
                    return Err(SyncError::Conflict(format!(
                        "CONDSTORE retries exhausted for {remote_id} in {mailbox}"
                    )));
                }
                Err(other) => return Err(SyncError::Protocol(other)),
            }
        }

        Err(SyncError::Conflict(
            "CONDSTORE retry loop terminated unexpectedly".to_owned(),
        ))
    }
}

/// Cached OAuth2 access token snapshot protected by [`SingleFlightTokenRefresher`].
#[derive(Clone)]
pub struct CachedOAuthToken {
    /// Current bearer access token (zeroized on drop).
    pub access_token: Zeroizing<String>,
    /// Monotonic token generation incremented on every refresh.
    pub generation: u64,
    /// UTC expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for CachedOAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedOAuthToken")
            .field("access_token", &"[REDACTED]")
            .field("generation", &self.generation)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

struct RefreshSlot {
    current: CachedOAuthToken,
    in_flight: bool,
}

struct InFlightGuard<'a> {
    refresher: &'a SingleFlightTokenRefresher,
    disarmed: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            if let Ok(mut guard) = self.refresher.slot.lock() {
                guard.in_flight = false;
            }
            self.refresher.notify.notify_waiters();
        }
    }
}

/// Single-flight OAuth2 token refresh coordinator guaranteeing concurrent callers execute
/// at most ONE refresh roundtrip per expired token generation (preventing duplicate sends
/// and single-use refresh token revocation).
pub struct SingleFlightTokenRefresher {
    slot: Mutex<RefreshSlot>,
    notify: Notify,
    refresh_count: AtomicU64,
}

impl std::fmt::Debug for SingleFlightTokenRefresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleFlightTokenRefresher")
            .field("refresh_count", &self.refresh_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl SingleFlightTokenRefresher {
    /// Creates a new single-flight refresher seeded with `initial`.
    #[must_use]
    pub fn new(initial: CachedOAuthToken) -> Self {
        Self {
            slot: Mutex::new(RefreshSlot {
                current: initial,
                in_flight: false,
            }),
            notify: Notify::new(),
            refresh_count: AtomicU64::new(0),
        }
    }

    /// Returns the total number of actual upstream refresh calls executed so far.
    #[must_use]
    pub fn total_refreshes(&self) -> u64 {
        self.refresh_count.load(Ordering::Acquire)
    }

    /// Returns a fresh token, collapsing concurrent refresh requests for the same expired generation
    /// into a single upstream `refresh_fn` invocation.
    ///
    /// Cancellation-safe: if the leader future is dropped or panics while `refresh_fn` is in
    /// flight, an RAII drop guard clears the in-flight flag and wakes waiting callers so the next
    /// caller can retry cleanly.
    ///
    /// # Errors
    /// Returns [`SyncError`] if the upstream refresh closure fails or the internal lock is poisoned.
    pub async fn get_or_refresh<F, Fut>(
        &self,
        stale_generation: u64,
        refresh_fn: F,
    ) -> SyncResult<CachedOAuthToken>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = SyncResult<(String, DateTime<Utc>)>>,
    {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            let mut is_leader = false;
            let mut next_gen = 0u64;
            {
                let mut guard = self
                    .slot
                    .lock()
                    .map_err(|_| SyncError::Internal("token refresh lock poisoned".to_owned()))?;
                if guard.current.generation > stale_generation {
                    return Ok(guard.current.clone());
                }
                if !guard.in_flight {
                    guard.in_flight = true;
                    next_gen = guard.current.generation + 1;
                    is_leader = true;
                } else {
                    // Register waiter before dropping the mutex guard so a concurrent
                    // `notify_waiters()` from the leader can never be missed.
                    notified.as_mut().enable();
                }
            }

            if is_leader {
                let mut in_flight_guard = InFlightGuard {
                    refresher: self,
                    disarmed: false,
                };

                let res = refresh_fn().await;
                let mut guard = self
                    .slot
                    .lock()
                    .map_err(|_| SyncError::Internal("token refresh lock poisoned".to_owned()))?;
                guard.in_flight = false;
                in_flight_guard.disarmed = true;
                match res {
                    Ok((new_token, expires_at)) => {
                        self.refresh_count.fetch_add(1, Ordering::AcqRel);
                        guard.current = CachedOAuthToken {
                            access_token: Zeroizing::new(new_token),
                            generation: next_gen,
                            expires_at,
                        };
                        let snapshot = guard.current.clone();
                        drop(guard);
                        self.notify.notify_waiters();
                        return Ok(snapshot);
                    }
                    Err(err) => {
                        drop(guard);
                        self.notify.notify_waiters();
                        return Err(err);
                    }
                }
            }

            notified.await;
        }
    }
}
