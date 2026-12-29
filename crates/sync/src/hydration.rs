//! 3-Stage Lazy Hydration Coordinator.
//!
//! - **Stage 0 (`< 5 s` target):** Sparse envelopes for the most recent 30 days.
//! - **Stage 1 (interactive):** Active/on-demand full MIME body retrieval preempting Stage 2.
//! - **Stage 2 (opportunistic):** Reverse-chronological monthly historical backfill strictly
//!   throttled by [`HydrationGate`] (`<= 5 req/s`, `<= 1.5 GB/day`, `WiFi + AC + Nominal`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ecclesiamail_protocols::{EmailProvider, MessageEnvelope, RawMessage, SyncCursor};
use serde::{Deserialize, Serialize};

use crate::rate_limit::{DeviceConditions, GateDeferral, HydrationGate, SyncPriority};
use crate::{SyncError, SyncResult};

/// Default Stage 0 sparse header lookback window (30 days).
pub const DEFAULT_STAGE0_WINDOW_DAYS: i64 = 30;

/// Default Stage 0 interactive latency ceiling (`5 seconds`).
pub const DEFAULT_STAGE0_BUDGET: Duration = Duration::from_secs(5);

/// Configuration parameters for [`HydrationCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationConfig {
    /// Recent days fetched immediately in Stage 0 (default `30`).
    pub stage0_window_days: i64,
    /// Target latency budget for Stage 0 completion (default `5 s`).
    pub stage0_budget: Duration,
    /// Number of days covered per Stage 2 reverse-chronological backfill slice.
    pub stage2_chunk_days: i64,
    /// Estimated average header batch size in bytes for Stage 0 / Stage 2 admission checks.
    pub estimated_header_batch_bytes: u64,
}

impl Default for HydrationConfig {
    fn default() -> Self {
        Self {
            stage0_window_days: DEFAULT_STAGE0_WINDOW_DAYS,
            stage0_budget: DEFAULT_STAGE0_BUDGET,
            stage2_chunk_days: 30,
            estimated_header_batch_bytes: 256 * 1024,
        }
    }
}

/// Summary produced after completing a Stage 0 recent-headers pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage0Report {
    /// Envelopes falling inside the Stage 0 recent 30-day window.
    pub recent_envelopes: Vec<MessageEnvelope>,
    /// Envelopes older than the Stage 0 window deferred to Stage 2.
    pub deferred_older_count: usize,
    /// Updated provider sync cursor.
    pub next_cursor: SyncCursor,
    /// Wall-clock duration elapsed during Stage 0.
    pub elapsed: Duration,
    /// `true` when Stage 0 completed within `config.stage0_budget` (`< 5 s`).
    pub within_budget: bool,
}

/// Outcome of a single Stage 2 reverse-chronological backfill step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage2Outcome {
    /// Hydrated a historical time window `[window_start, window_end)`.
    HydratedSlice {
        /// Inclusive start of hydrated historical slice.
        window_start: DateTime<Utc>,
        /// Exclusive end of hydrated historical slice.
        window_end: DateTime<Utc>,
        /// Envelopes fetched for this slice.
        envelopes: Vec<MessageEnvelope>,
        /// Updated cursor.
        next_cursor: SyncCursor,
    },
    /// Stage 2 yielded immediately because an interactive Stage 1 body fetch is active.
    YieldedToStage1,
    /// Stage 2 was deferred by [`HydrationGate`] (rate limit, daily cap, or device conditions).
    Deferred(GateDeferral),
    /// Historical backfill has reached the configured archive horizon.
    Completed,
}

/// Coordinates 3-stage lazy mailbox hydration with Stage 1 preemption over Stage 2.
pub struct HydrationCoordinator {
    config: HydrationConfig,
    stage1_preempt: Arc<AtomicBool>,
    backfill_horizon_end: DateTime<Utc>,
    backfill_floor: DateTime<Utc>,
}

impl std::fmt::Debug for HydrationCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HydrationCoordinator")
            .field("config", &self.config)
            .field(
                "stage1_preempt",
                &self.stage1_preempt.load(Ordering::Acquire),
            )
            .field("backfill_horizon_end", &self.backfill_horizon_end)
            .field("backfill_floor", &self.backfill_floor)
            .finish()
    }
}

/// Target message descriptor for an interactive Stage 1 on-demand MIME body fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage1BodyTarget<'a> {
    /// Mailbox containing the message.
    pub mailbox_id: &'a str,
    /// Provider-local message identifier.
    pub remote_id: &'a str,
    /// Estimated RFC 5322 payload size in bytes for bandwidth admission checking.
    pub estimated_size_bytes: u64,
}

impl HydrationCoordinator {
    /// Creates a new [`HydrationCoordinator`] anchored at `now` with historical floor `archive_floor`.
    #[must_use]
    pub fn new(config: HydrationConfig, now: DateTime<Utc>, archive_floor: DateTime<Utc>) -> Self {
        let horizon_end = now - chrono::Duration::days(config.stage0_window_days);
        Self {
            config,
            stage1_preempt: Arc::new(AtomicBool::new(false)),
            backfill_horizon_end: horizon_end,
            backfill_floor: archive_floor,
        }
    }

    /// Returns `true` when an interactive Stage 1 body fetch currently holds preemption priority.
    #[must_use]
    pub fn is_stage1_preempting(&self) -> bool {
        self.stage1_preempt.load(Ordering::Acquire)
    }

    /// Stage 0: Fetches sparse headers for the most recent 30 days under the `< 5 s` latency target.
    ///
    /// # Errors
    /// Returns [`SyncError::Deferred`] if [`HydrationGate`] rejects the request, or [`SyncError::Protocol`].
    pub async fn run_stage0_recent_headers(
        &self,
        provider: &dyn EmailProvider,
        cursor: &SyncCursor,
        gate: &mut HydrationGate,
        conditions: DeviceConditions,
        now_utc: DateTime<Utc>,
        now_ms: u64,
    ) -> SyncResult<Stage0Report> {
        gate.try_acquire(
            SyncPriority::Interactive,
            self.config.estimated_header_batch_bytes,
            conditions,
            now_ms,
        )
        .map_err(|def| SyncError::Deferred(format!("{def:?}")))?;

        let started = Instant::now();
        let delta = provider.sync_delta(cursor).await?;
        let elapsed = started.elapsed();

        let cutoff = now_utc - chrono::Duration::days(self.config.stage0_window_days);
        let mut recent = Vec::new();
        let mut deferred_older_count = 0usize;
        let mut approx_bytes = 0u64;

        for env in delta.upserted {
            approx_bytes = approx_bytes.saturating_add(512);
            if env.date >= cutoff {
                recent.push(env);
            } else {
                deferred_older_count += 1;
            }
        }
        gate.record_transfer_bytes(approx_bytes, now_ms);

        Ok(Stage0Report {
            recent_envelopes: recent,
            deferred_older_count,
            next_cursor: delta.next_cursor,
            elapsed,
            within_budget: elapsed <= self.config.stage0_budget,
        })
    }

    /// Stage 1: Fetches full MIME payload on demand for an active message, preempting Stage 2.
    ///
    /// # Errors
    /// Returns [`SyncError::Deferred`] if gated or [`SyncError::Protocol`] if fetch fails.
    pub async fn fetch_stage1_on_demand_body(
        &self,
        provider: &dyn EmailProvider,
        target: Stage1BodyTarget<'_>,
        gate: &mut HydrationGate,
        conditions: DeviceConditions,
        now_ms: u64,
    ) -> SyncResult<RawMessage> {
        let _guard = PreemptGuard::enter(&self.stage1_preempt);

        gate.try_acquire(
            SyncPriority::Interactive,
            target.estimated_size_bytes,
            conditions,
            now_ms,
        )
        .map_err(|def| SyncError::Deferred(format!("{def:?}")))?;

        let raw = provider
            .fetch_message(target.mailbox_id, target.remote_id)
            .await?;
        gate.record_transfer_bytes(raw.raw_rfc5322.len() as u64, now_ms);
        Ok(raw)
    }

    /// Stage 2: Executes one reverse-chronological historical backfill chunk if device conditions,
    /// bandwidth budget, rate limit, and Stage 1 preemption all permit it.
    ///
    /// # Errors
    /// Returns [`SyncError::Protocol`] if the underlying provider call fails.
    pub async fn run_stage2_backfill_step(
        &mut self,
        provider: &dyn EmailProvider,
        cursor: &SyncCursor,
        gate: &mut HydrationGate,
        conditions: DeviceConditions,
        now_ms: u64,
    ) -> SyncResult<Stage2Outcome> {
        if self.stage1_preempt.load(Ordering::Acquire) {
            return Ok(Stage2Outcome::YieldedToStage1);
        }
        if self.backfill_horizon_end <= self.backfill_floor {
            return Ok(Stage2Outcome::Completed);
        }

        if let Err(deferral) = gate.try_acquire(
            SyncPriority::BulkBackfill,
            self.config.estimated_header_batch_bytes,
            conditions,
            now_ms,
        ) {
            return Ok(Stage2Outcome::Deferred(deferral));
        }

        let window_end = self.backfill_horizon_end;
        let window_start = (window_end - chrono::Duration::days(self.config.stage2_chunk_days))
            .max(self.backfill_floor);

        let delta = provider.sync_delta(cursor).await?;
        let slice: Vec<MessageEnvelope> = delta
            .upserted
            .into_iter()
            .filter(|e| e.date >= window_start && e.date < window_end)
            .collect();
        let bytes = slice.iter().map(|e| e.size_bytes.max(512)).sum::<u64>();
        gate.record_transfer_bytes(bytes, now_ms);
        self.backfill_horizon_end = window_start;

        Ok(Stage2Outcome::HydratedSlice {
            window_start,
            window_end,
            envelopes: slice,
            next_cursor: delta.next_cursor,
        })
    }
}

struct PreemptGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> PreemptGuard<'a> {
    fn enter(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self { flag }
    }
}

impl Drop for PreemptGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}
