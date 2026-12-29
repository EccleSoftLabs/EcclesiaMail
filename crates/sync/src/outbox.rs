//! Outbox scheduling: atomic 5-60 s [`UndoSendQueue`], recipient-timezone [`SendLaterScheduler`],
//! and tracker-free [`SmartSendAdvisor`] computed strictly from local historical reply `Date` headers.

use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveTime, TimeZone as _, Timelike as _, Utc};
use ecclesiamail_protocols::OutboundMessage;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SyncError, SyncResult};

/// Minimum local Undo-Send hold duration (5 seconds).
pub const MIN_UNDO_HOLD_SECS: u64 = 5;

/// Maximum local Undo-Send hold duration (60 seconds).
pub const MAX_UNDO_HOLD_SECS: u64 = 60;

/// Lifecycle state of an item inside [`UndoSendQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum OutboxItemStatus {
    /// Held locally inside the undo window; atomic recall is still permitted.
    HoldingForUndo,
    /// Scheduled for future recipient-timezone delivery (`Send Later`).
    ScheduledForLater,
    /// Atomically leased for network dispatch (recall is no longer permitted).
    Dispatching,
}

/// Entry held in the local outbox queue prior to dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    /// Unique local queue identifier.
    pub id: String,
    /// Outbound message awaiting release.
    pub message: OutboxItemPayload,
    /// UTC timestamp when enqueued.
    pub enqueued_at: DateTime<Utc>,
    /// Earliest UTC timestamp when this item may be transmitted.
    pub release_at: DateTime<Utc>,
    /// Current atomic lifecycle state.
    pub status: OutboxItemStatus,
}

/// Wrapper holding the [`OutboundMessage`] payload inside an [`OutboxItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItemPayload {
    /// Full pre-flight lintable outbound message.
    pub outbound: OutboundMessage,
}

/// Atomic local outbox holding outgoing messages for `5..=60 s` Undo-Send or future Send Later.
#[derive(Debug, Default)]
pub struct UndoSendQueue {
    items: BTreeMap<String, OutboxItem>,
}

impl UndoSendQueue {
    /// Creates an empty [`UndoSendQueue`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues `message` with a configurable `5..=60 s` local hold window.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidInput`] if `hold_secs` is outside `5..=60`.
    pub fn enqueue_with_undo(
        &mut self,
        message: OutboundMessage,
        now: DateTime<Utc>,
        hold_secs: u64,
    ) -> SyncResult<String> {
        if !(MIN_UNDO_HOLD_SECS..=MAX_UNDO_HOLD_SECS).contains(&hold_secs) {
            return Err(SyncError::InvalidInput(format!(
                "undo hold must be in {MIN_UNDO_HOLD_SECS}..={MAX_UNDO_HOLD_SECS} seconds, got {hold_secs}"
            )));
        }
        let id = Uuid::new_v4().to_string();
        let release_at = now + chrono::Duration::seconds(hold_secs as i64);
        self.items.insert(
            id.clone(),
            OutboxItem {
                id: id.clone(),
                message: OutboxItemPayload { outbound: message },
                enqueued_at: now,
                release_at,
                status: OutboxItemStatus::HoldingForUndo,
            },
        );
        Ok(id)
    }

    /// Enqueues `message` for future delivery at `deliver_at_utc` (`Send Later`).
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidInput`] if `deliver_at_utc` is not in the future relative to `now`.
    pub fn schedule_send_later(
        &mut self,
        message: OutboundMessage,
        now: DateTime<Utc>,
        deliver_at_utc: DateTime<Utc>,
    ) -> SyncResult<String> {
        if deliver_at_utc <= now {
            return Err(SyncError::InvalidInput(
                "send-later delivery timestamp must be strictly in the future".to_owned(),
            ));
        }
        let id = Uuid::new_v4().to_string();
        self.items.insert(
            id.clone(),
            OutboxItem {
                id: id.clone(),
                message: OutboxItemPayload { outbound: message },
                enqueued_at: now,
                release_at: deliver_at_utc,
                status: OutboxItemStatus::ScheduledForLater,
            },
        );
        Ok(id)
    }

    /// Atomically recalls a queued message if its hold deadline has not expired and dispatch has not started.
    ///
    /// # Errors
    /// Returns [`SyncError::NotFound`] if the item does not exist, or [`SyncError::Conflict`] if
    /// the undo window already elapsed or dispatch has begun.
    pub fn recall(&mut self, id: &str, now: DateTime<Utc>) -> SyncResult<OutboundMessage> {
        let Some(item) = self.items.get(id) else {
            return Err(SyncError::NotFound(format!("outbox item {id} not found")));
        };
        if item.status == OutboxItemStatus::Dispatching || now >= item.release_at {
            return Err(SyncError::Conflict(format!(
                "outbox item {id} is already past its recall deadline"
            )));
        }
        let removed = self
            .items
            .remove(id)
            .ok_or_else(|| SyncError::NotFound(format!("outbox item {id} vanished")))?;
        Ok(removed.message.outbound)
    }

    /// Atomically leases and returns all items whose `release_at <= now` so each sends at most once.
    pub fn lease_ready(&mut self, now: DateTime<Utc>) -> Vec<OutboxItem> {
        let mut ready = Vec::new();
        for item in self.items.values_mut() {
            if item.status != OutboxItemStatus::Dispatching && item.release_at <= now {
                item.status = OutboxItemStatus::Dispatching;
                ready.push(item.clone());
            }
        }
        ready
    }

    /// Removes an item once the network transport confirms delivery.
    pub fn mark_dispatched(&mut self, id: &str) -> bool {
        self.items.remove(id).is_some()
    }

    /// Returns the number of items currently tracked in the outbox.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when the outbox queue is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Computes exact UTC delivery instants from a recipient's local wall-clock date/time and UTC offset.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendLaterScheduler;

impl SendLaterScheduler {
    /// Converts a recipient's local `(date, time)` in `recipient_utc_offset_secs` into UTC.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidInput`] if `recipient_utc_offset_secs` is outside `-86399..=86399`.
    pub fn resolve_recipient_local_time(
        local_date: NaiveDate,
        local_time: NaiveTime,
        recipient_utc_offset_secs: i32,
    ) -> SyncResult<DateTime<Utc>> {
        let offset = FixedOffset::east_opt(recipient_utc_offset_secs).ok_or_else(|| {
            SyncError::InvalidInput(format!(
                "invalid UTC offset seconds: {recipient_utc_offset_secs}"
            ))
        })?;
        let local_dt = local_date.and_time(local_time);
        let zoned = offset
            .from_local_datetime(&local_dt)
            .single()
            .ok_or_else(|| {
                SyncError::InvalidInput("ambiguous recipient local datetime".to_owned())
            })?;
        Ok(zoned.with_timezone(&Utc))
    }
}

/// Local historical reply timestamp observed strictly from received RFC 5322 `Date` headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalReplySample {
    /// Lowercase recipient email address who sent this reply.
    pub recipient_email: String,
    /// UTC timestamp parsed from the reply's `Date:` header.
    pub reply_date_utc: DateTime<Utc>,
    /// Recipient's UTC offset in seconds parsed from the reply's `Date:` header timezone (e.g., `-18000`).
    pub recipient_offset_secs: i32,
}

/// Optimal send-time recommendation computed purely from local reply history (zero tracking pixels).
#[derive(Debug, Clone, PartialEq)]
pub struct SmartSendRecommendation {
    /// Target recipient email.
    pub recipient_email: String,
    /// Recommended send hour (`0..=23`) in the recipient's local timezone.
    pub optimal_local_hour: u32,
    /// Inferred recipient UTC offset in seconds.
    pub recipient_offset_secs: i32,
    /// Next upcoming UTC delivery instant aligned to `optimal_local_hour:00` in recipient local time.
    pub next_delivery_utc: DateTime<Utc>,
    /// Number of local reply headers contributing to this estimate.
    pub sample_count: usize,
    /// Normalized confidence score (`0.0..=1.0`).
    pub confidence: f64,
}

/// Tracker-free Smart Send engine computing optimal delivery times solely from local reply `Date` headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct SmartSendAdvisor;

impl SmartSendAdvisor {
    /// Analyzes local historical replies from `recipient_email` and returns the optimal delivery window.
    ///
    /// Applies recency decay (`0.985^days_old`) and circular neighboring-hour smoothing so consistent
    /// recipient activity windows dominate without ever embedding outbound read-tracking pixels.
    ///
    /// # Errors
    /// Returns [`SyncError::NotFound`] if no historical reply samples exist for `recipient_email`.
    pub fn recommend_for_recipient(
        recipient_email: &str,
        samples: &[HistoricalReplySample],
        now_utc: DateTime<Utc>,
    ) -> SyncResult<SmartSendRecommendation> {
        let target = recipient_email.trim().to_ascii_lowercase();
        let matching: Vec<&HistoricalReplySample> = samples
            .iter()
            .filter(|s| s.recipient_email.trim().to_ascii_lowercase() == target)
            .collect();

        if matching.is_empty() {
            return Err(SyncError::NotFound(format!(
                "no local historical reply Date headers found for {target}"
            )));
        }

        // Determine recipient's most recent observed UTC offset.
        let latest_offset = matching
            .iter()
            .max_by_key(|s| s.reply_date_utc)
            .map_or(0, |s| s.recipient_offset_secs);
        let offset = FixedOffset::east_opt(latest_offset).ok_or_else(|| {
            SyncError::InvalidInput(format!("invalid recipient UTC offset {latest_offset}"))
        })?;

        let mut raw_weights = [0.0f64; 24];
        for sample in &matching {
            let sample_offset =
                FixedOffset::east_opt(sample.recipient_offset_secs).unwrap_or(offset);
            let local_hour = sample.reply_date_utc.with_timezone(&sample_offset).hour() as usize;
            let age_days = now_utc
                .signed_duration_since(sample.reply_date_utc)
                .num_days()
                .max(0) as f64;
            let decay = 0.985f64.powf(age_days);
            raw_weights[local_hour] += decay;
        }

        // Circular 3-hour kernel smoothing [0.25, 1.0, 0.25] for robust window detection.
        let mut best_hour = 9usize;
        let mut best_score = -1.0f64;
        let mut total_weight = 0.0f64;
        for h in 0..24 {
            total_weight += raw_weights[h];
            let prev = (h + 23) % 24;
            let next = (h + 1) % 24;
            let score = 0.25 * raw_weights[prev] + raw_weights[h] + 0.25 * raw_weights[next];
            if score > best_score {
                best_score = score;
                best_hour = h;
            }
        }

        // Project optimal_local_hour onto the next future occurrence in recipient local time.
        let now_local = now_utc.with_timezone(&offset);
        let target_time = NaiveTime::from_hms_opt(best_hour as u32, 0, 0)
            .ok_or_else(|| SyncError::Internal("invalid optimal hour computation".to_owned()))?;
        let mut target_date = now_local.date_naive();
        if now_local.time() >= target_time {
            target_date = target_date
                .succ_opt()
                .ok_or_else(|| SyncError::Internal("date overflow".to_owned()))?;
        }
        let next_delivery_utc = SendLaterScheduler::resolve_recipient_local_time(
            target_date,
            target_time,
            latest_offset,
        )?;

        let confidence = if total_weight > 0.0 {
            let concentration = (raw_weights[best_hour] / total_weight).clamp(0.0, 1.0);
            let sample_factor = (matching.len() as f64 / 5.0).min(1.0);
            (concentration * 0.6 + sample_factor * 0.4).clamp(0.0, 1.0)
        } else {
            0.0
        };

        Ok(SmartSendRecommendation {
            recipient_email: target,
            optimal_local_hour: best_hour as u32,
            recipient_offset_secs: latest_offset,
            next_delivery_utc,
            sample_count: matching.len(),
            confidence,
        })
    }
}
