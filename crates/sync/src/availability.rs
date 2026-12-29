//! Multi-timezone **Availability Booking Links** slot engine.
//!
//! Computes bookable free/busy meeting slots across organizer busy intervals, working hours,
//! buffer padding, and minimum notice, projects slots cleanly into any guest timezone offset,
//! signs expiring booking links, and atomically confirms reservations as RFC 5545 `.ics` invites
//! while rejecting double-bookings.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{
    DateTime, Datelike as _, FixedOffset, NaiveDate, NaiveTime, TimeZone as _, Utc, Weekday,
};
use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use crate::ics::{IcsAttendee, IcsEvent, RsvpStatus, serialize_ics_event};
use crate::{SyncError, SyncResult};

type HmacSha256 = Hmac<Sha256>;

/// Organizer scheduling rule defining bookable working hours and buffers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailabilityRule {
    /// Organizer email address.
    pub organizer_email: String,
    /// Organizer display name.
    pub organizer_name: String,
    /// Organizer base UTC offset in seconds (e.g., `-18000` for UTC-5).
    pub organizer_offset_secs: i32,
    /// Days of the week permitting bookings.
    pub working_days: Vec<Weekday>,
    /// Start of daily working window in organizer local time (e.g., `09:00`).
    pub work_start_local: NaiveTime,
    /// End of daily working window in organizer local time (e.g., `17:00`).
    pub work_end_local: NaiveTime,
    /// Duration of each bookable slot in minutes (e.g., `30`).
    pub slot_duration_mins: u32,
    /// Buffer padding enforced before and after existing busy events in minutes.
    pub buffer_mins: u32,
    /// Minimum advance notice required before a slot start time in minutes.
    pub min_notice_mins: u32,
}

/// Existing busy interval blocking overlapping bookings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusyInterval {
    /// Inclusive UTC start of busy block.
    pub start_utc: DateTime<Utc>,
    /// Exclusive UTC end of busy block.
    pub end_utc: DateTime<Utc>,
}

/// Candidate bookable time slot projected into both UTC and the guest's local timezone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookableSlot {
    /// Slot start in UTC.
    pub start_utc: DateTime<Utc>,
    /// Slot end in UTC.
    pub end_utc: DateTime<Utc>,
    /// Formatted start time in guest local offset (RFC 3339 with guest offset).
    pub guest_start_iso: String,
    /// Formatted end time in guest local offset (RFC 3339 with guest offset).
    pub guest_end_iso: String,
}

/// Signed zero-knowledge Availability Booking Link payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookingLinkToken {
    /// Unique booking link identifier.
    pub link_id: String,
    /// Organizer email address.
    pub organizer_email: String,
    /// Slot duration in minutes.
    pub duration_mins: u32,
    /// UTC expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// HMAC-SHA256 authentication tag (base64url).
    pub signature: String,
}

/// Confirmed booking output produced when a guest claims a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedBooking {
    /// Confirmed [`IcsEvent`] scheduled for both parties.
    pub event: IcsEvent,
    /// RFC 5545 `METHOD:REQUEST` `.ics` invitation ready for email dispatch.
    pub invite_ics: String,
}

/// Computes open bookable slots across `[start_date, end_date]` (organizer local dates) and
/// projects them into `guest_offset_secs`.
///
/// # Errors
/// Returns [`SyncError::InvalidInput`] if offsets, duration, or working hours are invalid.
pub fn compute_available_slots(
    rule: &AvailabilityRule,
    busy: &[BusyInterval],
    start_date: NaiveDate,
    end_date: NaiveDate,
    now_utc: DateTime<Utc>,
    guest_offset_secs: i32,
) -> SyncResult<Vec<BookableSlot>> {
    if rule.slot_duration_mins == 0 || rule.work_end_local <= rule.work_start_local {
        return Err(SyncError::InvalidInput(
            "invalid slot duration or working hours".to_owned(),
        ));
    }
    let org_offset = FixedOffset::east_opt(rule.organizer_offset_secs).ok_or_else(|| {
        SyncError::InvalidInput(format!(
            "invalid organizer UTC offset {}",
            rule.organizer_offset_secs
        ))
    })?;
    let guest_offset = FixedOffset::east_opt(guest_offset_secs).ok_or_else(|| {
        SyncError::InvalidInput(format!("invalid guest UTC offset {guest_offset_secs}"))
    })?;

    let slot_dur = chrono::Duration::minutes(i64::from(rule.slot_duration_mins));
    let buffer = chrono::Duration::minutes(i64::from(rule.buffer_mins));
    let earliest_allowed = now_utc + chrono::Duration::minutes(i64::from(rule.min_notice_mins));

    let working_days: BTreeSet<u32> = rule
        .working_days
        .iter()
        .map(|d| d.num_days_from_monday())
        .collect();

    let mut slots = Vec::new();
    let mut date = start_date;
    while date <= end_date {
        if working_days.contains(&date.weekday().num_days_from_monday()) {
            let day_start_local = date.and_time(rule.work_start_local);
            let day_end_local = date.and_time(rule.work_end_local);
            if let (Some(day_start), Some(day_end)) = (
                org_offset.from_local_datetime(&day_start_local).single(),
                org_offset.from_local_datetime(&day_end_local).single(),
            ) {
                let mut cursor = day_start.with_timezone(&Utc);
                let end_bound = day_end.with_timezone(&Utc);
                while cursor + slot_dur <= end_bound {
                    let cand_start = cursor;
                    let cand_end = cursor + slot_dur;
                    if cand_start >= earliest_allowed {
                        let overlaps = busy.iter().any(|b| {
                            let padded_start = b.start_utc - buffer;
                            let padded_end = b.end_utc + buffer;
                            cand_start < padded_end && cand_end > padded_start
                        });
                        if !overlaps {
                            slots.push(BookableSlot {
                                start_utc: cand_start,
                                end_utc: cand_end,
                                guest_start_iso: cand_start
                                    .with_timezone(&guest_offset)
                                    .to_rfc3339(),
                                guest_end_iso: cand_end.with_timezone(&guest_offset).to_rfc3339(),
                            });
                        }
                    }
                    cursor += slot_dur;
                }
            }
        }
        let Some(next) = date.succ_opt() else {
            break;
        };
        date = next;
    }

    Ok(slots)
}

/// Stateful availability booking ledger preventing double-booking of claimed slots.
#[derive(Debug, Default)]
pub struct AvailabilityBooker {
    busy: Vec<BusyInterval>,
}

/// Request parameters for atomically reserving an availability slot via [`AvailabilityBooker::reserve_slot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotReservationRequest<'a> {
    /// Slot start timestamp in UTC.
    pub start_utc: DateTime<Utc>,
    /// Slot end timestamp in UTC.
    pub end_utc: DateTime<Utc>,
    /// Guest email address.
    pub guest_email: &'a str,
    /// Optional guest display name.
    pub guest_name: Option<&'a str>,
    /// Meeting title / summary.
    pub title: &'a str,
}

impl AvailabilityBooker {
    /// Creates an [`AvailabilityBooker`] initialized with existing calendar busy intervals.
    #[must_use]
    pub fn new(initial_busy: Vec<BusyInterval>) -> Self {
        Self { busy: initial_busy }
    }

    /// Generates an HMAC-SHA256 signed expiring [`BookingLinkToken`] for sharing.
    ///
    /// # Errors
    /// Returns [`SyncError::Crypto`] if HMAC key setup fails.
    pub fn issue_booking_link(
        organizer_email: &str,
        duration_mins: u32,
        expires_at: DateTime<Utc>,
        signing_key: &[u8; 32],
    ) -> SyncResult<BookingLinkToken> {
        let link_id = Uuid::new_v4().to_string();
        let sig = sign_booking_token(
            &link_id,
            organizer_email,
            duration_mins,
            expires_at,
            signing_key,
        )?;
        Ok(BookingLinkToken {
            link_id,
            organizer_email: organizer_email.trim().to_ascii_lowercase(),
            duration_mins,
            expires_at,
            signature: sig,
        })
    }

    /// Verifies a [`BookingLinkToken`]'s HMAC signature and expiration timestamp.
    ///
    /// # Errors
    /// Returns [`SyncError::Crypto`] on forged signature or [`SyncError::Conflict`] if expired.
    pub fn verify_booking_link(
        token: &BookingLinkToken,
        now_utc: DateTime<Utc>,
        signing_key: &[u8; 32],
    ) -> SyncResult<()> {
        if now_utc >= token.expires_at {
            return Err(SyncError::Conflict("booking link has expired".to_owned()));
        }
        let expected = sign_booking_token(
            &token.link_id,
            &token.organizer_email,
            token.duration_mins,
            token.expires_at,
            signing_key,
        )?;
        if token.signature.as_bytes() != expected.as_bytes() {
            return Err(SyncError::Crypto(
                "booking link signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Atomically reserves a slot described by `request` and generates an RFC 5545 invite.
    ///
    /// Rejects any overlapping reservation (including buffer padding) with [`SyncError::Conflict`].
    ///
    /// # Errors
    /// Returns [`SyncError::Conflict`] on overlap or [`SyncError::InvalidInput`] on invalid range.
    pub fn reserve_slot(
        &mut self,
        rule: &AvailabilityRule,
        request: &SlotReservationRequest<'_>,
        now_utc: DateTime<Utc>,
    ) -> SyncResult<ConfirmedBooking> {
        if request.end_utc <= request.start_utc {
            return Err(SyncError::InvalidInput(
                "booking slot end must be after start".to_owned(),
            ));
        }
        let buffer = chrono::Duration::minutes(i64::from(rule.buffer_mins));
        let conflict = self.busy.iter().any(|b| {
            let padded_start = b.start_utc - buffer;
            let padded_end = b.end_utc + buffer;
            request.start_utc < padded_end && request.end_utc > padded_start
        });
        if conflict {
            return Err(SyncError::Conflict(
                "requested slot overlaps an existing booking or buffer".to_owned(),
            ));
        }

        self.busy.push(BusyInterval {
            start_utc: request.start_utc,
            end_utc: request.end_utc,
        });

        let event = IcsEvent {
            uid: format!("{}@ecclesiamail.local", Uuid::new_v4()),
            summary: request.title.to_owned(),
            description: Some(format!("Scheduled with {}", rule.organizer_name)),
            location: None,
            start_utc: request.start_utc,
            end_utc: request.end_utc,
            tzid: None,
            rrule: None,
            organizer_email: Some(rule.organizer_email.trim().to_ascii_lowercase()),
            attendees: vec![
                IcsAttendee {
                    email: rule.organizer_email.trim().to_ascii_lowercase(),
                    name: Some(rule.organizer_name.clone()),
                    status: RsvpStatus::Accepted,
                },
                IcsAttendee {
                    email: request.guest_email.trim().to_ascii_lowercase(),
                    name: request.guest_name.map(str::to_owned),
                    status: RsvpStatus::Accepted,
                },
            ],
            sequence: 0,
            method: Some("REQUEST".to_owned()),
        };
        let invite_ics = serialize_ics_event(&event, now_utc);
        Ok(ConfirmedBooking { event, invite_ics })
    }
}

fn sign_booking_token(
    link_id: &str,
    organizer_email: &str,
    duration_mins: u32,
    expires_at: DateTime<Utc>,
    signing_key: &[u8; 32],
) -> SyncResult<String> {
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|err| SyncError::Crypto(format!("booking link hmac init: {err}")))?;
    mac.update(link_id.as_bytes());
    mac.update(b"|");
    mac.update(organizer_email.trim().to_ascii_lowercase().as_bytes());
    mac.update(b"|");
    mac.update(&duration_mins.to_be_bytes());
    mac.update(b"|");
    mac.update(&expires_at.timestamp().to_be_bytes());
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}
