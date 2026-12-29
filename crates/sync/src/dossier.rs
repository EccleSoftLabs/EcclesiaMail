//! Sender **Contact Dossier** aggregator combining message history, shared attachments,
//! shared calendar events, vCard metadata, and relationship cadence analytics.

use chrono::{DateTime, Utc};
use ecclesiamail_protocols::MessageEnvelope;
use serde::{Deserialize, Serialize};

use crate::carddav::VCardContact;
use crate::ics::IcsEvent;

/// Compact attachment metadata entry indexed for a contact's dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedAttachmentRef {
    /// Owning canonical message identifier.
    pub canonical_msg_id: String,
    /// Attachment filename.
    pub filename: String,
    /// MIME content type (e.g., `"application/pdf"`).
    pub mime_type: String,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// Timestamp of the parent message.
    pub sent_at: DateTime<Utc>,
}

/// Relationship cadence classification derived from local correspondence intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RelationshipCadence {
    /// Active frequent correspondence (median interval `<= 3` days).
    Frequent,
    /// Regular weekly/biweekly correspondence (median interval `<= 14` days).
    Regular,
    /// Occasional monthly/quarterly contact (median interval `<= 90` days).
    Occasional,
    /// Sparse or single-message contact.
    Sparse,
}

/// Complete aggregated sender/contact dossier displayed beside a conversation thread.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContactDossier {
    /// Normalized lowercase contact email address.
    pub email: String,
    /// Resolved human display name (vCard `FN` preferred over message headers).
    pub display_name: Option<String>,
    /// Organization from vCard if present.
    pub organization: Option<String>,
    /// Job title from vCard if present.
    pub title: Option<String>,
    /// Contact timezone from vCard if present.
    pub timezone: Option<String>,
    /// Total messages received from this contact.
    pub received_count: usize,
    /// Total messages sent to this contact.
    pub sent_count: usize,
    /// Earliest correspondence timestamp.
    pub first_contact_at: Option<DateTime<Utc>>,
    /// Most recent correspondence timestamp.
    pub last_contact_at: Option<DateTime<Utc>>,
    /// Median gap in hours between consecutive messages with this contact.
    pub median_cadence_hours: Option<f64>,
    /// Categorical cadence classification.
    pub cadence: RelationshipCadence,
    /// Recent subjects exchanged with this contact (newest first, up to 10).
    pub recent_subjects: Vec<String>,
    /// Shared attachments exchanged with this contact (newest first).
    pub shared_attachments: Vec<SharedAttachmentRef>,
    /// Shared calendar events where this contact is organizer or attendee (chronological).
    pub shared_events: Vec<IcsEvent>,
}

/// Builds a [`ContactDossier`] for `contact_email` strictly from local vault data.
#[must_use]
pub fn build_contact_dossier(
    contact_email: &str,
    self_email: &str,
    envelopes: &[MessageEnvelope],
    attachments: &[SharedAttachmentRef],
    events: &[IcsEvent],
    vcard: Option<&VCardContact>,
) -> ContactDossier {
    let target = contact_email.trim().to_ascii_lowercase();
    let me = self_email.trim().to_ascii_lowercase();

    let mut received_count = 0usize;
    let mut sent_count = 0usize;
    let mut matched_envelopes: Vec<&MessageEnvelope> = Vec::new();
    let mut matched_msg_ids = std::collections::BTreeSet::new();
    let mut header_name: Option<String> = None;

    for env in envelopes {
        let from_is_target = env
            .from
            .as_ref()
            .is_some_and(|a| a.address.eq_ignore_ascii_case(&target));
        let from_is_me = env
            .from
            .as_ref()
            .is_some_and(|a| a.address.eq_ignore_ascii_case(&me));
        let to_or_cc_has_target = env
            .to
            .iter()
            .chain(env.cc.iter())
            .any(|a| a.address.eq_ignore_ascii_case(&target));

        if from_is_target {
            received_count += 1;
            if header_name.is_none() {
                header_name = env.from.as_ref().and_then(|a| a.name.clone());
            }
            matched_msg_ids.insert(env.canonical_msg_id.as_str());
            matched_envelopes.push(env);
        } else if from_is_me && to_or_cc_has_target {
            sent_count += 1;
            matched_msg_ids.insert(env.canonical_msg_id.as_str());
            matched_envelopes.push(env);
        }
    }

    matched_envelopes.sort_by_key(|e| e.date);
    let first_contact_at = matched_envelopes.first().map(|e| e.date);
    let last_contact_at = matched_envelopes.last().map(|e| e.date);

    let median_cadence_hours = if matched_envelopes.len() >= 2 {
        let mut gaps: Vec<f64> = matched_envelopes
            .windows(2)
            .map(|w| {
                w[1].date
                    .signed_duration_since(w[0].date)
                    .num_seconds()
                    .max(0) as f64
                    / 3600.0
            })
            .collect();
        gaps.sort_by(|a, b| a.total_cmp(b));
        let mid = gaps.len() / 2;
        if !gaps.len().is_multiple_of(2) {
            Some(gaps[mid])
        } else {
            Some((gaps[mid - 1] + gaps[mid]) * 0.5)
        }
    } else {
        None
    };

    let cadence = match median_cadence_hours {
        Some(h) if h <= 72.0 => RelationshipCadence::Frequent,
        Some(h) if h <= 336.0 => RelationshipCadence::Regular,
        Some(h) if h <= 2160.0 => RelationshipCadence::Occasional,
        _ => RelationshipCadence::Sparse,
    };

    let recent_subjects: Vec<String> = matched_envelopes
        .iter()
        .rev()
        .map(|e| e.subject.clone())
        .filter(|s| !s.is_empty())
        .take(10)
        .collect();

    let mut shared_attachments: Vec<SharedAttachmentRef> = attachments
        .iter()
        .filter(|att| matched_msg_ids.contains(att.canonical_msg_id.as_str()))
        .cloned()
        .collect();
    shared_attachments.sort_by_key(|a| std::cmp::Reverse(a.sent_at));

    let mut shared_events: Vec<IcsEvent> = events
        .iter()
        .filter(|ev| {
            ev.organizer_email
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case(&target))
                || ev
                    .attendees
                    .iter()
                    .any(|a| a.email.eq_ignore_ascii_case(&target))
        })
        .cloned()
        .collect();
    shared_events.sort_by_key(|ev| ev.start_utc);

    let display_name = vcard
        .map(|v| v.formatted_name.clone())
        .filter(|s| !s.is_empty())
        .or(header_name);

    ContactDossier {
        email: target,
        display_name,
        organization: vcard.and_then(|v| v.organization.clone()),
        title: vcard.and_then(|v| v.title.clone()),
        timezone: vcard.and_then(|v| v.timezone.clone()),
        received_count,
        sent_count,
        first_contact_at,
        last_contact_at,
        median_cadence_hours,
        cadence,
        recent_subjects,
        shared_attachments,
        shared_events,
    }
}
