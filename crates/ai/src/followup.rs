//! Follow-Up Guard: detects unanswered outbound messages containing questions or commitments
//! that have passed their reply threshold.

use chrono::{DateTime, Utc};
use ecclesiamail_core::{MessageId, ThreadId};
use serde::{Deserialize, Serialize};

/// Configuration for [`FollowUpGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowUpConfig {
    /// Minimum elapsed hours before an unanswered message triggers a follow-up alert.
    pub threshold_hours: i64,
    /// Elapsed hours at which an alert escalates from normal to high urgency.
    pub high_urgency_hours: i64,
}

impl Default for FollowUpConfig {
    fn default() -> Self {
        Self {
            threshold_hours: 72,
            high_urgency_hours: 168,
        }
    }
}

/// Urgency tier for an overdue follow-up reminder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowUpUrgency {
    /// Past the primary follow-up threshold.
    Normal,
    /// Past the escalation threshold or carrying an explicit deadline cue.
    High,
}

/// Snapshot of an outbound message evaluated by [`FollowUpGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentSnapshot {
    /// Message identifier.
    pub message_id: MessageId,
    /// Conversation thread identifier.
    pub thread_id: ThreadId,
    /// Primary recipient email address.
    pub recipient: String,
    /// Message subject.
    pub subject: String,
    /// Plain-text message body.
    pub body_plain: String,
    /// UTC timestamp when the message was dispatched.
    pub sent_at: DateTime<Utc>,
    /// Whether any inbound reply has arrived in this thread after `sent_at`.
    pub has_reply: bool,
}

/// Actionable reminder emitted when an outbound commitment or question goes unanswered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowUpAlert {
    /// Thread requiring follow-up.
    pub thread_id: ThreadId,
    /// Sent message that initiated the expectation.
    pub message_id: MessageId,
    /// Recipient who has not replied yet.
    pub recipient: String,
    /// Subject line for quick display.
    pub subject: String,
    /// Whole hours elapsed since dispatch.
    pub elapsed_hours: i64,
    /// Phrases or question cues that triggered the guard.
    pub cues: Vec<String>,
    /// Priority tier.
    pub urgency: FollowUpUrgency,
}

/// Evaluates sent threads locally to surface forgotten replies and pending commitments.
#[derive(Debug, Clone, Copy, Default)]
pub struct FollowUpGuard {
    config: FollowUpConfig,
}

impl FollowUpGuard {
    /// Creates a guard with custom timing thresholds.
    #[must_use]
    pub const fn new(config: FollowUpConfig) -> Self {
        Self { config }
    }

    /// Evaluates a slice of sent messages at `now_utc` and returns overdue alerts sorted by
    /// urgency (highest first) and then elapsed time (oldest first).
    #[must_use]
    pub fn evaluate(&self, sent: &[SentSnapshot], now_utc: DateTime<Utc>) -> Vec<FollowUpAlert> {
        let mut alerts = Vec::new();
        for msg in sent {
            if msg.has_reply {
                continue;
            }
            let elapsed_hours = now_utc.signed_duration_since(msg.sent_at).num_hours();
            if elapsed_hours < self.config.threshold_hours {
                continue;
            }
            let cues = detect_followup_cues(&msg.body_plain);
            if cues.is_empty() {
                continue;
            }
            let has_urgent_cue = cues
                .iter()
                .any(|c| c.contains("deadline") || c.contains("by ") || c.contains("confirm"));
            let urgency = if elapsed_hours >= self.config.high_urgency_hours || has_urgent_cue {
                FollowUpUrgency::High
            } else {
                FollowUpUrgency::Normal
            };
            alerts.push(FollowUpAlert {
                thread_id: msg.thread_id.clone(),
                message_id: msg.message_id.clone(),
                recipient: msg.recipient.clone(),
                subject: msg.subject.clone(),
                elapsed_hours,
                cues,
                urgency,
            });
        }

        alerts.sort_by(|a, b| {
            b.urgency
                .cmp(&a.urgency)
                .then_with(|| b.elapsed_hours.cmp(&a.elapsed_hours))
        });
        alerts
    }
}

fn detect_followup_cues(body: &str) -> Vec<String> {
    let mut cues = Vec::new();
    let lower = body.to_ascii_lowercase();

    if body.contains('?') {
        cues.push("open question".to_owned());
    }

    let patterns = [
        "please confirm",
        "let me know",
        "get back to me",
        "waiting on",
        "follow up",
        "could you send",
        "can you send",
        "by friday",
        "deadline",
        "looking forward to your reply",
    ];
    for pat in patterns {
        if lower.contains(pat) {
            cues.push(pat.to_owned());
        }
    }
    cues
}
