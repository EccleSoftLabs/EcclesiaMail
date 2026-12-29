//! Deterministic, loop-free local automation rules engine.
//!
//! Evaluates user-defined mail filtering rules strictly in priority order
//! (`(priority, rule_id)` ascending) in a single pass with a bounded rule limit
//! and explicit `StopProcessing` short-circuiting.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::models::{
    MailboxId, MessageFlags, MessageRecord, RuleId, SenderDecision, StreamCategory,
};

/// Maximum number of rules evaluated in a single pass to guarantee bounded latency.
pub const MAX_RULES_PER_EVALUATION: usize = 1024;

/// How multiple conditions within a [`Rule`] are combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchMode {
    /// Every condition must match (logical AND).
    #[default]
    All,
    /// At least one condition must match (logical OR).
    Any,
}

/// Predicate evaluated against a [`MessageRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuleCondition {
    /// Case-insensitive substring match against sender address or display name.
    FromContains(String),
    /// Case-insensitive exact match against sender email domain.
    FromDomainEquals(String),
    /// Case-insensitive substring match against any `To` or `Cc` recipient.
    ToContains(String),
    /// Case-insensitive substring match against message subject.
    SubjectContains(String),
    /// Case-insensitive substring match against plain text or snippet.
    BodyContains(String),
    /// Matches whether the message carries non-inline attachments.
    HasAttachments(bool),
    /// Matches when `size_bytes` exceeds the threshold.
    SizeGreaterThanBytes(u64),
    /// Case-insensitive header name match and case-insensitive substring value match.
    HeaderEquals {
        /// Header field name (for example `List-Id`).
        name: String,
        /// Expected header value substring.
        value: String,
    },
    /// Matches the message's current Sender Gate decision.
    SenderDecisionIs(SenderDecision),
}

/// Action emitted when a [`Rule`] matches a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuleAction {
    /// Moves the message to a target mailbox.
    MoveToMailbox(MailboxId),
    /// Adds an additional mailbox/label link without removing existing ones.
    AddMailboxLabel(MailboxId),
    /// Assigns the message to a Stream Tab category.
    SetStreamCategory(StreamCategory),
    /// Inserts the specified flags onto the message.
    AddFlags(MessageFlags),
    /// Clears the specified flags from the message.
    RemoveFlags(MessageFlags),
    /// Updates the Sender Gate decision for the sender.
    SetSenderDecision(SenderDecision),
    /// Stops evaluating any lower-priority rules for this message.
    StopProcessing,
}

/// Single local automation rule with priority ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Unique identifier for this rule.
    pub id: RuleId,
    /// Human-readable rule name.
    pub name: String,
    /// Whether this rule participates in evaluation.
    pub enabled: bool,
    /// Lower numeric value runs first; ties are broken by [`RuleId`].
    pub priority: i32,
    /// Logical combinator for `conditions`.
    pub match_mode: RuleMatchMode,
    /// Ordered list of predicates; an empty condition list never matches.
    pub conditions: Vec<RuleCondition>,
    /// Ordered actions to apply when the rule matches.
    pub actions: Vec<RuleAction>,
}

/// Aggregated deterministic outcome of running [`AutomationEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleEvalOutcome {
    /// Identifiers of all rules that matched, in execution order.
    pub matched_rule_ids: Vec<RuleId>,
    /// Flattened list of actions emitted in execution order.
    pub actions: Vec<RuleAction>,
    /// Whether evaluation terminated early due to [`RuleAction::StopProcessing`].
    pub stopped_early: bool,
    /// Effective destination mailbox if any matched rule moved the message (first move wins).
    pub move_target: Option<MailboxId>,
    /// Deduplicated labels to attach in execution order.
    pub add_labels: Vec<MailboxId>,
    /// Net flags to add after applying matched rules in order.
    pub flags_to_add: MessageFlags,
    /// Net flags to remove after applying matched rules in order.
    pub flags_to_remove: MessageFlags,
    /// Final stream category override, if any matched rule set one.
    pub stream_category: Option<StreamCategory>,
    /// Final Sender Gate decision override, if any matched rule set one.
    pub sender_decision: Option<SenderDecision>,
}

/// Deterministic, single-pass, loop-free automation rules engine.
#[derive(Debug, Clone, Default)]
pub struct AutomationEngine {
    rules: Vec<Rule>,
}

impl AutomationEngine {
    /// Creates an engine loaded with the supplied rules sorted deterministically by `(priority, id)`.
    ///
    /// Duplicate rule identifiers are deduplicated by retaining the first occurrence after sorting.
    #[must_use]
    pub fn new(mut rules: Vec<Rule>) -> Self {
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let mut seen = HashSet::with_capacity(rules.len());
        rules.retain(|r| seen.insert(r.id.clone()));
        Self { rules }
    }

    /// Returns the sorted rules stored in this engine.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Evaluates all enabled rules against `message` and optional `extra_headers` in one pass.
    ///
    /// Execution is guaranteed loop-free: each rule runs at most once in `(priority, id)` order,
    /// capped at [`MAX_RULES_PER_EVALUATION`], and halts immediately upon [`RuleAction::StopProcessing`].
    #[must_use]
    pub fn evaluate(
        &self,
        message: &MessageRecord,
        extra_headers: &[(String, String)],
    ) -> RuleEvalOutcome {
        let mut outcome = RuleEvalOutcome::default();
        let mut seen_labels: HashSet<MailboxId> = HashSet::new();

        for rule in self.rules.iter().take(MAX_RULES_PER_EVALUATION) {
            if !rule.enabled || rule.conditions.is_empty() {
                continue;
            }
            if !rule_matches(rule, message, extra_headers) {
                continue;
            }

            outcome.matched_rule_ids.push(rule.id.clone());

            for action in &rule.actions {
                outcome.actions.push(action.clone());
                match action {
                    RuleAction::MoveToMailbox(mb) => {
                        if outcome.move_target.is_none() {
                            outcome.move_target = Some(mb.clone());
                        }
                    }
                    RuleAction::AddMailboxLabel(mb) => {
                        if seen_labels.insert(mb.clone()) {
                            outcome.add_labels.push(mb.clone());
                        }
                    }
                    RuleAction::SetStreamCategory(cat) => {
                        outcome.stream_category = Some(*cat);
                    }
                    RuleAction::AddFlags(flags) => {
                        outcome.flags_to_remove.remove(*flags);
                        outcome.flags_to_add.insert(*flags);
                    }
                    RuleAction::RemoveFlags(flags) => {
                        outcome.flags_to_add.remove(*flags);
                        outcome.flags_to_remove.insert(*flags);
                    }
                    RuleAction::SetSenderDecision(decision) => {
                        outcome.sender_decision = Some(*decision);
                    }
                    RuleAction::StopProcessing => {
                        outcome.stopped_early = true;
                        return outcome;
                    }
                }
            }
        }

        outcome
    }
}

fn rule_matches(rule: &Rule, message: &MessageRecord, extra_headers: &[(String, String)]) -> bool {
    match rule.match_mode {
        RuleMatchMode::All => rule
            .conditions
            .iter()
            .all(|cond| condition_matches(cond, message, extra_headers)),
        RuleMatchMode::Any => rule
            .conditions
            .iter()
            .any(|cond| condition_matches(cond, message, extra_headers)),
    }
}

fn condition_matches(
    condition: &RuleCondition,
    message: &MessageRecord,
    extra_headers: &[(String, String)],
) -> bool {
    match condition {
        RuleCondition::FromContains(needle) => {
            let n = needle.to_ascii_lowercase();
            message.from.address.to_ascii_lowercase().contains(&n)
                || message
                    .from
                    .display_name
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(&n))
        }
        RuleCondition::FromDomainEquals(domain) => message
            .from
            .domain()
            .is_some_and(|d| d.eq_ignore_ascii_case(domain.trim())),
        RuleCondition::ToContains(needle) => {
            let n = needle.to_ascii_lowercase();
            message.to.iter().chain(&message.cc).any(|addr| {
                addr.address.to_ascii_lowercase().contains(&n)
                    || addr
                        .display_name
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&n))
            })
        }
        RuleCondition::SubjectContains(needle) => message
            .subject
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase()),
        RuleCondition::BodyContains(needle) => {
            let n = needle.to_ascii_lowercase();
            message
                .body_plain
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(&n))
                || message.snippet.to_ascii_lowercase().contains(&n)
        }
        RuleCondition::HasAttachments(expected) => {
            let has = message.flags.contains(MessageFlags::HAS_ATTACHMENTS)
                || message.attachments.iter().any(|a| !a.is_inline);
            has == *expected
        }
        RuleCondition::SizeGreaterThanBytes(threshold) => message.size_bytes > *threshold,
        RuleCondition::HeaderEquals { name, value } => {
            let val_lower = value.to_ascii_lowercase();
            extra_headers.iter().any(|(h_name, h_val)| {
                h_name.eq_ignore_ascii_case(name) && h_val.to_ascii_lowercase().contains(&val_lower)
            })
        }
        RuleCondition::SenderDecisionIs(expected) => message.sender_decision == *expected,
    }
}
