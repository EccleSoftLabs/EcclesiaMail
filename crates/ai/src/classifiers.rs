//! Zero-network heuristic classifiers for spam/phishing scoring, stream categorization, and
//! deadline/action-item extraction.

use ecclesiamail_core::StreamCategory;
use serde::{Deserialize, Serialize};

/// Authentication summary extracted from `Authentication-Results`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthVerdict {
    /// Whether SPF passed.
    pub spf_pass: bool,
    /// Whether DKIM passed.
    pub dkim_pass: bool,
    /// Whether DMARC passed.
    pub dmarc_pass: bool,
}

/// Local message features passed to the zero-network classifiers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MessageSignals {
    /// Sender email address (lowercase or mixed case).
    pub from_address: String,
    /// Optional sender display name.
    pub from_name: Option<String>,
    /// Optional `Reply-To` address.
    pub reply_to: Option<String>,
    /// Message subject line.
    pub subject: String,
    /// Plain-text body content.
    pub body_plain: String,
    /// Whether the message carries a `List-Unsubscribe` header.
    pub has_list_unsubscribe: bool,
    /// Whether the message carries a `Precedence: bulk|list` header.
    pub is_bulk_precedence: bool,
    /// Attachment filenames present on the message.
    pub attachment_names: Vec<String>,
    /// URLs extracted from the message body.
    pub body_urls: Vec<String>,
    /// Authentication verdict (SPF/DKIM/DMARC).
    pub auth: AuthVerdict,
    /// Known VIP sender addresses configured by the user.
    pub vip_senders: Vec<String>,
    /// Known team or shared-mailbox domains configured by the user.
    pub team_domains: Vec<String>,
    /// Whether the message arrived in a shared/delegated mailbox.
    pub in_shared_mailbox: bool,
}

/// Overall spam/phishing risk tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// No elevated risk indicators detected.
    Safe,
    /// Moderate risk cues; advise user inspection.
    Suspicious,
    /// Bulk unsolicited commercial patterns.
    LikelySpam,
    /// High-confidence phishing or credential-harvesting cues.
    HighRiskPhishing,
}

/// Individual factor contributing to a [`SpamPhishingVerdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskReason {
    /// Machine-readable code.
    pub code: String,
    /// Points added to the total risk score.
    pub weight: u8,
    /// Concise explanation.
    pub detail: String,
}

/// Result of [`score_spam_phishing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamPhishingVerdict {
    /// Composite score clamped to `0..=100`.
    pub score: u8,
    /// Categorized risk level.
    pub level: RiskLevel,
    /// Ordered list of triggered indicators.
    pub reasons: Vec<RiskReason>,
}

/// Result of [`classify_stream`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamClassification {
    /// Assigned Stream Tab category.
    pub category: StreamCategory,
    /// Confidence score in `0.0..=1.0`.
    pub confidence: f32,
    /// Whether the message appears to be a receipt, invoice, ticket, or boarding pass.
    pub is_ticket_or_receipt: bool,
}

/// An extracted deadline expression from a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlineCue {
    /// Matched temporal phrase (for example `"due 2026-12-30"` or `"by Friday"`).
    pub phrase: String,
    /// Surrounding sentence providing context.
    pub sentence: String,
}

/// An actionable request detected in a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionItem {
    /// Extracted sentence containing the request.
    pub text: String,
    /// Whether the item carries an explicit deadline cue.
    pub has_deadline: bool,
}

/// Computes a deterministic local spam and phishing risk score without network access.
#[must_use]
pub fn score_spam_phishing(signals: &MessageSignals) -> SpamPhishingVerdict {
    let mut score: u16 = 0;
    let mut reasons = Vec::new();
    let mut phishing_signals = 0u8;

    let from_domain = domain_of(&signals.from_address);
    let subject_lc = signals.subject.to_ascii_lowercase();
    let body_lc = signals.body_plain.to_ascii_lowercase();
    let combined = format!("{subject_lc}\n{body_lc}");

    // Authentication failures
    if !signals.auth.spf_pass && !signals.auth.dkim_pass && !signals.auth.dmarc_pass {
        add_reason(
            &mut score,
            &mut reasons,
            "auth_all_failed",
            22,
            "SPF, DKIM, and DMARC authentication did not pass",
        );
    } else if !signals.auth.dmarc_pass {
        add_reason(
            &mut score,
            &mut reasons,
            "dmarc_unverified",
            10,
            "DMARC verification missing or failed",
        );
    }

    // Reply-To domain mismatch
    if let Some(reply_to) = signals.reply_to.as_deref() {
        let reply_domain = domain_of(reply_to);
        if !from_domain.is_empty() && !reply_domain.is_empty() && from_domain != reply_domain {
            add_reason(
                &mut score,
                &mut reasons,
                "reply_to_mismatch",
                18,
                format!(
                    "Reply-To domain `{reply_domain}` differs from From domain `{from_domain}`"
                ),
            );
            phishing_signals += 1;
        }
    }

    // Urgent credential / financial lure phrases
    let credential_phrases = [
        "verify your account",
        "account suspended",
        "password expires",
        "confirm your identity",
        "urgent wire transfer",
        "update payment immediately",
        "unauthorized login attempt",
        "click below to unlock",
    ];
    let matched_lures: Vec<&str> = credential_phrases
        .iter()
        .copied()
        .filter(|p| combined.contains(p))
        .collect();
    if !matched_lures.is_empty() {
        let pts = (matched_lures.len().min(3) as u8) * 18;
        add_reason(
            &mut score,
            &mut reasons,
            "credential_lure",
            pts,
            format!(
                "urgent credential or payment lure: {}",
                matched_lures.join(", ")
            ),
        );
        phishing_signals += 1;
    }

    // Suspicious URLs (punycode xn-- or raw IPv4 host)
    for url in &signals.body_urls {
        let lower = url.to_ascii_lowercase();
        if lower.contains("xn--") {
            add_reason(
                &mut score,
                &mut reasons,
                "punycode_url",
                25,
                format!("Punycode link detected: {url}"),
            );
            phishing_signals += 1;
            break;
        }
        if has_raw_ipv4_host(&lower) {
            add_reason(
                &mut score,
                &mut reasons,
                "raw_ip_url",
                25,
                format!("raw IP address link detected: {url}"),
            );
            phishing_signals += 1;
            break;
        }
    }

    // Dangerous executable or double-extension attachments
    let dangerous_exts = [
        ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".hta", ".iso",
    ];
    for name in &signals.attachment_names {
        let lc = name.to_ascii_lowercase();
        if dangerous_exts.iter().any(|ext| lc.ends_with(ext)) {
            add_reason(
                &mut score,
                &mut reasons,
                "dangerous_attachment",
                35,
                format!("executable or script attachment `{name}`"),
            );
            phishing_signals += 1;
            break;
        }
    }

    // Bulk unsolicited spam cues
    let spam_phrases = [
        "act now",
        "limited time offer",
        "winner selected",
        "claim your prize",
        "100% free",
        "buy followers",
    ];
    let spam_hits = spam_phrases
        .iter()
        .filter(|p| combined.contains(**p))
        .count();
    if spam_hits >= 2 {
        add_reason(
            &mut score,
            &mut reasons,
            "promotional_spam_cues",
            28,
            "multiple unsolicited promotional phrases detected",
        );
    }

    let clamped = score.min(100) as u8;
    let level = if clamped >= 55 && phishing_signals >= 2 {
        RiskLevel::HighRiskPhishing
    } else if clamped >= 55 {
        RiskLevel::LikelySpam
    } else if clamped >= 28 {
        RiskLevel::Suspicious
    } else {
        RiskLevel::Safe
    };

    SpamPhishingVerdict {
        score: clamped,
        level,
        reasons,
    }
}

/// Assigns a message to a Stream Tab category (`VIP`, `Team`, `Receipts`, `Newsletters`,
/// `NeedsReply`, or `All`).
#[must_use]
pub fn classify_stream(signals: &MessageSignals) -> StreamClassification {
    let from_lc = signals.from_address.trim().to_ascii_lowercase();
    let from_domain = domain_of(&from_lc);
    let subject_lc = signals.subject.to_ascii_lowercase();
    let body_lc = signals.body_plain.to_ascii_lowercase();
    let combined = format!("{subject_lc}\n{body_lc}");

    let is_ticket_or_receipt = is_receipt_or_ticket(&subject_lc, &combined);

    // 1. Explicit VIP contact always takes top precedence.
    if signals
        .vip_senders
        .iter()
        .any(|v| v.trim().eq_ignore_ascii_case(&from_lc))
    {
        return StreamClassification {
            category: StreamCategory::Vip,
            confidence: 0.98,
            is_ticket_or_receipt,
        };
    }

    // 2. Shared mailbox or configured team domain.
    if signals.in_shared_mailbox
        || (!from_domain.is_empty()
            && signals
                .team_domains
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(from_domain)))
    {
        return StreamClassification {
            category: StreamCategory::Team,
            confidence: 0.92,
            is_ticket_or_receipt,
        };
    }

    // 3. Receipts, invoices, tickets, and boarding passes.
    if is_ticket_or_receipt {
        return StreamClassification {
            category: StreamCategory::Receipts,
            confidence: 0.90,
            is_ticket_or_receipt: true,
        };
    }

    // 4. Newsletters and mailing lists.
    if signals.has_list_unsubscribe
        || signals.is_bulk_precedence
        || from_lc.starts_with("newsletter@")
        || from_lc.starts_with("digest@")
        || body_lc.contains("unsubscribe from this list")
    {
        return StreamClassification {
            category: StreamCategory::Newsletters,
            confidence: 0.90,
            is_ticket_or_receipt: false,
        };
    }

    // 5. Direct messages containing questions or explicit reply requests.
    let asks_question = signals.body_plain.contains('?')
        || combined.contains("please reply")
        || combined.contains("let me know")
        || combined.contains("could you confirm")
        || combined.contains("can you send")
        || combined.contains("what do you think");
    if asks_question && !from_lc.starts_with("noreply@") && !from_lc.starts_with("no-reply@") {
        return StreamClassification {
            category: StreamCategory::NeedsReply,
            confidence: 0.82,
            is_ticket_or_receipt: false,
        };
    }

    StreamClassification {
        category: StreamCategory::All,
        confidence: 0.70,
        is_ticket_or_receipt: false,
    }
}

/// Extracts deadline expressions and actionable request sentences from plain-text message content.
#[must_use]
pub fn extract_deadlines_and_actions(text: &str) -> (Vec<DeadlineCue>, Vec<ActionItem>) {
    let mut deadlines = Vec::new();
    let mut actions = Vec::new();

    let deadline_markers = [
        "due ",
        "by friday",
        "by monday",
        "by tuesday",
        "by wednesday",
        "by thursday",
        "by tomorrow",
        "by eod",
        "before eod",
        "deadline",
        "rsvp by",
        "expires on",
        "no later than",
    ];
    let action_markers = [
        "please ",
        "could you ",
        "can you ",
        "action required",
        "kindly ",
        "need you to ",
        "don't forget to ",
        "remember to ",
    ];

    for raw_sentence in split_sentences(text) {
        let sentence = raw_sentence.trim();
        if sentence.is_empty() {
            continue;
        }
        let lower = sentence.to_ascii_lowercase();

        let matched_deadline = deadline_markers
            .iter()
            .copied()
            .find(|m| lower.contains(m))
            .map(|m| extract_deadline_phrase(sentence, m));

        if let Some(phrase) = &matched_deadline {
            deadlines.push(DeadlineCue {
                phrase: phrase.clone(),
                sentence: sentence.to_owned(),
            });
        }

        let is_action = action_markers.iter().any(|m| lower.contains(m))
            || (sentence.ends_with('?') && sentence.len() >= 12);
        if is_action {
            actions.push(ActionItem {
                text: sentence.to_owned(),
                has_deadline: matched_deadline.is_some(),
            });
        }
    }

    (deadlines, actions)
}

fn add_reason(
    score: &mut u16,
    reasons: &mut Vec<RiskReason>,
    code: &str,
    weight: u8,
    detail: impl Into<String>,
) {
    *score = score.saturating_add(u16::from(weight));
    reasons.push(RiskReason {
        code: code.to_owned(),
        weight,
        detail: detail.into(),
    });
}

fn domain_of(address: &str) -> &str {
    address
        .rsplit_once('@')
        .map(|(_, d)| d.trim())
        .unwrap_or("")
}

fn has_raw_ipv4_host(url_lc: &str) -> bool {
    let after_scheme = url_lc
        .strip_prefix("http://")
        .or_else(|| url_lc.strip_prefix("https://"))
        .unwrap_or(url_lc);
    let host = after_scheme
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("");
    let octets: Vec<&str> = host.split('.').collect();
    octets.len() == 4
        && octets
            .iter()
            .all(|part| !part.is_empty() && part.parse::<u8>().is_ok())
}

fn is_receipt_or_ticket(subject_lc: &str, combined_lc: &str) -> bool {
    let keywords = [
        "receipt",
        "invoice",
        "order confirmation",
        "boarding pass",
        "e-ticket",
        "flight confirmation",
        "payment received",
        "booking confirmation",
    ];
    keywords
        .iter()
        .any(|kw| subject_lc.contains(kw) || combined_lc.contains(kw))
}

fn split_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch == '\n' {
            if !current.trim().is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
        if matches!(ch, '.' | '?' | '!') && !current.trim().is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

fn extract_deadline_phrase(sentence: &str, marker: &str) -> String {
    let lower = sentence.to_ascii_lowercase();
    let Some(start) = lower.find(marker) else {
        return marker.trim().to_owned();
    };
    let tail = &sentence[start..];
    tail.split([',', ';', '.', '!', '?'])
        .next()
        .unwrap_or(tail)
        .trim()
        .to_owned()
}
