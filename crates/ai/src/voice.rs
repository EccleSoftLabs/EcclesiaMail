//! Local Voice-Profile analyzer built strictly from the user's Sent corpus.
//!
//! Captures greeting, sign-off, sentence length, contraction habits, and tone band without ever
//! sending raw correspondence off the device.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Broad stylistic register inferred from the user's Sent archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToneBand {
    /// Short, brisk sentences with minimal ceremony.
    ConciseDirect,
    /// Friendly conversational phrasing and contractions.
    WarmConversational,
    /// Structured, formal salutations and longer sentences.
    FormalExecutive,
}

/// Compact local stylistic fingerprint of a user's writing voice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceProfile {
    /// Number of sent messages analyzed.
    pub sample_count: usize,
    /// Most frequent opening greeting (if any).
    pub preferred_greeting: Option<String>,
    /// Most frequent closing sign-off (if any).
    pub preferred_signoff: Option<String>,
    /// Mean word count per sentence across analyzed messages.
    pub avg_sentence_words: f32,
    /// Fraction of messages containing common English contractions (`0.0..=1.0`).
    pub contraction_ratio: f32,
    /// Fraction of sentences ending with an exclamation point (`0.0..=1.0`).
    pub exclamation_ratio: f32,
    /// Formality index in `0.0..=1.0` (`0.0` = casual, `1.0` = highly formal).
    pub formality_score: f32,
    /// Summarized tone band.
    pub tone: ToneBand,
}

impl VoiceProfile {
    /// Extracts a deterministic [`VoiceProfile`] from plain-text Sent message bodies.
    #[must_use]
    pub fn from_sent_corpus(bodies: &[&str]) -> Self {
        if bodies.is_empty() {
            return Self {
                sample_count: 0,
                preferred_greeting: None,
                preferred_signoff: None,
                avg_sentence_words: 0.0,
                contraction_ratio: 0.0,
                exclamation_ratio: 0.0,
                formality_score: 0.5,
                tone: ToneBand::ConciseDirect,
            };
        }

        let mut greetings: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut signoffs: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut total_sentences = 0usize;
        let mut total_words = 0usize;
        let mut exclamation_sentences = 0usize;
        let mut contraction_messages = 0usize;

        let greeting_patterns = [
            ("Dear", "dear "),
            ("Good morning", "good morning"),
            ("Good afternoon", "good afternoon"),
            ("Hello", "hello"),
            ("Hi", "hi "),
            ("Hi", "hi,"),
            ("Hey", "hey "),
            ("Hey", "hey,"),
        ];
        let signoff_patterns = [
            ("Sincerely", "sincerely"),
            ("Kind regards", "kind regards"),
            ("Warm regards", "warm regards"),
            ("Best regards", "best regards"),
            ("Best", "best,"),
            ("Regards", "regards,"),
            ("Thanks", "thanks"),
            ("Cheers", "cheers"),
        ];
        let contractions = [
            "don't", "can't", "won't", "i'm", "we're", "it's", "that's", "let's", "you're",
        ];

        for body in bodies {
            let lines: Vec<&str> = body
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();

            if let Some(first) = lines.first() {
                let fl = first.to_ascii_lowercase();
                for &(label, pat) in &greeting_patterns {
                    if fl.starts_with(pat) {
                        *greetings.entry(label).or_insert(0) += 1;
                        break;
                    }
                }
            }

            // Look in the last 3 non-empty lines for a closing sign-off.
            for line in lines.iter().rev().take(3) {
                let ll = line.to_ascii_lowercase();
                if let Some(&(label, _)) = signoff_patterns.iter().find(|(_, p)| ll.starts_with(p))
                {
                    *signoffs.entry(label).or_insert(0) += 1;
                    break;
                }
            }

            let body_lc = body.to_ascii_lowercase();
            if contractions.iter().any(|c| body_lc.contains(c)) {
                contraction_messages += 1;
            }

            for sentence in body.split(['.', '!', '?']) {
                let words = sentence.split_whitespace().count();
                if words > 0 {
                    total_sentences += 1;
                    total_words += words;
                }
            }
            exclamation_sentences += body.matches('!').count();
        }

        let sample_count = bodies.len();
        let preferred_greeting = top_key(&greetings);
        let preferred_signoff = top_key(&signoffs);
        let avg_sentence_words = if total_sentences == 0 {
            0.0
        } else {
            total_words as f32 / total_sentences as f32
        };
        let contraction_ratio = contraction_messages as f32 / sample_count as f32;
        let exclamation_ratio = if total_sentences == 0 {
            0.0
        } else {
            (exclamation_sentences as f32 / total_sentences as f32).min(1.0)
        };

        let formal_greeting = matches!(
            preferred_greeting.as_deref(),
            Some("Dear" | "Good morning" | "Good afternoon" | "Hello")
        );
        let formal_signoff = matches!(
            preferred_signoff.as_deref(),
            Some("Sincerely" | "Kind regards" | "Best regards" | "Regards")
        );

        let mut formality = 0.5_f32;
        if formal_greeting {
            formality += 0.18;
        }
        if formal_signoff {
            formality += 0.18;
        }
        if avg_sentence_words >= 15.0 {
            formality += 0.12;
        } else if avg_sentence_words <= 9.0 {
            formality -= 0.10;
        }
        formality -= contraction_ratio * 0.25;
        formality -= exclamation_ratio * 0.20;
        let formality_score = formality.clamp(0.0, 1.0);

        let tone = if formality_score >= 0.65 {
            ToneBand::FormalExecutive
        } else if avg_sentence_words <= 11.0 && exclamation_ratio < 0.15 {
            ToneBand::ConciseDirect
        } else {
            ToneBand::WarmConversational
        };

        Self {
            sample_count,
            preferred_greeting,
            preferred_signoff,
            avg_sentence_words,
            contraction_ratio,
            exclamation_ratio,
            formality_score,
            tone,
        }
    }

    /// Formats a compact, privacy-preserving style summary suitable for local draft guidance.
    #[must_use]
    pub fn format_style_guidance(&self) -> String {
        let greeting = self.preferred_greeting.as_deref().unwrap_or("none");
        let signoff = self.preferred_signoff.as_deref().unwrap_or("none");
        format!(
            "tone={:?}; greeting={greeting}; signoff={signoff}; avg_words={:.1}; formality={:.2}",
            self.tone, self.avg_sentence_words, self.formality_score
        )
    }
}

fn top_key(counts: &BTreeMap<&'static str, usize>) -> Option<String> {
    counts
        .iter()
        .max_by_key(|&(_, count)| *count)
        .map(|(k, _)| (*k).to_owned())
}
