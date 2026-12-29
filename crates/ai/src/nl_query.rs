//! Natural-language-to-Tantivy query compiler.
//!
//! Converts conversational mailbox queries such as `"invoices from Sarah last month with PDF"`
//! into structured search predicates (`from:sarah has:attachment after:2026-11-01 before:2026-12-01
//! invoices pdf`) deterministically without network access.

use chrono::{Datelike, Days, NaiveDate};
use serde::{Deserialize, Serialize};

/// Structured output of [`compile_nl_query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledQuery {
    /// Final Tantivy-compatible query string.
    pub tantivy_query: String,
    /// Extracted `from:` filters.
    pub from: Vec<String>,
    /// Extracted `to:` filters.
    pub to: Vec<String>,
    /// Whether `has:attachment` was inferred.
    pub has_attachment: bool,
    /// Optional `is:unread` filter (`Some(true)` = unread, `Some(false)` = read).
    pub is_unread: Option<bool>,
    /// Optional `is:flagged` filter.
    pub is_flagged: Option<bool>,
    /// Inclusive lower date bound (`after:YYYY-MM-DD`).
    pub after_date: Option<NaiveDate>,
    /// Exclusive upper date bound (`before:YYYY-MM-DD`).
    pub before_date: Option<NaiveDate>,
    /// Residual content keywords after extracting structured filters.
    pub terms: Vec<String>,
}

/// Compiles a natural-language search string against `reference_date` into a structured
/// [`CompiledQuery`].
#[must_use]
pub fn compile_nl_query(natural_query: &str, reference_date: NaiveDate) -> CompiledQuery {
    let tokens: Vec<String> = natural_query
        .split_whitespace()
        .map(|t| {
            t.trim_matches(|c: char| matches!(c, ',' | ';' | '?' | '!' | '"' | '\''))
                .to_ascii_lowercase()
        })
        .filter(|t| !t.is_empty())
        .collect();

    let mut from = Vec::new();
    let mut to = Vec::new();
    let mut has_attachment = false;
    let mut is_unread = None;
    let mut is_flagged = None;
    let mut after_date = None;
    let mut before_date = None;
    let mut terms = Vec::new();

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();

        // Explicit field prefixes already supplied by the user.
        if let Some(v) = tok.strip_prefix("from:") {
            if !v.is_empty() {
                from.push(v.to_owned());
            }
            i += 1;
            continue;
        }
        if let Some(v) = tok.strip_prefix("to:") {
            if !v.is_empty() {
                to.push(v.to_owned());
            }
            i += 1;
            continue;
        }
        if tok == "has:attachment" || tok == "has:attachments" {
            has_attachment = true;
            i += 1;
            continue;
        }
        if tok == "is:unread" || tok == "unread" {
            is_unread = Some(true);
            i += 1;
            continue;
        }
        if tok == "is:read" {
            is_unread = Some(false);
            i += 1;
            continue;
        }
        if tok == "is:starred" || tok == "is:flagged" || tok == "starred" || tok == "flagged" {
            is_flagged = Some(true);
            i += 1;
            continue;
        }

        // Sender / recipient phrases: "from Sarah", "sent by alice@example.com", "to Bob".
        if tok == "from"
            && let Some(next) = tokens.get(i + 1)
        {
            from.push(next.clone());
            i += 2;
            continue;
        }
        if tok == "sent"
            && tokens.get(i + 1).map(String::as_str) == Some("by")
            && let Some(next) = tokens.get(i + 2)
        {
            from.push(next.clone());
            i += 3;
            continue;
        }
        if tok == "to"
            && let Some(next) = tokens.get(i + 1)
        {
            to.push(next.clone());
            i += 2;
            continue;
        }

        // Relative date expressions.
        if tok == "today" {
            after_date = Some(reference_date);
            before_date = reference_date.checked_add_days(Days::new(1));
            i += 1;
            continue;
        }
        if tok == "yesterday" {
            after_date = reference_date.checked_sub_days(Days::new(1));
            before_date = Some(reference_date);
            i += 1;
            continue;
        }
        if tok == "last" && tokens.get(i + 1).map(String::as_str) == Some("month") {
            let (start, end) = previous_month_bounds(reference_date);
            after_date = Some(start);
            before_date = Some(end);
            i += 2;
            continue;
        }
        if tok == "this" && tokens.get(i + 1).map(String::as_str) == Some("month") {
            let start = NaiveDate::from_ymd_opt(reference_date.year(), reference_date.month(), 1);
            after_date = start;
            before_date = reference_date.checked_add_days(Days::new(1));
            i += 2;
            continue;
        }
        if tok == "last" && tokens.get(i + 1).map(String::as_str) == Some("week") {
            after_date = reference_date.checked_sub_days(Days::new(7));
            before_date = Some(reference_date);
            i += 2;
            continue;
        }
        if tok == "last"
            && let Some(count_str) = tokens.get(i + 1)
            && let Ok(days) = count_str.parse::<u64>()
            && matches!(tokens.get(i + 2).map(String::as_str), Some("day" | "days"))
        {
            after_date = reference_date.checked_sub_days(Days::new(days));
            before_date = reference_date.checked_add_days(Days::new(1));
            i += 3;
            continue;
        }
        if tok == "after"
            && let Some(raw) = tokens.get(i + 1)
            && let Ok(d) = NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        {
            after_date = Some(d);
            i += 2;
            continue;
        }
        if tok == "before"
            && let Some(raw) = tokens.get(i + 1)
            && let Ok(d) = NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        {
            before_date = Some(d);
            i += 2;
            continue;
        }

        // Attachment phrases: "with PDF", "with attachments", "attached".
        if tok == "with"
            && let Some(next) = tokens.get(i + 1)
        {
            let next_str = next.as_str();
            if matches!(next_str, "attachment" | "attachments" | "file" | "files") {
                has_attachment = true;
                i += 2;
                continue;
            }
            if is_attachment_extension(next_str) {
                has_attachment = true;
                terms.push(next.clone());
                i += 2;
                continue;
            }
        }
        if matches!(tok, "attached" | "attachment" | "attachments") {
            has_attachment = true;
            i += 1;
            continue;
        }

        // Drop conversational filler stopwords while keeping meaningful keywords.
        if !is_stopword(tok) {
            terms.push(tok.to_owned());
        }
        i += 1;
    }

    let mut clauses = Vec::new();
    for sender in &from {
        clauses.push(format!("from:{sender}"));
    }
    for recipient in &to {
        clauses.push(format!("to:{recipient}"));
    }
    if has_attachment {
        clauses.push("has:attachment".to_owned());
    }
    if let Some(unread) = is_unread {
        clauses.push(if unread { "is:unread" } else { "is:read" }.to_owned());
    }
    if is_flagged == Some(true) {
        clauses.push("is:flagged".to_owned());
    }
    if let Some(after) = after_date {
        clauses.push(format!("after:{}", after.format("%Y-%m-%d")));
    }
    if let Some(before) = before_date {
        clauses.push(format!("before:{}", before.format("%Y-%m-%d")));
    }
    for term in &terms {
        clauses.push(term.clone());
    }

    CompiledQuery {
        tantivy_query: clauses.join(" "),
        from,
        to,
        has_attachment,
        is_unread,
        is_flagged,
        after_date,
        before_date,
        terms,
    }
}

fn previous_month_bounds(reference: NaiveDate) -> (NaiveDate, NaiveDate) {
    let this_month_start =
        NaiveDate::from_ymd_opt(reference.year(), reference.month(), 1).unwrap_or(reference);
    let (prev_year, prev_month) = if reference.month() == 1 {
        (reference.year() - 1, 12)
    } else {
        (reference.year(), reference.month() - 1)
    };
    let prev_month_start =
        NaiveDate::from_ymd_opt(prev_year, prev_month, 1).unwrap_or(this_month_start);
    (prev_month_start, this_month_start)
}

fn is_attachment_extension(token: &str) -> bool {
    matches!(
        token,
        "pdf" | "pdfs" | "docx" | "doc" | "xlsx" | "csv" | "ics" | "zip" | "png" | "jpg" | "pptx"
    )
}

fn is_stopword(token: &str) -> bool {
    matches!(
        token,
        "a" | "an"
            | "the"
            | "show"
            | "find"
            | "search"
            | "me"
            | "my"
            | "all"
            | "email"
            | "emails"
            | "mail"
            | "message"
            | "messages"
            | "in"
            | "of"
            | "for"
            | "with"
            | "about"
            | "that"
            | "have"
    )
}
