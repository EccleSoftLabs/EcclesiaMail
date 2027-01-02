//! Email body preview snippet cleaner for EcclesiaMail.
//!
//! Produces crisp, human-readable preview snippets (up to [`MAX_SNIPPET_CHARS`] Unicode scalar
//! values) from `text/plain` and `text/html` message bodies while stripping newsletter web-view
//! boilerplate, tracking/bare URLs, image placeholders, invisible Unicode preheader spacers,
//! decorative divider lines, and redundant leading copies of the email subject.

/// Maximum length of a cleaned email snippet in Unicode scalar characters.
pub const MAX_SNIPPET_CHARS: usize = 300;

/// Minimum preferred word-break window lower bound when truncating long snippets.
const WORD_BREAK_MIN_CHARS: usize = 280;

/// Minimum cleaned `text/plain` length below which `text/html` is also inspected for a richer
/// preview (e.g., when the plain-text part contains only boilerplate or `"Logo"`).
const MIN_PREFERRED_PLAIN_CHARS: usize = 24;

/// Maximum UTF-8 byte prefix scanned when extracting snippet text from raw HTML bodies.
const MAX_HTML_SCAN_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte prefix scanned by [`snippet_looks_like_boilerplate`].
const MAX_BOILERPLATE_CHECK_BYTES: usize = 512;

/// Boilerplate phrases that open newsletter headers (all lowercase ASCII; smart apostrophes are
/// normalized to ASCII `'` before matching).
const LEADING_BOILERPLATE_PHRASES: &[&str] = &[
    "view this email in your browser",
    "view this message in your browser",
    "view email in your browser",
    "view it in your browser",
    "view in your browser",
    "view in browser",
    "view this email online",
    "view this message online",
    "view email online",
    "view this online",
    "view it online",
    "view online",
    "open this email in your browser",
    "open in your browser",
    "open in browser",
    "read this email in your browser",
    "read in your browser",
    "read in browser",
    "read online",
    "view web version",
    "web version",
    "view this email as a web page",
    "view this as a web page",
    "view as a web page",
    "view as a webpage",
    "view as web page",
    "to view this email as a web page",
    "to view this email online",
    "having trouble viewing this email",
    "having trouble viewing this message",
    "having trouble viewing",
    "trouble viewing this email",
    "trouble seeing this email",
    "can't see this email",
    "cannot see this email",
    "cant see this email",
    "if you cannot see this email",
    "if you can't see this email",
    "if this email does not display",
    "if this email is not displaying",
    "email not displaying correctly",
    "is this email not displaying correctly",
    "is this email not displaying",
    "not displaying correctly",
    "click here to view this email",
    "click here to view it in your browser",
    "click here to view online",
    "click here to view",
    "click here to read online",
    "click here to read",
];

/// Boilerplate phrases that may appear at the end of a header line after a separator (e.g.,
/// `"Spring Issue | View in browser"`).
const TRAILING_BOILERPLATE_PHRASES: &[&str] = &[
    "view this email in your browser",
    "view this message in your browser",
    "view email in your browser",
    "view it in your browser",
    "view in your browser",
    "view in browser",
    "view this email online",
    "view email online",
    "view this online",
    "view it online",
    "view online",
    "open in browser",
    "read online",
    "view web version",
    "web version",
    "view as a web page",
    "view as a webpage",
    "view as web page",
];

/// Short continuation phrases stripped only immediately after a matched boilerplate prefix
/// (for example `"Having trouble viewing this email? Click here."`).
const BOILERPLATE_CONTINUATION_PHRASES: &[&str] = &[
    "please click here to view it in your browser",
    "please click here to view online",
    "please click here to view",
    "please click here",
    "click here to view it in your browser",
    "click here to view online",
    "click here to view",
    "click here",
    "view it here",
    "view here",
    "open here",
    "online version",
];

/// Standalone image/placeholder labels dropped when they occupy an entire line.
const STANDALONE_PLACEHOLDER_LABELS: &[&str] = &[
    "image",
    "logo",
    "banner",
    "spacer",
    "divider",
    "header image",
    "company logo",
    "brand logo",
    "hero image",
];

/// Extracts a clean, human-readable email body preview snippet capped at [`MAX_SNIPPET_CHARS`]
/// characters.
///
/// Prefers cleaned `text_plain` when available. When cleaned `text_plain` is empty or shorter than
/// 24 characters and `text_html` is provided, extracts visible text from `text_html` (stripping
/// `<head>`, `<style>`, `<script>`, comments, tags, and decoding HTML entities) and applies the
/// same boilerplate cleaner, choosing the richer result. If every line was stripped as boilerplate
/// or bare URLs, gracefully falls back to collapsed non-empty text rather than returning `""`.
#[must_use]
pub fn clean_email_snippet(
    text_plain: Option<&str>,
    text_html: Option<&str>,
    subject: Option<&str>,
) -> String {
    let cleaned_plain =
        text_plain.map_or_else(String::new, |plain| clean_body_text(plain, subject));

    if cleaned_plain.chars().count() >= MIN_PREFERRED_PLAIN_CHARS {
        return cleaned_plain;
    }

    let html_extracted = text_html.map(html_to_clean_snippet_text);
    let cleaned_html = html_extracted
        .as_deref()
        .map_or_else(String::new, |text| clean_body_text(text, subject));

    if !cleaned_html.is_empty() && cleaned_html.chars().count() > cleaned_plain.chars().count() {
        return cleaned_html;
    }

    if !cleaned_plain.is_empty() {
        return cleaned_plain;
    }

    if !cleaned_html.is_empty() {
        return cleaned_html;
    }

    // Graceful fallback: if all text was stripped (e.g., an email containing only a single link or
    // repeating only its subject), return collapsed visible text instead of an empty snippet.
    if let Some(plain) = text_plain {
        let fallback = collapse_fallback_text(plain);
        if !fallback.is_empty() {
            return truncate_snippet(&fallback, MAX_SNIPPET_CHARS);
        }
    }

    if let Some(extracted) = html_extracted.as_deref() {
        let fallback = collapse_fallback_text(extracted);
        if !fallback.is_empty() {
            return truncate_snippet(&fallback, MAX_SNIPPET_CHARS);
        }
    }

    String::new()
}

/// Fast O(1)-bounded check returning `true` when an already-stored snippet contains newsletter
/// boilerplate, raw URL wrappers, image placeholders, or invisible preheader spacers and should be
/// regenerated from the stored message body.
#[must_use]
pub fn snippet_looks_like_boilerplate(snippet: &str) -> bool {
    let prefix = slice_at_char_boundary(snippet, MAX_BOILERPLATE_CHECK_BYTES);
    if prefix.trim().is_empty() {
        return false;
    }

    if prefix.chars().any(is_invisible_preheader_char) {
        return true;
    }

    let mut normalized = String::with_capacity(prefix.len());
    for ch in prefix.chars() {
        match ch {
            '\u{2018}' | '\u{2019}' => normalized.push('\''),
            c if c.is_ascii() => normalized.push(c.to_ascii_lowercase()),
            c => normalized.push(c),
        }
    }

    let trimmed = normalized.trim_start();
    const SUBSTRING_MARKERS: &[&str] = &[
        "view this email in your browser",
        "view this message in your browser",
        "view in your browser",
        "view in browser",
        "view online",
        "open in browser",
        "read online",
        "view as a web page",
        "view as a webpage",
        "having trouble viewing",
        "trouble viewing this email",
        "can't see this email",
        "cannot see this email",
        "not displaying correctly",
        "is this email not displaying",
        "click here to view",
        "(https://",
        "(http://",
        "<https://",
        "<http://",
        "[https://",
        "[http://",
        "http://",
        "[image:",
        "[cid:",
        "** image **",
    ];

    if SUBSTRING_MARKERS
        .iter()
        .any(|marker| trimmed.contains(marker))
    {
        return true;
    }

    const PREFIX_MARKERS: &[&str] = &[
        "web version",
        "*logo*",
        "**logo**",
        "----",
        "====",
        "****",
        "____",
    ];

    PREFIX_MARKERS
        .iter()
        .any(|marker| trimmed.starts_with(marker))
}

/// Returns `true` for invisible Unicode preheader spacer and joiner characters commonly inserted
/// by newsletter templates to pad email previews.
fn is_invisible_preheader_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2060}'..='\u{2064}' | '\u{2800}' | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}'
    )
}

/// Slices `s` to at most `max_bytes` bytes without splitting a UTF-8 code point.
fn slice_at_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Strips invisible preheader chars and normalizes line breaks and exotic spaces.
fn preprocess_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(4096));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if is_invisible_preheader_char(ch) {
            continue;
        }
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\u{2014}' => out.push_str(" - "),
            '\u{00B7}' => out.push(' '),
            c if c.is_whitespace() => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Runs the line-level and inline boilerplate cleaner and caps output at [`MAX_SNIPPET_CHARS`].
fn clean_body_text(raw: &str, subject: Option<&str>) -> String {
    let normalized = preprocess_text(raw);
    let subject_norm = subject
        .map(normalize_for_subject_match)
        .filter(|s| !s.is_empty());

    let mut collected = String::with_capacity(MAX_SNIPPET_CHARS + 32);
    let mut collected_chars: usize = 0;

    for raw_line in normalized.lines() {
        let Some(cleaned_line) = clean_single_line(raw_line) else {
            continue;
        };

        // Deduplicate a leading line that merely repeats the email subject.
        if collected.is_empty()
            && let Some(ref subj) = subject_norm
            && normalize_for_subject_match(&cleaned_line) == *subj
        {
            continue;
        }

        if !collected.is_empty() {
            collected.push(' ');
            collected_chars += 1;
        }
        collected.push_str(&cleaned_line);
        collected_chars += cleaned_line.chars().count();

        // Stop early once we have comfortably exceeded the snippet budget with headroom for clean
        // word-boundary truncation.
        if collected_chars >= MAX_SNIPPET_CHARS + 48 {
            break;
        }
    }

    let collapsed = collapse_inline_spaces(&collected);
    truncate_snippet(&collapsed, MAX_SNIPPET_CHARS)
}

/// Cleans one text line, returning `None` if the line is empty, decorative, a placeholder, or
/// pure boilerplate.
fn clean_single_line(raw_line: &str) -> Option<String> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || is_decorative_divider(trimmed) {
        return None;
    }

    let stripped_inline = strip_inline_urls_and_placeholders(trimmed);
    let mut work = collapse_inline_spaces(&stripped_inline);
    work = trim_dangling_edge_separators(&work).to_owned();

    if work.is_empty() || is_decorative_divider(&work) || is_standalone_placeholder(&work) {
        return None;
    }

    let without_boilerplate = strip_boilerplate_clauses(&work);
    let final_line = collapse_inline_spaces(trim_dangling_edge_separators(without_boilerplate));

    if final_line.is_empty()
        || is_decorative_divider(&final_line)
        || is_standalone_placeholder(&final_line)
    {
        return None;
    }

    Some(final_line)
}

/// Returns `true` when `line` contains no alphanumeric characters (for example `----`, `====`,
/// `****`, `____`, `~~~~`, `####`, `|`, or bullet-only dividers).
fn is_decorative_divider(line: &str) -> bool {
    !line.chars().any(char::is_alphanumeric)
}

/// Returns `true` when `line` is a standalone image/logo placeholder such as `** Image **`,
/// `*Logo*`, or `Logo`.
fn is_standalone_placeholder(line: &str) -> bool {
    let stripped = line.trim_matches(|c: char| {
        c.is_whitespace() || matches!(c, '*' | '_' | '[' | ']' | '(' | ')' | '-' | '=' | '|' | ':')
    });
    if stripped.is_empty() || stripped.len() > 24 {
        return false;
    }
    let lower = stripped.to_ascii_lowercase();
    STANDALONE_PLACEHOLDER_LABELS.contains(&lower.as_str())
}

/// Trims stray leading/trailing separator glyphs left behind after removing boilerplate tokens.
fn trim_dangling_edge_separators(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '|' | '\u{2022}'))
        .trim_start_matches(['-', ':', '/'])
        .trim_end_matches(['|', '\u{2022}'])
        .trim()
}

/// Strips inline Markdown image syntax, unwraps Markdown links `[text](https://...)` to `text`,
/// removes `[image: ...]`, `[cid:...]`, `** Image **`, `*Logo*`, wrapped URLs (`(https://...)`,
/// `<https://...>`, `[https://...]`), and bare `http://`/`https://` URLs.
fn strip_inline_urls_and_placeholders(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        let rest = &input[i..];

        // Markdown image: `![alt](url)`
        if rest.starts_with("![")
            && let Some(end_offset) = match_markdown_link_or_image(rest, 2)
        {
            i += end_offset;
            out.push(' ');
            continue;
        }

        // Inline `[image: ...]`, `[cid:...]`, `[https://...]`, `[http://...]`, or Markdown link
        // `[label](https://...)`.
        if rest.starts_with('[')
            && let Some(close_rel) = rest.find(']')
        {
            let inner = rest[1..close_rel].trim();
            let inner_lower = inner.to_ascii_lowercase();
            let is_placeholder_tag = inner_lower.starts_with("image:")
                || inner_lower == "image"
                || inner_lower.starts_with("cid:")
                || inner_lower.starts_with("https://")
                || inner_lower.starts_with("http://");

            if is_placeholder_tag {
                i += close_rel + 1;
                out.push(' ');
                continue;
            }

            // Markdown link: `[label](https://...)` -> keep `label`.
            let after_bracket = &rest[close_rel + 1..];
            if after_bracket.starts_with('(')
                && let Some(paren_end) = find_closing_url_paren(after_bracket)
            {
                let url_inner = after_bracket[1..paren_end].trim().to_ascii_lowercase();
                if url_inner.starts_with("https://")
                    || url_inner.starts_with("http://")
                    || url_inner.starts_with("mailto:")
                {
                    out.push_str(inner);
                    i += close_rel + 1 + paren_end + 1;
                    continue;
                }
            }
        }

        // Parenthesized URL: `(https://...)`, `(http://...)`, `(mailto:...)`
        if rest.starts_with('(')
            && let Some(paren_end) = find_closing_url_paren(rest)
        {
            let inner = rest[1..paren_end].trim().to_ascii_lowercase();
            if inner.starts_with("https://")
                || inner.starts_with("http://")
                || inner.starts_with("mailto:")
            {
                i += paren_end + 1;
                out.push(' ');
                continue;
            }
        }

        // Angle-bracket URL: `<https://...>`, `<http://...>`, `<mailto:...>`
        if rest.starts_with('<')
            && let Some(close_rel) = rest.find('>')
        {
            let inner = rest[1..close_rel].trim().to_ascii_lowercase();
            if inner.starts_with("https://")
                || inner.starts_with("http://")
                || inner.starts_with("mailto:")
            {
                i += close_rel + 1;
                out.push(' ');
                continue;
            }
        }

        // Emphasized image/logo placeholder: `** Image **`, `**Image**`, `*Logo*`, `*Image*`
        if rest.starts_with('*')
            && let Some(consumed) = match_starred_placeholder(rest)
        {
            i += consumed;
            out.push(' ');
            continue;
        }

        // Bare URL token: `https://...` or `http://...`
        let at_token_start = i == 0
            || input[..i].chars().next_back().is_some_and(|c| {
                c.is_whitespace() || matches!(c, '(' | '[' | '<' | '"' | '\'' | '|')
            });
        if at_token_start
            && (starts_with_ascii_ci(rest, "https://") || starts_with_ascii_ci(rest, "http://"))
        {
            let token_end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '>' | '"' | '\''))
                .unwrap_or(rest.len());
            i += token_end;
            out.push(' ');
            continue;
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    // Remove stray space immediately before punctuation left behind when stripping `(https://...)`.
    clean_space_before_punctuation(&out)
}

/// Matches a Markdown `![alt](url)` construct starting at index 0 with opening prefix length
/// `prefix_len`, returning total bytes consumed if valid.
fn match_markdown_link_or_image(rest: &str, prefix_len: usize) -> Option<usize> {
    let close_bracket = rest[prefix_len..].find(']')? + prefix_len;
    let after = &rest[close_bracket + 1..];
    if !after.starts_with('(') {
        return None;
    }
    let close_paren = find_closing_url_paren(after)?;
    Some(close_bracket + 1 + close_paren + 1)
}

/// Finds the matching `)` for a parenthesized URL starting with `(` at index 0, stopping cleanly
/// if whitespace appears before closing `)` so unbalanced text is never swallowed.
fn find_closing_url_paren(rest: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            c if c.is_whitespace() => {
                // Allow leading whitespace right after `(` only.
                if idx > 1 && !rest[1..idx].trim().is_empty() {
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

/// Matches inline starred placeholders like `** Image **`, `**Image**`, `*Logo*`, or `*Image*`,
/// returning total bytes consumed.
fn match_starred_placeholder(rest: &str) -> Option<usize> {
    let stars = rest.bytes().take_while(|&b| b == b'*').count();
    if stars == 0 || stars > 3 {
        return None;
    }
    let after_open = &rest[stars..];
    let closing_marker = &rest[..stars];
    let close_rel = after_open.find(closing_marker)?;
    let inner = after_open[..close_rel].trim();
    if inner.is_empty() || inner.len() > 24 {
        return None;
    }
    let lower = inner.to_ascii_lowercase();
    if STANDALONE_PLACEHOLDER_LABELS.contains(&lower.as_str()) {
        Some(stars + close_rel + stars)
    } else {
        None
    }
}

/// Strips leading and trailing newsletter boilerplate clauses from `line`, preserving real body
/// text that follows on the same line.
fn strip_boilerplate_clauses(line: &str) -> &str {
    let mut cur = line.trim();
    let mut stripped_any_prefix = false;

    loop {
        let mut matched = false;

        // Special guard for `"if you are having trouble"` / `"if you're having trouble"`: only
        // strip when the clause refers to viewing/displaying the email (never customer support
        // sentences like "If you are having trouble logging in").
        for trouble_prefix in ["if you are having trouble", "if you're having trouble"] {
            if let Some(after) = strip_ascii_prefix_ci(cur, trouble_prefix) {
                let clause_end = find_sentence_boundary_end(after);
                let clause = &after[..clause_end];
                if clause_mentions_email_viewing(clause) {
                    cur = trim_after_boilerplate_clause(&after[clause_end..]);
                    stripped_any_prefix = true;
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            continue;
        }

        for phrase in LEADING_BOILERPLATE_PHRASES {
            if let Some(after) = strip_ascii_prefix_ci(cur, phrase) {
                // For troubleshooting/question lead-ins, consume through the end of that
                // boilerplate clause (e.g., `"Email not displaying correctly?"`).
                if is_sentence_boilerplate_phrase(phrase) {
                    let clause_end = find_sentence_boundary_end(after);
                    cur = trim_after_boilerplate_clause(&after[clause_end..]);
                } else {
                    cur = trim_after_boilerplate_clause(after);
                }
                stripped_any_prefix = true;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }

        if stripped_any_prefix {
            for cont in BOILERPLATE_CONTINUATION_PHRASES {
                if let Some(after) = strip_ascii_prefix_ci(cur, cont) {
                    cur = trim_after_boilerplate_clause(after);
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }

        break;
    }

    // Also strip trailing `"| View in browser"` / `"| View online"` / `"| Web version"` suffixes.
    loop {
        let trimmed = cur.trim();
        let Some((head, tail)) = trimmed.rsplit_once('|') else {
            break;
        };
        let tail_clean = tail.trim().trim_end_matches(['.', '!', '?', ':', ' ']);
        let is_trailing_boilerplate = TRAILING_BOILERPLATE_PHRASES
            .iter()
            .any(|phrase| strip_ascii_prefix_ci(tail_clean, phrase).is_some_and(str::is_empty));
        if is_trailing_boilerplate {
            cur = head.trim();
        } else {
            break;
        }
    }

    cur
}

/// Returns `true` for lead-in boilerplate phrases that commonly finish with a question mark or
/// short instruction clause (e.g., `"Having trouble viewing this email?"`).
fn is_sentence_boilerplate_phrase(phrase: &str) -> bool {
    phrase.starts_with("having trouble")
        || phrase.starts_with("trouble ")
        || phrase.starts_with("can't see")
        || phrase.starts_with("cannot see")
        || phrase.starts_with("cant see")
        || phrase.starts_with("if you cannot see")
        || phrase.starts_with("if you can't see")
        || phrase.starts_with("if this email")
        || phrase.starts_with("email not displaying")
        || phrase.starts_with("is this email not displaying")
        || phrase.starts_with("not displaying correctly")
        || phrase.starts_with("to view this email")
}

/// Returns `true` when `clause` clearly discusses viewing/displaying an email rather than general
/// product support.
fn clause_mentions_email_viewing(clause: &str) -> bool {
    let lower = clause.to_ascii_lowercase();
    const VIEWING_WORDS: &[&str] = &[
        "viewing",
        "view this",
        "display",
        "seeing this email",
        "seeing this message",
        "seeing images",
        "reading this email",
        "reading this message",
        "loading images",
        "browser",
        "online",
        "web page",
        "webpage",
    ];
    VIEWING_WORDS.iter().any(|word| lower.contains(word))
}

/// Finds the byte end of a boilerplate clause (through the first `.`, `?`, `!`, or `|`, or the
/// whole tail when the tail itself is a short boilerplate fragment).
fn find_sentence_boundary_end(tail: &str) -> usize {
    for (idx, ch) in tail.char_indices() {
        if matches!(ch, '.' | '?' | '!' | '|') {
            return idx + ch.len_utf8();
        }
    }
    if tail.len() <= 96 { tail.len() } else { 0 }
}

/// Trims trailing punctuation and separator characters immediately following a stripped
/// boilerplate clause.
fn trim_after_boilerplate_clause(s: &str) -> &str {
    s.trim_start_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '.' | '?' | '!' | ':' | ';' | ',' | '|' | '-' | '\u{2022}'
            )
    })
}

/// Case-insensitively matches an all-lowercase ASCII `pattern` at the start of `input` (treating
/// curly apostrophes `U+2018`/`U+2019` as `'`), requiring a non-alphanumeric word boundary after
/// the match, and returning the exact remaining UTF-8 slice of `input`.
fn strip_ascii_prefix_ci<'a>(input: &'a str, pattern: &str) -> Option<&'a str> {
    let mut chars = input.char_indices();
    let mut end_byte = 0usize;

    for expected in pattern.bytes() {
        let (idx, ch) = chars.next()?;
        let normalized = match ch {
            '\u{2018}' | '\u{2019}' => b'\'',
            c if c.is_ascii() => c.to_ascii_lowercase() as u8,
            _ => return None,
        };
        if normalized != expected {
            return None;
        }
        end_byte = idx + ch.len_utf8();
    }

    if let Some((_, next_ch)) = chars.next()
        && next_ch.is_alphanumeric()
    {
        return None;
    }

    Some(&input[end_byte..])
}

/// Returns `true` if `input` starts with ASCII `prefix` ignoring ASCII case.
fn starts_with_ascii_ci(input: &str, prefix: &str) -> bool {
    input
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Normalizes a subject or first body line for redundant-subject deduplication.
fn normalize_for_subject_match(text: &str) -> String {
    let trimmed = text.trim_matches(|c: char| {
        c.is_whitespace() || matches!(c, '*' | '_' | '#' | '-' | '=' | '|' | '"' | '\'')
    });
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = true;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        }
    }
    out.trim().to_owned()
}

/// Collapses runs of whitespace into single ASCII spaces and trims leading/trailing whitespace.
fn collapse_inline_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim_end().to_owned()
}

/// Removes stray spaces immediately before `,`, `.`, `;`, `:`, `!`, `?`, or `)`.
fn clean_space_before_punctuation(input: &str) -> String {
    let collapsed = collapse_inline_spaces(input);
    let mut out = String::with_capacity(collapsed.len());
    let mut chars = collapsed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == ' '
            && chars
                .peek()
                .is_some_and(|next| matches!(next, ',' | '.' | ';' | ':' | '!' | '?' | ')'))
        {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Collapses raw fallback text (still stripping invisible spacers) when every line was filtered.
fn collapse_fallback_text(raw: &str) -> String {
    let pre = preprocess_text(raw);
    collapse_inline_spaces(&pre)
}

/// Truncates `text` to at most `max_chars` Unicode scalar values, preferring a clean word
/// boundary in `280..=300` when `max_chars == 300`.
fn truncate_snippet(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let min_word_break = max_chars.saturating_sub(MAX_SNIPPET_CHARS - WORD_BREAK_MIN_CHARS);
    let mut last_space_byte: Option<usize> = None;
    let mut cut_byte: Option<usize> = None;

    for (char_idx, (byte_idx, ch)) in trimmed.char_indices().enumerate() {
        if char_idx == max_chars {
            if ch.is_whitespace() {
                cut_byte = Some(byte_idx);
            } else {
                cut_byte = Some(last_space_byte.unwrap_or(byte_idx));
            }
            break;
        }
        if char_idx >= min_word_break && ch.is_whitespace() {
            last_space_byte = Some(byte_idx);
        }
    }

    match cut_byte {
        Some(byte_end) => trimmed[..byte_end]
            .trim_end()
            .trim_end_matches([',', ';', ':'])
            .trim_end()
            .to_owned(),
        None => trimmed.to_owned(),
    }
}

/// Extracts plain text lines from an HTML message body for snippet generation.
///
/// Strips HTML comments (`<!-- ... -->`), non-visible container blocks (`<head>`, `<style>`,
/// `<script>`, `<title>`, `<noscript>`, `<template>`, `<svg>`, `<xml>`), and HTML tags while
/// keeping hidden preheader `<div>`/`<span>` summary text intact, inserting line breaks on
/// block-level tags, and decoding named and numeric HTML entities.
fn html_to_clean_snippet_text(html: &str) -> String {
    let capped = slice_at_char_boundary(html, MAX_HTML_SCAN_BYTES);
    let mut out = String::with_capacity(capped.len().min(4096));
    let bytes = capped.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &capped[i..];

            // Strip HTML comments (`<!-- ... -->`, including MSO conditional comments).
            if rest.starts_with("<!--") {
                if let Some(end_rel) = rest[4..].find("-->") {
                    i += 4 + end_rel + 3;
                } else {
                    break;
                }
                continue;
            }

            // Strip XML/DOCTYPE declarations (`<!DOCTYPE ...>` / `<?xml ...?>`).
            if rest.starts_with("<!") || rest.starts_with("<?") {
                if let Some(end_rel) = find_html_tag_end(rest) {
                    i += end_rel + 1;
                } else {
                    break;
                }
                continue;
            }

            let Some(tag_end_rel) = find_html_tag_end(rest) else {
                // Unterminated `<` at EOF; stop cleanly.
                break;
            };

            let tag_inner = &rest[1..tag_end_rel];
            let (is_closing, tag_name) = parse_html_tag_name(tag_inner);
            i += tag_end_rel + 1;

            // Skip entire raw/non-visible container blocks.
            if !is_closing && is_skipped_html_block_tag(&tag_name) {
                let self_closing = tag_inner.trim_end().ends_with('/');
                if !self_closing {
                    let close_pat = format!("</{tag_name}");
                    let remaining = &capped[i..];
                    if let Some(close_start) = find_ascii_ci(remaining, &close_pat) {
                        let after_close = &remaining[close_start..];
                        if let Some(close_gt) = find_html_tag_end(after_close) {
                            i += close_start + close_gt + 1;
                        } else {
                            i = bytes.len();
                        }
                    } else {
                        i = bytes.len();
                    }
                }
                continue;
            }

            if is_block_break_tag(&tag_name) {
                out.push('\n');
            }
            continue;
        }

        if bytes[i] == b'&' {
            let rest = &capped[i..];
            if let Some((decoded, consumed)) = decode_html_entity(rest) {
                out.push_str(&decoded);
                i += consumed;
                continue;
            }
        }

        let rest = &capped[i..];
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Finds the byte offset of the closing `>` of an HTML tag starting at index 0, ignoring `>`
/// inside single- or double-quoted attribute values.
fn find_html_tag_end(tag_start: &str) -> Option<usize> {
    let bytes = tag_start.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Extracts `(is_closing_tag, lowercase_tag_name)` from the inner text between `<` and `>`.
fn parse_html_tag_name(inner: &str) -> (bool, String) {
    let trimmed = inner.trim_start();
    let (is_closing, after_slash) = match trimmed.strip_prefix('/') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed),
    };
    let name_end = after_slash
        .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
        .unwrap_or(after_slash.len());
    (is_closing, after_slash[..name_end].to_ascii_lowercase())
}

/// Returns `true` for HTML container tags whose entire subtree should be omitted from snippets.
fn is_skipped_html_block_tag(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "head" | "style" | "script" | "title" | "noscript" | "template" | "svg" | "xml"
    )
}

/// Returns `true` for HTML tags that should separate snippet lines.
fn is_block_break_tag(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "p" | "div"
            | "br"
            | "tr"
            | "td"
            | "th"
            | "li"
            | "ul"
            | "ol"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "blockquote"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "table"
            | "hr"
            | "dt"
            | "dd"
            | "pre"
            | "center"
    )
}

/// Finds the first ASCII case-insensitive occurrence of `needle_lower` inside `haystack`.
fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    let last_start = h.len() - n.len();
    let mut i = 0usize;
    while i <= last_start {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Decodes a named or numeric HTML character reference at the start of `rest` (beginning with
/// `'&'`), returning `(decoded_text, bytes_consumed)`.
fn decode_html_entity(rest: &str) -> Option<(String, usize)> {
    let after_amp = rest.strip_prefix('&')?;
    let semi_rel = after_amp.find(';')?;
    if semi_rel == 0 || semi_rel > 16 {
        return None;
    }
    let entity = &after_amp[..semi_rel];
    let consumed = 1 + semi_rel + 1;

    if let Some(num_str) = entity.strip_prefix('#') {
        let code = if let Some(hex_str) = num_str
            .strip_prefix('x')
            .or_else(|| num_str.strip_prefix('X'))
        {
            u32::from_str_radix(hex_str, 16).ok()?
        } else {
            num_str.parse::<u32>().ok()?
        };
        return Some((decode_numeric_codepoint(code), consumed));
    }

    let decoded = match entity.to_ascii_lowercase().as_str() {
        "nbsp" | "ensp" | "emsp" | "thinsp" | "bull" | "middot" => " ",
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "rsquo" => "\u{2019}",
        "lsquo" => "\u{2018}",
        "rdquo" => "\u{201D}",
        "ldquo" => "\u{201C}",
        "mdash" => " - ",
        "ndash" => "-",
        "hellip" => "...",
        "copy" => "\u{00A9}",
        "reg" => "\u{00AE}",
        "trade" => "\u{2122}",
        "zwnj" | "zwj" | "shy" | "lrm" | "rlm" => "",
        _ => return None,
    };

    Some((decoded.to_owned(), consumed))
}

/// Converts a parsed HTML numeric character reference into clean snippet text, mapping legacy
/// Windows-1252 punctuation and normalizing disallowed/invisible characters.
fn decode_numeric_codepoint(code: u32) -> String {
    match code {
        // Legacy Windows-1252 C1 references commonly emitted by mailers.
        133 => "...".to_owned(),
        145 => "\u{2018}".to_owned(),
        146 => "\u{2019}".to_owned(),
        147 => "\u{201C}".to_owned(),
        148 => "\u{201D}".to_owned(),
        150 => "-".to_owned(),
        151 | 0x2014 => " - ".to_owned(),
        0x00A0 | 0x00B7 => " ".to_owned(),
        _ => match char::from_u32(code) {
            Some(ch) if is_invisible_preheader_char(ch) => String::new(),
            Some(ch) if ch.is_control() && !matches!(ch, '\n' | '\t') => String::new(),
            Some(ch) => ch.to_string(),
            None => String::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_mailchimp_view_in_browser_and_keeps_human_message() {
        let plain = "View this email in your browser (https://mailchi.mp/be12065f868e/happy-new-year)\n\n\
                     Happy New Year from our family to yours! We are grateful for every concert and letter this year.";
        let snippet = clean_email_snippet(Some(plain), None, Some("Happy New Year"));
        assert_eq!(
            snippet,
            "Happy New Year from our family to yours! We are grateful for every concert and letter this year."
        );
        assert!(!snippet_looks_like_boilerplate(&snippet));
    }

    #[test]
    fn strips_campaign_archive_dividers_placeholders_and_subject_echo() {
        let plain = concat!(
            "View this email in your browser (https://us14.campaign-archive.com/?e=a1b2c3&u=999&id=777)\n",
            "============================================================\n",
            "** Image **\n",
            "[image: Banner Logo]\n",
            "*Logo*\n",
            "Winter Tour Schedule 2027\n",
            "------------------------------------------------------------\n",
            "We are thrilled to share our upcoming acoustic concerts across twelve cities."
        );
        let snippet = clean_email_snippet(Some(plain), None, Some("Winter Tour Schedule 2027"));
        assert_eq!(
            snippet,
            "We are thrilled to share our upcoming acoustic concerts across twelve cities."
        );
    }

    #[test]
    fn strips_invisible_unicode_preheader_spacers_and_html_entities() {
        let html = concat!(
            "<!DOCTYPE html><html><head><title>Newsletter</title>",
            "<style>.hidden { display: none; }</style>",
            "<script>var tracker = 1;</script></head>",
            "<body>",
            "<!-- MSO comment should vanish -->",
            "<div style=\"display:none;max-height:0;overflow:hidden;\">",
            "Spring studio update &amp; tour dates&hellip;",
            "&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;\u{200c}\u{00a0}\u{200b}\u{034f}\u{2800}",
            "</div>",
            "<table><tr><td><a href=\"https://mailchi.mp/test\">View this email in your browser</a></td></tr>",
            "<tr><td><p>Dear friends, we&rsquo;re releasing a new album &mdash; preorders start Friday&#33;</p></td></tr></table>",
            "</body></html>"
        );
        let snippet = clean_email_snippet(None, Some(html), Some("Spring Studio Update"));
        assert_eq!(
            snippet,
            "Spring studio update & tour dates... Dear friends, we\u{2019}re releasing a new album - preorders start Friday!"
        );
        assert!(!snippet.contains('\u{200c}'));
        assert!(!snippet.contains('\u{034f}'));
        assert!(!snippet.contains('\u{2014}'));
        assert!(!snippet.contains('\u{00B7}'));
    }

    #[test]
    fn falls_back_from_boilerplate_only_plain_text_to_html_body() {
        let plain =
            "View this email in your browser (https://us14.campaign-archive.com/?e=1)\n\nLogo\n";
        let html = "<html><body><p>Your annual membership receipt is attached below for your records.</p></body></html>";
        let snippet = clean_email_snippet(Some(plain), Some(html), Some("Receipt"));
        assert_eq!(
            snippet,
            "Your annual membership receipt is attached below for your records."
        );
    }

    #[test]
    fn preserves_real_text_after_same_line_boilerplate_and_keeps_support_sentences() {
        let same_line = "Having trouble viewing this email? View it in your browser. Hello everyone, registration is now open!";
        assert_eq!(
            clean_email_snippet(Some(same_line), None, None),
            "Hello everyone, registration is now open!"
        );

        let support = "If you are having trouble signing into your workspace, reply directly to this message.";
        assert_eq!(clean_email_snippet(Some(support), None, None), support);
    }

    #[test]
    fn unwraps_markdown_links_and_strips_wrapped_urls() {
        let plain = "Read [the full spring dispatch](https://example.org/spring) and join us <https://example.org/rsvp> (https://example.org/track), thanks!";
        assert_eq!(
            clean_email_snippet(Some(plain), None, None),
            "Read the full spring dispatch and join us, thanks!"
        );
    }

    #[test]
    fn gracefully_falls_back_when_body_is_only_a_url() {
        let plain = "https://meet.example.org/room-42";
        assert_eq!(
            clean_email_snippet(Some(plain), None, Some("Meeting Link")),
            "https://meet.example.org/room-42"
        );
    }

    #[test]
    fn truncates_long_snippets_on_word_boundary_within_300_chars() {
        let words: Vec<&str> = std::iter::repeat_n("orchard", 60).collect();
        let long_body = words.join(" ");
        let snippet = clean_email_snippet(Some(&long_body), None, None);
        let count = snippet.chars().count();
        assert!(
            (WORD_BREAK_MIN_CHARS..=MAX_SNIPPET_CHARS).contains(&count),
            "expected snippet length in {WORD_BREAK_MIN_CHARS}..={MAX_SNIPPET_CHARS}, got {count}"
        );
        assert!(
            snippet.ends_with("orchard"),
            "expected clean word boundary, got tail: {:?}",
            &snippet[snippet.len().saturating_sub(16)..]
        );
    }

    #[test]
    fn detects_stored_boilerplate_snippets_accurately() {
        let boilerplate_cases = [
            "View this email in your browser (https://mailchi.mp/be12065f868e/happy-new-year)",
            "Having trouble viewing this email? Click here.",
            "Can\u{2019}t see this email? View online.",
            "Is this email not displaying correctly?",
            "[image: Header Banner] Welcome to our newsletter",
            "Hello\u{200c}\u{00a0}\u{200c}world",
            "Preheader\u{034f}padding",
            "Check http://tracker.example/click",
        ];
        for sample in boilerplate_cases {
            assert!(
                snippet_looks_like_boilerplate(sample),
                "expected boilerplate detection for: {sample:?}"
            );
        }

        let clean_cases = [
            "",
            "Happy New Year from our family to yours! Wishing you joy and peace.",
            "Please review the attached Q3 budget notes before Thursday's meeting.",
            "Thanks for sending over the contract!",
        ];
        for sample in clean_cases {
            assert!(
                !snippet_looks_like_boilerplate(sample),
                "did not expect boilerplate detection for: {sample:?}"
            );
        }
    }
}
