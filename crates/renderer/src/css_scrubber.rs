//! Strict CSS Syntax Level 3 tokenizer, AST scrubber, and device-fingerprint beacon neutralizer.
//!
//! Strips `@import`, remote `@font-face` `url(...)` rules, legacy scriptable properties
//! (`behavior:`, `-moz-binding:`, `expression()`), and **all external `url(...)` references inside
//! `@media` (and nested conditional) rules** while preserving safe layout, spacing, and color
//! declarations. CSS comments and backslash escape sequences (such as `\75rl(...)`) are normalized
//! prior to policy checks so obfuscated tracker beacons cannot slip through.

use serde::{Deserialize, Serialize};

/// Telemetry counters produced while scrubbing CSS stylesheets and inline styles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CssScrubStats {
    /// Number of `@import` rules removed.
    pub stripped_imports: usize,
    /// Number of remote `@font-face` rules or remote `src` descriptors removed.
    pub stripped_font_faces: usize,
    /// Number of external `url(...)` / `image-set(...)` declarations removed inside `@media` or
    /// other conditional at-rules.
    pub stripped_media_urls: usize,
    /// Number of dangerous declarations removed (`behavior:`, `expression()`, external CSS URLs).
    pub stripped_unsafe_declarations: usize,
    /// External URLs blocked across scrubbed stylesheets and inline styles.
    pub blocked_external_urls: Vec<String>,
}

impl CssScrubStats {
    /// Merges counters and blocked URLs from another [`CssScrubStats`] into `self`.
    pub fn merge(&mut self, other: Self) {
        self.stripped_imports += other.stripped_imports;
        self.stripped_font_faces += other.stripped_font_faces;
        self.stripped_media_urls += other.stripped_media_urls;
        self.stripped_unsafe_declarations += other.stripped_unsafe_declarations;
        self.blocked_external_urls
            .extend(other.blocked_external_urls);
    }
}

/// A sanitized CSS qualified style rule preserved for layout compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CssStyleRule {
    /// Individual comma-separated selectors (trimmed).
    pub selectors: Vec<String>,
    /// Safe `(property, value)` declarations.
    pub declarations: Vec<(String, String)>,
    /// Enclosing `@media` prelude, if any.
    pub media_condition: Option<String>,
}

/// Output of [`scrub_stylesheet`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubbedCss {
    /// Serialized safe CSS string.
    pub css: String,
    /// Parsed safe style rules available for DOM style matching.
    pub rules: Vec<CssStyleRule>,
    /// Counts and URLs neutralized during scrubbing.
    pub stats: CssScrubStats,
}

/// Maximum input CSS bytes processed to prevent pathological allocation attacks.
const MAX_CSS_INPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum nesting depth for `@media` / `@supports` / `@layer` blocks.
const MAX_BLOCK_DEPTH: usize = 16;

/// Scrubs a CSS stylesheet into a safe AST and serialized CSS string.
///
/// Never panics on malformed, truncated, or adversarially escaped CSS input.
#[must_use]
pub fn scrub_stylesheet(input: &str) -> ScrubbedCss {
    let bounded = if input.len() > MAX_CSS_INPUT_BYTES {
        truncate_utf8(input, MAX_CSS_INPUT_BYTES)
    } else {
        input
    };
    let clean_source = strip_css_comments(bounded);
    let mut stats = CssScrubStats::default();
    let mut rules = Vec::new();
    let mut out_css = String::new();

    parse_rule_list(
        &clean_source,
        None,
        false,
        0,
        &mut rules,
        &mut out_css,
        &mut stats,
    );

    ScrubbedCss {
        css: out_css,
        rules,
        stats,
    }
}

/// Scrubs an inline HTML `style="..."` attribute into safe `(property, value)` pairs.
#[must_use]
pub fn scrub_inline_style(style_attr: &str) -> (Vec<(String, String)>, CssScrubStats) {
    let bounded = if style_attr.len() > 65_536 {
        truncate_utf8(style_attr, 65_536)
    } else {
        style_attr
    };
    let clean = strip_css_comments(bounded);
    let mut stats = CssScrubStats::default();
    let decls = scrub_declaration_block(&clean, false, &mut stats);
    (decls, stats)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Removes `/* ... */` CSS comments while preserving string literal contents.
fn strip_css_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                let next_end = next_char_end(input, i + 1);
                out.push_str(&input[i..next_end]);
                i = next_end;
                continue;
            }
            if b == q {
                quote = None;
            }
            let ch_end = next_char_end(input, i);
            out.push_str(&input[i..ch_end]);
            i = ch_end;
            continue;
        }

        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
            continue;
        }

        let ch_end = next_char_end(input, i);
        out.push_str(&input[i..ch_end]);
        i = ch_end;
    }
    out
}

fn next_char_end(s: &str, idx: usize) -> usize {
    s[idx..]
        .chars()
        .next()
        .map_or(s.len(), |c| idx + c.len_utf8())
}

/// Decodes CSS Syntax Level 3 backslash escapes (`\HHHHHH` optional whitespace, or `\X`) so
/// obfuscated identifiers like `\75rl(...)` and `ex\70ression(...)` normalize to `url(...)` and
/// `expression(...)`.
#[must_use]
pub(crate) fn decode_css_escapes(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'\n' || bytes[i] == b'\r' {
                // Escaped newline inside strings is a line continuation.
                if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if bytes[i].is_ascii_hexdigit() {
                let start = i;
                let mut digits = 0;
                while i < bytes.len() && digits < 6 && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                    digits += 1;
                }
                if let Ok(code) = u32::from_str_radix(&input[start..i], 16) {
                    let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
                    if ch != '\0' {
                        out.push(ch);
                    }
                }
                // Consume single optional trailing CSS whitespace after hex escape.
                if i < bytes.len() {
                    if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        i += 2;
                    } else if matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0C) {
                        i += 1;
                    }
                }
            } else {
                let end = next_char_end(input, i);
                out.push_str(&input[i..end]);
                i = end;
            }
        } else {
            let end = next_char_end(input, i);
            out.push_str(&input[i..end]);
            i = end;
        }
    }
    out
}

fn parse_rule_list(
    src: &str,
    media_condition: Option<&str>,
    in_conditional_media: bool,
    depth: usize,
    out_rules: &mut Vec<CssStyleRule>,
    out_css: &mut String,
    stats: &mut CssScrubStats,
) {
    if depth >= MAX_BLOCK_DEPTH {
        return;
    }

    let bytes = src.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            break;
        }
        // Skip stray closing braces or semicolons in malformed input.
        if bytes[i] == b'}' || bytes[i] == b';' {
            i += 1;
            continue;
        }

        if bytes[i] == b'@' {
            i += 1;
            let name_start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'{' | b';' | b'(')
            {
                i += 1;
            }
            let raw_name = &src[name_start..i];
            let at_name = decode_css_escapes(raw_name).to_ascii_lowercase();

            // Read prelude up to `{` or `;` at parenthesis depth 0.
            let prelude_start = i;
            let terminator = scan_until_rule_terminator(src, &mut i);
            let prelude = src[prelude_start..i].trim();

            match terminator {
                Some(b';') => {
                    i += 1; // consume ';'
                    if at_name == "import" {
                        stats.stripped_imports += 1;
                        record_import_urls(prelude, stats);
                    }
                }
                Some(b'{') => {
                    i += 1; // consume '{'
                    let block_start = i;
                    let block_end = scan_matching_brace(src, &mut i);
                    let body = &src[block_start..block_end];

                    match at_name.as_str() {
                        "import" => {
                            stats.stripped_imports += 1;
                            record_import_urls(prelude, stats);
                        }
                        "font-face" => {
                            let urls = extract_all_css_urls(body);
                            let external: Vec<String> = urls
                                .into_iter()
                                .filter(|u| is_external_css_url(u))
                                .collect();
                            if !external.is_empty() || contains_url_function(body) {
                                stats.stripped_font_faces += 1;
                                stats.blocked_external_urls.extend(external);
                            }
                        }
                        "media" | "supports" | "container" | "layer" | "scope"
                        | "-moz-document" => {
                            let is_media = matches!(
                                at_name.as_str(),
                                "media" | "supports" | "container" | "-moz-document"
                            );
                            let nested_media = in_conditional_media || is_media;
                            let next_cond = if at_name == "media" {
                                Some(prelude)
                            } else {
                                media_condition
                            };
                            let mut inner_css = String::new();
                            parse_rule_list(
                                body,
                                next_cond,
                                nested_media,
                                depth + 1,
                                out_rules,
                                &mut inner_css,
                                stats,
                            );
                            if !inner_css.trim().is_empty() {
                                out_css.push('@');
                                out_css.push_str(&at_name);
                                if !prelude.is_empty() {
                                    out_css.push(' ');
                                    out_css.push_str(prelude);
                                }
                                out_css.push_str(" {\n");
                                out_css.push_str(&inner_css);
                                out_css.push_str("}\n");
                            }
                        }
                        "keyframes" | "-webkit-keyframes" => {
                            // Strip any external URLs inside keyframes; animations are not needed for static email layout.
                            for u in extract_all_css_urls(body) {
                                if is_external_css_url(&u) {
                                    stats.stripped_unsafe_declarations += 1;
                                    stats.blocked_external_urls.push(u);
                                }
                            }
                        }
                        _ => {
                            // Unknown or legacy at-rule: scan and drop any external URLs.
                            for u in extract_all_css_urls(body) {
                                if is_external_css_url(&u) {
                                    if in_conditional_media {
                                        stats.stripped_media_urls += 1;
                                    } else {
                                        stats.stripped_unsafe_declarations += 1;
                                    }
                                    stats.blocked_external_urls.push(u);
                                }
                            }
                        }
                    }
                }
                _ => {
                    if at_name == "import" {
                        stats.stripped_imports += 1;
                        record_import_urls(prelude, stats);
                    }
                    break;
                }
            }
            continue;
        }

        // Qualified style rule: selector_list { declarations }
        let sel_start = i;
        let term = scan_until_rule_terminator(src, &mut i);
        let selector_text = src[sel_start..i].trim();
        match term {
            Some(b'{') => {
                i += 1;
                let block_start = i;
                let block_end = scan_matching_brace(src, &mut i);
                let body = &src[block_start..block_end];

                let decls = scrub_declaration_block(body, in_conditional_media, stats);
                if !decls.is_empty() && !selector_text.is_empty() {
                    let selectors: Vec<String> = split_top_level(selector_text, b',')
                        .into_iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !selectors.is_empty() {
                        out_css.push_str(&selectors.join(", "));
                        out_css.push_str(" { ");
                        for (idx, (prop, val)) in decls.iter().enumerate() {
                            if idx > 0 {
                                out_css.push(' ');
                            }
                            out_css.push_str(prop);
                            out_css.push_str(": ");
                            out_css.push_str(val);
                            out_css.push(';');
                        }
                        out_css.push_str(" }\n");

                        out_rules.push(CssStyleRule {
                            selectors,
                            declarations: decls,
                            media_condition: media_condition.map(ToString::to_string),
                        });
                    }
                }
            }
            Some(b';') => {
                i += 1;
            }
            _ => break,
        }
    }
}

fn scrub_declaration_block(
    block: &str,
    in_conditional_media: bool,
    stats: &mut CssScrubStats,
) -> Vec<(String, String)> {
    let mut safe_decls = Vec::new();
    for raw_decl in split_top_level(block, b';') {
        let trimmed = raw_decl.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_prop, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let prop = decode_css_escapes(raw_prop).trim().to_ascii_lowercase();
        let val_decoded = decode_css_escapes(raw_val);
        let val = val_decoded.trim();
        if prop.is_empty() || val.is_empty() {
            continue;
        }

        // Strip legacy scriptable properties.
        if is_forbidden_property(&prop) {
            stats.stripped_unsafe_declarations += 1;
            continue;
        }

        let val_lower = val.to_ascii_lowercase();
        if contains_dangerous_function_or_scheme(&val_lower) {
            stats.stripped_unsafe_declarations += 1;
            continue;
        }

        // Check all url(...), image-set(...), and src(...) references.
        let extracted_urls = extract_all_css_urls(val);
        let has_url_fn = !extracted_urls.is_empty() || contains_url_function(val);
        if has_url_fn {
            let mut has_blocked = false;
            for u in &extracted_urls {
                if is_external_css_url(u) {
                    has_blocked = true;
                    stats.blocked_external_urls.push(u.clone());
                }
            }
            // Inside @media blocks, strip ANY url()/image-set() that isn't a local cid: image.
            let all_safe_cid = !extracted_urls.is_empty()
                && extracted_urls
                    .iter()
                    .all(|u| u.to_ascii_lowercase().starts_with("cid:"));
            if has_blocked || !all_safe_cid {
                if in_conditional_media {
                    stats.stripped_media_urls += 1;
                } else {
                    stats.stripped_unsafe_declarations += 1;
                }
                continue;
            }
        }

        if is_allowed_email_property(&prop) {
            safe_decls.push((prop, val.to_string()));
        }
    }
    safe_decls
}

fn is_forbidden_property(prop: &str) -> bool {
    matches!(
        prop,
        "behavior" | "-ms-behavior" | "-moz-binding" | "binding" | "src"
    ) || prop.starts_with("mso-")
        || prop.starts_with("-mso-")
}

fn contains_dangerous_function_or_scheme(val_lower: &str) -> bool {
    let compact: String = val_lower
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_control())
        .collect();
    compact.contains("expression(")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("livescript:")
        || compact.contains("data:text/html")
        || compact.contains("data:image/svg+xml")
        || compact.contains("-moz-binding")
}

fn contains_url_function(val: &str) -> bool {
    let decoded = decode_css_escapes(val).to_ascii_lowercase();
    let bytes = decoded.as_bytes();
    for needle in ["url(", "image-set(", "-webkit-image-set(", "src("] {
        let nb = needle.as_bytes();
        if bytes.len() >= nb.len() {
            for pos in 0..=(bytes.len() - nb.len()) {
                if &bytes[pos..pos + nb.len()] == nb {
                    let prev_ok = pos == 0
                        || !(bytes[pos - 1].is_ascii_alphanumeric()
                            || bytes[pos - 1] == b'_'
                            || bytes[pos - 1] == b'-');
                    if prev_ok {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn extract_all_css_urls(input: &str) -> Vec<String> {
    let decoded = decode_css_escapes(input);
    let lower = decoded.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut urls = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let matched_fn = if lower[i..].starts_with("url(") || lower[i..].starts_with("src(") {
            Some(4)
        } else if lower[i..].starts_with("image-set(") {
            Some(10)
        } else if lower[i..].starts_with("-webkit-image-set(") {
            Some(18)
        } else {
            None
        };

        if let Some(len) = matched_fn {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if prev_ok {
                let start = i + len;
                let mut cursor = start;
                let end = scan_matching_paren(&decoded, &mut cursor);
                let inner = decoded[start..end].trim();
                if len == 4 {
                    let unquoted = unquote_css_string(inner);
                    if !unquoted.is_empty() {
                        urls.push(unquoted);
                    }
                } else {
                    // image-set() may contain quoted strings or nested url(...) entries.
                    for nested in extract_all_css_urls(inner) {
                        urls.push(nested);
                    }
                    for quoted in extract_all_quoted_strings(inner) {
                        if !quoted.is_empty() && !urls.contains(&quoted) {
                            urls.push(quoted);
                        }
                    }
                }
                i = cursor;
                continue;
            }
        }
        i = next_char_end(&decoded, i);
    }

    urls
}

fn record_import_urls(prelude: &str, stats: &mut CssScrubStats) {
    let mut recorded_in_rule = false;
    for u in extract_all_css_urls(prelude) {
        if is_external_css_url(&u) {
            stats.blocked_external_urls.push(u);
            recorded_in_rule = true;
        }
    }
    if !recorded_in_rule {
        for quoted in extract_all_quoted_strings(prelude) {
            if is_external_css_url(&quoted) {
                stats.blocked_external_urls.push(quoted);
            }
        }
    }
}

fn unquote_css_string(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn extract_all_quoted_strings(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut results = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            results.push(s[start..i].trim().to_string());
            if i < bytes.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    results
}

fn is_external_css_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('#') || lower.starts_with("cid:") {
        return false;
    }
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("//")
        || lower.starts_with("ftp://")
        || lower.starts_with("data:")
        || lower.contains("://")
}

fn is_allowed_email_property(prop: &str) -> bool {
    matches!(
        prop,
        "color"
            | "background"
            | "background-color"
            | "font"
            | "font-family"
            | "font-size"
            | "font-style"
            | "font-weight"
            | "font-variant"
            | "line-height"
            | "letter-spacing"
            | "text-align"
            | "text-decoration"
            | "text-indent"
            | "text-transform"
            | "white-space"
            | "word-break"
            | "word-wrap"
            | "overflow-wrap"
            | "vertical-align"
            | "display"
            | "visibility"
            | "opacity"
            | "width"
            | "min-width"
            | "max-width"
            | "height"
            | "min-height"
            | "max-height"
            | "margin"
            | "margin-top"
            | "margin-right"
            | "margin-bottom"
            | "margin-left"
            | "padding"
            | "padding-top"
            | "padding-right"
            | "padding-bottom"
            | "padding-left"
            | "border"
            | "border-top"
            | "border-right"
            | "border-bottom"
            | "border-left"
            | "border-color"
            | "border-width"
            | "border-style"
            | "border-radius"
            | "border-collapse"
            | "border-spacing"
            | "table-layout"
            | "box-sizing"
            | "overflow"
            | "overflow-x"
            | "overflow-y"
            | "float"
            | "clear"
            | "flex"
            | "flex-direction"
            | "flex-wrap"
            | "justify-content"
            | "align-items"
            | "gap"
            | "row-gap"
            | "column-gap"
            | "grid-template-columns"
            | "grid-template-rows"
            | "list-style"
            | "list-style-type"
            | "direction"
    )
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn scan_until_rule_terminator(src: &str, i: &mut usize) -> Option<u8> {
    let bytes = src.as_bytes();
    let mut quote: Option<u8> = None;
    let mut paren_depth: usize = 0;

    while *i < bytes.len() {
        let b = bytes[*i];
        if let Some(q) = quote {
            if b == b'\\' && *i + 1 < bytes.len() {
                *i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            *i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                *i += 1;
            }
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
                *i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                *i += 1;
            }
            b'{' | b';' if paren_depth == 0 => return Some(b),
            _ => *i += 1,
        }
    }
    None
}

fn scan_matching_brace(src: &str, i: &mut usize) -> usize {
    let bytes = src.as_bytes();
    let mut depth: usize = 1;
    let mut quote: Option<u8> = None;

    while *i < bytes.len() {
        let b = bytes[*i];
        if let Some(q) = quote {
            if b == b'\\' && *i + 1 < bytes.len() {
                *i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            *i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                *i += 1;
            }
            b'{' => {
                depth = depth.saturating_add(1);
                *i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = *i;
                    *i += 1;
                    return end;
                }
                *i += 1;
            }
            _ => *i += 1,
        }
    }
    bytes.len()
}

fn scan_matching_paren(src: &str, i: &mut usize) -> usize {
    let bytes = src.as_bytes();
    let mut depth: usize = 1;
    let mut quote: Option<u8> = None;

    while *i < bytes.len() {
        let b = bytes[*i];
        if let Some(q) = quote {
            if b == b'\\' && *i + 1 < bytes.len() {
                *i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            *i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                *i += 1;
            }
            b'(' => {
                depth = depth.saturating_add(1);
                *i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = *i;
                    *i += 1;
                    return end;
                }
                *i += 1;
            }
            _ => *i += 1,
        }
    }
    bytes.len()
}

fn split_top_level(input: &str, delim: u8) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quote: Option<u8> = None;
    let mut paren_depth: usize = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
            }
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            c if c == delim && paren_depth == 0 => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start <= input.len() {
        parts.push(&input[start..]);
    }
    parts
}
