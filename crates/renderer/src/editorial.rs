//! Mode B Editorial Reader extractor.
//!
//! Collapses deeply nested commercial newsletter `<table>` wrappers, boilerplate headers/footers
//! ("View in browser", "Unsubscribe", legal footers), and spacer markup into clean sequential
//! [`EditorialBlock`]s ready for NSH's `680pt` `text_view` reading mode.

use serde::{Deserialize, Serialize};

use crate::layout_ast::{ImageSource, RichTextRun, TextStyle};
use crate::oklab::ImageTreatment;
use crate::sanitize::{DomNode, DomNodeKind, DomTree, NodeId, collapse_whitespace, sanitize_html};

/// Default optimal reading measure in points (`680pt` per design spec).
pub const DEFAULT_EDITORIAL_MEASURE_PT: f32 = 680.0;

/// Average adult reading speed in words per minute used for reading-time estimates.
const WORDS_PER_MINUTE: f64 = 230.0;

/// Maximum DOM recursion depth while extracting editorial blocks.
const MAX_EDITORIAL_DEPTH: usize = 96;

/// A single sequential content block in Mode B Editorial Reader view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EditorialBlock {
    /// Section or article heading (`1..=6`).
    Heading {
        /// Heading level (`1..=6`).
        level: u8,
        /// Plain heading text.
        text: String,
    },
    /// Clean body paragraph with inline emphasis and link runs.
    Paragraph {
        /// Styled inline text runs.
        runs: Vec<RichTextRun>,
    },
    /// Editorial pull quote or reply excerpt.
    PullQuote {
        /// Quoted prose.
        text: String,
        /// Optional attribution line, if present.
        attribution: Option<String>,
    },
    /// Embedded editorial figure with optional caption.
    Figure {
        /// Placeholder ID matching [`crate::sanitize::RemoteImageRequest::id`].
        image_id: String,
        /// Inline CID, pending OHTTP URL, or loaded blob hash.
        source: ImageSource,
        /// Optional figure caption.
        caption: Option<String>,
        /// Alternative text.
        alt: String,
        /// Dark-mode image treatment hint.
        treatment: ImageTreatment,
    },
    /// Preformatted source code or monospace excerpt.
    CodeBlock {
        /// Optional language hint extracted from `class="language-..."`.
        language: Option<String>,
        /// Raw code content.
        code: String,
    },
    /// Ordered or unordered list of concise items.
    BulletList {
        /// `true` when numbered (`<ol>`), `false` when bulleted (`<ul>`).
        ordered: bool,
        /// List item strings.
        items: Vec<String>,
    },
    /// Clean typographic section divider.
    Divider,
}

/// Extracted Mode B Editorial Reader document ready for NSH's `680pt` `text_view`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditorialDoc {
    /// Primary article or newsletter title.
    pub title: Option<String>,
    /// Author or publication byline, if detected or supplied.
    pub byline: Option<String>,
    /// Ordered sequential editorial blocks.
    pub blocks: Vec<EditorialBlock>,
    /// Total readable word count across blocks.
    pub word_count: usize,
    /// Estimated reading duration in whole minutes (`>= 1` when `word_count > 0`).
    pub estimated_reading_minutes: u32,
    /// Target column width in points (`680.0`).
    pub measure_pt: f32,
}

/// Extracts a clean Mode B [`EditorialDoc`] from raw newsletter or article HTML.
///
/// Runs Layer 1 sanitization first so trackers, scripts, and hidden preheader text are stripped
/// before collapsing layout tables into sequential reading blocks.
#[must_use]
pub fn extract_editorial_blocks(
    html: &str,
    fallback_title: Option<&str>,
    fallback_byline: Option<&str>,
) -> EditorialDoc {
    let sanitized = sanitize_html(html);
    extract_editorial_blocks_from_dom(&sanitized.dom, fallback_title, fallback_byline)
}

/// Extracts a clean Mode B [`EditorialDoc`] from an already-sanitized [`DomTree`], allowing
/// end-to-end rendering to parse and sanitize HTML once instead of twice.
#[must_use]
pub fn extract_editorial_blocks_from_dom(
    dom: &DomTree,
    fallback_title: Option<&str>,
    fallback_byline: Option<&str>,
) -> EditorialDoc {
    let mut blocks = Vec::new();
    let mut detected_title: Option<String> = None;

    let start = find_body(dom).unwrap_or_else(|| dom.root());
    walk_editorial(dom, start, 0, &mut detected_title, &mut blocks);

    let title = detected_title.or_else(|| {
        fallback_title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    });
    let byline = fallback_byline
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let word_count = count_editorial_words(title.as_deref(), &blocks);
    let estimated_reading_minutes = estimate_minutes(word_count);

    EditorialDoc {
        title,
        byline,
        blocks,
        word_count,
        estimated_reading_minutes,
        measure_pt: DEFAULT_EDITORIAL_MEASURE_PT,
    }
}

/// Builds a Mode B [`EditorialDoc`] directly from a `text/plain` message body.
#[must_use]
pub fn extract_editorial_from_plain_text(
    plain_text: &str,
    title: Option<&str>,
    byline: Option<&str>,
) -> EditorialDoc {
    let mut blocks = Vec::new();
    let mut para_buf: Vec<String> = Vec::new();
    let mut quote_buf: Vec<String> = Vec::new();

    let flush_para = |buf: &mut Vec<String>, out: &mut Vec<EditorialBlock>| {
        if buf.is_empty() {
            return;
        }
        let text = collapse_whitespace(&buf.join(" "));
        buf.clear();
        if !text.is_empty() && !is_boilerplate_text(&text) {
            out.push(EditorialBlock::Paragraph {
                runs: vec![RichTextRun {
                    text,
                    style: TextStyle::default(),
                    link_href: None,
                    phishing_alert: None,
                }],
            });
        }
    };

    let flush_quote = |buf: &mut Vec<String>, out: &mut Vec<EditorialBlock>| {
        if buf.is_empty() {
            return;
        }
        let text = collapse_whitespace(&buf.join(" "));
        buf.clear();
        if !text.is_empty() {
            out.push(EditorialBlock::PullQuote {
                text,
                attribution: None,
            });
        }
    };

    for line in plain_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_para(&mut para_buf, &mut blocks);
            flush_quote(&mut quote_buf, &mut blocks);
            continue;
        }
        if trimmed == "--" || trimmed == "---" || trimmed == "___" {
            flush_para(&mut para_buf, &mut blocks);
            flush_quote(&mut quote_buf, &mut blocks);
            blocks.push(EditorialBlock::Divider);
            continue;
        }
        if let Some(quoted) = trimmed.strip_prefix('>') {
            flush_para(&mut para_buf, &mut blocks);
            quote_buf.push(quoted.trim_start_matches('>').trim().to_string());
        } else {
            flush_quote(&mut quote_buf, &mut blocks);
            para_buf.push(trimmed.to_string());
        }
    }
    flush_para(&mut para_buf, &mut blocks);
    flush_quote(&mut quote_buf, &mut blocks);

    let title_owned = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let byline_owned = byline
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let word_count = count_editorial_words(title_owned.as_deref(), &blocks);

    EditorialDoc {
        title: title_owned,
        byline: byline_owned,
        blocks,
        word_count,
        estimated_reading_minutes: estimate_minutes(word_count),
        measure_pt: DEFAULT_EDITORIAL_MEASURE_PT,
    }
}

fn find_body(dom: &DomTree) -> Option<NodeId> {
    let mut stack = vec![dom.root()];
    let mut visited = 0usize;
    while let Some(id) = stack.pop() {
        visited += 1;
        if visited > 50_000 {
            break;
        }
        if let Some(node) = dom.get(id) {
            if node.tag_name() == Some("body") {
                return Some(id);
            }
            for &c in node.children.iter().rev() {
                stack.push(c);
            }
        }
    }
    None
}

fn walk_editorial(
    dom: &DomTree,
    id: NodeId,
    depth: usize,
    detected_title: &mut Option<String>,
    blocks: &mut Vec<EditorialBlock>,
) {
    if depth >= MAX_EDITORIAL_DEPTH {
        return;
    }
    let Some(node) = dom.get(id) else {
        return;
    };

    let mut inline_runs: Vec<RichTextRun> = Vec::new();
    let flush_inline = |runs: &mut Vec<RichTextRun>, out: &mut Vec<EditorialBlock>| {
        if runs.is_empty() {
            return;
        }
        let taken = std::mem::take(runs);
        let plain: String = taken.iter().map(|r| r.text.as_str()).collect();
        let trimmed = collapse_whitespace(&plain);
        if !trimmed.is_empty() && !is_boilerplate_text(&trimmed) {
            out.push(EditorialBlock::Paragraph { runs: taken });
        }
    };

    for &child_id in &node.children {
        let Some(child) = dom.get(child_id) else {
            continue;
        };
        match &child.kind {
            DomNodeKind::Text(t) => {
                let text = collapse_whitespace(t);
                if !text.is_empty() {
                    if !inline_runs.is_empty() {
                        inline_runs.push(RichTextRun {
                            text: format!(" {text}"),
                            style: TextStyle::default(),
                            link_href: None,
                            phishing_alert: None,
                        });
                    } else {
                        inline_runs.push(RichTextRun {
                            text,
                            style: TextStyle::default(),
                            link_href: None,
                            phishing_alert: None,
                        });
                    }
                }
            }
            DomNodeKind::Element { tag, .. } => {
                if matches!(
                    tag.as_str(),
                    "head" | "title" | "style" | "meta" | "link" | "nav" | "footer"
                ) {
                    continue;
                }
                if is_hidden_editorial_node(child) {
                    continue;
                }

                match tag.as_str() {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        flush_inline(&mut inline_runs, blocks);
                        let level = tag.as_bytes()[1].saturating_sub(b'0').clamp(1, 6);
                        let text = dom.collect_text(child_id);
                        if !text.is_empty() && !is_boilerplate_text(&text) {
                            if level == 1 && detected_title.is_none() {
                                *detected_title = Some(text.clone());
                            }
                            blocks.push(EditorialBlock::Heading { level, text });
                        }
                    }
                    "p" => {
                        flush_inline(&mut inline_runs, blocks);
                        let mut runs = Vec::new();
                        collect_editorial_inline(
                            dom,
                            child_id,
                            depth + 1,
                            TextStyle::default(),
                            None,
                            &mut runs,
                        );
                        let combined: String = runs.iter().map(|r| r.text.as_str()).collect();
                        let trimmed = collapse_whitespace(&combined);
                        if !trimmed.is_empty() && !is_boilerplate_text(&trimmed) {
                            blocks.push(EditorialBlock::Paragraph { runs });
                        } else {
                            // Unwrap images nested inside `<p>` tags.
                            extract_figures_from_subtree(dom, child_id, depth + 1, blocks);
                        }
                    }
                    "blockquote" => {
                        flush_inline(&mut inline_runs, blocks);
                        let text = dom.collect_text(child_id);
                        if !text.is_empty() && !is_boilerplate_text(&text) {
                            blocks.push(EditorialBlock::PullQuote {
                                text,
                                attribution: None,
                            });
                        }
                    }
                    "pre" => {
                        flush_inline(&mut inline_runs, blocks);
                        let code = collect_preformatted_text(dom, child_id);
                        if !code.trim().is_empty() {
                            let language = extract_code_language(dom, child_id);
                            blocks.push(EditorialBlock::CodeBlock { language, code });
                        }
                    }
                    "ul" | "ol" => {
                        flush_inline(&mut inline_runs, blocks);
                        let ordered = tag == "ol";
                        let mut items = Vec::new();
                        for &li in &child.children {
                            if dom.get(li).and_then(DomNode::tag_name) == Some("li") {
                                let txt = dom.collect_text(li);
                                if !txt.is_empty() && !is_boilerplate_text(&txt) {
                                    items.push(txt);
                                }
                            }
                        }
                        if !items.is_empty() {
                            blocks.push(EditorialBlock::BulletList { ordered, items });
                        }
                    }
                    "figure" => {
                        flush_inline(&mut inline_runs, blocks);
                        if let Some(fig) = extract_figure_element(dom, child_id) {
                            blocks.push(fig);
                        }
                    }
                    "img" => {
                        flush_inline(&mut inline_runs, blocks);
                        if let Some(fig) = img_node_to_figure(child, None) {
                            blocks.push(fig);
                        }
                    }
                    "hr" => {
                        flush_inline(&mut inline_runs, blocks);
                        if !matches!(blocks.last(), Some(EditorialBlock::Divider)) {
                            blocks.push(EditorialBlock::Divider);
                        }
                    }
                    "span" | "a" | "strong" | "b" | "em" | "i" | "u" | "code" | "small"
                    | "font" => {
                        collect_editorial_inline(
                            dom,
                            child_id,
                            depth + 1,
                            TextStyle::default(),
                            None,
                            &mut inline_runs,
                        );
                    }
                    _ => {
                        // Flatten presentation tables (`table`, `tbody`, `tr`, `td`, `th`), `div`,
                        // `section`, `article`, `main`, etc. directly into sequential blocks.
                        flush_inline(&mut inline_runs, blocks);
                        walk_editorial(dom, child_id, depth + 1, detected_title, blocks);
                    }
                }
            }
            DomNodeKind::Document | DomNodeKind::DocumentFragment => {
                flush_inline(&mut inline_runs, blocks);
                walk_editorial(dom, child_id, depth + 1, detected_title, blocks);
            }
        }
    }

    flush_inline(&mut inline_runs, blocks);
}

fn collect_editorial_inline(
    dom: &DomTree,
    id: NodeId,
    depth: usize,
    mut style: TextStyle,
    mut link_href: Option<String>,
    out: &mut Vec<RichTextRun>,
) {
    if depth >= MAX_EDITORIAL_DEPTH {
        return;
    }
    let Some(node) = dom.get(id) else {
        return;
    };
    match &node.kind {
        DomNodeKind::Text(t) => {
            let text = collapse_whitespace(t);
            if !text.is_empty() {
                let needs_space = out
                    .last()
                    .is_some_and(|prev| !prev.text.ends_with(' ') && !prev.text.ends_with('\n'));
                let spaced = if needs_space {
                    format!(" {text}")
                } else {
                    text
                };
                out.push(RichTextRun {
                    text: spaced,
                    style,
                    link_href,
                    phishing_alert: None,
                });
            }
        }
        DomNodeKind::Element { tag, .. } => {
            if is_hidden_editorial_node(node) {
                return;
            }
            match tag.as_str() {
                "strong" | "b" => style.bold = true,
                "em" | "i" => style.italic = true,
                "u" => style.underline = true,
                "s" | "del" | "strike" => style.strikethrough = true,
                "code" | "tt" | "kbd" => style.monospace = true,
                "a" => {
                    if let Some(href) = node.attr("href") {
                        link_href = Some(href.to_string());
                        style.underline = true;
                    }
                }
                "br" => {
                    out.push(RichTextRun {
                        text: "\n".to_string(),
                        style,
                        link_href,
                        phishing_alert: None,
                    });
                    return;
                }
                _ => {}
            }
            for &c in &node.children {
                collect_editorial_inline(dom, c, depth + 1, style.clone(), link_href.clone(), out);
            }
        }
        DomNodeKind::Document | DomNodeKind::DocumentFragment => {
            for &c in &node.children {
                collect_editorial_inline(dom, c, depth + 1, style.clone(), link_href.clone(), out);
            }
        }
    }
}

fn extract_figure_element(dom: &DomTree, fig_id: NodeId) -> Option<EditorialBlock> {
    let fig = dom.get(fig_id)?;
    let mut img_node: Option<&DomNode> = None;
    let mut caption: Option<String> = None;
    for &c in &fig.children {
        if let Some(child) = dom.get(c) {
            match child.tag_name() {
                Some("img") if img_node.is_none() => img_node = Some(child),
                Some("figcaption") => {
                    let cap = dom.collect_text(c);
                    if !cap.is_empty() {
                        caption = Some(cap);
                    }
                }
                _ => {}
            }
        }
    }
    img_node_to_figure(img_node?, caption)
}

fn extract_figures_from_subtree(
    dom: &DomTree,
    id: NodeId,
    depth: usize,
    out: &mut Vec<EditorialBlock>,
) {
    if depth >= MAX_EDITORIAL_DEPTH {
        return;
    }
    let Some(node) = dom.get(id) else {
        return;
    };
    for &c in &node.children {
        if let Some(child) = dom.get(c) {
            if child.tag_name() == Some("img") {
                if let Some(fig) = img_node_to_figure(child, None) {
                    out.push(fig);
                }
            } else {
                extract_figures_from_subtree(dom, c, depth + 1, out);
            }
        }
    }
}

fn img_node_to_figure(node: &DomNode, caption: Option<String>) -> Option<EditorialBlock> {
    let src = node.attr("src")?;
    let image_id = node
        .attr("data-ecclesia-img-id")
        .unwrap_or("img-0")
        .to_string();
    let alt = node.attr("alt").unwrap_or("").to_string();

    let source = if let Some(cid) = src.strip_prefix("cid:") {
        ImageSource::InlineCid {
            cid: cid.to_string(),
        }
    } else {
        ImageSource::RemotePending {
            url: src.to_string(),
            quarantined: node.attr("data-ecclesia-quarantined") == Some("1"),
        }
    };

    Some(EditorialBlock::Figure {
        image_id,
        source,
        caption,
        alt,
        treatment: ImageTreatment::Normal,
    })
}

fn collect_preformatted_text(dom: &DomTree, id: NodeId) -> String {
    let mut out = String::new();
    collect_pre_inner(dom, id, 0, &mut out);
    out
}

fn collect_pre_inner(dom: &DomTree, id: NodeId, depth: usize, out: &mut String) {
    if depth >= MAX_EDITORIAL_DEPTH {
        return;
    }
    let Some(node) = dom.get(id) else {
        return;
    };
    match &node.kind {
        DomNodeKind::Text(t) => out.push_str(t),
        DomNodeKind::Element { tag, .. } if tag == "br" => out.push('\n'),
        _ => {
            for &c in &node.children {
                collect_pre_inner(dom, c, depth + 1, out);
            }
        }
    }
}

fn extract_code_language(dom: &DomTree, pre_id: NodeId) -> Option<String> {
    let pre = dom.get(pre_id)?;
    for candidate in std::iter::once(pre).chain(pre.children.iter().filter_map(|&c| dom.get(c))) {
        if let Some(cls) = candidate.attr("class") {
            for token in cls.split_whitespace() {
                if let Some(lang) = token
                    .strip_prefix("language-")
                    .or_else(|| token.strip_prefix("lang-"))
                    && !lang.is_empty()
                {
                    return Some(lang.to_string());
                }
            }
        }
    }
    None
}

fn is_hidden_editorial_node(node: &DomNode) -> bool {
    if let Some(style) = node.attr("style") {
        let lower = style.to_ascii_lowercase();
        if lower.contains("display: none")
            || lower.contains("display:none")
            || lower.contains("visibility: hidden")
            || lower.contains("visibility:hidden")
            || lower.contains("max-height: 0")
            || lower.contains("max-height:0")
            || lower.contains("mso-hide")
        {
            return true;
        }
    }
    if let Some(cls) = node.attr("class") {
        let lower = cls.to_ascii_lowercase();
        if lower.contains("preheader") || lower.contains("sr-only") {
            return true;
        }
    }
    false
}

/// Detects common commercial newsletter boilerplate lines ("View in browser", "Unsubscribe", etc.)
/// that distract from Mode B Editorial reading.
fn is_boilerplate_text(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if lower.len() <= 140 {
        const BOILERPLATE_PHRASES: &[&str] = &[
            "view in browser",
            "view this email in your browser",
            "view online",
            "read in browser",
            "unsubscribe",
            "manage preferences",
            "email preferences",
            "update your preferences",
            "opt out",
            "no longer want to receive",
            "privacy policy",
        ];
        if BOILERPLATE_PHRASES
            .iter()
            .any(|p| lower == *p || (lower.len() < 80 && lower.contains(p)))
        {
            return true;
        }
    }
    false
}

fn count_editorial_words(title: Option<&str>, blocks: &[EditorialBlock]) -> usize {
    let mut words = title.map_or(0, |t| t.split_whitespace().count());
    for block in blocks {
        match block {
            EditorialBlock::Heading { text, .. } => {
                words += text.split_whitespace().count();
            }
            EditorialBlock::Paragraph { runs } => {
                for r in runs {
                    words += r.text.split_whitespace().count();
                }
            }
            EditorialBlock::PullQuote { text, attribution } => {
                words += text.split_whitespace().count();
                if let Some(attr) = attribution {
                    words += attr.split_whitespace().count();
                }
            }
            EditorialBlock::Figure { caption, .. } => {
                if let Some(cap) = caption {
                    words += cap.split_whitespace().count();
                }
            }
            EditorialBlock::CodeBlock { code, .. } => {
                words += code.split_whitespace().count();
            }
            EditorialBlock::BulletList { items, .. } => {
                for item in items {
                    words += item.split_whitespace().count();
                }
            }
            EditorialBlock::Divider => {}
        }
    }
    words
}

fn estimate_minutes(word_count: usize) -> u32 {
    if word_count == 0 {
        return 0;
    }
    ((word_count as f64 / WORDS_PER_MINUTE).ceil() as u32).max(1)
}
