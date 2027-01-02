//! Pure-Rust commercial HTML/`<table>`-to-NSH Grid/Flex AST compiler.
//!
//! Walks the scrubbed `html5ever` DOM produced by [`crate::sanitize`], resolves matched `<style>`
//! rules alongside inline styles and legacy table presentation attributes (`colspan`, `rowspan`,
//! `bgcolor`, `cellpadding`, `cellspacing`, `width`, `align`), applies OKLab dark-mode color
//! adaptation (preserving saturated CTA buttons and QR safe pads), and emits a clean, render-ready
//! [`NativeEmailDoc`] consumed directly by NSH native views with zero WebViews.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::css_scrubber::CssStyleRule;
use crate::oklab::{
    ColorRole, DarkSurfaceTheme, ImageTreatment, Srgb, SurfaceHint, adapt_color_for_dark_mode,
    classify_image_treatment, detect_surface_hint, ensure_text_contrast, is_saturated_cta_color,
    parse_css_color,
};
use crate::sanitize::{
    DomNode, DomNodeKind, DomTree, NodeId, PhishingAlert, SanitizedHtml, ShieldReport,
    analyze_url_phishing, collapse_whitespace, parse_css_px_dimension, sanitize_html,
    strip_tracking_query_params,
};

/// Maximum recursion depth when lowering DOM nodes to [`NshEmailNode`].
const MAX_COMPILE_DEPTH: usize = 96;

/// Maximum HTML table `colspan` clamped to prevent adversarial grid allocation bombs.
const MAX_COLSPAN: u16 = 64;

/// Maximum HTML table `rowspan` clamped to prevent adversarial grid allocation bombs.
const MAX_ROWSPAN: u16 = 256;

/// Active rendering surface polarity selected by the viewport (toggleable via `d`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SurfaceMode {
    /// Original light paper canvas.
    Light,
    /// Perceptual OKLab-adapted dark surface.
    #[default]
    Dark,
}

/// Configuration passed to [`compile_html_to_nsh_tree`] and [`compile_plain_text_to_nsh_tree`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompileOptions {
    /// Requested surface polarity (`Light` or `Dark`).
    pub surface_mode: SurfaceMode,
    /// OKLab dark-surface theme parameters used when `surface_mode == SurfaceMode::Dark`.
    pub dark_theme: DarkSurfaceTheme,
    /// Optional email `Subject` used for boarding-pass / ticket / receipt auto-detection.
    pub subject_hint: Option<String>,
    /// Pre-analyzed image treatments keyed by `cid:` or image URL (when pixels are already cached).
    pub known_image_treatments: HashMap<String, ImageTreatment>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            surface_mode: SurfaceMode::Dark,
            dark_theme: DarkSurfaceTheme::default(),
            subject_hint: None,
            known_image_treatments: HashMap::new(),
        }
    }
}

/// Horizontal text or container alignment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HorizontalAlign {
    /// Leading edge (left in LTR, right in RTL).
    #[default]
    Start,
    /// Horizontally centered.
    Center,
    /// Trailing edge (right in LTR, left in RTL).
    End,
}

/// Vertical cell alignment within a Grid or Flex container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VerticalAlign {
    /// Aligned to top edge.
    #[default]
    Top,
    /// Vertically centered.
    Middle,
    /// Aligned to bottom edge.
    Bottom,
}

/// Main-axis direction of a Flex layout container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FlexDirection {
    /// Horizontal row.
    Row,
    /// Vertical column.
    #[default]
    Column,
}

/// Box padding / inset distances in logical pixels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct EdgeInsets {
    /// Top inset in pixels.
    pub top: f32,
    /// Right inset in pixels.
    pub right: f32,
    /// Bottom inset in pixels.
    pub bottom: f32,
    /// Left inset in pixels.
    pub left: f32,
}

impl EdgeInsets {
    /// Uniform padding on all four edges.
    #[must_use]
    pub const fn all(px: f32) -> Self {
        Self {
            top: px,
            right: px,
            bottom: px,
            left: px,
        }
    }
}

/// Resolved container box visual styling ready for NSH `View` builders.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BoxStyle {
    /// Optional resolved background fill color.
    pub background: Option<Srgb>,
    /// Optional inherited foreground text color.
    pub text_color: Option<Srgb>,
    /// Inner box padding.
    pub padding: EdgeInsets,
    /// Spacing between child items in pixels.
    pub gap: f32,
    /// Optional explicit width in pixels.
    pub width_px: Option<f32>,
    /// Optional max-width constraint in pixels.
    pub max_width_px: Option<f32>,
    /// Horizontal content alignment.
    pub align: HorizontalAlign,
    /// Vertical cell alignment.
    pub vertical_align: VerticalAlign,
    /// Optional border stroke color.
    pub border_color: Option<Srgb>,
    /// Border stroke width in pixels (`0.0` when absent).
    pub border_width_px: f32,
    /// Corner radius in pixels.
    pub border_radius_px: f32,
}

/// Inline typography and color formatting for a [`RichTextRun`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TextStyle {
    /// Bold weight (`<strong>`, `<b>`, `font-weight >= 600`).
    pub bold: bool,
    /// Italic slant (`<em>`, `<i>`).
    pub italic: bool,
    /// Underline decoration (`<u>`, links).
    pub underline: bool,
    /// Strikethrough decoration (`<s>`, `<del>`, `<strike>`).
    pub strikethrough: bool,
    /// Monospace font (`<code>`, `<pre>`, `<kbd>`, `<tt>`).
    pub monospace: bool,
    /// Optional font size in points.
    pub font_size_pt: Option<f32>,
    /// Resolved foreground color (contrast-verified against parent surface).
    pub color: Option<Srgb>,
    /// Optional inline text highlight background.
    pub background: Option<Srgb>,
}

/// A contiguous run of styled inline text (optionally clickable as a link).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RichTextRun {
    /// Text content.
    pub text: String,
    /// Formatting applied to `text`.
    pub style: TextStyle,
    /// Sanitized link destination if this run sits inside an `<a>` element.
    pub link_href: Option<String>,
    /// Optional phishing/homograph alert attached to `link_href`.
    pub phishing_alert: Option<PhishingAlert>,
}

/// Backing source for an [`NshEmailNode::BlobImage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageSource {
    /// Local inline MIME part (`cid:...`).
    InlineCid {
        /// Normalized Content-ID without angle brackets.
        cid: String,
    },
    /// Validated, metadata-stripped inline raster `data:image/png;base64,...` image.
    InlineData {
        /// Clean transcoded PNG bytes encoded as a `data:image/png;base64,...` URI.
        data_uri: String,
        /// Decoded image width in pixels.
        width: u32,
        /// Decoded image height in pixels.
        height: u32,
    },
    /// Remote HTTPS image awaiting user approval or jittered OHTTP blind fetch.
    RemotePending {
        /// Cleaned image URL.
        url: String,
        /// `true` if Shannon entropy quarantined this URL as a potential per-recipient token.
        quarantined: bool,
    },
    /// Transcoded clean pixel blob already stored in the encrypted local `BlobStore`.
    LoadedBlob {
        /// Content-addressed blob hash key.
        blob_hash: String,
    },
}

/// A positioned cell inside an [`NshEmailNode::Grid`] compiled from an HTML `<table>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GridCell {
    /// Zero-based starting column index.
    pub col_start: u16,
    /// Number of columns spanned (`>= 1`).
    pub col_span: u16,
    /// Zero-based starting row index.
    pub row_start: u16,
    /// Number of rows spanned (`>= 1`).
    pub row_span: u16,
    /// Resolved cell padding, background, border, and alignment.
    pub style: BoxStyle,
    /// Child NSH email AST nodes rendered inside this cell.
    pub children: Vec<NshEmailNode>,
}

/// Native render-ready email layout AST node consumed directly by NSH Rust components.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum NshEmailNode {
    /// 2D CSS-Grid-equivalent layout lowered from an HTML `<table>`.
    Grid {
        /// Total computed column count.
        columns: u16,
        /// Total computed row count.
        rows: u16,
        /// Spacing between cells in pixels (`cellspacing` / `border-spacing`).
        cell_spacing_px: f32,
        /// Container box style.
        style: BoxStyle,
        /// Non-overlapping positioned cells with exact `col_span` and `row_span`.
        cells: Vec<GridCell>,
    },
    /// Linear Flex container (`<div>`, `<section>`, `<article>`, `<header>`, `<footer>`).
    Flex {
        /// Main-axis direction.
        direction: FlexDirection,
        /// Container box style.
        style: BoxStyle,
        /// Ordered child nodes.
        children: Vec<NshEmailNode>,
    },
    /// Paragraph or heading composed of styled inline text runs.
    RichText {
        /// Optional heading level (`1..=6` for `<h1>..<h6>`, `None` for body paragraphs).
        heading_level: Option<u8>,
        /// Paragraph horizontal alignment.
        align: HorizontalAlign,
        /// Styled inline runs.
        runs: Vec<RichTextRun>,
    },
    /// Standalone clickable hyperlink element.
    Link {
        /// Sanitized destination URL.
        href: String,
        /// Visible anchor label.
        display_text: String,
        /// Styled link typography.
        style: TextStyle,
        /// Optional UTS #39 homograph / phishing alert.
        phishing_alert: Option<PhishingAlert>,
    },
    /// Styled commercial CTA button preserving saturated fill chroma and accessible label contrast.
    ButtonLink {
        /// Sanitized destination URL.
        href: String,
        /// Button call-to-action text.
        label: String,
        /// Resolved button background fill (OKLab chroma-preserved in dark mode).
        background: Srgb,
        /// Resolved button text color (WCAG AA `>= 4.5:1` against `background`).
        foreground: Srgb,
        /// Corner radius in pixels.
        border_radius_px: f32,
        /// Optional phishing alert attached to `href`.
        phishing_alert: Option<PhishingAlert>,
    },
    /// Native image node (inline `cid:`, pending OHTTP placeholder, or loaded `BlobStore` image).
    BlobImage {
        /// Deterministic placeholder ID matching [`crate::sanitize::RemoteImageRequest::id`].
        image_id: String,
        /// Image source state.
        source: ImageSource,
        /// Alternative accessibility text.
        alt: String,
        /// Optional layout width in pixels.
        width_px: Option<u32>,
        /// Optional layout height in pixels.
        height_px: Option<u32>,
        /// Dark-mode treatment (`Normal`, `QrSafePad`, `DarkInkLightPad`).
        treatment: ImageTreatment,
        /// Optional enclosing link destination if image is wrapped in `<a>`.
        link_href: Option<String>,
    },
    /// Indented reply quote block (`<blockquote>` or `>` plain-text quoting).
    QuoteBlock {
        /// Nesting quote level (`1..=8`).
        depth: u8,
        /// Quoted content nodes.
        children: Vec<NshEmailNode>,
    },
    /// Ordered or unordered list (`<ol>`, `<ul>`).
    List {
        /// `true` for numbered `<ol>`, `false` for bulleted `<ul>`.
        ordered: bool,
        /// Child node lists for each `<li>`.
        items: Vec<Vec<NshEmailNode>>,
    },
    /// Horizontal rule divider (`<hr>`).
    Divider {
        /// Resolved rule stroke color.
        color: Option<Srgb>,
        /// Rule thickness in pixels.
        thickness_px: f32,
    },
}

/// Complete compiled native email document ready for NSH pure-Rust rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeEmailDoc {
    /// Top-level native layout AST nodes.
    pub nodes: Vec<NshEmailNode>,
    /// Layer 1 Privacy Shield report (blocked trackers, stripped params, homograph alerts, images).
    pub shield: ShieldReport,
    /// Recommended initial surface polarity (auto-preserving light canvas for tickets/receipts/QR).
    pub surface_hint: SurfaceHint,
    /// Actual surface polarity used to resolve colors in `nodes`.
    pub surface_mode: SurfaceMode,
    /// Serialized safe CSS retained after scrubbing.
    pub applied_css: String,
    /// Optional boilerplate "View this email in your browser" URL extracted from the top of a
    /// newsletter so the reading pane can surface it as a single compact header icon instead of a
    /// noisy top banner inside the message body.
    #[serde(default)]
    pub view_in_browser_url: Option<String>,
}

#[derive(Clone)]
struct CompileContext<'a> {
    dom: &'a DomTree,
    rules: &'a [CssStyleRule],
    shield: &'a ShieldReport,
    options: &'a CompileOptions,
    inline_data_treatments: &'a HashMap<String, ImageTreatment>,
    surface_mode: SurfaceMode,
    parent_bg: Srgb,
    inherited_text: TextStyle,
    quote_depth: u8,
    active_link: Option<(String, Option<PhishingAlert>)>,
}

impl<'a> CompileContext<'a> {
    fn resolve_color(&self, raw: Srgb, role: ColorRole, bg: Srgb) -> Srgb {
        match self.surface_mode {
            SurfaceMode::Light => raw,
            SurfaceMode::Dark => adapt_color_for_dark_mode(raw, role, bg, &self.options.dark_theme),
        }
    }

    fn default_canvas_bg(&self) -> Srgb {
        match self.surface_mode {
            SurfaceMode::Light => Srgb::rgb(255, 255, 255),
            SurfaceMode::Dark => self.options.dark_theme.canvas_bg,
        }
    }

    fn default_text_color(&self) -> Srgb {
        match self.surface_mode {
            SurfaceMode::Light => Srgb::rgb(24, 24, 27),
            SurfaceMode::Dark => self.options.dark_theme.primary_text,
        }
    }
}

/// Compiles untrusted commercial email HTML into a pure-Rust [`NativeEmailDoc`].
///
/// Runs Layer 1 HTML/CSS sanitization, lowers nested `<table>` (`colspan`/`rowspan`) into
/// [`NshEmailNode::Grid`] trees, preserves saturated CTA button styling, adapts colors through
/// OKLab when `options.surface_mode == SurfaceMode::Dark`, and computes [`SurfaceHint`].
#[must_use]
pub fn compile_html_to_nsh_tree(html: &str, options: &CompileOptions) -> NativeEmailDoc {
    compile_sanitized_html_to_nsh_tree(sanitize_html(html), options)
}

/// Compiles an already-sanitized [`SanitizedHtml`] tree into a pure-Rust [`NativeEmailDoc`]
/// without repeating Layer 1 HTML/CSS sanitization.
#[must_use]
pub fn compile_sanitized_html_to_nsh_tree(
    sanitized: SanitizedHtml,
    options: &CompileOptions,
) -> NativeEmailDoc {
    let inline_data_treatments: HashMap<String, ImageTreatment> = sanitized
        .inline_data_images
        .iter()
        .map(|(img_id, transcoded)| (img_id.clone(), classify_image_treatment(&transcoded.hints)))
        .collect();

    let has_qr = options
        .known_image_treatments
        .values()
        .chain(inline_data_treatments.values())
        .any(|&t| t == ImageTreatment::QrSafePad);
    let surface_hint = detect_surface_hint(
        options.subject_hint.as_deref().unwrap_or(""),
        &sanitized.plain_text_preview,
        has_qr,
    );

    let root_bg = match options.surface_mode {
        SurfaceMode::Light => Srgb::rgb(255, 255, 255),
        SurfaceMode::Dark => options.dark_theme.canvas_bg,
    };
    let root_fg = match options.surface_mode {
        SurfaceMode::Light => Srgb::rgb(24, 24, 27),
        SurfaceMode::Dark => options.dark_theme.primary_text,
    };

    let ctx = CompileContext {
        dom: &sanitized.dom,
        rules: &sanitized.styles,
        shield: &sanitized.shield,
        options,
        inline_data_treatments: &inline_data_treatments,
        surface_mode: options.surface_mode,
        parent_bg: root_bg,
        inherited_text: TextStyle {
            color: Some(root_fg),
            ..TextStyle::default()
        },
        quote_depth: 0,
        active_link: None,
    };

    let body_id = find_body_node(&sanitized.dom).unwrap_or_else(|| sanitized.dom.root());
    let mut nodes = compile_children(&ctx, body_id, 0);
    let view_in_browser_url = extract_and_strip_view_in_browser(&mut nodes);

    NativeEmailDoc {
        nodes,
        shield: sanitized.shield,
        surface_hint,
        surface_mode: options.surface_mode,
        applied_css: sanitized.scrubbed_css,
        view_in_browser_url,
    }
}

/// Compiles a `text/plain` email body into a pure-Rust [`NativeEmailDoc`].
///
/// Groups `>` reply quotes into nested [`NshEmailNode::QuoteBlock`]s, auto-linkifies `http(s)://`
/// URLs with tracking parameter stripping and UTS #39 homograph alerts, and detects receipts,
/// tickets, and boarding passes.
#[must_use]
pub fn compile_plain_text_to_nsh_tree(
    plain_text: &str,
    options: &CompileOptions,
) -> NativeEmailDoc {
    let mut shield = ShieldReport::default();
    let has_qr = options
        .known_image_treatments
        .values()
        .any(|&t| t == ImageTreatment::QrSafePad);
    let surface_hint = detect_surface_hint(
        options.subject_hint.as_deref().unwrap_or(""),
        plain_text,
        has_qr,
    );

    let fg = match options.surface_mode {
        SurfaceMode::Light => Srgb::rgb(24, 24, 27),
        SurfaceMode::Dark => options.dark_theme.primary_text,
    };
    let link_fg = match options.surface_mode {
        SurfaceMode::Light => Srgb::rgb(29, 78, 216),
        SurfaceMode::Dark => ensure_text_contrast(
            Srgb::rgb(96, 165, 250),
            options.dark_theme.canvas_bg,
            options.dark_theme.min_text_contrast,
        ),
    };

    let mut nodes: Vec<NshEmailNode> = Vec::new();
    let mut current_para_lines: Vec<String> = Vec::new();
    let mut current_quote_depth: u8 = 0;

    let flush_para = |lines: &mut Vec<String>,
                      depth: u8,
                      out: &mut Vec<NshEmailNode>,
                      shield: &mut ShieldReport| {
        if lines.is_empty() {
            return;
        }
        let joined = lines.join("\n");
        lines.clear();
        let runs = linkify_plain_text(&joined, fg, link_fg, shield);
        if runs.is_empty() {
            return;
        }
        let para = NshEmailNode::RichText {
            heading_level: None,
            align: HorizontalAlign::Start,
            runs,
        };
        if depth > 0 {
            out.push(NshEmailNode::QuoteBlock {
                depth: depth.min(8),
                children: vec![para],
            });
        } else {
            out.push(para);
        }
    };

    for raw_line in plain_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "--" || trimmed == "---" || trimmed == "___" {
            flush_para(
                &mut current_para_lines,
                current_quote_depth,
                &mut nodes,
                &mut shield,
            );
            current_quote_depth = 0;
            nodes.push(NshEmailNode::Divider {
                color: Some(match options.surface_mode {
                    SurfaceMode::Light => Srgb::rgb(212, 212, 216),
                    SurfaceMode::Dark => Srgb::rgb(63, 68, 81),
                }),
                thickness_px: 1.0,
            });
            continue;
        }

        let (depth, rest) = strip_quote_markers(raw_line);
        if rest.trim().is_empty() {
            flush_para(
                &mut current_para_lines,
                current_quote_depth,
                &mut nodes,
                &mut shield,
            );
            current_quote_depth = 0;
            continue;
        }

        if !current_para_lines.is_empty() && depth != current_quote_depth {
            flush_para(
                &mut current_para_lines,
                current_quote_depth,
                &mut nodes,
                &mut shield,
            );
        }
        current_quote_depth = depth;
        current_para_lines.push(rest.trim_end().to_string());
    }
    flush_para(
        &mut current_para_lines,
        current_quote_depth,
        &mut nodes,
        &mut shield,
    );

    let view_in_browser_url = extract_and_strip_view_in_browser(&mut nodes);

    NativeEmailDoc {
        nodes,
        shield,
        surface_hint,
        surface_mode: options.surface_mode,
        applied_css: String::new(),
        view_in_browser_url,
    }
}

fn is_view_in_browser_phrase(raw: &str) -> bool {
    let lower = collapse_whitespace(raw).to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 140 {
        return false;
    }
    lower.contains("view this email in your browser")
        || lower.contains("view in your browser")
        || lower.contains("view in browser")
        || lower.contains("view it in your browser")
        || lower.contains("open in browser")
        || lower.contains("open in your browser")
        || lower.contains("read in browser")
        || lower.contains("read this online")
        || lower.contains("view as a web page")
        || lower.contains("view web version")
        || lower == "view online"
        || lower == "read online"
}

fn is_safe_web_href(href: &str) -> bool {
    let lower = href.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn node_view_in_browser_href(node: &NshEmailNode) -> Option<String> {
    match node {
        NshEmailNode::Link {
            href, display_text, ..
        } if is_safe_web_href(href) && is_view_in_browser_phrase(display_text) => {
            Some(href.clone())
        }
        NshEmailNode::ButtonLink { href, label, .. }
            if is_safe_web_href(href) && is_view_in_browser_phrase(label) =>
        {
            Some(href.clone())
        }
        NshEmailNode::RichText { runs, .. } => {
            let full_text: String = runs.iter().map(|r| r.text.as_str()).collect();
            if !is_view_in_browser_phrase(&full_text) {
                return None;
            }
            let links: Vec<&str> = runs
                .iter()
                .filter_map(|r| r.link_href.as_deref())
                .filter(|h| is_safe_web_href(h))
                .collect();
            if links.len() == 1 {
                Some(links[0].to_owned())
            } else {
                None
            }
        }
        NshEmailNode::Flex { children, .. } if children.len() == 1 => {
            node_view_in_browser_href(&children[0])
        }
        NshEmailNode::Grid { cells, .. } if cells.len() == 1 && cells[0].children.len() == 1 => {
            node_view_in_browser_href(&cells[0].children[0])
        }
        _ => None,
    }
}

fn extract_and_strip_view_in_browser(nodes: &mut Vec<NshEmailNode>) -> Option<String> {
    // Scan the top 4 top-level nodes (and first-row cells of outer newsletter wrapper tables).
    let scan_limit = nodes.len().min(4);
    for idx in 0..scan_limit {
        if let Some(url) = node_view_in_browser_href(&nodes[idx]) {
            nodes.remove(idx);
            return Some(url);
        }
        match &mut nodes[idx] {
            NshEmailNode::Flex { children, .. } => {
                if let Some(url) = extract_and_strip_view_in_browser(children) {
                    if children.is_empty() {
                        nodes.remove(idx);
                    }
                    return Some(url);
                }
            }
            NshEmailNode::Grid { cells, .. } => {
                let top_cells = cells.len().min(2);
                for c_idx in 0..top_cells {
                    if let Some(url) = extract_and_strip_view_in_browser(&mut cells[c_idx].children)
                    {
                        if cells[c_idx].children.is_empty() {
                            cells.remove(c_idx);
                        }
                        if cells.is_empty() {
                            nodes.remove(idx);
                        }
                        return Some(url);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_quote_markers(line: &str) -> (u8, &str) {
    let mut depth: u8 = 0;
    let mut rest = line;
    loop {
        let trimmed = rest.trim_start();
        if let Some(after) = trimmed.strip_prefix('>') {
            depth = depth.saturating_add(1);
            rest = after;
        } else {
            return (depth, trimmed);
        }
    }
}

fn linkify_plain_text(
    text: &str,
    fg: Srgb,
    link_fg: Srgb,
    shield: &mut ShieldReport,
) -> Vec<RichTextRun> {
    let mut runs = Vec::new();
    let mut plain_buf = String::new();

    for token in text.split_inclusive(char::is_whitespace) {
        let trimmed = token.trim_end();
        let trailing_ws = &token[trimmed.len()..];
        let clean_candidate = trimmed.trim_end_matches(['.', ',', ';', ')', ']', '>']);
        let suffix = &trimmed[clean_candidate.len()..];

        if clean_candidate.starts_with("https://") || clean_candidate.starts_with("http://") {
            if !plain_buf.is_empty() {
                runs.push(RichTextRun {
                    text: std::mem::take(&mut plain_buf),
                    style: TextStyle {
                        color: Some(fg),
                        ..TextStyle::default()
                    },
                    link_href: None,
                    phishing_alert: None,
                });
            }
            let (cleaned, stripped) = strip_tracking_query_params(clean_candidate);
            shield.stripped_query_params += stripped;
            let alert = analyze_url_phishing(&cleaned, None);
            if let Some(ref a) = alert {
                shield.phishing_alerts.push(a.clone());
            }
            runs.push(RichTextRun {
                text: cleaned.clone(),
                style: TextStyle {
                    underline: true,
                    color: Some(link_fg),
                    ..TextStyle::default()
                },
                link_href: Some(cleaned),
                phishing_alert: alert,
            });
            plain_buf.push_str(suffix);
            plain_buf.push_str(trailing_ws);
        } else {
            plain_buf.push_str(token);
        }
    }

    if !plain_buf.is_empty() {
        runs.push(RichTextRun {
            text: plain_buf,
            style: TextStyle {
                color: Some(fg),
                ..TextStyle::default()
            },
            link_href: None,
            phishing_alert: None,
        });
    }
    runs
}

fn find_body_node(dom: &DomTree) -> Option<NodeId> {
    find_tag_bfs(dom, dom.root(), "body")
}

fn find_tag_bfs(dom: &DomTree, start: NodeId, target: &str) -> Option<NodeId> {
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(start);
    let mut visited = 0usize;
    while let Some(id) = queue.pop_front() {
        visited += 1;
        if visited > 50_000 {
            break;
        }
        if let Some(node) = dom.get(id) {
            if node.tag_name() == Some(target) {
                return Some(id);
            }
            for &c in &node.children {
                queue.push_back(c);
            }
        }
    }
    None
}

fn compile_children(ctx: &CompileContext<'_>, parent: NodeId, depth: usize) -> Vec<NshEmailNode> {
    if depth >= MAX_COMPILE_DEPTH {
        return Vec::new();
    }
    let Some(node) = ctx.dom.get(parent) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut pending_runs: Vec<RichTextRun> = Vec::new();

    for &child_id in &node.children {
        let Some(child) = ctx.dom.get(child_id) else {
            continue;
        };
        match &child.kind {
            DomNodeKind::Text(raw) => {
                let text = collapse_inline_text(raw);
                if !text.is_empty() {
                    let mut style = ctx.inherited_text.clone();
                    if let Some((href, alert)) = &ctx.active_link {
                        style.underline = true;
                        pending_runs.push(RichTextRun {
                            text,
                            style,
                            link_href: Some(href.clone()),
                            phishing_alert: alert.clone(),
                        });
                    } else {
                        pending_runs.push(RichTextRun {
                            text,
                            style,
                            link_href: None,
                            phishing_alert: None,
                        });
                    }
                }
            }
            DomNodeKind::Element { tag, .. } => {
                if matches!(tag.as_str(), "head" | "title" | "meta" | "link" | "style") {
                    continue;
                }
                if is_inline_element(tag) {
                    // Special case: CTA button link or standalone image becomes a block-level or explicit node.
                    if tag == "img" {
                        flush_pending_runs(&mut pending_runs, HorizontalAlign::Start, &mut out);
                        if let Some(img_node) = compile_image_node(ctx, child_id) {
                            out.push(img_node);
                        }
                        continue;
                    }
                    if tag == "a" {
                        if let Some(cta) = try_compile_cta_button(ctx, child_id) {
                            flush_pending_runs(&mut pending_runs, HorizontalAlign::Start, &mut out);
                            out.push(cta);
                            continue;
                        }
                        if contains_only_image(ctx.dom, child_id) {
                            flush_pending_runs(&mut pending_runs, HorizontalAlign::Start, &mut out);
                            let href = child.attr("href").map(ToString::to_string);
                            let alert = phishing_alert_for_node(ctx, child);
                            let mut sub_ctx = ctx.clone();
                            sub_ctx.active_link = href.map(|h| (h, alert));
                            out.extend(compile_children(&sub_ctx, child_id, depth + 1));
                            continue;
                        }
                    }
                    collect_inline_runs(ctx, child_id, depth + 1, &mut pending_runs);
                } else {
                    flush_pending_runs(&mut pending_runs, HorizontalAlign::Start, &mut out);
                    if let Some(block_node) = compile_block_element(ctx, child_id, depth + 1) {
                        out.push(block_node);
                    }
                }
            }
            DomNodeKind::Document | DomNodeKind::DocumentFragment => {
                flush_pending_runs(&mut pending_runs, HorizontalAlign::Start, &mut out);
                out.extend(compile_children(ctx, child_id, depth + 1));
            }
        }
    }

    flush_pending_runs(&mut pending_runs, HorizontalAlign::Start, &mut out);
    out
}

fn flush_pending_runs(
    runs: &mut Vec<RichTextRun>,
    align: HorizontalAlign,
    out: &mut Vec<NshEmailNode>,
) {
    if runs.is_empty() {
        return;
    }
    let taken = std::mem::take(runs);
    let has_content = taken.iter().any(|r| !r.text.trim().is_empty());
    if !has_content {
        return;
    }
    if taken.len() == 1
        && let Some(ref href) = taken[0].link_href
    {
        out.push(NshEmailNode::Link {
            href: href.clone(),
            display_text: taken[0].text.trim().to_string(),
            style: taken[0].style.clone(),
            phishing_alert: taken[0].phishing_alert.clone(),
        });
        return;
    }
    out.push(NshEmailNode::RichText {
        heading_level: None,
        align,
        runs: taken,
    });
}

fn is_inline_element(tag: &str) -> bool {
    matches!(
        tag,
        "span"
            | "a"
            | "strong"
            | "b"
            | "em"
            | "i"
            | "u"
            | "s"
            | "del"
            | "strike"
            | "code"
            | "tt"
            | "kbd"
            | "small"
            | "big"
            | "sub"
            | "sup"
            | "font"
            | "label"
            | "abbr"
            | "cite"
            | "mark"
            | "br"
            | "img"
    )
}

fn contains_only_image(dom: &DomTree, elem_id: NodeId) -> bool {
    let Some(node) = dom.get(elem_id) else {
        return false;
    };
    let mut found_img = false;
    for &c in &node.children {
        match dom.get(c).map(|n| &n.kind) {
            Some(DomNodeKind::Element { tag, .. }) if tag == "img" => found_img = true,
            Some(DomNodeKind::Text(t)) if t.trim().is_empty() => {}
            _ => return false,
        }
    }
    found_img
}

fn collect_inline_runs(
    ctx: &CompileContext<'_>,
    id: NodeId,
    depth: usize,
    out: &mut Vec<RichTextRun>,
) {
    if depth >= MAX_COMPILE_DEPTH {
        return;
    }
    let Some(node) = ctx.dom.get(id) else {
        return;
    };
    match &node.kind {
        DomNodeKind::Text(raw) => {
            let text = collapse_inline_text(raw);
            if !text.is_empty() {
                let mut style = ctx.inherited_text.clone();
                if let Some((href, alert)) = &ctx.active_link {
                    style.underline = true;
                    out.push(RichTextRun {
                        text,
                        style,
                        link_href: Some(href.clone()),
                        phishing_alert: alert.clone(),
                    });
                } else {
                    out.push(RichTextRun {
                        text,
                        style,
                        link_href: None,
                        phishing_alert: None,
                    });
                }
            }
        }
        DomNodeKind::Element { tag, .. } => {
            if tag == "br" {
                out.push(RichTextRun {
                    text: "\n".to_string(),
                    style: ctx.inherited_text.clone(),
                    link_href: ctx.active_link.as_ref().map(|(h, _)| h.clone()),
                    phishing_alert: ctx.active_link.as_ref().and_then(|(_, a)| a.clone()),
                });
                return;
            }
            let css = resolved_css_props(ctx, node);
            if css
                .get("display")
                .is_some_and(|v| v.eq_ignore_ascii_case("none"))
            {
                return;
            }

            let mut next_ctx = ctx.clone();
            apply_inline_text_style(&mut next_ctx, tag, node, &css);

            if tag == "a"
                && let Some(href) = node.attr("href")
            {
                let alert = phishing_alert_for_node(ctx, node);
                next_ctx.active_link = Some((href.to_string(), alert));
                next_ctx.inherited_text.underline = true;
                if !css.contains_key("color") && node.attr("color").is_none() {
                    let raw_link = Srgb::rgb(37, 99, 235);
                    next_ctx.inherited_text.color =
                        Some(next_ctx.resolve_color(raw_link, ColorRole::Text, next_ctx.parent_bg));
                }
            }

            for &child in &node.children {
                collect_inline_runs(&next_ctx, child, depth + 1, out);
            }
        }
        DomNodeKind::Document | DomNodeKind::DocumentFragment => {
            for &child in &node.children {
                collect_inline_runs(ctx, child, depth + 1, out);
            }
        }
    }
}

fn compile_block_element(
    ctx: &CompileContext<'_>,
    id: NodeId,
    depth: usize,
) -> Option<NshEmailNode> {
    if depth >= MAX_COMPILE_DEPTH {
        return None;
    }
    let node = ctx.dom.get(id)?;
    let DomNodeKind::Element { tag, .. } = &node.kind else {
        return None;
    };

    let css = resolved_css_props(ctx, node);
    if css
        .get("display")
        .is_some_and(|v| v.eq_ignore_ascii_case("none"))
    {
        return None;
    }

    match tag.as_str() {
        "hr" => {
            let raw_color = css
                .get("border-color")
                .or_else(|| css.get("color"))
                .and_then(|v| parse_css_color(v))
                .unwrap_or(Srgb::rgb(209, 213, 219));
            let color = ctx.resolve_color(raw_color, ColorRole::Border, ctx.parent_bg);
            Some(NshEmailNode::Divider {
                color: Some(color),
                thickness_px: 1.0,
            })
        }
        "table" => compile_table_to_grid(ctx, id, &css, depth),
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            let level = tag.as_bytes()[1].saturating_sub(b'0').clamp(1, 6);
            let mut next_ctx = ctx.clone();
            next_ctx.inherited_text.bold = true;
            next_ctx.inherited_text.font_size_pt = Some(match level {
                1 => 24.0,
                2 => 20.0,
                3 => 17.0,
                4 => 15.0,
                5 => 13.5,
                _ => 12.5,
            });
            apply_inline_text_style(&mut next_ctx, tag, node, &css);
            let mut runs = Vec::new();
            for &c in &node.children {
                collect_inline_runs(&next_ctx, c, depth + 1, &mut runs);
            }
            if runs.is_empty() {
                return None;
            }
            let align = resolve_horizontal_align(node, &css);
            Some(NshEmailNode::RichText {
                heading_level: Some(level),
                align,
                runs,
            })
        }
        "p" | "pre" => {
            let mut next_ctx = ctx.clone();
            if tag == "pre" {
                next_ctx.inherited_text.monospace = true;
            }
            apply_inline_text_style(&mut next_ctx, tag, node, &css);
            let mut runs = Vec::new();
            for &c in &node.children {
                collect_inline_runs(&next_ctx, c, depth + 1, &mut runs);
            }
            let has_text = runs.iter().any(|r| !r.text.trim().is_empty());
            if has_text {
                return Some(NshEmailNode::RichText {
                    heading_level: None,
                    align: resolve_horizontal_align(node, &css),
                    runs,
                });
            }
            // Paragraph containing an image or nested block (common in email templates).
            let children = compile_children(&next_ctx, id, depth + 1);
            if children.len() == 1 {
                return children.into_iter().next();
            }
            if !children.is_empty() {
                return Some(NshEmailNode::Flex {
                    direction: FlexDirection::Column,
                    style: resolve_box_style(ctx, node, &css, ColorRole::Surface),
                    children,
                });
            }
            None
        }
        "blockquote" => {
            let mut next_ctx = ctx.clone();
            next_ctx.quote_depth = next_ctx.quote_depth.saturating_add(1).min(8);
            let children = compile_children(&next_ctx, id, depth + 1);
            if children.is_empty() {
                return None;
            }
            Some(NshEmailNode::QuoteBlock {
                depth: next_ctx.quote_depth,
                children,
            })
        }
        "ul" | "ol" => {
            let ordered = tag == "ol";
            let mut items = Vec::new();
            for &c in &node.children {
                if ctx.dom.get(c).and_then(DomNode::tag_name) == Some("li") {
                    let item_nodes = compile_children(ctx, c, depth + 1);
                    if !item_nodes.is_empty() {
                        items.push(item_nodes);
                    }
                }
            }
            if items.is_empty() {
                return None;
            }
            Some(NshEmailNode::List { ordered, items })
        }
        _ => {
            // Generic container: <div>, <section>, <article>, <center>, <main>, <header>, <footer>, etc.
            let box_style = resolve_box_style(ctx, node, &css, ColorRole::Surface);
            let mut next_ctx = ctx.clone();
            if let Some(bg) = box_style.background
                && bg.a >= 180
            {
                next_ctx.parent_bg = bg;
            }
            apply_inline_text_style(&mut next_ctx, tag, node, &css);
            if let Some(tc) = box_style.text_color {
                next_ctx.inherited_text.color = Some(tc);
            }
            let children = compile_children(&next_ctx, id, depth + 1);
            if children.is_empty() {
                return None;
            }
            // Collapse redundant unstyled single-child wrapper <div>s to keep AST lean.
            let is_unstyled = box_style.background.is_none()
                && box_style.border_width_px == 0.0
                && box_style.padding == EdgeInsets::default()
                && box_style.width_px.is_none()
                && box_style.max_width_px.is_none()
                && box_style.align == HorizontalAlign::Start;
            if is_unstyled && children.len() == 1 {
                return children.into_iter().next();
            }

            let direction = if css
                .get("flex-direction")
                .is_some_and(|v| v.eq_ignore_ascii_case("row"))
            {
                FlexDirection::Row
            } else {
                FlexDirection::Column
            };

            Some(NshEmailNode::Flex {
                direction,
                style: box_style,
                children,
            })
        }
    }
}

/// Lowers an HTML `<table>` (including `<thead>`, `<tbody>`, `<tfoot>`, `<tr>`, `<td>`, `<th>`
/// with arbitrary `colspan` and `rowspan`) into a positioned [`NshEmailNode::Grid`] using a real
/// HTML5 table occupancy matrix.
fn compile_table_to_grid(
    ctx: &CompileContext<'_>,
    table_id: NodeId,
    table_css: &HashMap<String, String>,
    depth: usize,
) -> Option<NshEmailNode> {
    let table_node = ctx.dom.get(table_id)?;
    let table_style = resolve_box_style(ctx, table_node, table_css, ColorRole::Surface);
    let cell_padding_px = table_node
        .attr("cellpadding")
        .and_then(parse_css_px_dimension)
        .map_or(0.0, |v| v as f32);
    let cell_spacing_px = table_node
        .attr("cellspacing")
        .and_then(parse_css_px_dimension)
        .or_else(|| {
            table_css
                .get("border-spacing")
                .and_then(|v| v.split_whitespace().next())
                .and_then(parse_css_px_dimension)
        })
        .map_or(0.0, |v| v as f32);

    let mut row_nodes: Vec<NodeId> = Vec::new();
    collect_table_rows(ctx.dom, table_id, &mut row_nodes);
    if row_nodes.is_empty() {
        return None;
    }

    // Check single-cell colored CTA button table idiom:
    // `<table><tr><td bgcolor="#2563eb"><a href="...">Confirm</a></td></tr></table>`
    if row_nodes.len() == 1 {
        let first_row_cells = collect_row_cells(ctx.dom, row_nodes[0]);
        if first_row_cells.len() == 1
            && let Some(cta) = try_compile_table_cell_cta(ctx, first_row_cells[0])
        {
            return Some(cta);
        }
    }

    let table_bg = table_style
        .background
        .filter(|c| c.a >= 180)
        .unwrap_or(ctx.parent_bg);

    let total_declared_rows = row_nodes.len().min(usize::from(MAX_ROWSPAN)) as u16;
    let mut occupied: Vec<Vec<bool>> = Vec::new();
    let mut cells: Vec<GridCell> = Vec::new();
    let mut max_cols: u16 = 0;
    let mut max_rows: u16 = 0;

    for (row_idx_usize, &tr_id) in row_nodes.iter().take(usize::from(MAX_ROWSPAN)).enumerate() {
        let row_idx = row_idx_usize as u16;
        let cell_ids = collect_row_cells(ctx.dom, tr_id);
        let tr_bg = ctx
            .dom
            .get(tr_id)
            .and_then(|tr| {
                let tr_css = resolved_css_props(ctx, tr);
                extract_raw_background(tr, &tr_css)
                    .map(|c| ctx.resolve_color(c, ColorRole::Surface, table_bg))
            })
            .unwrap_or(table_bg);

        let mut col_cursor: u16 = 0;
        for cell_id in cell_ids {
            let Some(cell_node) = ctx.dom.get(cell_id) else {
                continue;
            };
            let cell_css = resolved_css_props(ctx, cell_node);

            // Advance past columns already occupied by a `rowspan` from an earlier row.
            while is_slot_occupied(&occupied, row_idx, col_cursor) {
                col_cursor = col_cursor.saturating_add(1);
                if col_cursor >= MAX_COLSPAN {
                    break;
                }
            }

            let col_span = cell_node
                .attr("colspan")
                .and_then(|s| s.trim().parse::<u16>().ok())
                .map_or(1, |v| v.clamp(1, MAX_COLSPAN));
            let raw_rowspan = cell_node
                .attr("rowspan")
                .and_then(|s| s.trim().parse::<u16>().ok())
                .unwrap_or(1);
            let row_span = if raw_rowspan == 0 {
                total_declared_rows.saturating_sub(row_idx).max(1)
            } else {
                raw_rowspan.clamp(1, MAX_ROWSPAN)
            };

            mark_slots_occupied(&mut occupied, row_idx, col_cursor, row_span, col_span);

            max_cols = max_cols.max(col_cursor.saturating_add(col_span));
            max_rows = max_rows.max(row_idx.saturating_add(row_span));

            let mut cell_style = resolve_box_style(ctx, cell_node, &cell_css, ColorRole::Surface);
            if cell_style.padding == EdgeInsets::default() && cell_padding_px > 0.0 {
                cell_style.padding = EdgeInsets::all(cell_padding_px);
            }

            let mut cell_ctx = ctx.clone();
            cell_ctx.parent_bg = cell_style
                .background
                .filter(|c| c.a >= 180)
                .unwrap_or(tr_bg);
            if cell_node.tag_name() == Some("th") {
                cell_ctx.inherited_text.bold = true;
            }
            apply_inline_text_style(
                &mut cell_ctx,
                cell_node.tag_name().unwrap_or("td"),
                cell_node,
                &cell_css,
            );
            if let Some(tc) = cell_style.text_color {
                cell_ctx.inherited_text.color = Some(tc);
            } else {
                // Re-verify inherited text contrast against the cell's own background.
                if let Some(cur_fg) = cell_ctx.inherited_text.color
                    && cell_ctx.surface_mode == SurfaceMode::Dark
                {
                    cell_ctx.inherited_text.color = Some(ensure_text_contrast(
                        cur_fg,
                        cell_ctx.parent_bg,
                        cell_ctx.options.dark_theme.min_text_contrast,
                    ));
                }
            }

            let children = compile_children(&cell_ctx, cell_id, depth + 1);
            cells.push(GridCell {
                col_start: col_cursor,
                col_span,
                row_start: row_idx,
                row_span,
                style: cell_style,
                children,
            });

            col_cursor = col_cursor.saturating_add(col_span);
        }
    }

    if cells.is_empty() || max_cols == 0 || max_rows == 0 {
        return None;
    }

    Some(NshEmailNode::Grid {
        columns: max_cols,
        rows: max_rows,
        cell_spacing_px,
        style: table_style,
        cells,
    })
}

fn collect_table_rows(dom: &DomTree, table_id: NodeId, out: &mut Vec<NodeId>) {
    let Some(table) = dom.get(table_id) else {
        return;
    };
    for &c in &table.children {
        match dom.get(c).and_then(DomNode::tag_name) {
            Some("tr") => out.push(c),
            Some("thead" | "tbody" | "tfoot") => {
                if let Some(section) = dom.get(c) {
                    for &sc in &section.children {
                        if dom.get(sc).and_then(DomNode::tag_name) == Some("tr") {
                            out.push(sc);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_row_cells(dom: &DomTree, tr_id: NodeId) -> Vec<NodeId> {
    let Some(tr) = dom.get(tr_id) else {
        return Vec::new();
    };
    tr.children
        .iter()
        .copied()
        .filter(|&c| matches!(dom.get(c).and_then(DomNode::tag_name), Some("td" | "th")))
        .collect()
}

fn is_slot_occupied(occupied: &[Vec<bool>], row: u16, col: u16) -> bool {
    occupied
        .get(usize::from(row))
        .and_then(|r| r.get(usize::from(col)))
        .copied()
        .unwrap_or(false)
}

fn mark_slots_occupied(
    occupied: &mut Vec<Vec<bool>>,
    row_start: u16,
    col_start: u16,
    row_span: u16,
    col_span: u16,
) {
    let end_row = usize::from(row_start.saturating_add(row_span));
    let end_col = usize::from(col_start.saturating_add(col_span));
    if occupied.len() < end_row {
        occupied.resize_with(end_row, Vec::new);
    }
    for row in &mut occupied[usize::from(row_start)..end_row] {
        if row.len() < end_col {
            row.resize(end_col, false);
        }
        row[usize::from(col_start)..end_col].fill(true);
    }
}

fn try_compile_cta_button(ctx: &CompileContext<'_>, a_id: NodeId) -> Option<NshEmailNode> {
    let node = ctx.dom.get(a_id)?;
    let href = node.attr("href")?;
    let css = resolved_css_props(ctx, node);
    let raw_bg = extract_raw_background(node, &css)?;
    if raw_bg.a < 180 {
        return None;
    }

    let label = ctx.dom.collect_text(a_id);
    if label.is_empty() || label.len() > 80 {
        return None;
    }

    // Require either saturated fill OR explicit button-like padding/border-radius/inline-block display.
    let looks_like_button = is_saturated_cta_color(raw_bg)
        || css.contains_key("padding")
        || css.contains_key("border-radius")
        || css
            .get("display")
            .is_some_and(|v| v.to_ascii_lowercase().contains("block"));
    if !looks_like_button {
        return None;
    }

    let bg = ctx.resolve_color(raw_bg, ColorRole::AccentCta, ctx.parent_bg);
    let raw_fg = css
        .get("color")
        .and_then(|v| parse_css_color(v))
        .unwrap_or(Srgb::rgb(255, 255, 255));
    let fg = ensure_text_contrast(raw_fg, bg, ctx.options.dark_theme.min_text_contrast);
    let radius = css
        .get("border-radius")
        .and_then(|v| parse_css_px_dimension(v))
        .map_or(6.0, |v| v as f32);

    Some(NshEmailNode::ButtonLink {
        href: href.to_string(),
        label,
        background: bg,
        foreground: fg,
        border_radius_px: radius,
        phishing_alert: phishing_alert_for_node(ctx, node),
    })
}

fn try_compile_table_cell_cta(ctx: &CompileContext<'_>, td_id: NodeId) -> Option<NshEmailNode> {
    let td = ctx.dom.get(td_id)?;
    let td_css = resolved_css_props(ctx, td);
    let raw_bg = extract_raw_background(td, &td_css)?;
    if !is_saturated_cta_color(raw_bg) {
        return None;
    }

    // Must contain exactly one significant child: an `<a>` tag.
    let mut link_id: Option<NodeId> = None;
    for &c in &td.children {
        match ctx.dom.get(c).map(|n| &n.kind) {
            Some(DomNodeKind::Element { tag, .. }) if tag == "a" => {
                if link_id.is_some() {
                    return None;
                }
                link_id = Some(c);
            }
            Some(DomNodeKind::Text(t)) if t.trim().is_empty() => {}
            _ => return None,
        }
    }

    let a_id = link_id?;
    let a_node = ctx.dom.get(a_id)?;
    let href = a_node.attr("href")?;
    let label = ctx.dom.collect_text(a_id);
    if label.is_empty() || label.len() > 80 {
        return None;
    }

    let a_css = resolved_css_props(ctx, a_node);
    let bg = ctx.resolve_color(raw_bg, ColorRole::AccentCta, ctx.parent_bg);
    let raw_fg = a_css
        .get("color")
        .or_else(|| td_css.get("color"))
        .and_then(|v| parse_css_color(v))
        .unwrap_or(Srgb::rgb(255, 255, 255));
    let fg = ensure_text_contrast(raw_fg, bg, ctx.options.dark_theme.min_text_contrast);
    let radius = td_css
        .get("border-radius")
        .or_else(|| a_css.get("border-radius"))
        .and_then(|v| parse_css_px_dimension(v))
        .map_or(6.0, |v| v as f32);

    Some(NshEmailNode::ButtonLink {
        href: href.to_string(),
        label,
        background: bg,
        foreground: fg,
        border_radius_px: radius,
        phishing_alert: phishing_alert_for_node(ctx, a_node),
    })
}

fn compile_image_node(ctx: &CompileContext<'_>, img_id: NodeId) -> Option<NshEmailNode> {
    let node = ctx.dom.get(img_id)?;
    let src = node.attr("src")?;
    let image_id = node
        .attr("data-ecclesia-img-id")
        .unwrap_or("img-0")
        .to_string();
    let alt = node.attr("alt").unwrap_or("").to_string();
    let css = resolved_css_props(ctx, node);

    let width_px = css
        .get("width")
        .and_then(|v| parse_css_px_dimension(v))
        .or_else(|| node.attr("width").and_then(parse_css_px_dimension));
    let height_px = css
        .get("height")
        .and_then(|v| parse_css_px_dimension(v))
        .or_else(|| node.attr("height").and_then(parse_css_px_dimension));

    let (source, lookup_key) = if let Some(cid) = src.strip_prefix("cid:") {
        (
            ImageSource::InlineCid {
                cid: cid.to_string(),
            },
            format!("cid:{cid}"),
        )
    } else if src.starts_with("data:image/png;base64,") {
        let iw = node
            .attr("data-ecclesia-inline-w")
            .and_then(|v| v.parse::<u32>().ok())
            .or(width_px)
            .unwrap_or(0);
        let ih = node
            .attr("data-ecclesia-inline-h")
            .and_then(|v| v.parse::<u32>().ok())
            .or(height_px)
            .unwrap_or(0);
        (
            ImageSource::InlineData {
                data_uri: src.to_string(),
                width: iw,
                height: ih,
            },
            image_id.clone(),
        )
    } else {
        let quarantined = node.attr("data-ecclesia-quarantined") == Some("1");
        (
            ImageSource::RemotePending {
                url: src.to_string(),
                quarantined,
            },
            src.to_string(),
        )
    };

    // Use pixel-derived treatment if pre-analyzed (inline data or cached blob/cid), else infer QR
    // safe pad from explicit alt/src hints.
    let treatment = ctx
        .inline_data_treatments
        .get(&image_id)
        .copied()
        .or_else(|| ctx.options.known_image_treatments.get(&lookup_key).copied())
        .unwrap_or_else(|| {
            let alt_lower = alt.to_ascii_lowercase();
            let src_lower = src.to_ascii_lowercase();
            if alt_lower.contains("qr")
                || alt_lower.contains("barcode")
                || alt_lower.contains("boarding pass")
                || src_lower.contains("qrcode")
                || src_lower.contains("barcode")
            {
                ImageTreatment::QrSafePad
            } else {
                ImageTreatment::Normal
            }
        });

    Some(NshEmailNode::BlobImage {
        image_id,
        source,
        alt,
        width_px,
        height_px,
        treatment,
        link_href: ctx.active_link.as_ref().map(|(h, _)| h.clone()),
    })
}

fn phishing_alert_for_node(ctx: &CompileContext<'_>, node: &DomNode) -> Option<PhishingAlert> {
    let idx: usize = node.attr("data-ecclesia-phish-idx")?.parse().ok()?;
    ctx.shield.phishing_alerts.get(idx).cloned()
}

/// Resolves matched `<style>` rules (lowest precedence) overlaid with inline `style="..."`
/// declarations (highest precedence) for `node`.
fn resolved_css_props(ctx: &CompileContext<'_>, node: &DomNode) -> HashMap<String, String> {
    let mut props = HashMap::new();
    let Some(tag) = node.tag_name() else {
        return props;
    };
    let elem_id = node.attr("id").map(str::to_ascii_lowercase);
    let elem_classes: Vec<String> = node
        .attr("class")
        .map(|c| c.split_whitespace().map(str::to_ascii_lowercase).collect())
        .unwrap_or_default();

    for rule in ctx.rules {
        if rule.media_condition.is_some() {
            continue;
        }
        let matches_rule = rule
            .selectors
            .iter()
            .any(|sel| selector_matches_simple(sel, tag, elem_id.as_deref(), &elem_classes));
        if matches_rule {
            for (k, v) in &rule.declarations {
                props.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(style_attr) = node.attr("style") {
        for decl in style_attr.split(';') {
            if let Some((k, v)) = decl.split_once(':') {
                let prop = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_end_matches("!important").trim().to_string();
                if !prop.is_empty() && !val.is_empty() {
                    props.insert(prop, val);
                }
            }
        }
    }

    props
}

fn selector_matches_simple(
    selector: &str,
    tag: &str,
    elem_id: Option<&str>,
    elem_classes: &[String],
) -> bool {
    let sel = selector.trim().to_ascii_lowercase();
    if sel.is_empty() || sel.contains([' ', '>', '+', '~', ':', '[']) {
        return false;
    }
    if sel == "*" {
        return true;
    }
    if let Some(id) = sel.strip_prefix('#') {
        return elem_id == Some(id);
    }
    if let Some(cls) = sel.strip_prefix('.') {
        return elem_classes.iter().any(|c| c == cls);
    }
    if let Some((t, cls)) = sel.split_once('.') {
        return t == tag && elem_classes.iter().any(|c| c == cls);
    }
    sel == tag
}

fn extract_raw_background(node: &DomNode, css: &HashMap<String, String>) -> Option<Srgb> {
    if let Some(val) = css.get("background-color")
        && let Some(c) = parse_css_color(val)
    {
        return Some(c);
    }
    if let Some(val) = css.get("background") {
        for token in val.split_whitespace() {
            if let Some(c) = parse_css_color(token) {
                return Some(c);
            }
        }
    }
    if let Some(bg) = node.attr("bgcolor")
        && let Some(c) = parse_css_color(bg)
    {
        return Some(c);
    }
    None
}

fn resolve_box_style(
    ctx: &CompileContext<'_>,
    node: &DomNode,
    css: &HashMap<String, String>,
    bg_role: ColorRole,
) -> BoxStyle {
    let raw_bg = extract_raw_background(node, css);
    let background = raw_bg.map(|c| ctx.resolve_color(c, bg_role, ctx.parent_bg));
    let effective_bg = background.filter(|c| c.a >= 180).unwrap_or(ctx.parent_bg);

    let text_color = css
        .get("color")
        .map(String::as_str)
        .or_else(|| node.attr("color"))
        .and_then(parse_css_color)
        .map(|c| ctx.resolve_color(c, ColorRole::Text, effective_bg));

    let padding = parse_edge_insets(css, "padding");
    let width_px = css
        .get("width")
        .and_then(|v| parse_css_px_dimension(v))
        .or_else(|| node.attr("width").and_then(parse_css_px_dimension))
        .map(|v| v as f32);
    let max_width_px = css
        .get("max-width")
        .and_then(|v| parse_css_px_dimension(v))
        .map(|v| v as f32);

    let align = resolve_horizontal_align(node, css);
    let vertical_align = resolve_vertical_align(node, css);

    let (border_width_px, border_color) = resolve_border(ctx, node, css, effective_bg);
    let border_radius_px = css
        .get("border-radius")
        .and_then(|v| parse_css_px_dimension(v))
        .map_or(0.0, |v| v as f32);
    let gap = css
        .get("gap")
        .and_then(|v| parse_css_px_dimension(v))
        .map_or(0.0, |v| v as f32);

    BoxStyle {
        background,
        text_color,
        padding,
        gap,
        width_px,
        max_width_px,
        align,
        vertical_align,
        border_color,
        border_width_px,
        border_radius_px,
    }
}

fn resolve_border(
    ctx: &CompileContext<'_>,
    node: &DomNode,
    css: &HashMap<String, String>,
    bg: Srgb,
) -> (f32, Option<Srgb>) {
    if let Some(border) = css.get("border") {
        let mut width = 0.0_f32;
        let mut color = None;
        for token in border.split_whitespace() {
            if token.eq_ignore_ascii_case("none") || token.eq_ignore_ascii_case("hidden") {
                return (0.0, None);
            }
            if let Some(px) = parse_css_px_dimension(token) {
                width = px as f32;
            } else if let Some(c) = parse_css_color(token) {
                color = Some(ctx.resolve_color(c, ColorRole::Border, bg));
            }
        }
        if color.is_some_and(Srgb::is_transparent) {
            return (0.0, None);
        }
        return (width, color);
    }
    if let Some(b_attr) = node.attr("border").and_then(parse_css_px_dimension)
        && b_attr > 0
    {
        let color = ctx.resolve_color(Srgb::rgb(200, 204, 212), ColorRole::Border, bg);
        return (b_attr as f32, Some(color));
    }
    (0.0, None)
}

fn parse_edge_insets(css: &HashMap<String, String>, prefix: &str) -> EdgeInsets {
    let mut insets = EdgeInsets::default();
    if let Some(shorthand) = css.get(prefix) {
        let vals: Vec<f32> = shorthand
            .split_whitespace()
            .filter_map(parse_css_px_dimension)
            .map(|v| v as f32)
            .collect();
        match vals.as_slice() {
            [a] => insets = EdgeInsets::all(*a),
            [v, h] => {
                insets = EdgeInsets {
                    top: *v,
                    right: *h,
                    bottom: *v,
                    left: *h,
                };
            }
            [t, h, b] => {
                insets = EdgeInsets {
                    top: *t,
                    right: *h,
                    bottom: *b,
                    left: *h,
                };
            }
            [t, r, b, l, ..] => {
                insets = EdgeInsets {
                    top: *t,
                    right: *r,
                    bottom: *b,
                    left: *l,
                };
            }
            _ => {}
        }
    }
    if let Some(v) = css
        .get(&format!("{prefix}-top"))
        .and_then(|s| parse_css_px_dimension(s))
    {
        insets.top = v as f32;
    }
    if let Some(v) = css
        .get(&format!("{prefix}-right"))
        .and_then(|s| parse_css_px_dimension(s))
    {
        insets.right = v as f32;
    }
    if let Some(v) = css
        .get(&format!("{prefix}-bottom"))
        .and_then(|s| parse_css_px_dimension(s))
    {
        insets.bottom = v as f32;
    }
    if let Some(v) = css
        .get(&format!("{prefix}-left"))
        .and_then(|s| parse_css_px_dimension(s))
    {
        insets.left = v as f32;
    }
    insets
}

fn resolve_horizontal_align(node: &DomNode, css: &HashMap<String, String>) -> HorizontalAlign {
    if node.tag_name() == Some("center") {
        return HorizontalAlign::Center;
    }
    let val = css
        .get("text-align")
        .map(String::as_str)
        .or_else(|| node.attr("align"))
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match val.as_str() {
        "center" => HorizontalAlign::Center,
        "right" | "end" => HorizontalAlign::End,
        _ => HorizontalAlign::Start,
    }
}

fn resolve_vertical_align(node: &DomNode, css: &HashMap<String, String>) -> VerticalAlign {
    let val = css
        .get("vertical-align")
        .map(String::as_str)
        .or_else(|| node.attr("valign"))
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match val.as_str() {
        "middle" | "center" => VerticalAlign::Middle,
        "bottom" => VerticalAlign::Bottom,
        _ => VerticalAlign::Top,
    }
}

fn apply_inline_text_style(
    ctx: &mut CompileContext<'_>,
    tag: &str,
    node: &DomNode,
    css: &HashMap<String, String>,
) {
    match tag {
        "strong" | "b" => ctx.inherited_text.bold = true,
        "em" | "i" => ctx.inherited_text.italic = true,
        "u" => ctx.inherited_text.underline = true,
        "s" | "del" | "strike" => ctx.inherited_text.strikethrough = true,
        "code" | "pre" | "tt" | "kbd" => ctx.inherited_text.monospace = true,
        _ => {}
    }

    if let Some(weight) = css.get("font-weight") {
        let w = weight.trim().to_ascii_lowercase();
        if w == "bold" || w == "bolder" || w.parse::<u16>().is_ok_and(|n| n >= 600) {
            ctx.inherited_text.bold = true;
        }
    }
    if let Some(style) = css.get("font-style")
        && (style.trim().eq_ignore_ascii_case("italic")
            || style.trim().eq_ignore_ascii_case("oblique"))
    {
        ctx.inherited_text.italic = true;
    }
    if let Some(dec) = css.get("text-decoration") {
        let dl = dec.to_ascii_lowercase();
        if dl.contains("underline") {
            ctx.inherited_text.underline = true;
        }
        if dl.contains("line-through") {
            ctx.inherited_text.strikethrough = true;
        }
    }
    if let Some(size) = css.get("font-size").and_then(|v| parse_css_px_dimension(v)) {
        ctx.inherited_text.font_size_pt = Some((size as f32).clamp(9.0, 48.0));
    }
    if let Some(raw_fg) = css
        .get("color")
        .map(String::as_str)
        .or_else(|| node.attr("color"))
        .and_then(parse_css_color)
    {
        ctx.inherited_text.color = Some(ctx.resolve_color(raw_fg, ColorRole::Text, ctx.parent_bg));
    } else if ctx.inherited_text.color.is_none() {
        ctx.inherited_text.color = Some(ctx.default_text_color());
    }
    if let Some(raw_bg) = css.get("background-color").and_then(|v| parse_css_color(v)) {
        let adapted = ctx.resolve_color(raw_bg, ColorRole::Surface, ctx.default_canvas_bg());
        ctx.inherited_text.background = Some(adapted);
    }
}

fn collapse_inline_text(raw: &str) -> String {
    let has_leading_ws = raw.starts_with(char::is_whitespace);
    let has_trailing_ws = raw.ends_with(char::is_whitespace);
    let collapsed = collapse_whitespace(raw);
    if collapsed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(collapsed.len() + 2);
    if has_leading_ws {
        out.push(' ');
    }
    out.push_str(&collapsed);
    if has_trailing_ws {
        out.push(' ');
    }
    out
}
