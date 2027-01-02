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
    classify_image_treatment, contrast_ratio, detect_surface_hint, ensure_text_contrast,
    is_saturated_cta_color, parse_css_color,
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

#[derive(Debug, Clone)]
struct AncestorElem {
    tag: String,
    id: Option<String>,
    classes: Vec<String>,
}

impl AncestorElem {
    fn from_node(node: &DomNode) -> Option<Self> {
        let tag = node.tag_name()?.to_ascii_lowercase();
        let id = node
            .attr("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let classes = node
            .attr("class")
            .map(|c| c.split_whitespace().map(str::to_ascii_lowercase).collect())
            .unwrap_or_default();
        Some(Self { tag, id, classes })
    }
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
    inherited_align: HorizontalAlign,
    quote_depth: u8,
    active_link: Option<(String, Option<PhishingAlert>)>,
    ancestors: Vec<AncestorElem>,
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

    fn push_ancestor(&mut self, node: &DomNode) {
        if let Some(anc) = AncestorElem::from_node(node) {
            self.ancestors.push(anc);
        }
    }

    fn with_ancestor(&self, node: &DomNode) -> Self {
        let mut next = self.clone();
        next.push_ancestor(node);
        next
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

    let body_id = find_body_node(&sanitized.dom).unwrap_or_else(|| sanitized.dom.root());
    let mut pre_body_ancestors = Vec::new();
    let mut cur_parent = sanitized.dom.get(body_id).and_then(|n| n.parent);
    let mut guard = 0usize;
    while let Some(pid) = cur_parent {
        guard += 1;
        if guard > MAX_COMPILE_DEPTH {
            break;
        }
        let Some(pnode) = sanitized.dom.get(pid) else {
            break;
        };
        if let Some(anc) = AncestorElem::from_node(pnode) {
            pre_body_ancestors.push(anc);
        }
        cur_parent = pnode.parent;
    }
    pre_body_ancestors.reverse();

    let mut ctx = CompileContext {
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
        inherited_align: HorizontalAlign::Start,
        quote_depth: 0,
        active_link: None,
        ancestors: pre_body_ancestors,
    };

    let mut body_align = HorizontalAlign::Start;
    if let Some(body_node) = sanitized.dom.get(body_id)
        && let Some(body_tag) = body_node.tag_name()
    {
        let body_css = resolved_css_props(&ctx, body_node);
        body_align =
            resolve_horizontal_align_with_inherited(body_node, &body_css, HorizontalAlign::Start);
        ctx.inherited_align = body_align;
        apply_inline_text_style(&mut ctx, body_tag, body_node, &body_css);
        ctx.push_ancestor(body_node);
    }

    let mut nodes = compile_children(&ctx, body_id, 0, body_align);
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

struct InlineFlowItem {
    node: NshEmailNode,
    unwrapped_icon: Option<NshEmailNode>,
}

fn compile_children(
    ctx: &CompileContext<'_>,
    parent: NodeId,
    depth: usize,
    parent_align: HorizontalAlign,
) -> Vec<NshEmailNode> {
    if depth >= MAX_COMPILE_DEPTH {
        return Vec::new();
    }
    let Some(node) = ctx.dom.get(parent) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut pending_runs: Vec<RichTextRun> = Vec::new();
    let mut pending_inline_flow: Vec<InlineFlowItem> = Vec::new();

    for &child_id in &node.children {
        let Some(child) = ctx.dom.get(child_id) else {
            continue;
        };
        match &child.kind {
            DomNodeKind::Text(raw) => {
                let text = collapse_inline_text(raw);
                if !text.is_empty() {
                    flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
                    let style = ctx.inherited_text.clone();
                    if let Some((href, alert)) = &ctx.active_link {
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
                    // Special case: CTA button link or standalone image becomes a block-level or
                    // inline-flowing icon node.
                    if tag == "img" {
                        flush_pending_runs(&mut pending_runs, parent_align, &mut out);
                        let img_css = resolved_css_props(ctx, child);
                        if let Some(img_node) = compile_image_node(ctx, child_id, &img_css) {
                            if is_inline_flowing_image(&img_css, None, &img_node) {
                                pending_inline_flow.push(InlineFlowItem {
                                    node: img_node,
                                    unwrapped_icon: None,
                                });
                            } else {
                                flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
                                out.push(img_node);
                            }
                        }
                        continue;
                    }
                    if tag == "a" {
                        if let Some(cta) = try_compile_cta_button(ctx, child_id) {
                            flush_pending_runs(&mut pending_runs, parent_align, &mut out);
                            flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
                            out.push(cta);
                            continue;
                        }
                        if contains_only_image(ctx.dom, child_id) {
                            flush_pending_runs(&mut pending_runs, parent_align, &mut out);
                            let a_css = resolved_css_props(ctx, child);
                            if a_css
                                .get("display")
                                .is_some_and(|v| v.eq_ignore_ascii_case("none"))
                            {
                                continue;
                            }
                            let href = child.attr("href").map(ToString::to_string);
                            let alert = phishing_alert_for_node(ctx, child);
                            let mut sub_ctx = ctx.with_ancestor(child);
                            sub_ctx.active_link = href.map(|h| (h, alert));
                            for &gc_id in &child.children {
                                let Some(gc) = ctx.dom.get(gc_id) else {
                                    continue;
                                };
                                if gc.tag_name() == Some("img") {
                                    let img_css = resolved_css_props(&sub_ctx, gc);
                                    if let Some(img_node) =
                                        compile_image_node(&sub_ctx, gc_id, &img_css)
                                    {
                                        if is_inline_flowing_image(
                                            &img_css,
                                            Some(&a_css),
                                            &img_node,
                                        ) {
                                            pending_inline_flow.push(InlineFlowItem {
                                                node: img_node,
                                                unwrapped_icon: None,
                                            });
                                        } else {
                                            flush_inline_flow(
                                                &mut pending_inline_flow,
                                                parent_align,
                                                &mut out,
                                            );
                                            out.push(img_node);
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    if pending_inline_flow.is_empty() {
                        collect_inline_runs(ctx, child_id, depth + 1, &mut pending_runs);
                    } else {
                        let mut tmp_runs = Vec::new();
                        collect_inline_runs(ctx, child_id, depth + 1, &mut tmp_runs);
                        if tmp_runs.iter().any(|r| !r.text.trim().is_empty()) {
                            flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
                            pending_runs.extend(tmp_runs);
                        }
                    }
                } else {
                    flush_pending_runs(&mut pending_runs, parent_align, &mut out);
                    let child_css = resolved_css_props(ctx, child);
                    if let Some(block_node) =
                        compile_block_element(ctx, child_id, &child_css, depth + 1)
                    {
                        let unwrapped_icon =
                            extract_single_cell_unstyled_blob_image(&block_node).cloned();
                        let is_small_icon_table = tag == "table"
                            && unwrapped_icon
                                .as_ref()
                                .is_some_and(is_small_icon_blob_image);
                        let flows_inline =
                            is_inline_flowing_block(tag, child, &child_css) || is_small_icon_table;
                        if flows_inline {
                            pending_inline_flow.push(InlineFlowItem {
                                node: block_node,
                                unwrapped_icon,
                            });
                        } else {
                            flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
                            out.push(block_node);
                        }
                    }
                }
            }
            DomNodeKind::Document | DomNodeKind::DocumentFragment => {
                flush_pending_runs(&mut pending_runs, parent_align, &mut out);
                flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
                out.extend(compile_children(ctx, child_id, depth + 1, parent_align));
            }
        }
    }

    flush_pending_runs(&mut pending_runs, parent_align, &mut out);
    flush_inline_flow(&mut pending_inline_flow, parent_align, &mut out);
    out
}

fn flush_inline_flow(
    items: &mut Vec<InlineFlowItem>,
    align: HorizontalAlign,
    out: &mut Vec<NshEmailNode>,
) {
    if items.is_empty() {
        return;
    }
    let taken = std::mem::take(items);
    if taken.len() == 1 {
        if let Some(single) = taken.into_iter().next() {
            out.push(single.node);
        }
        return;
    }
    let children: Vec<NshEmailNode> = taken
        .into_iter()
        .map(|item| item.unwrapped_icon.unwrap_or(item.node))
        .collect();
    out.push(NshEmailNode::Flex {
        direction: FlexDirection::Row,
        style: BoxStyle {
            align,
            gap: 12.0,
            ..BoxStyle::default()
        },
        children,
    });
}

fn is_inline_flowing_image(
    img_css: &HashMap<String, String>,
    link_css: Option<&HashMap<String, String>>,
    node: &NshEmailNode,
) -> bool {
    let is_block = |css: &HashMap<String, String>| {
        css.get("display")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("block"))
    };
    if is_block(img_css) || link_css.is_some_and(is_block) {
        return false;
    }
    match node {
        NshEmailNode::BlobImage {
            width_px,
            height_px,
            ..
        } => width_px.is_none_or(|w| w <= 180) && height_px.is_none_or(|h| h <= 120),
        _ => false,
    }
}

fn is_small_icon_blob_image(node: &NshEmailNode) -> bool {
    match node {
        NshEmailNode::BlobImage {
            width_px,
            height_px,
            ..
        } => match (*width_px, *height_px) {
            (Some(w), Some(h)) => w <= 64 && h <= 64,
            (Some(w), None) => w <= 64,
            (None, Some(h)) => h <= 64,
            (None, None) => false,
        },
        _ => false,
    }
}

fn is_full_width_container(node: &DomNode, css: &HashMap<String, String>) -> bool {
    if let Some(w_attr) = node.attr("width") {
        let wt = w_attr.trim();
        if wt == "100%" || parse_css_px_dimension(wt).is_some_and(|px| px > 320) {
            return true;
        }
    }
    if let Some(w_css) = css.get("width") {
        let wt = w_css.trim();
        if wt == "100%" || parse_css_px_dimension(wt).is_some_and(|px| px > 320) {
            return true;
        }
    }
    false
}

fn is_inline_flowing_block(tag: &str, node: &DomNode, css: &HashMap<String, String>) -> bool {
    if let Some(disp) = css.get("display") {
        let d = disp.trim().to_ascii_lowercase();
        if matches!(
            d.as_str(),
            "inline" | "inline-block" | "inline-table" | "inline-flex"
        ) {
            return true;
        }
    }
    if let Some(fl) = css.get("float") {
        let f = fl.trim().to_ascii_lowercase();
        if matches!(f.as_str(), "left" | "right") && !is_full_width_container(node, css) {
            return true;
        }
    }
    if tag == "table"
        && let Some(align) = node.attr("align")
    {
        let a = align.trim().to_ascii_lowercase();
        if matches!(a.as_str(), "left" | "right") && !is_full_width_container(node, css) {
            return true;
        }
    }
    false
}

fn extract_single_cell_unstyled_blob_image(node: &NshEmailNode) -> Option<&NshEmailNode> {
    match node {
        NshEmailNode::BlobImage { .. } => Some(node),
        NshEmailNode::Flex {
            style, children, ..
        } if children.len() == 1 && style.background.is_none() && style.border_width_px == 0.0 => {
            extract_single_cell_unstyled_blob_image(&children[0])
        }
        NshEmailNode::Grid {
            columns: 1,
            rows: 1,
            style,
            cells,
            ..
        } if cells.len() == 1
            && style.background.is_none()
            && style.border_width_px == 0.0
            && cells[0].style.background.is_none()
            && cells[0].style.border_width_px == 0.0
            && cells[0].children.len() == 1 =>
        {
            extract_single_cell_unstyled_blob_image(&cells[0].children[0])
        }
        _ => None,
    }
}

fn flush_pending_runs(
    runs: &mut Vec<RichTextRun>,
    align: HorizontalAlign,
    out: &mut Vec<NshEmailNode>,
) {
    if runs.is_empty() {
        return;
    }
    let mut taken = std::mem::take(runs);
    normalize_rich_text_runs(&mut taken, false);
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

fn normalize_rich_text_runs(runs: &mut Vec<RichTextRun>, preserve_whitespace: bool) {
    if preserve_whitespace {
        return;
    }
    let mut at_line_start = true;
    let mut prev_ended_with_space = false;

    for run in runs.iter_mut() {
        if run.text == "\n" {
            at_line_start = true;
            prev_ended_with_space = false;
            continue;
        }
        if at_line_start || prev_ended_with_space {
            let trimmed = run.text.trim_start_matches([' ', '\t']);
            if trimmed.len() != run.text.len() {
                run.text = trimmed.to_string();
            }
        }
        if run.text.contains('\n') {
            let mut cleaned = String::with_capacity(run.text.len());
            for (idx, seg) in run.text.split('\n').enumerate() {
                if idx > 0 {
                    let trimmed_prev_len = cleaned.trim_end_matches([' ', '\t']).len();
                    cleaned.truncate(trimmed_prev_len);
                    cleaned.push('\n');
                    cleaned.push_str(seg.trim_start_matches([' ', '\t']));
                } else {
                    cleaned.push_str(seg);
                }
            }
            run.text = cleaned;
        }
        if !run.text.is_empty() {
            at_line_start = run.text.ends_with('\n');
            prev_ended_with_space = !at_line_start && run.text.ends_with([' ', '\t']);
        }
    }

    runs.retain(|r| !r.text.is_empty());

    let len = runs.len();
    for idx in 0..len {
        let before_newline_or_end = idx + 1 == len || runs[idx + 1].text.starts_with('\n');
        if before_newline_or_end && runs[idx].text != "\n" {
            let trimmed_len = runs[idx].text.trim_end_matches([' ', '\t']).len();
            if trimmed_len != runs[idx].text.len() {
                runs[idx].text.truncate(trimmed_len);
            }
        }
    }
    runs.retain(|r| !r.text.is_empty());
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
                let style = ctx.inherited_text.clone();
                if let Some((href, alert)) = &ctx.active_link {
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

            let mut next_ctx = ctx.with_ancestor(node);
            let is_link = tag == "a" && node.attr("href").is_some();
            if is_link && let Some(href) = node.attr("href") {
                let alert = phishing_alert_for_node(ctx, node);
                next_ctx.active_link = Some((href.to_string(), alert));
                next_ctx.inherited_text.underline = true;
            }

            apply_inline_text_style(&mut next_ctx, tag, node, &css);

            if is_link && !css.contains_key("color") && node.attr("color").is_none() {
                next_ctx.inherited_text.color = None;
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
    css: &HashMap<String, String>,
    depth: usize,
) -> Option<NshEmailNode> {
    if depth >= MAX_COMPILE_DEPTH {
        return None;
    }
    let node = ctx.dom.get(id)?;
    let DomNodeKind::Element { tag, .. } = &node.kind else {
        return None;
    };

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
        "table" => compile_table_to_grid(ctx, id, css, depth),
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            let level = tag.as_bytes()[1].saturating_sub(b'0').clamp(1, 6);
            let mut next_ctx = ctx.with_ancestor(node);
            next_ctx.inherited_text.bold = true;
            next_ctx.inherited_text.font_size_pt = Some(match level {
                1 => 24.0,
                2 => 20.0,
                3 => 17.0,
                4 => 15.0,
                5 => 13.5,
                _ => 12.5,
            });
            let align = resolve_horizontal_align_with_inherited(node, css, ctx.inherited_align);
            next_ctx.inherited_align = align;
            apply_inline_text_style(&mut next_ctx, tag, node, css);
            let mut runs = Vec::new();
            for &c in &node.children {
                collect_inline_runs(&next_ctx, c, depth + 1, &mut runs);
            }
            normalize_rich_text_runs(&mut runs, false);
            if runs.is_empty() {
                return None;
            }
            Some(NshEmailNode::RichText {
                heading_level: Some(level),
                align,
                runs,
            })
        }
        "p" | "pre" => {
            let mut next_ctx = ctx.with_ancestor(node);
            if tag == "pre" {
                next_ctx.inherited_text.monospace = true;
            }
            let align = resolve_horizontal_align_with_inherited(node, css, ctx.inherited_align);
            next_ctx.inherited_align = align;
            apply_inline_text_style(&mut next_ctx, tag, node, css);
            let mut runs = Vec::new();
            for &c in &node.children {
                collect_inline_runs(&next_ctx, c, depth + 1, &mut runs);
            }
            normalize_rich_text_runs(&mut runs, tag == "pre");
            let has_text = runs.iter().any(|r| !r.text.trim().is_empty());
            if has_text {
                return Some(NshEmailNode::RichText {
                    heading_level: None,
                    align,
                    runs,
                });
            }
            // Paragraph containing an image or nested block (common in email templates).
            let children = compile_children(&next_ctx, id, depth + 1, align);
            if children.len() == 1 {
                return children.into_iter().next();
            }
            if !children.is_empty() {
                return Some(NshEmailNode::Flex {
                    direction: FlexDirection::Column,
                    style: resolve_box_style(ctx, node, css, ColorRole::Surface),
                    children,
                });
            }
            None
        }
        "blockquote" => {
            let mut next_ctx = ctx.with_ancestor(node);
            next_ctx.quote_depth = next_ctx.quote_depth.saturating_add(1).min(8);
            let align = resolve_horizontal_align_with_inherited(node, css, ctx.inherited_align);
            next_ctx.inherited_align = align;
            let children = compile_children(&next_ctx, id, depth + 1, align);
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
            let list_ctx = ctx.with_ancestor(node);
            let mut items = Vec::new();
            for &c in &node.children {
                if let Some(li_node) = ctx.dom.get(c)
                    && li_node.tag_name() == Some("li")
                {
                    let li_css = resolved_css_props(&list_ctx, li_node);
                    let mut li_ctx = list_ctx.with_ancestor(li_node);
                    let li_align = resolve_horizontal_align_with_inherited(
                        li_node,
                        &li_css,
                        list_ctx.inherited_align,
                    );
                    li_ctx.inherited_align = li_align;
                    apply_inline_text_style(&mut li_ctx, "li", li_node, &li_css);
                    let item_nodes = compile_children(&li_ctx, c, depth + 1, li_align);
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
            let box_style = resolve_box_style(ctx, node, css, ColorRole::Surface);
            let mut next_ctx = ctx.with_ancestor(node);
            next_ctx.inherited_align = box_style.align;
            if let Some(bg) = box_style.background
                && bg.a >= 180
            {
                next_ctx.parent_bg = bg;
            }
            apply_inline_text_style(&mut next_ctx, tag, node, css);
            if let Some(tc) = box_style.text_color {
                next_ctx.inherited_text.color = Some(tc);
            }
            let children = compile_children(&next_ctx, id, depth + 1, box_style.align);
            if children.is_empty() {
                return None;
            }
            // Collapse redundant unstyled single-child wrapper <div>s to keep AST lean.
            let is_unstyled = box_style.background.is_none()
                && box_style.border_width_px == 0.0
                && box_style.padding == EdgeInsets::default()
                && box_style.width_px.is_none()
                && box_style.max_width_px.is_none()
                && box_style.align == ctx.inherited_align;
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

    let mut row_nodes: Vec<(Option<NodeId>, NodeId)> = Vec::new();
    collect_table_rows(ctx.dom, table_id, &mut row_nodes);
    if row_nodes.is_empty() {
        return None;
    }

    let table_bg = table_style
        .background
        .filter(|c| c.a >= 180)
        .unwrap_or(ctx.parent_bg);

    let mut table_ctx = ctx.with_ancestor(table_node);
    // In HTML/CSS, `<table align="center">` centers the table box without centering cell text;
    // only an explicit CSS `text-align` on `<table>` propagates into descendant cells.
    if let Some(ta) = table_css
        .get("text-align")
        .and_then(|v| parse_horizontal_align_keyword(v))
    {
        table_ctx.inherited_align = ta;
    }

    // Check single-cell colored CTA button table idiom:
    // `<table style="background-color:#FF0000; border-radius:4px"><tr><td><a ...>Watch</a></td></tr></table>`
    // or `<table><tr><td bgcolor="#2563eb"><a href="...">Confirm</a></td></tr></table>`
    if row_nodes.len() == 1 {
        let (section_id, tr_id) = row_nodes[0];
        let first_row_cells = collect_row_cells(ctx.dom, tr_id);
        if first_row_cells.len() == 1 {
            let mut cta_ctx = table_ctx.clone();
            if let Some(sec_node) = section_id.and_then(|sid| ctx.dom.get(sid)) {
                cta_ctx.push_ancestor(sec_node);
            }
            if let Some(tr_node) = ctx.dom.get(tr_id) {
                cta_ctx.push_ancestor(tr_node);
            }
            if let Some(cta) =
                try_compile_table_cell_cta(&cta_ctx, table_node, table_css, first_row_cells[0])
            {
                return Some(cta);
            }
        }
    }

    table_ctx.parent_bg = table_bg;
    apply_inline_text_style(&mut table_ctx, "table", table_node, table_css);

    let total_declared_rows = row_nodes.len().min(usize::from(MAX_ROWSPAN)) as u16;
    let mut occupied: Vec<Vec<bool>> = Vec::new();
    let mut cells: Vec<GridCell> = Vec::new();
    let mut max_cols: u16 = 0;
    let mut max_rows: u16 = 0;

    for (row_idx_usize, &(section_id, tr_id)) in
        row_nodes.iter().take(usize::from(MAX_ROWSPAN)).enumerate()
    {
        let row_idx = row_idx_usize as u16;
        let cell_ids = collect_row_cells(ctx.dom, tr_id);

        let mut sec_ctx = table_ctx.clone();
        if let Some(sec_node) = section_id.and_then(|sid| ctx.dom.get(sid)) {
            sec_ctx.push_ancestor(sec_node);
        }

        let (tr_bg, tr_ctx) = if let Some(tr_node) = ctx.dom.get(tr_id) {
            let tr_css = resolved_css_props(&sec_ctx, tr_node);
            let bg = extract_raw_background(tr_node, &tr_css)
                .map(|c| sec_ctx.resolve_color(c, ColorRole::Surface, table_bg))
                .unwrap_or(table_bg);
            let mut next = sec_ctx.with_ancestor(tr_node);
            next.parent_bg = bg;
            next.inherited_align =
                resolve_horizontal_align_with_inherited(tr_node, &tr_css, sec_ctx.inherited_align);
            apply_inline_text_style(&mut next, "tr", tr_node, &tr_css);
            (bg, next)
        } else {
            (table_bg, sec_ctx)
        };

        let mut col_cursor: u16 = 0;
        for cell_id in cell_ids {
            let Some(cell_node) = ctx.dom.get(cell_id) else {
                continue;
            };
            let cell_css = resolved_css_props(&tr_ctx, cell_node);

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

            let mut cell_style =
                resolve_box_style(&tr_ctx, cell_node, &cell_css, ColorRole::Surface);
            if cell_style.padding == EdgeInsets::default() && cell_padding_px > 0.0 {
                cell_style.padding = EdgeInsets::all(cell_padding_px);
            }

            let mut cell_ctx = tr_ctx.with_ancestor(cell_node);
            cell_ctx.inherited_align = cell_style.align;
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

            let children = compile_children(&cell_ctx, cell_id, depth + 1, cell_style.align);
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

fn collect_table_rows(dom: &DomTree, table_id: NodeId, out: &mut Vec<(Option<NodeId>, NodeId)>) {
    let Some(table) = dom.get(table_id) else {
        return;
    };
    for &c in &table.children {
        match dom.get(c).and_then(DomNode::tag_name) {
            Some("tr") => out.push((None, c)),
            Some("thead" | "tbody" | "tfoot") => {
                if let Some(section) = dom.get(c) {
                    for &sc in &section.children {
                        if dom.get(sc).and_then(DomNode::tag_name) == Some("tr") {
                            out.push((Some(c), sc));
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

fn resolve_cta_foreground(raw_fg: Srgb, bg: Srgb, min_contrast: f64) -> Srgb {
    // Preserve explicit/white button foregrounds that meet WCAG AA large/bold UI contrast (>= 3.0),
    // such as pure white on YouTube red (#FF0000), while still enforcing strict WCAG AA text
    // contrast when the authored pairing is illegible (e.g. white on bright yellow).
    if contrast_ratio(raw_fg.composite_over(bg), bg) >= 3.0 {
        raw_fg
    } else {
        ensure_text_contrast(raw_fg, bg, min_contrast)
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
    let fg = resolve_cta_foreground(raw_fg, bg, ctx.options.dark_theme.min_text_contrast);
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

fn try_compile_table_cell_cta(
    ctx: &CompileContext<'_>,
    table_node: &DomNode,
    table_css: &HashMap<String, String>,
    td_id: NodeId,
) -> Option<NshEmailNode> {
    let td = ctx.dom.get(td_id)?;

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

    let td_css = resolved_css_props(ctx, td);
    let td_ctx = ctx.with_ancestor(td);
    let a_css = resolved_css_props(&td_ctx, a_node);

    let raw_bg = extract_raw_background(td, &td_css)
        .or_else(|| extract_raw_background(table_node, table_css))
        .or_else(|| extract_raw_background(a_node, &a_css))?;
    if !is_saturated_cta_color(raw_bg) {
        return None;
    }

    let bg = ctx.resolve_color(raw_bg, ColorRole::AccentCta, ctx.parent_bg);
    let raw_fg = a_css
        .get("color")
        .or_else(|| td_css.get("color"))
        .or_else(|| table_css.get("color"))
        .and_then(|v| parse_css_color(v))
        .unwrap_or(Srgb::rgb(255, 255, 255));
    let fg = resolve_cta_foreground(raw_fg, bg, ctx.options.dark_theme.min_text_contrast);
    let radius = td_css
        .get("border-radius")
        .or_else(|| table_css.get("border-radius"))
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

fn compile_image_node(
    ctx: &CompileContext<'_>,
    img_id: NodeId,
    css: &HashMap<String, String>,
) -> Option<NshEmailNode> {
    if css
        .get("display")
        .is_some_and(|v| v.eq_ignore_ascii_case("none"))
    {
        return None;
    }
    let node = ctx.dom.get(img_id)?;
    let src = node.attr("src")?;
    let image_id = node
        .attr("data-ecclesia-img-id")
        .unwrap_or("img-0")
        .to_string();
    let alt = node.attr("alt").unwrap_or("").to_string();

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

/// Maximum number of compound selector segments allowed in a single CSS selector.
const MAX_SELECTOR_COMPOUNDS: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Combinator {
    Descendant,
    Child,
}

#[derive(Debug, Clone)]
struct CompoundSelector {
    tag: Option<String>,
    ids: Vec<String>,
    classes: Vec<String>,
    pseudo_count: u16,
}

impl CompoundSelector {
    fn matches(&self, elem: &AncestorElem) -> bool {
        if let Some(ref tag) = self.tag
            && elem.tag != *tag
        {
            return false;
        }
        for id in &self.ids {
            if elem.id.as_deref() != Some(id.as_str()) {
                return false;
            }
        }
        for cls in &self.classes {
            if !elem.classes.iter().any(|c| c == cls) {
                return false;
            }
        }
        true
    }
}

fn is_valid_css_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_compound_selector(raw: &str) -> Option<CompoundSelector> {
    let part = raw.trim().to_ascii_lowercase();
    if part.is_empty()
        || part.contains("::")
        || part.contains([
            '[', ']', '(', ')', ',', '+', '~', '"', '\'', '\\', ';', '{', '}',
        ])
    {
        return None;
    }

    let (base, pseudo_count) = if let Some((b, rest)) = part.split_once(':') {
        let mut count = 0u16;
        for pseudo in rest.split(':') {
            if pseudo == "link" || pseudo == "any-link" {
                count = count.saturating_add(1);
            } else {
                // Ignore interactive, stateful, structural, or pseudo-element selectors
                // (`:hover`, `:visited`, `:active`, `:focus`, `:before`, `:after`, etc.).
                return None;
            }
        }
        (b, count)
    } else {
        (part.as_str(), 0)
    };

    if base.is_empty() {
        return (pseudo_count > 0).then_some(CompoundSelector {
            tag: None,
            ids: Vec::new(),
            classes: Vec::new(),
            pseudo_count,
        });
    }

    let mut tag: Option<String> = None;
    let mut ids = Vec::new();
    let mut classes = Vec::new();
    let bytes = base.as_bytes();
    let mut i = 0usize;

    // Optional leading tag or universal `*` selector.
    if bytes[0] != b'#' && bytes[0] != b'.' {
        while i < bytes.len() && bytes[i] != b'#' && bytes[i] != b'.' {
            i += 1;
        }
        let head = &base[..i];
        if head != "*" {
            if !is_valid_css_ident(head) {
                return None;
            }
            tag = Some(head.to_string());
        }
    }

    while i < bytes.len() {
        let prefix = bytes[i];
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i] != b'#' && bytes[i] != b'.' {
            i += 1;
        }
        let ident = &base[start..i];
        if !is_valid_css_ident(ident) {
            return None;
        }
        match prefix {
            b'#' => ids.push(ident.to_string()),
            b'.' => classes.push(ident.to_string()),
            _ => return None,
        }
    }

    Some(CompoundSelector {
        tag,
        ids,
        classes,
        pseudo_count,
    })
}

fn parse_complex_selector(selector: &str) -> Option<(Vec<CompoundSelector>, Vec<Combinator>)> {
    let trimmed = selector.trim();
    if trimmed.is_empty() || trimmed.contains(['+', '~', '[', ']']) {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut compounds = Vec::new();
    let mut combinators = Vec::new();

    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
            i += 1;
        }
        if i == start {
            return None;
        }
        let compound = parse_compound_selector(&trimmed[start..i])?;
        compounds.push(compound);
        if compounds.len() > MAX_SELECTOR_COMPOUNDS {
            return None;
        }

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            combinators.push(Combinator::Child);
        } else {
            combinators.push(Combinator::Descendant);
        }
    }

    Some((compounds, combinators))
}

fn match_ancestors_rtl(
    compounds: &[CompoundSelector],
    combinators: &[Combinator],
    comp_idx: usize,
    remaining_ancestors: &[AncestorElem],
) -> bool {
    let combinator = combinators[comp_idx];
    let needed = &compounds[comp_idx];
    match combinator {
        Combinator::Child => {
            let Some((parent, rest)) = remaining_ancestors.split_last() else {
                return false;
            };
            if !needed.matches(parent) {
                return false;
            }
            if comp_idx == 0 {
                true
            } else {
                match_ancestors_rtl(compounds, combinators, comp_idx - 1, rest)
            }
        }
        Combinator::Descendant => {
            let has_left_child_comb = combinators[..comp_idx].contains(&Combinator::Child);
            for idx in (0..remaining_ancestors.len()).rev() {
                if needed.matches(&remaining_ancestors[idx]) {
                    if comp_idx == 0 {
                        return true;
                    }
                    if match_ancestors_rtl(
                        compounds,
                        combinators,
                        comp_idx - 1,
                        &remaining_ancestors[..idx],
                    ) {
                        return true;
                    }
                    // When all remaining combinators to the left are descendant combinators,
                    // any shallower match gives a strict subset of ancestors and cannot succeed.
                    if !has_left_child_comb {
                        return false;
                    }
                }
            }
            false
        }
    }
}

/// Matches a CSS selector (compound, descendant `A B`, direct child `A > B`) right-to-left and
/// returns its CSS specificity `(id_count, class_count, tag_count)` when matched.
fn match_css_selector(
    selector: &str,
    target: &AncestorElem,
    ancestors: &[AncestorElem],
) -> Option<(u16, u16, u16)> {
    let (compounds, combinators) = parse_complex_selector(selector)?;
    let last = compounds.last()?;
    if !last.matches(target) {
        return None;
    }
    if compounds.len() > 1
        && !match_ancestors_rtl(&compounds, &combinators, compounds.len() - 2, ancestors)
    {
        return None;
    }
    let mut id_count = 0u16;
    let mut class_count = 0u16;
    let mut tag_count = 0u16;
    for comp in &compounds {
        id_count = id_count.saturating_add(comp.ids.len().min(usize::from(u16::MAX)) as u16);
        class_count = class_count
            .saturating_add(comp.classes.len().min(usize::from(u16::MAX)) as u16)
            .saturating_add(comp.pseudo_count);
        if comp.tag.is_some() {
            tag_count = tag_count.saturating_add(1);
        }
    }
    Some((id_count, class_count, tag_count))
}

fn strip_css_important(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(bang_idx) = trimmed.rfind('!')
        && trimmed[bang_idx + 1..]
            .trim()
            .eq_ignore_ascii_case("important")
    {
        return (trimmed[..bang_idx].trim_end(), true);
    }
    (trimmed, false)
}

/// Resolves matched `<style>` rules ordered by CSS specificity `(id, class, tag, rule_order)`
/// overlaid with inline `style="..."` declarations (respecting `!important` precedence).
fn resolved_css_props(ctx: &CompileContext<'_>, node: &DomNode) -> HashMap<String, String> {
    let mut props = HashMap::new();
    let Some(target) = AncestorElem::from_node(node) else {
        return props;
    };

    let mut matched_rules: Vec<((u16, u16, u16, usize), &CssStyleRule)> = Vec::new();
    for (rule_order, rule) in ctx.rules.iter().enumerate() {
        if rule.media_condition.is_some() {
            continue;
        }
        let mut best_spec: Option<(u16, u16, u16)> = None;
        for sel in &rule.selectors {
            if let Some(spec) = match_css_selector(sel, &target, &ctx.ancestors) {
                best_spec = Some(match best_spec {
                    Some(prev) => prev.max(spec),
                    None => spec,
                });
            }
        }
        if let Some((ids, classes, tags)) = best_spec {
            matched_rules.push(((ids, classes, tags, rule_order), rule));
        }
    }
    matched_rules.sort_by_key(|(spec, _)| *spec);

    let mut important_style_decls: Vec<(String, String)> = Vec::new();
    for (_, rule) in &matched_rules {
        for (k, v) in &rule.declarations {
            let (clean_val, is_important) = strip_css_important(v);
            if clean_val.is_empty() {
                continue;
            }
            if is_important {
                important_style_decls.push((k.clone(), clean_val.to_string()));
            } else {
                props.insert(k.clone(), clean_val.to_string());
            }
        }
    }

    let mut important_inline_decls: Vec<(String, String)> = Vec::new();
    if let Some(style_attr) = node.attr("style") {
        for decl in style_attr.split(';') {
            if let Some((k, v)) = decl.split_once(':') {
                let prop = k.trim().to_ascii_lowercase();
                let (clean_val, is_important) = strip_css_important(v);
                if !prop.is_empty() && !clean_val.is_empty() {
                    if is_important {
                        important_inline_decls.push((prop, clean_val.to_string()));
                    } else {
                        props.insert(prop, clean_val.to_string());
                    }
                }
            }
        }
    }

    for (k, v) in important_style_decls {
        props.insert(k, v);
    }
    for (k, v) in important_inline_decls {
        props.insert(k, v);
    }

    props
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

    let align = if node.tag_name() == Some("table") {
        resolve_explicit_horizontal_align(node, css).unwrap_or(HorizontalAlign::Start)
    } else {
        resolve_horizontal_align_with_inherited(node, css, ctx.inherited_align)
    };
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

fn parse_horizontal_align_keyword(raw: &str) -> Option<HorizontalAlign> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "center" => Some(HorizontalAlign::Center),
        "right" | "end" => Some(HorizontalAlign::End),
        "left" | "start" => Some(HorizontalAlign::Start),
        _ => None,
    }
}

fn resolve_explicit_horizontal_align(
    node: &DomNode,
    css: &HashMap<String, String>,
) -> Option<HorizontalAlign> {
    if node.tag_name() == Some("center") {
        return Some(HorizontalAlign::Center);
    }
    css.get("text-align")
        .map(String::as_str)
        .or_else(|| node.attr("align"))
        .and_then(parse_horizontal_align_keyword)
}

fn resolve_horizontal_align_with_inherited(
    node: &DomNode,
    css: &HashMap<String, String>,
    inherited: HorizontalAlign,
) -> HorizontalAlign {
    resolve_explicit_horizontal_align(node, css).unwrap_or(inherited)
}

fn parse_css_font_size_pt(raw: &str, parent_pt: f32) -> Option<f32> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let val = match trimmed.as_str() {
        "xx-small" => 9.0,
        "x-small" => 10.0,
        "small" => 12.0,
        "medium" => 14.0,
        "large" => 18.0,
        "x-large" => 24.0,
        "xx-large" => 32.0,
        _ => {
            if let Some(num) = trimmed.strip_suffix("px") {
                num.trim().parse::<f32>().ok()?
            } else if let Some(num) = trimmed.strip_suffix("pt") {
                num.trim().parse::<f32>().ok()? * (4.0 / 3.0)
            } else if let Some(num) = trimmed.strip_suffix("rem") {
                num.trim().parse::<f32>().ok()? * 16.0
            } else if let Some(num) = trimmed.strip_suffix("em") {
                num.trim().parse::<f32>().ok()? * parent_pt
            } else if let Some(num) = trimmed.strip_suffix('%') {
                (num.trim().parse::<f32>().ok()? / 100.0) * parent_pt
            } else {
                trimmed.parse::<f32>().ok()?
            }
        }
    };
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    Some(val.clamp(9.0, 48.0))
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
    let parent_size = ctx.inherited_text.font_size_pt.unwrap_or(14.0);
    match tag {
        "strong" | "b" => ctx.inherited_text.bold = true,
        "em" | "i" => ctx.inherited_text.italic = true,
        "u" => ctx.inherited_text.underline = true,
        "s" | "del" | "strike" => ctx.inherited_text.strikethrough = true,
        "code" | "pre" | "tt" | "kbd" => ctx.inherited_text.monospace = true,
        "small" => ctx.inherited_text.font_size_pt = Some((parent_size * 0.85).clamp(9.0, 48.0)),
        "big" => ctx.inherited_text.font_size_pt = Some((parent_size * 1.15).clamp(9.0, 48.0)),
        _ => {}
    }

    if let Some(weight) = css.get("font-weight") {
        let w = weight.trim().to_ascii_lowercase();
        if w == "bold" || w == "bolder" || w.parse::<u16>().is_ok_and(|n| n >= 600) {
            ctx.inherited_text.bold = true;
        } else if w == "normal" || w == "lighter" || w.parse::<u16>().is_ok_and(|n| n < 600) {
            ctx.inherited_text.bold = false;
        }
    }
    if let Some(style) = css.get("font-style") {
        let sl = style.trim().to_ascii_lowercase();
        if sl == "italic" || sl == "oblique" {
            ctx.inherited_text.italic = true;
        } else if sl == "normal" {
            ctx.inherited_text.italic = false;
        }
    }
    if let Some(dec) = css.get("text-decoration") {
        let dl = dec.to_ascii_lowercase();
        if dl.split_whitespace().any(|tok| tok == "none") {
            ctx.inherited_text.underline = false;
            ctx.inherited_text.strikethrough = false;
        } else {
            if dl.contains("underline") {
                ctx.inherited_text.underline = true;
            }
            if dl.contains("line-through") {
                ctx.inherited_text.strikethrough = true;
            }
        }
    }
    if let Some(size) = css
        .get("font-size")
        .and_then(|v| parse_css_font_size_pt(v, parent_size))
    {
        ctx.inherited_text.font_size_pt = Some(size);
    }
    if let Some(raw_fg) = css
        .get("color")
        .map(String::as_str)
        .or_else(|| node.attr("color"))
        .and_then(parse_css_color)
    {
        ctx.inherited_text.color = Some(ctx.resolve_color(raw_fg, ColorRole::Text, ctx.parent_bg));
    } else if ctx.inherited_text.color.is_none() && ctx.active_link.is_none() {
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
