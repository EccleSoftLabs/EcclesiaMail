//! HTML5 DOM parser (`html5ever`) and Layer 1 Privacy Shield.
//!
//! Parses untrusted commercial email HTML into a cycle-free, DoS-bounded arena DOM, strips
//! Microsoft Office MSO conditional comments and VML noise, removes active/prefetch elements and
//! event handlers, neutralizes tracking pixels and known tracker domains, strips tracking query
//! parameters, quarantines high-Shannon-entropy per-recipient image tokens, and performs UTS #39
//! Punycode and mixed-script homograph analysis using `idna`.

use std::borrow::Cow;
use std::cell::{Cell, Ref, RefCell};
use std::collections::HashMap;

use base64::Engine as _;
use html5ever::interface::{Attribute, ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::{LocalName, Namespace, ParseOpts, QualName, parse_document};
use idna::uts46::{AsciiDenyList, Hyphens, Uts46};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::css_scrubber::{CssScrubStats, CssStyleRule, scrub_inline_style, scrub_stylesheet};
use crate::transcode::{MAX_INPUT_BYTES, TranscodedImage, sanitize_image_bytes};

/// Hard node limit preventing DOM-bomb / billion-laughs memory exhaustion.
const MAX_DOM_NODES: usize = 100_000;

/// Hard tree-walk recursion limit preventing stack exhaustion on deeply nested HTML.
const MAX_WALK_DEPTH: usize = 128;

/// Shannon entropy threshold (bits/character) above which long opaque URL tokens are quarantined.
const HIGH_ENTROPY_BITS_PER_CHAR: f64 = 4.25;

/// Minimum opaque token length considered for per-recipient entropy quarantine.
const MIN_ENTROPY_TOKEN_LEN: usize = 24;

/// Index handle for a node inside [`DomTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeId(pub usize);

/// Kind of node stored in [`DomTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomNodeKind {
    /// Synthetic root document node.
    Document,
    /// Detached template document fragment.
    DocumentFragment,
    /// HTML element with lowercase tag name and sanitized `(name, value)` attributes.
    Element {
        /// Lowercase element local tag name (e.g. `"table"`, `"td"`, `"a"`).
        tag: String,
        /// Sanitized lowercase attribute pairs.
        attrs: Vec<(String, String)>,
    },
    /// Merged UTF-8 text node.
    Text(String),
}

/// A single node in the arena-allocated [`DomTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomNode {
    /// Node payload.
    pub kind: DomNodeKind,
    /// Optional parent node index.
    pub parent: Option<NodeId>,
    /// Ordered child node indices.
    pub children: Vec<NodeId>,
}

impl DomNode {
    /// Returns the attribute value for `name` (ASCII case-insensitive) if this is an element.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        match &self.kind {
            DomNodeKind::Element { attrs, .. } => attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str()),
            _ => None,
        }
    }

    /// Returns the lowercase tag name if this node is an element.
    #[must_use]
    pub fn tag_name(&self) -> Option<&str> {
        match &self.kind {
            DomNodeKind::Element { tag, .. } => Some(tag.as_str()),
            _ => None,
        }
    }
}

/// Owned, `Send + Sync`, cycle-free arena representation of a parsed HTML5 DOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomTree {
    /// Flat node storage; index `0` is always the [`DomNodeKind::Document`] root.
    pub nodes: Vec<DomNode>,
    /// Document quirks mode reported by `html5ever`.
    pub quirks_mode: bool,
}

impl DomTree {
    /// Returns the root document [`NodeId`].
    #[must_use]
    pub const fn root(&self) -> NodeId {
        NodeId(0)
    }

    /// Looks up a node by [`NodeId`].
    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&DomNode> {
        self.nodes.get(id.0)
    }

    /// Looks up a mutable node by [`NodeId`].
    #[must_use]
    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut DomNode> {
        self.nodes.get_mut(id.0)
    }

    /// Collects visible text inside `id`'s subtree with collapsed ASCII whitespace.
    #[must_use]
    pub fn collect_text(&self, id: NodeId) -> String {
        let mut buf = String::new();
        self.collect_text_inner(id, 0, &mut buf);
        collapse_whitespace(&buf)
    }

    fn collect_text_inner(&self, id: NodeId, depth: usize, out: &mut String) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        let Some(node) = self.get(id) else {
            return;
        };
        match &node.kind {
            DomNodeKind::Text(t) => {
                if !out.is_empty() && !out.ends_with(' ') && !t.starts_with(char::is_whitespace) {
                    out.push(' ');
                }
                out.push_str(t);
            }
            DomNodeKind::Element { tag, .. } => {
                if matches!(tag.as_str(), "style" | "script" | "head" | "title") {
                    return;
                }
                if tag == "br" {
                    out.push(' ');
                    return;
                }
                for &child in &node.children {
                    self.collect_text_inner(child, depth + 1, out);
                }
            }
            DomNodeKind::Document | DomNodeKind::DocumentFragment => {
                for &child in &node.children {
                    self.collect_text_inner(child, depth + 1, out);
                }
            }
        }
    }
}

/// Reason a remote image or beacon was blocked by Layer 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrackerBlockReason {
    /// Remote image declared `<= 2x2` pixel dimensions.
    TrackingPixel,
    /// Remote image was hidden via `display:none`, `visibility:hidden`, or `opacity:0`.
    HiddenImage,
    /// Host or URL path matched the embedded EasyPrivacy / Tracker Radar database.
    KnownTrackerHost,
    /// Disallowed URI scheme (`javascript:`, `vbscript:`, `data:image/svg+xml`, etc.).
    UnsafeScheme,
}

/// Record of a single neutralized tracking image or beacon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedTracker {
    /// Original blocked URL.
    pub url: String,
    /// Classification explaining why it was blocked.
    pub reason: TrackerBlockReason,
}

/// Remote image URL flagged as carrying a likely unique per-recipient tracking token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantinedUrl {
    /// Cleaned remote image URL.
    pub url: String,
    /// Computed Shannon entropy in bits per character for the highest-entropy token.
    pub entropy_bits_per_char: f64,
    /// Truncated sample of the high-entropy URL segment or query value.
    pub token_sample: String,
}

/// Classification of a detected phishing or spoofing anomaly on a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhishingReason {
    /// Punycode domain (`xn--...`) mixes scripts or impersonates an ASCII lookalike domain.
    PunycodeHomograph,
    /// Unicode domain mixes incompatible scripts (e.g. Cyrillic and Latin in one label).
    MixedScriptSpoof,
    /// URL embeds misleading `user@host` credentials to mask the true authority.
    AuthoritySpoof,
    /// Visible link text shows a different domain than the actual `href` destination.
    DisplayDomainMismatch,
}

/// Severity level for a [`PhishingAlert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertSeverity {
    /// Elevated caution warranted (e.g. valid IDN or minor mismatch).
    Medium,
    /// High-confidence spoofing or homograph attack.
    High,
}

/// Structured phishing or UTS #39 homograph alert surfaced in the email shield banner and link hover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishingAlert {
    /// Sanitized target URL.
    pub url: String,
    /// Raw ASCII/Punycode host from the URL.
    pub raw_host: String,
    /// Decoded Unicode host produced by UTS #46 `to_unicode`.
    pub unicode_host: String,
    /// Specific phishing / homograph detection reason.
    pub reason: PhishingReason,
    /// Normalized ASCII confusable skeleton of the domain.
    pub skeleton: String,
    /// Alert severity.
    pub severity: AlertSeverity,
}

/// A safe remote image awaiting user-approved or jittered OHTTP blind relay loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteImageRequest {
    /// Deterministic placeholder identifier (`"img-1"`, `"img-2"`, ...).
    pub id: String,
    /// Cleaned image URL (with tracking query parameters stripped).
    pub url: String,
    /// Alternative text attribute.
    pub alt: String,
    /// Declared width hint in pixels, if any.
    pub width: Option<u32>,
    /// Declared height hint in pixels, if any.
    pub height: Option<u32>,
    /// `true` when high Shannon entropy placed this URL in quarantine.
    pub quarantined: bool,
}

/// Comprehensive Layer 1 Privacy Shield report attached to every compiled email document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ShieldReport {
    /// Remote tracking pixels, hidden images, and known tracker beacons blocked.
    pub blocked_trackers: Vec<BlockedTracker>,
    /// Total tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.) stripped from URLs.
    pub stripped_query_params: usize,
    /// Number of `<link rel="dns-prefetch|preconnect|preload|...">` elements removed.
    pub stripped_prefetch_links: usize,
    /// Number of active/dangerous HTML elements (`<script>`, `<iframe>`, etc.) or handlers stripped.
    pub stripped_dangerous_elements: usize,
    /// CSS AST scrubber telemetry (`@import`, `@font-face`, `@media` beacons, unsafe props).
    pub css_stats: CssScrubStats,
    /// Remote image URLs quarantined due to high Shannon entropy per-recipient tokens.
    pub quarantined_high_entropy_urls: Vec<QuarantinedUrl>,
    /// UTS #39 Punycode homograph and link-spoofing alerts.
    pub phishing_alerts: Vec<PhishingAlert>,
    /// Safe remote image URLs awaiting OHTTP blind relay loading.
    pub safe_remote_images: Vec<RemoteImageRequest>,
}

impl ShieldReport {
    /// Total count of blocked trackers across DOM pixels/hosts and CSS external beacons.
    #[must_use]
    pub fn total_blocked_trackers(&self) -> usize {
        self.blocked_trackers.len()
            + self.css_stats.stripped_imports
            + self.css_stats.stripped_font_faces
            + self.css_stats.stripped_media_urls
            + self.stripped_prefetch_links
    }
}

/// Output of [`sanitize_html`]: scrubbed DOM, scrubbed CSS rules, and complete [`ShieldReport`].
#[derive(Debug, Clone, PartialEq)]
pub struct SanitizedHtml {
    /// Scrubbed HTML5 DOM arena.
    pub dom: DomTree,
    /// Safe CSS style rules extracted from `<style>` elements.
    pub styles: Vec<CssStyleRule>,
    /// Serialized safe CSS string.
    pub scrubbed_css: String,
    /// Layer 1 Privacy Shield telemetry and alerts.
    pub shield: ShieldReport,
    /// Extracted plain-text summary useful for surface heuristics (receipts/tickets).
    pub plain_text_preview: String,
    /// Validated, metadata-stripped inline `data:image/{png,jpeg,gif,webp};base64,...` images
    /// keyed by their deterministic `data-ecclesia-img-id`.
    pub inline_data_images: HashMap<String, TranscodedImage>,
}

/// Parses and scrubs untrusted email HTML through `html5ever` and the Layer 1 Privacy Shield.
///
/// Strips MSO conditional comments, VML tags, dangerous HTML elements/event handlers, CSS
/// `@import`/`@font-face`/`@media` URL beacons, tracking pixels, known tracker hosts, and tracking
/// query parameters; quarantines high-entropy image URLs; and flags UTS #39 homograph domains.
#[must_use]
pub fn sanitize_html(raw_html: &str) -> SanitizedHtml {
    let without_mso = strip_mso_conditional_comments(raw_html);
    let mut dom = parse_html_to_arena(&without_mso);
    let mut shield = ShieldReport::default();
    let mut all_rules = Vec::new();
    let mut all_css = String::new();

    // Pass 1: Extract and scrub <style> blocks first so class-based hiding (e.g. .hidden { display:none })
    // is available during DOM sanitization.
    let root = dom.root();
    collect_and_scrub_style_elements(
        &mut dom,
        root,
        0,
        &mut all_rules,
        &mut all_css,
        &mut shield.css_stats,
    );

    // Build quick lookup of CSS class names that explicitly hide elements.
    let hidden_classes = collect_hidden_css_classes(&all_rules);

    // Pass 2: Walk DOM, sanitize nodes/attributes, neutralize trackers, rewrite links, and collect alerts.
    let mut next_img_seq: usize = 1;
    let mut inline_data_images: HashMap<String, TranscodedImage> = HashMap::new();
    sanitize_subtree(
        &mut dom,
        root,
        0,
        &hidden_classes,
        &mut next_img_seq,
        &mut inline_data_images,
        &mut shield,
    );

    let plain_text_preview = dom.collect_text(dom.root());

    SanitizedHtml {
        dom,
        styles: all_rules,
        scrubbed_css: all_css,
        shield,
        plain_text_preview,
        inline_data_images,
    }
}

/// Strips Microsoft Office MSO conditional comments (`<!--[if mso]>...<![endif]-->`) while
/// unwrapping downlevel-revealed content (`<!--[if !mso]><!--> ... <!--<![endif]-->`).
#[must_use]
pub fn strip_mso_conditional_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = find_ascii_ci(rest, "<!--[if") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];

        // Check downlevel-revealed opening: `<!--[if !mso]><!-->`
        if let Some(open_end) = after.find('>') {
            let tag_header = &after[..=open_end];
            let header_lower = tag_header.to_ascii_lowercase();
            if header_lower.contains("!mso") && after[open_end + 1..].starts_with("<!-->") {
                rest = &after[open_end + 1 + "<!-->".len()..];
                continue;
            }
            if header_lower.contains("!mso") && header_lower.ends_with("<!-->") {
                rest = &after[open_end + 1..];
                continue;
            }
        }

        // Downlevel-hidden MSO conditional block: skip until `<![endif]-->` or `-->`.
        if let Some(endif_pos) = find_ascii_ci(after, "<![endif]-->") {
            rest = &after[endif_pos + "<![endif]-->".len()..];
        } else if let Some(comment_end) = after.find("-->") {
            rest = &after[comment_end + 3..];
        } else {
            // Unclosed conditional comment: drop trailing fragment safely.
            rest = "";
            break;
        }
    }
    out.push_str(rest);

    // Strip leftover downlevel-revealed end/start markers (`<!--<![endif]-->`, `<![if !mso]>`, `<![endif]>`).
    let mut cleaned = out;
    for marker in ["<!--<![endif]-->", "<![endif]-->", "<![endif]>"] {
        cleaned = replace_ascii_ci(&cleaned, marker, "");
    }
    while let Some(start) = find_ascii_ci(&cleaned, "<![if") {
        if let Some(end_rel) = cleaned[start..].find('>') {
            cleaned.replace_range(start..=start + end_rel, "");
        } else {
            break;
        }
    }
    cleaned
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return None;
    }
    for i in 0..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

fn replace_ascii_ci(input: &str, needle: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = find_ascii_ci(rest, needle) {
        out.push_str(&rest[..pos]);
        out.push_str(replacement);
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

// ============================================================================
// Arena `TreeSink` for `html5ever`
// ============================================================================

struct BuilderNode {
    kind: DomNodeKind,
    qual_name: QualName,
    parent: Option<NodeId>,
    children: Vec<NodeId>,
    template_contents: Option<NodeId>,
}

struct ArenaSink {
    nodes: RefCell<Vec<BuilderNode>>,
    quirks: Cell<bool>,
}

impl ArenaSink {
    fn new() -> Self {
        let empty_name = QualName::new(None, Namespace::from(""), LocalName::from(""));
        let doc = BuilderNode {
            kind: DomNodeKind::Document,
            qual_name: empty_name,
            parent: None,
            children: Vec::new(),
            template_contents: None,
        };
        Self {
            nodes: RefCell::new(vec![doc]),
            quirks: Cell::new(false),
        }
    }

    fn alloc(&self, node: BuilderNode) -> NodeId {
        let mut nodes = self.nodes.borrow_mut();
        if nodes.len() >= MAX_DOM_NODES {
            // Bound memory safely by returning the document root rather than growing unboundedly.
            return NodeId(0);
        }
        let id = NodeId(nodes.len());
        nodes.push(node);
        id
    }

    fn detach_from_parent_inner(nodes: &mut [BuilderNode], child: NodeId) {
        let parent = nodes.get(child.0).and_then(|n| n.parent);
        if let Some(p) = parent
            && let Some(pnode) = nodes.get_mut(p.0)
        {
            pnode.children.retain(|&c| c != child);
        }
        if let Some(cnode) = nodes.get_mut(child.0) {
            cnode.parent = None;
        }
    }
}

impl TreeSink for ArenaSink {
    type Handle = NodeId;
    type Output = DomTree;
    type ElemName<'a> = Ref<'a, QualName>;

    fn finish(self) -> Self::Output {
        let builder_nodes = self.nodes.into_inner();
        let nodes = builder_nodes
            .into_iter()
            .map(|bn| DomNode {
                kind: bn.kind,
                parent: bn.parent,
                children: bn.children,
            })
            .collect();
        DomTree {
            nodes,
            quirks_mode: self.quirks.get(),
        }
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> Self::Handle {
        NodeId(0)
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        Ref::map(self.nodes.borrow(), |nodes| {
            let idx = target.0.min(nodes.len().saturating_sub(1));
            &nodes[idx].qual_name
        })
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Self::Handle {
        let tag = AsRef::<str>::as_ref(&name.local).to_ascii_lowercase();
        let mut attr_pairs = Vec::with_capacity(attrs.len());
        for a in attrs {
            let local = AsRef::<str>::as_ref(&a.name.local).to_ascii_lowercase();
            let key = match a.name.prefix.as_ref() {
                Some(prefix) => {
                    let p = AsRef::<str>::as_ref(prefix).to_ascii_lowercase();
                    format!("{p}:{local}")
                }
                None => local,
            };
            attr_pairs.push((key, a.value.to_string()));
        }
        let template_contents = if flags.template {
            let empty_name = QualName::new(None, Namespace::from(""), LocalName::from(""));
            Some(self.alloc(BuilderNode {
                kind: DomNodeKind::DocumentFragment,
                qual_name: empty_name,
                parent: None,
                children: Vec::new(),
                template_contents: None,
            }))
        } else {
            None
        };

        self.alloc(BuilderNode {
            kind: DomNodeKind::Element {
                tag,
                attrs: attr_pairs,
            },
            qual_name: name,
            parent: None,
            children: Vec::new(),
            template_contents,
        })
    }

    fn create_comment(&self, _text: StrTendril) -> Self::Handle {
        let empty_name = QualName::new(None, Namespace::from(""), LocalName::from(""));
        self.alloc(BuilderNode {
            kind: DomNodeKind::DocumentFragment,
            qual_name: empty_name,
            parent: None,
            children: Vec::new(),
            template_contents: None,
        })
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Self::Handle {
        let empty_name = QualName::new(None, Namespace::from(""), LocalName::from(""));
        self.alloc(BuilderNode {
            kind: DomNodeKind::DocumentFragment,
            qual_name: empty_name,
            parent: None,
            children: Vec::new(),
            template_contents: None,
        })
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        match child {
            NodeOrText::AppendText(text) => {
                let mut nodes = self.nodes.borrow_mut();
                if let Some(&last_child) = nodes.get(parent.0).and_then(|p| p.children.last())
                    && let Some(DomNodeKind::Text(existing)) =
                        nodes.get_mut(last_child.0).map(|n| &mut n.kind)
                {
                    existing.push_str(&text);
                    return;
                }
                if nodes.len() >= MAX_DOM_NODES {
                    return;
                }
                let empty_name = QualName::new(None, Namespace::from(""), LocalName::from(""));
                let new_id = NodeId(nodes.len());
                nodes.push(BuilderNode {
                    kind: DomNodeKind::Text(text.to_string()),
                    qual_name: empty_name,
                    parent: Some(*parent),
                    children: Vec::new(),
                    template_contents: None,
                });
                if let Some(pnode) = nodes.get_mut(parent.0) {
                    pnode.children.push(new_id);
                }
            }
            NodeOrText::AppendNode(child_id) => {
                if child_id == *parent || child_id == NodeId(0) {
                    return;
                }
                let mut nodes = self.nodes.borrow_mut();
                Self::detach_from_parent_inner(&mut nodes, child_id);
                if let Some(cnode) = nodes.get_mut(child_id.0) {
                    cnode.parent = Some(*parent);
                }
                if let Some(pnode) = nodes.get_mut(parent.0) {
                    pnode.children.push(child_id);
                }
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        let has_parent = self
            .nodes
            .borrow()
            .get(element.0)
            .and_then(|n| n.parent)
            .is_some();
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        self.nodes
            .borrow()
            .get(target.0)
            .and_then(|n| n.template_contents)
            .unwrap_or(NodeId(0))
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        x == y
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.quirks.set(mode != QuirksMode::NoQuirks);
    }

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        let mut nodes = self.nodes.borrow_mut();
        let Some(parent) = nodes.get(sibling.0).and_then(|n| n.parent) else {
            return;
        };
        let Some(pos) = nodes
            .get(parent.0)
            .and_then(|p| p.children.iter().position(|&c| c == *sibling))
        else {
            return;
        };

        match new_node {
            NodeOrText::AppendText(text) => {
                if pos > 0
                    && let Some(&prev_id) =
                        nodes.get(parent.0).and_then(|p| p.children.get(pos - 1))
                    && let Some(DomNodeKind::Text(existing)) =
                        nodes.get_mut(prev_id.0).map(|n| &mut n.kind)
                {
                    existing.push_str(&text);
                    return;
                }
                if nodes.len() >= MAX_DOM_NODES {
                    return;
                }
                let empty_name = QualName::new(None, Namespace::from(""), LocalName::from(""));
                let id = NodeId(nodes.len());
                nodes.push(BuilderNode {
                    kind: DomNodeKind::Text(text.to_string()),
                    qual_name: empty_name,
                    parent: Some(parent),
                    children: Vec::new(),
                    template_contents: None,
                });
                if let Some(pnode) = nodes.get_mut(parent.0) {
                    pnode.children.insert(pos, id);
                }
            }
            NodeOrText::AppendNode(child_id) => {
                if child_id == parent || child_id == *sibling || child_id == NodeId(0) {
                    return;
                }
                Self::detach_from_parent_inner(&mut nodes, child_id);
                if let Some(cnode) = nodes.get_mut(child_id.0) {
                    cnode.parent = Some(parent);
                }
                if let Some(pnode) = nodes.get_mut(parent.0) {
                    let insert_at = pnode
                        .children
                        .iter()
                        .position(|&c| c == *sibling)
                        .unwrap_or(pnode.children.len());
                    pnode.children.insert(insert_at, child_id);
                }
            }
        }
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        let mut nodes = self.nodes.borrow_mut();
        if let Some(DomNodeKind::Element {
            attrs: existing, ..
        }) = nodes.get_mut(target.0).map(|n| &mut n.kind)
        {
            for attr in attrs {
                let key = AsRef::<str>::as_ref(&attr.name.local).to_ascii_lowercase();
                if !existing.iter().any(|(k, _)| k == &key) {
                    existing.push((key, attr.value.to_string()));
                }
            }
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        let mut nodes = self.nodes.borrow_mut();
        Self::detach_from_parent_inner(&mut nodes, *target);
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        if node == new_parent {
            return;
        }
        let mut nodes = self.nodes.borrow_mut();
        let moved: Vec<NodeId> = nodes
            .get_mut(node.0)
            .map(|n| std::mem::take(&mut n.children))
            .unwrap_or_default();
        for &child in &moved {
            if let Some(cnode) = nodes.get_mut(child.0) {
                cnode.parent = Some(*new_parent);
            }
        }
        if let Some(pnode) = nodes.get_mut(new_parent.0) {
            pnode.children.extend(moved);
        }
    }
}

fn parse_html_to_arena(html: &str) -> DomTree {
    parse_document(ArenaSink::new(), ParseOpts::default()).one(html)
}

// ============================================================================
// DOM Scrubbing Passes
// ============================================================================

fn collect_and_scrub_style_elements(
    dom: &mut DomTree,
    id: NodeId,
    depth: usize,
    out_rules: &mut Vec<CssStyleRule>,
    out_css: &mut String,
    css_stats: &mut CssScrubStats,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let children = dom.get(id).map(|n| n.children.clone()).unwrap_or_default();
    let mut kept_children = Vec::with_capacity(children.len());

    for child in children {
        let is_style = dom.get(child).and_then(DomNode::tag_name) == Some("style");
        if is_style {
            let raw_css = collect_raw_text(dom, child);
            let scrubbed = scrub_stylesheet(&raw_css);
            css_stats.merge(scrubbed.stats);
            if !scrubbed.css.is_empty() {
                out_css.push_str(&scrubbed.css);
            }
            out_rules.extend(scrubbed.rules);
            // Remove <style> node from visible DOM and wipe its arena subtree after extracting rules.
            tombstone_subtree(dom, child, depth + 1);
            continue;
        }
        collect_and_scrub_style_elements(dom, child, depth + 1, out_rules, out_css, css_stats);
        kept_children.push(child);
    }

    if let Some(node) = dom.get_mut(id) {
        node.children = kept_children;
    }
}

fn collect_raw_text(dom: &DomTree, id: NodeId) -> String {
    let mut out = String::new();
    if let Some(node) = dom.get(id) {
        for &c in &node.children {
            if let Some(DomNode {
                kind: DomNodeKind::Text(t),
                ..
            }) = dom.get(c)
            {
                out.push_str(t);
            }
        }
    }
    out
}

fn collect_hidden_css_classes(rules: &[CssStyleRule]) -> Vec<String> {
    let mut hidden = Vec::new();
    for rule in rules {
        if rule.media_condition.is_some() {
            continue;
        }
        let is_hidden = rule.declarations.iter().any(|(prop, val)| {
            (prop == "display" && val.eq_ignore_ascii_case("none"))
                || (prop == "visibility" && val.eq_ignore_ascii_case("hidden"))
                || (prop == "opacity" && is_zero_opacity(val))
        });
        if is_hidden {
            for sel in &rule.selectors {
                if let Some(cls) = sel.strip_prefix('.')
                    && !cls.contains([' ', '>', '+', '~', ':', '['])
                {
                    hidden.push(cls.to_ascii_lowercase());
                }
            }
        }
    }
    hidden
}

fn sanitize_subtree(
    dom: &mut DomTree,
    id: NodeId,
    depth: usize,
    hidden_classes: &[String],
    next_img_seq: &mut usize,
    inline_data_images: &mut HashMap<String, TranscodedImage>,
    shield: &mut ShieldReport,
) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let children = dom.get(id).map(|n| n.children.clone()).unwrap_or_default();
    let mut kept = Vec::with_capacity(children.len());

    for child in children {
        if should_drop_node(dom, child, shield) {
            tombstone_subtree(dom, child, depth + 1);
            continue;
        }

        // Sanitize attributes on this element; returns false if the element itself should be dropped
        // (for example, a neutralized 1x1 tracking pixel <img>).
        let keep_self = sanitize_element_node(
            dom,
            child,
            hidden_classes,
            next_img_seq,
            inline_data_images,
            shield,
        );
        if !keep_self {
            tombstone_subtree(dom, child, depth + 1);
            continue;
        }

        sanitize_subtree(
            dom,
            child,
            depth + 1,
            hidden_classes,
            next_img_seq,
            inline_data_images,
            shield,
        );
        kept.push(child);
    }

    if let Some(node) = dom.get_mut(id) {
        node.children = kept;
    }
}

/// Wipes a removed node and all its descendants in-place inside the arena so stripped elements,
/// scripts, and malicious attributes cannot linger even in direct `dom.nodes` scans.
fn tombstone_subtree(dom: &mut DomTree, id: NodeId, depth: usize) {
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    let children = {
        let Some(node) = dom.get_mut(id) else {
            return;
        };
        node.kind = DomNodeKind::DocumentFragment;
        node.parent = None;
        std::mem::take(&mut node.children)
    };
    for child in children {
        tombstone_subtree(dom, child, depth + 1);
    }
}

fn should_drop_node(dom: &DomTree, id: NodeId, shield: &mut ShieldReport) -> bool {
    let Some(node) = dom.get(id) else {
        return true;
    };
    let DomNodeKind::Element { tag, attrs } = &node.kind else {
        return false;
    };

    // Strip VML / Microsoft Office XML namespace noise cleanly.
    if tag.starts_with("v:") || tag.starts_with("o:") || tag.starts_with("w:") || tag == "xml" {
        return true;
    }

    // Active / executable / embedded / foreign-namespace / remote-media elements are
    // unconditionally stripped to prevent XSS, XXE, base-URL hijacking, and media beacons.
    if matches!(
        tag.as_str(),
        "script"
            | "iframe"
            | "object"
            | "embed"
            | "applet"
            | "base"
            | "meta"
            | "frame"
            | "frameset"
            | "svg"
            | "foreignobject"
            | "use"
            | "math"
            | "video"
            | "audio"
            | "picture"
            | "source"
    ) {
        shield.stripped_dangerous_elements += 1;
        return true;
    }

    // Strip <link rel="dns-prefetch|preconnect|preload|prefetch|prerender|stylesheet|icon"> beacons.
    if tag == "link" {
        let rel = attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("rel"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        if rel.contains("dns-prefetch")
            || rel.contains("preconnect")
            || rel.contains("preload")
            || rel.contains("prefetch")
            || rel.contains("prerender")
            || rel.contains("stylesheet")
            || rel.contains("icon")
        {
            shield.stripped_prefetch_links += 1;
        }
        return true;
    }

    false
}

fn sanitize_element_node(
    dom: &mut DomTree,
    id: NodeId,
    hidden_classes: &[String],
    next_img_seq: &mut usize,
    inline_data_images: &mut HashMap<String, TranscodedImage>,
    shield: &mut ShieldReport,
) -> bool {
    let visible_text = if dom.get(id).and_then(DomNode::tag_name) == Some("a") {
        Some(dom.collect_text(id))
    } else {
        None
    };

    let Some(node) = dom.get_mut(id) else {
        return false;
    };
    let DomNodeKind::Element { tag, attrs } = &mut node.kind else {
        return true;
    };

    let tag_owned = tag.clone();
    let old_attrs = std::mem::take(attrs);
    let mut new_attrs: Vec<(String, String)> = Vec::with_capacity(old_attrs.len());
    let mut inline_css_map: HashMap<String, String> = HashMap::new();
    let mut raw_class = String::new();
    let mut raw_src: Option<String> = None;
    let mut raw_href: Option<String> = None;
    let mut html_width: Option<u32> = None;
    let mut html_height: Option<u32> = None;
    let mut alt_text = String::new();

    for (key, value) in old_attrs {
        let k = key.to_ascii_lowercase();

        // Strip all on* event handlers, ping=, srcdoc=, form action/formaction, and remote-loading
        // attributes (srcset, imagesrcset, poster, background, xlink:href).
        if k.starts_with("on")
            || k == "ping"
            || k == "srcdoc"
            || (tag_owned == "form" && (k == "action" || k == "method" || k == "enctype"))
            || k == "formaction"
            || k == "xlink:href"
        {
            shield.stripped_dangerous_elements += 1;
            continue;
        }

        if matches!(
            k.as_str(),
            "srcset" | "imagesrcset" | "poster" | "background"
        ) {
            if is_remote_http_url(&value) || value.to_ascii_lowercase().contains("http") {
                shield.blocked_trackers.push(BlockedTracker {
                    url: value,
                    reason: TrackerBlockReason::HiddenImage,
                });
            }
            shield.stripped_dangerous_elements += 1;
            continue;
        }

        if k == "style" {
            let (decls, stats) = scrub_inline_style(&value);
            shield.css_stats.merge(stats);
            if !decls.is_empty() {
                let mut rebuilt = String::new();
                for (idx, (p, v)) in decls.iter().enumerate() {
                    if idx > 0 {
                        rebuilt.push(' ');
                    }
                    rebuilt.push_str(p);
                    rebuilt.push_str(": ");
                    rebuilt.push_str(v);
                    rebuilt.push(';');
                    inline_css_map.insert(p.clone(), v.clone());
                }
                new_attrs.push(("style".to_string(), rebuilt));
            }
            continue;
        }

        if k == "class" {
            raw_class = value.clone();
        } else if k == "width" {
            html_width = parse_css_px_dimension(&value);
        } else if k == "height" {
            html_height = parse_css_px_dimension(&value);
        } else if k == "alt" {
            alt_text = value.clone();
        } else if k == "src" {
            raw_src = Some(value.clone());
            continue;
        } else if k == "href" {
            raw_href = Some(value.clone());
            continue;
        }

        new_attrs.push((k, value));
    }

    // Handle <a> / <area> href with a strict scheme allowlist (`https:`, `http:`, `mailto:`,
    // `#fragment` ONLY), rejecting `file://`, `smb://`, `javascript:`, `vbscript:`, `ms-msdt:`,
    // `data:`, `tel:`, and any other scheme.
    if let Some(href) = raw_href {
        match sanitize_allowed_href(&href) {
            Some(AllowedHref::Http(url_str)) => {
                let (cleaned, stripped_count) = strip_tracking_query_params(&url_str);
                shield.stripped_query_params += stripped_count;

                if let Some(alert) = analyze_url_phishing(&cleaned, visible_text.as_deref()) {
                    let idx = shield.phishing_alerts.len();
                    shield.phishing_alerts.push(alert);
                    new_attrs.push(("data-ecclesia-phish-idx".to_string(), idx.to_string()));
                }
                new_attrs.push(("href".to_string(), cleaned));
            }
            Some(AllowedHref::Mailto(uri) | AllowedHref::Fragment(uri)) => {
                new_attrs.push(("href".to_string(), uri));
            }
            None => {
                shield.stripped_dangerous_elements += 1;
            }
        }
    }

    // Handle <img> privacy shield checks.
    if tag_owned == "img" {
        let Some(src) = raw_src else {
            return false;
        };
        let trimmed_src = src.trim();
        if trimmed_src.is_empty() {
            return false;
        }

        // Inline cid: images are local MIME parts and never perform network requests.
        if let Some(cid) = trimmed_src
            .strip_prefix("cid:")
            .or_else(|| trimmed_src.strip_prefix("CID:"))
        {
            let clean_cid = cid
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_string();
            let img_id = format!("img-{}", *next_img_seq);
            *next_img_seq += 1;
            new_attrs.push(("src".to_string(), format!("cid:{clean_cid}")));
            new_attrs.push(("data-ecclesia-img-id".to_string(), img_id));
            *attrs = new_attrs;
            return true;
        }

        // Inline raster data:image/{png,jpeg,gif,webp};base64,... images are decoded, validated,
        // and re-encoded via `transcode` to strip all metadata and enforce bomb limits.
        if starts_with_ascii_ci(trimmed_src, "data:") {
            if let Some(transcoded) = decode_and_transcode_inline_data_image(trimmed_src) {
                let img_id = format!("img-{}", *next_img_seq);
                *next_img_seq += 1;
                let clean_b64 =
                    base64::engine::general_purpose::STANDARD.encode(&transcoded.clean_png);
                let clean_uri = format!("data:image/png;base64,{clean_b64}");
                new_attrs.push(("src".to_string(), clean_uri));
                new_attrs.push(("data-ecclesia-img-id".to_string(), img_id.clone()));
                new_attrs.push((
                    "data-ecclesia-inline-w".to_string(),
                    transcoded.width.to_string(),
                ));
                new_attrs.push((
                    "data-ecclesia-inline-h".to_string(),
                    transcoded.height.to_string(),
                ));
                inline_data_images.insert(img_id, transcoded);
                *attrs = new_attrs;
                return true;
            }
            shield.blocked_trackers.push(BlockedTracker {
                url: trimmed_src.chars().take(128).collect(),
                reason: TrackerBlockReason::UnsafeScheme,
            });
            return false;
        }

        if is_remote_http_url(trimmed_src) {
            let css_w = inline_css_map
                .get("width")
                .and_then(|v| parse_css_px_dimension(v));
            let css_h = inline_css_map
                .get("height")
                .and_then(|v| parse_css_px_dimension(v));
            let eff_w = css_w.or(html_width);
            let eff_h = css_h.or(html_height);

            // 1. Block hidden images (display:none, visibility:hidden, opacity:0, hidden class).
            if is_hidden_by_style(&inline_css_map, &raw_class, hidden_classes) {
                shield.blocked_trackers.push(BlockedTracker {
                    url: trimmed_src.to_string(),
                    reason: TrackerBlockReason::HiddenImage,
                });
                return false;
            }

            // 2. Block <= 2x2 tracking pixels (0x0, 1x1, 2x2, or either explicit dim == 0).
            if is_tracking_pixel_dims(eff_w, eff_h) {
                shield.blocked_trackers.push(BlockedTracker {
                    url: trimmed_src.to_string(),
                    reason: TrackerBlockReason::TrackingPixel,
                });
                return false;
            }

            // 3. Block known EasyPrivacy / Tracker Radar hosts & open-tracking endpoints.
            if is_known_tracker_url(trimmed_src) {
                shield.blocked_trackers.push(BlockedTracker {
                    url: trimmed_src.to_string(),
                    reason: TrackerBlockReason::KnownTrackerHost,
                });
                return false;
            }

            // 4. Strip tracking query parameters from safe remote image URLs.
            let (cleaned_url, stripped_count) = strip_tracking_query_params(trimmed_src);
            shield.stripped_query_params += stripped_count;

            // 5. Shannon entropy quarantine for unique per-recipient banner tokens.
            let quarantined =
                if let Some((entropy, token_sample)) = detect_high_entropy_token(&cleaned_url) {
                    shield.quarantined_high_entropy_urls.push(QuarantinedUrl {
                        url: cleaned_url.clone(),
                        entropy_bits_per_char: entropy,
                        token_sample,
                    });
                    true
                } else {
                    false
                };

            let img_id = format!("img-{}", *next_img_seq);
            *next_img_seq += 1;

            shield.safe_remote_images.push(RemoteImageRequest {
                id: img_id.clone(),
                url: cleaned_url.clone(),
                alt: alt_text,
                width: eff_w,
                height: eff_h,
                quarantined,
            });

            new_attrs.push(("src".to_string(), cleaned_url));
            new_attrs.push(("data-ecclesia-img-id".to_string(), img_id));
            if quarantined {
                new_attrs.push(("data-ecclesia-quarantined".to_string(), "1".to_string()));
            }
            *attrs = new_attrs;
            return true;
        }

        // Any other image URI scheme (e.g. file://, smb://, javascript:, ftp:) is blocked.
        shield.blocked_trackers.push(BlockedTracker {
            url: trimmed_src.chars().take(128).collect(),
            reason: TrackerBlockReason::UnsafeScheme,
        });
        return false;
    }

    *attrs = new_attrs;
    true
}

fn is_hidden_by_style(
    css: &HashMap<String, String>,
    class_attr: &str,
    hidden_classes: &[String],
) -> bool {
    if css
        .get("display")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
    {
        return true;
    }
    if css
        .get("visibility")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("hidden"))
    {
        return true;
    }
    if css.get("opacity").is_some_and(|v| is_zero_opacity(v)) {
        return true;
    }
    for cls in class_attr.split_whitespace() {
        let lower = cls.to_ascii_lowercase();
        if hidden_classes.iter().any(|h| h == &lower) {
            return true;
        }
    }
    false
}

fn is_zero_opacity(val: &str) -> bool {
    val.trim()
        .parse::<f32>()
        .is_ok_and(|n| n.is_finite() && n <= 0.01)
}

fn is_tracking_pixel_dims(width: Option<u32>, height: Option<u32>) -> bool {
    match (width, height) {
        (Some(0), _) | (_, Some(0)) => true,
        (Some(w), Some(h)) if w <= 2 && h <= 2 => true,
        _ => false,
    }
}

/// Parses a CSS or HTML pixel dimension (`"1"`, `"2px"`, `"1pt"`, `"0"`) into integer pixels.
#[must_use]
pub(crate) fn parse_css_px_dimension(raw: &str) -> Option<u32> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.ends_with('%') || trimmed == "auto" {
        return None;
    }
    let num_part = trimmed
        .strip_suffix("px")
        .or_else(|| trimmed.strip_suffix("pt"))
        .unwrap_or(&trimmed)
        .trim();
    let val: f32 = num_part.parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some(val.round().min(u32::MAX as f32) as u32)
}

enum AllowedHref {
    Http(String),
    Mailto(String),
    Fragment(String),
}

/// Strict allowlist for HTML `href` values: ONLY `https://`, `http://`, `mailto:`, and `#fragment`.
/// Rejects `file://`, `smb://`, `javascript:`, `vbscript:`, `ms-msdt:`, `data:`, `tel:`,
/// control-character smuggling, and protocol-relative UNC-like paths.
fn sanitize_allowed_href(raw: &str) -> Option<AllowedHref> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject any embedded ASCII control characters (prevents tab/newline scheme smuggling).
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    if trimmed.starts_with('#') {
        return Some(AllowedHref::Fragment(trimmed.to_string()));
    }
    if starts_with_ascii_ci(trimmed, "mailto:") {
        let rest = trimmed[7..].trim();
        if rest.is_empty() {
            return None;
        }
        return Some(AllowedHref::Mailto(trimmed.to_string()));
    }
    if starts_with_ascii_ci(trimmed, "https://") || starts_with_ascii_ci(trimmed, "http://") {
        let parsed = Url::parse(trimmed).ok()?;
        if matches!(parsed.scheme(), "https" | "http") && parsed.host_str().is_some() {
            return Some(AllowedHref::Http(parsed.to_string()));
        }
    }
    None
}

fn starts_with_ascii_ci(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Validates and transcodes a safe inline raster `data:image/{png,jpeg,gif,webp};base64,...` URI.
fn decode_and_transcode_inline_data_image(uri: &str) -> Option<TranscodedImage> {
    // Cap base64 input conservatively before decoding to prevent OOM DoS.
    let max_b64_len = (MAX_INPUT_BYTES / 3).saturating_mul(4).saturating_add(64);
    let after_scheme = uri.get(5..)?;
    let (meta, payload) = after_scheme.split_once(',')?;
    if payload.len() > max_b64_len {
        return None;
    }

    let mut parts = meta.split(';').map(str::trim);
    let mime = parts.next()?.to_ascii_lowercase();
    let canonical_mime = match mime.as_str() {
        "image/png" => "image/png",
        "image/jpeg" | "image/jpg" => "image/jpeg",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        _ => return None,
    };

    // Require explicit `;base64` encoding parameter.
    if !parts.any(|p| p.eq_ignore_ascii_case("base64")) {
        return None;
    }

    let cleaned_b64: String = payload
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if cleaned_b64.is_empty() || cleaned_b64.len() > max_b64_len {
        return None;
    }
    let raw_bytes = base64::engine::general_purpose::STANDARD
        .decode(&cleaned_b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned_b64))
        .ok()?;
    sanitize_image_bytes(&raw_bytes, Some(canonical_mime)).ok()
}

fn is_remote_http_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("//")
}

fn normalize_url_for_parse(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Checks whether a URL matches the embedded EasyPrivacy / Tracker Radar host and path ruleset.
#[must_use]
pub fn is_known_tracker_url(raw_url: &str) -> bool {
    let normalized = normalize_url_for_parse(raw_url);
    let Ok(parsed) = Url::parse(&normalized) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    let path_lower = parsed.path().to_ascii_lowercase();

    const TRACKER_SUBDOMAIN_PREFIXES: &[&str] = &[
        "pixel.",
        "pixels.",
        "track.",
        "tracker.",
        "tracking.",
        "open.",
        "opens.",
        "beacon.",
        "telemetry.",
        "metrics.",
        "analytics.",
        "tr.",
        "px.",
    ];
    if TRACKER_SUBDOMAIN_PREFIXES
        .iter()
        .any(|prefix| host_lower.starts_with(prefix))
    {
        return true;
    }

    const TRACKER_DOMAINS: &[&str] = &[
        "mailtrack.io",
        "hubspotlinks.com",
        "bananatag.com",
        "salesforceiq.com",
        "mktotracking.com",
        "doubleclick.net",
        "google-analytics.com",
        "returnpath.net",
        "litmus.com",
        "yesware.com",
        "streak.com",
        "mixmax.com",
        "klaviyomail.com",
        "cmail19.com",
        "cmail20.com",
        "bat.bing.com",
        "px.ads.linkedin.com",
        "awstrack.me",
    ];
    if TRACKER_DOMAINS
        .iter()
        .any(|d| host_lower == *d || host_lower.ends_with(&format!(".{d}")))
    {
        return true;
    }

    const TRACKER_HOST_PATH_RULES: &[(&str, &str)] = &[
        ("sendgrid.net", "/wf/open"),
        ("sendgrid.net", "/ls/click"),
        ("list-manage.com", "/track/open"),
        ("list-manage.com", "/track/click"),
        ("mailchimp.com", "/track/"),
        ("hubspot.com", "/e2t/o/"),
        ("hubspotemail.net", "/e2t/o/"),
        ("mailgun.org", "/o/"),
        ("mailgun.net", "/o/"),
        ("postmarkapp.com", "/o/"),
        ("mandrillapp.com", "/track/open"),
        ("klaviyo.com", "/o/"),
        ("pardot.com", "/r/"),
        ("constantcontact.com", "/o"),
        ("campaignmonitor.com", "/t/"),
        ("facebook.com", "/tr"),
        ("brevo.com", "/tr/op"),
        ("sendinblue.com", "/tr/op"),
        ("substack.com", "/open"),
        ("beehiiv.com", "/open"),
    ];
    for &(domain, path_prefix) in TRACKER_HOST_PATH_RULES {
        let host_match = host_lower == domain || host_lower.ends_with(&format!(".{domain}"));
        if host_match && path_lower.starts_with(path_prefix) {
            return true;
        }
    }

    // Common open-beacon filename suffixes.
    path_lower.ends_with("/open.gif")
        || path_lower.ends_with("/pixel.gif")
        || path_lower.ends_with("/pixel.png")
        || path_lower.ends_with("/spacer.gif")
        || path_lower.ends_with("/track.gif")
}

/// Strips well-known tracking query parameters (`utm_*`, `fbclid`, `gclid`, `mc_eid`, `mc_cid`,
/// `yclid`, `igshid`, etc.) while keeping functional query parameters and fragments intact.
#[must_use]
pub fn strip_tracking_query_params(raw_url: &str) -> (String, usize) {
    let normalized = normalize_url_for_parse(raw_url);
    let Ok(mut parsed) = Url::parse(&normalized) else {
        return (raw_url.to_string(), 0);
    };
    if parsed.query().is_none() {
        return (parsed.to_string(), 0);
    }

    let mut kept: Vec<(String, String)> = Vec::new();
    let mut stripped: usize = 0;
    for (k, v) in parsed.query_pairs() {
        let kl = k.to_ascii_lowercase();
        if is_tracking_query_param(&kl) {
            stripped += 1;
        } else {
            kept.push((k.into_owned(), v.into_owned()));
        }
    }

    if stripped == 0 {
        return (parsed.to_string(), 0);
    }

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
    }
    (parsed.to_string(), stripped)
}

fn is_tracking_query_param(key_lower: &str) -> bool {
    key_lower.starts_with("utm_")
        || matches!(
            key_lower,
            "fbclid"
                | "gclid"
                | "gbraid"
                | "wbraid"
                | "dclid"
                | "mc_eid"
                | "mc_cid"
                | "yclid"
                | "igshid"
                | "msclkid"
                | "mkt_tok"
                | "vero_id"
                | "hsenc"
                | "hsmi"
                | "_hsenc"
                | "_hsmi"
                | "oly_enc_id"
                | "oly_anon_id"
                | "rb_clickid"
                | "s_cid"
                | "twclid"
                | "ttclid"
        )
}

/// Computes Shannon information entropy in bits per byte/character for `input`.
#[must_use]
pub fn shannon_entropy_bits(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = input.as_bytes();
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Inspects a remote image URL's path segments and query values for high-Shannon-entropy opaque
/// tokens characteristic of unique per-recipient tracking banners.
#[must_use]
pub fn detect_high_entropy_token(raw_url: &str) -> Option<(f64, String)> {
    let normalized = normalize_url_for_parse(raw_url);
    let parsed = Url::parse(&normalized).ok()?;

    let mut best: Option<(f64, String)> = None;

    let mut consider = |candidate: &str| {
        // Strip common image extension before evaluating token randomness.
        let stem = candidate
            .rsplit_once('.')
            .filter(|(_, ext)| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg"
                )
            })
            .map_or(candidate, |(s, _)| s);

        if stem.len() < MIN_ENTROPY_TOKEN_LEN {
            return;
        }
        // Require opaque token character diversity (mixed case/digits/base64url) rather than plain prose slugs.
        let has_digit = stem.bytes().any(|b| b.is_ascii_digit());
        let has_alpha = stem.bytes().any(|b| b.is_ascii_alphabetic());
        if !(has_digit && has_alpha) {
            return;
        }
        let entropy = shannon_entropy_bits(stem);
        let total_bits = entropy * stem.len() as f64;
        if entropy >= HIGH_ENTROPY_BITS_PER_CHAR
            && total_bits >= 105.0
            && best.as_ref().is_none_or(|(prev, _)| entropy > *prev)
        {
            let sample: String = stem.chars().take(32).collect();
            best = Some((entropy, sample));
        }
    };

    if let Some(segments) = parsed.path_segments() {
        for seg in segments {
            consider(seg);
        }
    }
    for (_, val) in parsed.query_pairs() {
        consider(&val);
    }

    best
}

// ============================================================================
// UTS #39 Punycode & Mixed-Script Homograph Analysis (`idna`)
// ============================================================================

/// Analyzes a URL (and optional visible link text) for UTS #39 Punycode homographs, mixed-script
/// spoofs, authority credential spoofing, and display-text domain mismatches.
#[must_use]
pub fn analyze_url_phishing(raw_url: &str, visible_text: Option<&str>) -> Option<PhishingAlert> {
    let normalized = normalize_url_for_parse(raw_url);
    let parsed = Url::parse(&normalized).ok()?;
    let raw_host = parsed.host_str()?.to_ascii_lowercase();

    // 0. Detect backslash authority tricks (`https://trusted.com\@evil.example`) before URL
    //    normalization rewrites backslashes into path separators.
    if let Some((_, after_scheme)) = normalized.split_once("://") {
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let raw_authority = &after_scheme[..authority_end];
        if raw_authority.contains('\\') {
            let skeleton = confusable_skeleton(&raw_host);
            return Some(PhishingAlert {
                url: parsed.to_string(),
                raw_host: raw_host.clone(),
                unicode_host: raw_host,
                reason: PhishingReason::AuthoritySpoof,
                skeleton,
                severity: AlertSeverity::High,
            });
        }
    }

    // 1. Check UTS #39 Punycode / mixed-script homograph on the host itself.
    if let Some(mut alert) = analyze_domain_homograph(&raw_host) {
        alert.url = parsed.to_string();
        return Some(alert);
    }

    // 2. Detect deceptive `https://trusted.com@evil.test` authority spoofing or raw IP literal hosts.
    if !parsed.username().is_empty()
        || matches!(parsed.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)))
    {
        let skeleton = confusable_skeleton(&raw_host);
        return Some(PhishingAlert {
            url: parsed.to_string(),
            raw_host: raw_host.clone(),
            unicode_host: raw_host,
            reason: PhishingReason::AuthoritySpoof,
            skeleton,
            severity: AlertSeverity::High,
        });
    }

    // 3. Detect visible link text impersonating a different domain (e.g. text says
    //    `https://bank.example.com` or `www.barclays.co.uk` while href points to `evil.co.uk`),
    //    or visible text naming a well-known brand while linking to an unrelated or lookalike host
    //    (e.g. `"Open PayPal"` -> `paypal.com.evil.com`, `paypa1.com`, `secure-paypal-login.com`).
    let actual_base = registrable_tail(&raw_host);
    if let Some(text) = visible_text {
        let trimmed = text.trim();
        if let Some(claimed_host) = extract_claimed_host_from_text(trimmed) {
            let claimed_base = registrable_tail(&claimed_host);
            if !claimed_base.is_empty() && claimed_base != actual_base {
                let skeleton = confusable_skeleton(&raw_host);
                return Some(PhishingAlert {
                    url: parsed.to_string(),
                    raw_host: raw_host.clone(),
                    unicode_host: raw_host,
                    reason: PhishingReason::DisplayDomainMismatch,
                    skeleton,
                    severity: AlertSeverity::High,
                });
            }
        }
        if brand_text_mismatches_host(trimmed, &actual_base) {
            let skeleton = confusable_skeleton(&raw_host);
            return Some(PhishingAlert {
                url: parsed.to_string(),
                raw_host: raw_host.clone(),
                unicode_host: raw_host,
                reason: PhishingReason::DisplayDomainMismatch,
                skeleton,
                severity: AlertSeverity::High,
            });
        }
    }

    // 4. Detect deceptive subdomain impersonation where a well-known brand domain appears in a
    //    subdomain of an unrelated registrable domain (e.g., `paypal.com.evil.com`).
    if subdomain_impersonates_known_brand(&raw_host, &actual_base) {
        let skeleton = confusable_skeleton(&raw_host);
        return Some(PhishingAlert {
            url: parsed.to_string(),
            raw_host: raw_host.clone(),
            unicode_host: raw_host,
            reason: PhishingReason::DisplayDomainMismatch,
            skeleton,
            severity: AlertSeverity::High,
        });
    }

    None
}

/// Runs UTS #39 Punycode and mixed-script homograph analysis on a domain hostname using `idna`.
#[must_use]
pub fn analyze_domain_homograph(host: &str) -> Option<PhishingAlert> {
    let raw_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if raw_host.is_empty() {
        return None;
    }

    let (unicode_cow, _res) =
        Uts46::new().to_unicode(raw_host.as_bytes(), AsciiDenyList::URL, Hyphens::Allow);
    let unicode_host = unicode_cow.into_owned();
    let has_punycode_label = raw_host.split('.').any(|label| label.starts_with("xn--"));
    let has_non_ascii = !unicode_host.is_ascii();

    if !has_punycode_label && !has_non_ascii {
        return None;
    }

    let mut mixed_script_found = false;
    let mut non_latin_confusable_found = false;

    for label in unicode_host.split('.') {
        let mut saw_latin = false;
        let mut saw_cyrillic = false;
        let mut saw_greek = false;
        let mut saw_other_non_latin = false;
        let mut saw_non_ascii_latin = false;

        for ch in label.chars() {
            if !ch.is_alphabetic() {
                continue;
            }
            match classify_script(ch) {
                ScriptClass::AsciiLatin => saw_latin = true,
                ScriptClass::ExtendedLatin => {
                    saw_latin = true;
                    saw_non_ascii_latin = true;
                }
                ScriptClass::Cyrillic => saw_cyrillic = true,
                ScriptClass::Greek => saw_greek = true,
                ScriptClass::OtherNonLatin => saw_other_non_latin = true,
            }
        }

        // Mixed Latin + Cyrillic/Greek/other inside a single label is a high-risk UTS #39 spoof.
        if saw_latin && (saw_cyrillic || saw_greek || saw_other_non_latin) {
            mixed_script_found = true;
        }
        if saw_cyrillic && saw_greek {
            mixed_script_found = true;
        }

        // Whole-script Cyrillic/Greek or extended-Latin Punycode label whose skeleton maps cleanly
        // to ASCII Latin characters (e.g. `xn--pypal-4ve.com` -> `pаypal.com` or `páypal.com`,
        // or whole-Cyrillic `аpple` / `раураl`).
        if saw_cyrillic || saw_greek || saw_non_ascii_latin {
            let label_skel = confusable_skeleton(label);
            if label_skel.is_ascii()
                && label_skel
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                && label_skel != label
            {
                non_latin_confusable_found = true;
            }
        }
    }

    if has_punycode_label {
        let skeleton = confusable_skeleton(&unicode_host);
        let severity = if mixed_script_found || non_latin_confusable_found {
            AlertSeverity::High
        } else {
            AlertSeverity::Medium
        };
        return Some(PhishingAlert {
            url: format!("https://{raw_host}"),
            raw_host,
            unicode_host,
            reason: PhishingReason::PunycodeHomograph,
            skeleton,
            severity,
        });
    }

    if mixed_script_found {
        let skeleton = confusable_skeleton(&unicode_host);
        return Some(PhishingAlert {
            url: format!("https://{raw_host}"),
            raw_host,
            unicode_host,
            reason: PhishingReason::MixedScriptSpoof,
            skeleton,
            severity: AlertSeverity::High,
        });
    }

    if non_latin_confusable_found {
        let skeleton = confusable_skeleton(&unicode_host);
        return Some(PhishingAlert {
            url: format!("https://{raw_host}"),
            raw_host,
            unicode_host,
            reason: PhishingReason::PunycodeHomograph,
            skeleton,
            severity: AlertSeverity::High,
        });
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptClass {
    AsciiLatin,
    ExtendedLatin,
    Cyrillic,
    Greek,
    OtherNonLatin,
}

fn classify_script(ch: char) -> ScriptClass {
    let cp = ch as u32;
    if ch.is_ascii_alphabetic() {
        ScriptClass::AsciiLatin
    } else if matches!(cp, 0x00C0..=0x024F | 0x1E00..=0x1EFF) {
        ScriptClass::ExtendedLatin
    } else if matches!(cp, 0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F) {
        ScriptClass::Cyrillic
    } else if matches!(cp, 0x0370..=0x03FF | 0x1F00..=0x1FFF) {
        ScriptClass::Greek
    } else {
        ScriptClass::OtherNonLatin
    }
}

/// Produces a simplified UTS #39 ASCII confusable skeleton for visual homograph comparison.
#[must_use]
pub fn confusable_skeleton(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let mapped = match ch {
            // Cyrillic homoglyphs
            'а' | 'А' => 'a',
            'в' | 'В' => 'b',
            'с' | 'С' => 'c',
            'ԁ' | 'Ԁ' => 'd',
            'е' | 'Е' => 'e',
            'һ' | 'Һ' => 'h',
            'і' | 'І' | 'ӏ' | 'Ӏ' => 'i',
            'ј' | 'Ј' => 'j',
            'к' | 'К' | 'қ' => 'k',
            'м' | 'М' => 'm',
            'о' | 'О' => 'o',
            'р' | 'Р' => 'p',
            'ѕ' | 'Ѕ' => 's',
            'т' | 'Т' => 't',
            'у' | 'У' => 'y',
            'х' | 'Х' => 'x',
            'ѵ' | 'Ѵ' => 'v',
            'ԝ' | 'Ԝ' => 'w',
            // Greek homoglyphs
            'α' | 'Α' => 'a',
            'β' | 'Β' => 'b',
            'ε' | 'Ε' => 'e',
            'η' | 'Η' => 'n',
            'ι' | 'Ι' => 'i',
            'κ' | 'Κ' => 'k',
            'μ' | 'Μ' => 'm',
            'ν' | 'Ν' => 'v',
            'ο' | 'Ο' => 'o',
            'ρ' | 'Ρ' => 'p',
            'τ' | 'Τ' => 't',
            'υ' | 'Υ' => 'u',
            'χ' | 'Χ' => 'x',
            // Common Latin diacritic confusables
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
            'ć' | 'č' | 'ç' => 'c',
            'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' => 'e',
            'í' | 'ì' | 'î' | 'ï' | 'ī' | 'į' | 'ı' => 'i',
            'ñ' | 'ń' => 'n',
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ō' => 'o',
            'ś' | 'š' | 'ş' => 's',
            'ú' | 'ù' | 'û' | 'ü' | 'ū' => 'u',
            'ý' | 'ÿ' => 'y',
            'ź' | 'ż' | 'ž' => 'z',
            other => other.to_ascii_lowercase(),
        };
        out.push(mapped);
    }
    out
}

fn extract_claimed_host_from_text(text: &str) -> Option<String> {
    let lower = text.trim().to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let parsed = Url::parse(&lower).ok()?;
        return parsed.host_str().map(ToString::to_string);
    }
    // Check single-token or embedded domain-like tokens (e.g. `paypal.com` or `Sign in at paypal.com`).
    for token in lower.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';' | '!' | '?' | ':'
            )
        });
        let cleaned = cleaned.trim_end_matches('.');
        if cleaned.is_empty() || cleaned.contains('@') || cleaned.len() > 128 {
            continue;
        }
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            if let Ok(parsed) = Url::parse(cleaned)
                && let Some(host) = parsed.host_str()
            {
                return Some(host.to_string());
            }
            continue;
        }
        if cleaned.contains('.') {
            let candidate = format!("https://{cleaned}");
            if let Ok(parsed) = Url::parse(&candidate)
                && let Some(host) = parsed.host_str()
            {
                let tld = host.rsplit('.').next().unwrap_or("");
                if tld.len() >= 2
                    && tld.len() <= 12
                    && tld.chars().all(|c| c.is_ascii_alphabetic())
                    && !matches!(
                        tld,
                        "pdf"
                            | "png"
                            | "jpg"
                            | "jpeg"
                            | "gif"
                            | "svg"
                            | "doc"
                            | "docx"
                            | "xls"
                            | "xlsx"
                            | "ppt"
                            | "pptx"
                            | "zip"
                            | "tar"
                            | "gz"
                            | "txt"
                            | "csv"
                            | "md"
                            | "html"
                            | "htm"
                            | "eml"
                            | "ics"
                            | "vcf"
                            | "exe"
                            | "msi"
                    )
                {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

const KNOWN_MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "nhs.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au", "co.nz", "org.nz",
    "net.nz", "govt.nz", "ac.nz", "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ed.jp", "com.br",
    "org.br", "net.br", "gov.br", "edu.br", "co.in", "org.in", "net.in", "gov.in", "ac.in",
    "co.za", "org.za", "gov.za", "ac.za", "com.sg", "org.sg", "edu.sg", "gov.sg", "com.hk",
    "org.hk", "edu.hk", "gov.hk", "com.mx", "org.mx", "gob.mx", "com.ar", "org.ar", "com.tr",
    "org.tr", "gov.tr", "co.kr", "or.kr", "go.kr", "ac.kr", "com.tw", "org.tw", "edu.tw", "com.cn",
    "org.cn", "gov.cn", "edu.cn", "co.id", "or.id", "go.id", "com.my", "org.my", "gov.my",
    "com.ph", "org.ph", "com.ng", "org.ng", "gov.ng", "edu.ng", "co.ke", "or.ke", "co.il",
    "org.il", "ac.il", "com.ua", "org.ua", "com.pl", "net.pl", "org.pl", "com.es", "org.es",
    "com.pt", "co.th", "or.th", "com.vn", "com.sa", "com.ae", "com.eg", "com.pk", "com.bd",
    "com.co", "com.pe", "com.ec", "com.gh",
];

const HIGH_TARGET_BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypal.me"]),
    ("apple", &["apple.com", "icloud.com"]),
    ("icloud", &["icloud.com", "apple.com"]),
    (
        "microsoft",
        &[
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "microsoftonline.com",
            "azure.com",
        ],
    ),
    (
        "outlook",
        &["outlook.com", "live.com", "microsoft.com", "office.com"],
    ),
    (
        "google",
        &["google.com", "gmail.com", "googleapis.com", "youtube.com"],
    ),
    ("gmail", &["gmail.com", "google.com"]),
    (
        "amazon",
        &[
            "amazon.com",
            "amazon.co.uk",
            "amazon.de",
            "amazon.ca",
            "amazon.fr",
            "amazon.co.jp",
            "amazon.in",
            "amazon.com.au",
            "a.co",
        ],
    ),
    ("barclays", &["barclays.co.uk", "barclays.com"]),
    ("hsbc", &["hsbc.co.uk", "hsbc.com"]),
    ("chase", &["chase.com", "jpmorgan.com"]),
    ("bank of america", &["bankofamerica.com", "bofa.com"]),
    ("wells fargo", &["wellsfargo.com"]),
    ("citibank", &["citi.com", "citibank.com"]),
    ("stripe", &["stripe.com"]),
    ("docusign", &["docusign.com", "docusign.net"]),
    ("dropbox", &["dropbox.com", "dropboxusercontent.com"]),
    ("github", &["github.com", "github.io"]),
    ("linkedin", &["linkedin.com", "lnkd.in"]),
    ("netflix", &["netflix.com"]),
    ("coinbase", &["coinbase.com"]),
    ("binance", &["binance.com", "binance.us"]),
    ("proton", &["proton.me", "protonmail.com", "proton.ch"]),
    (
        "yahoo",
        &["yahoo.com", "yahoo.co.uk", "yahoo.co.jp", "ymail.com"],
    ),
    ("fedex", &["fedex.com"]),
    ("dhl", &["dhl.com"]),
    ("usps", &["usps.com"]),
];

fn contains_word_phrase(haystack_lower: &str, needle: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let needle_len = needle.len();
    let mut start = 0usize;
    while let Some(pos) = haystack_lower[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let after_idx = abs + needle_len;
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn brand_text_mismatches_host(visible_text: &str, actual_base: &str) -> bool {
    if actual_base.is_empty() {
        return false;
    }
    let lower = visible_text.to_ascii_lowercase();
    for &(brand, allowed_domains) in HIGH_TARGET_BRANDS {
        if contains_word_phrase(&lower, brand) && !allowed_domains.contains(&actual_base) {
            return true;
        }
    }
    false
}

fn subdomain_impersonates_known_brand(raw_host: &str, actual_base: &str) -> bool {
    let Some(prefix) = raw_host
        .strip_suffix(actual_base)
        .and_then(|p| p.strip_suffix('.'))
    else {
        return false;
    };
    if prefix.is_empty() {
        return false;
    }
    for &(_brand, allowed_domains) in HIGH_TARGET_BRANDS {
        if allowed_domains.contains(&actual_base) {
            continue;
        }
        for &domain in allowed_domains {
            if prefix == domain || prefix.ends_with(&format!(".{domain}")) {
                return true;
            }
        }
    }
    false
}

fn registrable_tail(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3 {
        let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if KNOWN_MULTI_LABEL_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
            return format!("{}.{last_two}", parts[parts.len() - 3]);
        }
    }
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        clean
    }
}

pub(crate) fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}
