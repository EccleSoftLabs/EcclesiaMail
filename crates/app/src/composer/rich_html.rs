//! Blazing-fast pure-Rust WYSIWYG HTML Composer & Visual HTML Signature Engine built directly on
//! `nsh_base::rich_editor`'s ProseMirror/Tiptap kernel.
//!
//! Features zero WebView overhead, 120Hz native rendering, real HTML serialization (`doc_to_html`)
//! paired with clean plain-text extraction (`PlainTextFormat`) for RFC 5322
//! `multipart/alternative` delivery, inline `data:` -> `cid:` image extraction, floating
//! contextual formatting bubble menu, single-row intuitive formatting toolbar, and visual HTML
//! signature templates for Settings -> Accounts.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use nsh_base::rich_editor::commands::tiptap;
use nsh_base::rich_editor::extensions::{ExtensionManager, history, kit, link};
use nsh_base::rich_editor::formats::{
    DocFormat as _, DomParser, ParseOptions, PlainTextFormat, doc_to_html,
};
use nsh_base::rich_editor::model::{Attrs, Schema};
use nsh_base::rich_editor::state::{EditorState, EditorStateConfig};
use nsh_base::rich_editor::tables::commands as table_commands;
use nsh_base::rich_editor::view::{EditorSession, NodeViews};
use nsh_base::theme;
use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::ui::{
    ButtonVariant, ControlSize, UiIcon, icon, ui_button, ui_input, ui_menu, ui_menu_item,
    ui_tooltip,
};

/// Accessible curated text-color palette for fast rich-email formatting.
pub const TEXT_COLOR_SWATCHES: [(&str, &str); 8] = [
    ("Default", ""),
    ("Ink", "#1d1d1f"),
    ("Blue", "#0071e3"),
    ("Emerald", "#15803d"),
    ("Amber", "#b45309"),
    ("Crimson", "#dc2626"),
    ("Violet", "#7c3aed"),
    ("Slate", "#64748b"),
];

/// Accessible highlight-color swatches.
pub const HIGHLIGHT_SWATCHES: [(&str, &str); 5] = [
    ("Clear", ""),
    ("Sun", "#fef08a"),
    ("Mint", "#bbf7d0"),
    ("Sky", "#bae6fd"),
    ("Rose", "#fecdd3"),
];

/// One extracted inline `cid:` image part ready for RFC 2387 `multipart/related` attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineCidPart {
    /// Content-ID token (referenced as `cid:<content_id>` inside HTML).
    pub content_id: String,
    /// Clean filename (for example `inline-a1b2c3d4.png`).
    pub filename: String,
    /// Validated image MIME type (`image/png`, `image/jpeg`, `image/gif`, `image/webp`).
    pub mime_type: String,
    /// Decoded raw image payload bytes.
    pub bytes: Vec<u8>,
}

/// Named, account/alias-scoped HTML email signature persisted in `settings.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlSignature {
    /// Stable unique signature identifier.
    pub id: String,
    /// Human-readable signature name (e.g. `"Work"`, `"Personal"`, `"Executive"`).
    pub name: String,
    /// Optional account or alias email address this signature automatically binds to (`None` = global).
    #[serde(default)]
    pub bound_email: Option<String>,
    /// Rich HTML signature markup.
    pub html: String,
    /// Clean plain-text fallback kept automatically in sync.
    #[serde(default)]
    pub plain: String,
    /// Whether this signature is the default fallback when no account-specific match exists.
    #[serde(default)]
    pub is_default: bool,
}

/// One-click curated HTML signature starter templates for the visual Signature Builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureTemplate {
    /// Clean modern two-line sign-off with subtle accent divider.
    ModernMinimal,
    /// Crisp executive card with name, role, organization, and clickable links.
    ExecutiveCard,
    /// Quiet single-line sign-off.
    Compact,
}

impl SignatureTemplate {
    /// All built-in signature templates in display order.
    pub const ALL: [Self; 3] = [Self::ModernMinimal, Self::ExecutiveCard, Self::Compact];

    /// Localization key for this template button.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::ModernMinimal => "signature.tpl_modern",
            Self::ExecutiveCard => "signature.tpl_executive",
            Self::Compact => "signature.tpl_compact",
        }
    }

    /// Generates clean, responsive, tracker-free HTML markup for `name` and `email`.
    #[must_use]
    pub fn build_html(self, name: &str, email: &str) -> String {
        let safe_name = escape_html_text(if name.trim().is_empty() {
            "Your Name"
        } else {
            name.trim()
        });
        let safe_email = escape_html_text(if email.trim().is_empty() {
            "you@example.com"
        } else {
            email.trim()
        });
        match self {
            Self::ModernMinimal => format!(
                "<hr><p><strong>{safe_name}</strong><br><span style=\"color: #6e6e73;\">Sent with EcclesiaMail</span> | <a href=\"mailto:{safe_email}\">{safe_email}</a></p>"
            ),
            Self::ExecutiveCard => format!(
                "<hr><p><strong>{safe_name}</strong></p><p><span style=\"color: #0071e3;\"><strong>Role / Title</strong></span> | Organization</p><p><a href=\"mailto:{safe_email}\">{safe_email}</a> | <a href=\"https://ecclesiamail.org\">ecclesiamail.org</a></p>"
            ),
            Self::Compact => format!("<p>Best regards,<br><strong>{safe_name}</strong></p>"),
        }
    }
}

/// Shared handle to a live pure-Rust ProseMirror/Tiptap rich HTML editor session.
#[derive(Clone)]
pub struct RichHtmlEditorHandle {
    session: EditorSession,
    manager: Arc<ExtensionManager>,
    schema: Schema,
}

impl fmt::Debug for RichHtmlEditorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RichHtmlEditorHandle")
            .field("revision", &self.session.state().revision())
            .finish_non_exhaustive()
    }
}

impl RichHtmlEditorHandle {
    fn build_manager() -> Arc<ExtensionManager> {
        let mgr = ExtensionManager::with_core(vec![kit::starter_kit(), kit::table_kit()])
            .or_else(|_| ExtensionManager::with_core(vec![kit::starter_kit()]))
            .expect("built-in starter_kit schema is always valid");
        Arc::new(mgr)
    }

    /// Creates a new rich HTML editor initialized from HTML markup (falling back to an empty
    /// document if `html` is blank).
    #[must_use]
    pub fn from_html(html: &str) -> Self {
        let manager = Self::build_manager();
        let schema = manager.schema().clone();
        let doc = if html.trim().is_empty() {
            None
        } else {
            let parser = DomParser::from_schema(&schema);
            Some(parser.parse(html, &ParseOptions::default()))
        };
        let mut cfg = EditorStateConfig::new(schema.clone()).plugins(manager.plugins());
        if let Some(node) = doc {
            cfg = cfg.doc(node);
        }
        let state = EditorState::create(cfg).unwrap_or_else(|_| {
            EditorState::create(EditorStateConfig::new(schema.clone()).plugins(manager.plugins()))
                .expect("empty starter document is valid")
        });
        let session = EditorSession::new(state, NodeViews::new());
        Self {
            session,
            manager,
            schema,
        }
    }

    /// Creates a new rich HTML editor initialized from plain text (one paragraph per line).
    #[must_use]
    pub fn from_plain_text(plain: &str) -> Self {
        let manager = Self::build_manager();
        let schema = manager.schema().clone();
        let doc = if plain.is_empty() {
            None
        } else {
            PlainTextFormat::default().parse(&schema, plain).ok()
        };
        let mut cfg = EditorStateConfig::new(schema.clone()).plugins(manager.plugins());
        if let Some(node) = doc {
            cfg = cfg.doc(node);
        }
        let state = EditorState::create(cfg).unwrap_or_else(|_| {
            EditorState::create(EditorStateConfig::new(schema.clone()).plugins(manager.plugins()))
                .expect("empty starter document is valid")
        });
        let session = EditorSession::new(state, NodeViews::new());
        Self {
            session,
            manager,
            schema,
        }
    }

    /// Returns the underlying [`EditorSession`] to pass into `nsh_base::rich_editor::view::rich_editor().editor(Some(...))`.
    #[must_use]
    pub fn session(&self) -> EditorSession {
        self.session.clone()
    }

    /// Replaces the current editor document from an HTML string cleanly.
    pub fn set_html(&self, html: &str) {
        let parser = DomParser::from_schema(&self.schema);
        let doc = parser.parse(html, &ParseOptions::default());
        let cfg = EditorStateConfig::new(self.schema.clone())
            .plugins(self.manager.plugins())
            .doc(doc);
        if let Ok(state) = EditorState::create(cfg) {
            self.session.update_state(state);
        }
    }

    /// Replaces the current editor document from a plain-text string cleanly.
    pub fn set_plain_text(&self, plain: &str) {
        if let Ok(doc) = PlainTextFormat::default().parse(&self.schema, plain) {
            let cfg = EditorStateConfig::new(self.schema.clone())
                .plugins(self.manager.plugins())
                .doc(doc);
            if let Ok(state) = EditorState::create(cfg) {
                self.session.update_state(state);
            }
        }
    }

    /// Serializes the current document into a clean HTML fragment (`<p>...</p>`).
    #[must_use]
    pub fn to_html(&self) -> String {
        doc_to_html(self.session.state().doc())
    }

    /// Extracts clean plain text from the current document for RFC 5322 `multipart/alternative`.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        PlainTextFormat::default()
            .serialize(self.session.state().doc())
            .unwrap_or_default()
    }

    /// Wraps the current HTML body (and optional HTML signature) into a clean, responsive email
    /// HTML5 document safe across all modern desktop, web, and mobile email clients.
    #[must_use]
    pub fn to_email_document_html(&self, signature_html: Option<&str>) -> String {
        wrap_email_html_document(&self.to_html(), signature_html)
    }

    /// Executes any registered Tiptap command by name and focuses the editor.
    pub fn exec(&self, name: &str, args: Value) -> bool {
        let Ok(cmd) = self.manager.commands().make(name, &args, &self.schema) else {
            return false;
        };
        let applied = self.session.run(&cmd);
        self.session.focus();
        applied
    }

    /// Toggles bold formatting (`Ctrl+B`).
    pub fn toggle_bold(&self) -> bool {
        self.exec("toggleBold", Value::Null)
    }

    /// Toggles italic formatting (`Ctrl+I`).
    pub fn toggle_italic(&self) -> bool {
        self.exec("toggleItalic", Value::Null)
    }

    /// Toggles underline formatting (`Ctrl+U`).
    pub fn toggle_underline(&self) -> bool {
        self.exec("toggleUnderline", Value::Null)
    }

    /// Toggles strikethrough formatting.
    pub fn toggle_strike(&self) -> bool {
        self.exec("toggleStrike", Value::Null)
    }

    /// Toggles inline code formatting.
    pub fn toggle_code(&self) -> bool {
        self.exec("toggleCode", Value::Null)
    }

    /// Toggles heading level `1..=3` (or back to paragraph).
    pub fn toggle_heading(&self, level: u8) -> bool {
        self.exec("toggleHeading", json!({ "level": level.clamp(1, 6) }))
    }

    /// Converts the active block back to a standard paragraph.
    pub fn set_paragraph(&self) -> bool {
        self.exec("setParagraph", Value::Null)
    }

    /// Toggles a bulleted list (`Ctrl+Shift+8`).
    pub fn toggle_bullet_list(&self) -> bool {
        self.exec("toggleBulletList", Value::Null)
    }

    /// Toggles a numbered list (`Ctrl+Shift+7`).
    pub fn toggle_ordered_list(&self) -> bool {
        self.exec("toggleOrderedList", Value::Null)
    }

    /// Toggles an interactive task checklist (`Ctrl+Shift+9`).
    pub fn toggle_task_list(&self) -> bool {
        self.exec("toggleTaskList", Value::Null)
    }

    /// Toggles a blockquote (`Ctrl+Shift+B`).
    pub fn toggle_blockquote(&self) -> bool {
        self.exec("toggleBlockquote", Value::Null)
    }

    /// Toggles a fenced code block.
    pub fn toggle_code_block(&self) -> bool {
        self.exec("toggleCodeBlock", Value::Null)
    }

    /// Inserts a clean horizontal divider (`<hr>`).
    pub fn insert_horizontal_rule(&self) -> bool {
        self.exec("setHorizontalRule", Value::Null)
    }

    /// Inserts a `rows x cols` HTML table with header row.
    pub fn insert_table(&self, rows: usize, cols: usize) -> bool {
        let cmd = table_commands::insert_table(rows.clamp(1, 12), cols.clamp(1, 8), true);
        let applied = self.session.run(&cmd);
        self.session.focus();
        applied
    }

    /// Sets paragraph/heading text alignment (`"left"`, `"center"`, `"right"`).
    pub fn set_text_align(&self, alignment: &str) -> bool {
        self.exec("setTextAlign", json!(alignment))
    }

    /// Applies an inline text color (or clears color when `hex_color` is empty).
    pub fn set_text_color(&self, hex_color: &str) -> bool {
        if hex_color.trim().is_empty() {
            self.exec("unsetTextStyle", Value::Null)
        } else {
            self.exec("setTextStyle", json!({ "color": hex_color.trim() }))
        }
    }

    /// Toggles text highlight color (or removes highlight when `hex_color` is empty).
    pub fn set_highlight(&self, hex_color: &str) -> bool {
        if hex_color.trim().is_empty() {
            self.exec("unsetHighlight", Value::Null)
        } else {
            self.exec("setHighlight", json!({ "color": hex_color.trim() }))
        }
    }

    /// Wraps the current selection in a hyperlink (`https://` or `mailto:`).
    pub fn set_link(&self, href: &str) -> bool {
        let clean = normalize_link_href(href);
        if clean.is_empty() {
            return self.unset_link();
        }
        let Some(ty) = self.schema.mark_type("link") else {
            return false;
        };
        let mut attrs = Attrs::new();
        attrs.insert("href".to_owned(), Value::String(clean));
        let cmd = link::set_link(ty, attrs, Vec::new());
        let applied = self.session.run(&cmd);
        self.session.focus();
        applied
    }

    /// Removes the hyperlink mark at the current selection.
    pub fn unset_link(&self) -> bool {
        let Some(ty) = self.schema.mark_type("link") else {
            return false;
        };
        let cmd = link::unset_link(ty);
        let applied = self.session.run(&cmd);
        self.session.focus();
        applied
    }

    /// Inserts an inline image from raw image bytes using a `data:<mime>;base64,...` URI inside the
    /// live editor (automatically converted into a standards-compliant `cid:` MIME part on send).
    pub fn insert_image_bytes(&self, mime_type: &str, bytes: &[u8], alt: &str) -> bool {
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        let src = format!("data:{mime_type};base64,{b64}");
        self.exec("setImage", json!({ "src": src, "alt": alt }))
    }

    /// Clears all inline marks and resets block formatting to plain paragraph.
    pub fn clear_formatting(&self) -> bool {
        let a = self.session.run(&tiptap::unset_all_marks());
        let b = self.session.run(&tiptap::clear_nodes());
        self.session.focus();
        a || b
    }

    /// Undoes the latest rich-text transaction.
    pub fn undo(&self) -> bool {
        let cmd = nsh_base::rich_editor::commands::command(history::undo);
        let applied = self.session.run(&cmd);
        self.session.focus();
        applied
    }

    /// Redoes the latest undone rich-text transaction.
    pub fn redo(&self) -> bool {
        let cmd = nsh_base::rich_editor::commands::command(history::redo);
        let applied = self.session.run(&cmd);
        self.session.focus();
        applied
    }

    /// Returns `true` if mark or node type `name` is active at the current selection.
    #[must_use]
    pub fn is_active(&self, name: &str) -> bool {
        self.session.is_active(Some(name), None)
    }

    /// Returns `true` if a heading of `level` is active at the current selection.
    #[must_use]
    pub fn is_heading_active(&self, level: u8) -> bool {
        let mut attrs = Attrs::new();
        attrs.insert("level".to_owned(), Value::from(u64::from(level)));
        self.session.is_active(Some("heading"), Some(attrs))
    }
}

/// Converts a plain-text string into minimal safe HTML paragraphs.
#[must_use]
pub fn plain_text_to_html_fragment(plain: &str) -> String {
    let mut out = String::new();
    for line in plain.replace("\r\n", "\n").split('\n') {
        if line.is_empty() {
            out.push_str("<p></p>");
        } else {
            out.push_str("<p>");
            out.push_str(&escape_html_text(line));
            out.push_str("</p>");
        }
    }
    if out.is_empty() {
        out.push_str("<p></p>");
    }
    out
}

/// Extracts plain text from an HTML snippet using the ProseMirror `DomParser` + `PlainTextFormat`.
#[must_use]
pub fn html_to_clean_plain_text(html: &str) -> String {
    if html.trim().is_empty() {
        return String::new();
    }
    RichHtmlEditorHandle::from_html(html).to_plain_text()
}

/// Wraps an HTML body fragment and optional HTML signature into a clean, responsive email HTML5
/// document suitable for RFC 5322 `multipart/alternative`.
#[must_use]
pub fn wrap_email_html_document(body_html: &str, signature_html: Option<&str>) -> String {
    let mut combined = body_html.trim().to_owned();
    if let Some(sig) = signature_html.map(str::trim).filter(|s| !s.is_empty()) {
        if !combined.is_empty() {
            combined
                .push_str("\n<div class=\"ecclesiamail-signature\" style=\"margin-top:16px;\">");
            combined.push_str(sig);
            combined.push_str("</div>");
        } else {
            combined.push_str(sig);
        }
    }
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">\
         <style>\
         body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,Helvetica,Arial,sans-serif;\
         font-size:14px;line-height:1.6;color:#1d1d1f;margin:0;padding:0;}}\
         p{{margin:0 0 10px 0;}}\
         blockquote{{margin:8px 0;padding:4px 12px;border-left:3px solid #d2d2d7;color:#6e6e73;}}\
         pre{{background:#f5f5f7;padding:10px 12px;border-radius:6px;overflow-x:auto;font-family:Consolas,monospace;font-size:13px;}}\
         code{{background:#f5f5f7;padding:1px 4px;border-radius:4px;font-family:Consolas,monospace;font-size:13px;}}\
         table{{border-collapse:collapse;margin:10px 0;width:100%;}}\
         th,td{{border:1px solid #d2d2d7;padding:6px 10px;text-align:left;}}\
         th{{background:#f5f5f7;font-weight:600;}}\
         hr{{border:none;border-top:1px solid #d2d2d7;margin:14px 0;}}\
         img{{max-width:100%;height:auto;border-radius:6px;}}\
         a{{color:#0071e3;text-decoration:underline;}}\
         </style></head><body>{combined}</body></html>"
    )
}

/// Scans `html` for inline `src="data:image/<type>;base64,..."` attributes, decodes each image
/// cleanly, replaces the attribute with `src="cid:<content_id>"`, and returns the rewritten HTML
/// plus all extracted [`InlineCidPart`] attachments.
#[must_use]
pub fn extract_inline_cid_images(html: &str) -> (String, Vec<InlineCidPart>) {
    let mut out = String::with_capacity(html.len());
    let mut parts = Vec::new();
    let mut rest = html;

    while let Some(pos) = rest.find("src=\"data:image/") {
        out.push_str(&rest[..pos]);
        let after_prefix = &rest[pos + 5..]; // starts with "data:image/..."
        let Some(quote_end) = after_prefix.find('"') else {
            out.push_str(&rest[pos..]);
            rest = "";
            break;
        };
        let data_uri = &after_prefix[..quote_end];
        let next_rest = &after_prefix[quote_end + 1..];

        if let Some((meta, b64_payload)) = data_uri.split_once(";base64,")
            && let Some(mime_raw) = meta.strip_prefix("data:")
            && matches!(
                mime_raw,
                "image/png" | "image/jpeg" | "image/gif" | "image/webp"
            )
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64_payload.trim())
            && !bytes.is_empty()
        {
            let ext = match mime_raw {
                "image/jpeg" => "jpg",
                "image/gif" => "gif",
                "image/webp" => "webp",
                _ => "png",
            };
            let digest = Sha256::digest(&bytes);
            let short_hex = hex::encode(&digest[..8]);
            let cid = format!("inline-{short_hex}@ecclesiamail.local");
            if !parts.iter().any(|p: &InlineCidPart| p.content_id == cid) {
                parts.push(InlineCidPart {
                    content_id: cid.clone(),
                    filename: format!("inline-{short_hex}.{ext}"),
                    mime_type: mime_raw.to_owned(),
                    bytes,
                });
            }
            out.push_str("src=\"cid:");
            out.push_str(&cid);
            out.push('"');
        } else {
            out.push_str("src=\"");
            out.push_str(data_uri);
            out.push('"');
        }
        rest = next_rest;
    }
    out.push_str(rest);
    (out, parts)
}

fn normalize_link_href(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
    {
        return String::new();
    }
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
    {
        trimmed.to_owned()
    } else if trimmed.contains('@') && !trimmed.contains('/') {
        format!("mailto:{trimmed}")
    } else {
        format!("https://{trimmed}")
    }
}

fn escape_html_text(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn fmt_chip(
    label: &'static str,
    tooltip_key: &'static str,
    active: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let active = Arc::new(active);
    let active_bg = Arc::clone(&active);
    let active_fg = active;
    view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .label(move || SharedString::from(t!(tooltip_key)))
        .tooltip(ui_tooltip(move || SharedString::from(t!(tooltip_key))))
        .on_press(on_press)
        .min_w(px(26.0))
        .h(px(26.0))
        .px_1p5()
        .items_center()
        .justify_center()
        .rounded(px(6.0))
        .bg(move || {
            if active_bg() {
                theme().primary.opacity(0.16)
            } else {
                theme().background.opacity(0.0)
            }
        })
        .hover(|s| s.bg(move || theme().accent.opacity(0.8)))
        .active(|s| s.bg(move || theme().accent))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .child(
            text(label)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if active_fg() {
                        theme().primary
                    } else {
                        theme().foreground
                    }
                }),
        )
}

fn toolbar_divider() -> impl IntoElement {
    view()
        .w(px(1.0))
        .h(px(16.0))
        .mx_0p5()
        .bg(move || theme().border.opacity(0.75))
}

/// Renders the clean, intuitive single-row rich HTML formatting toolbar used by both the Email
/// Composer and the Visual HTML Signature Builder.
pub fn rich_formatting_toolbar(
    handle: RichHtmlEditorHandle,
    rev: Signal<u64>,
    compact: bool,
    on_insert_image: impl Fn() + 'static,
) -> impl IntoElement {
    let link_popover_open = signal(false);
    let link_url_input = signal(String::new());

    let h_undo = handle.clone();
    let h_redo = handle.clone();
    let h_p = handle.clone();
    let h_h1 = handle.clone();
    let h_h2 = handle.clone();
    let h_h3 = handle.clone();
    let h_bold = handle.clone();
    let h_bold_chk = handle.clone();
    let h_italic = handle.clone();
    let h_italic_chk = handle.clone();
    let h_under = handle.clone();
    let h_under_chk = handle.clone();
    let h_strike = handle.clone();
    let h_strike_chk = handle.clone();
    let h_code = handle.clone();
    let h_code_chk = handle.clone();
    let h_ul = handle.clone();
    let h_ul_chk = handle.clone();
    let h_ol = handle.clone();
    let h_ol_chk = handle.clone();
    let h_task = handle.clone();
    let h_task_chk = handle.clone();
    let h_quote = handle.clone();
    let h_quote_chk = handle.clone();
    let h_hr = handle.clone();
    let h_table = handle.clone();
    let h_align_l = handle.clone();
    let h_align_c = handle.clone();
    let h_align_r = handle.clone();
    let h_color = handle.clone();
    let h_hl = handle.clone();
    let h_link_apply = handle.clone();
    let h_link_remove = handle.clone();
    let h_link_chk = handle.clone();
    let h_clear = handle;

    let style_trigger = view()
        .h(px(26.0))
        .px_2()
        .flex_row()
        .items_center()
        .gap_1()
        .rounded(px(6.0))
        .border_1()
        .border_color(move || theme().border.opacity(0.7))
        .bg(move || theme().background)
        .hover(|s| s.bg(move || theme().accent))
        .child(
            text(move || {
                let _ = rev.get();
                if h_h1.is_heading_active(1) {
                    "H1"
                } else if h_h2.is_heading_active(2) {
                    "H2"
                } else if h_h3.is_heading_active(3) {
                    "H3"
                } else {
                    "Aa"
                }
            })
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || theme().foreground),
        )
        .child(icon(UiIcon::ChevronDown, 11.0, move || {
            theme().muted_foreground
        }));

    let h_h1_cmd = h_p.clone();
    let h_h2_cmd = h_p.clone();
    let h_h3_cmd = h_p.clone();

    let color_trigger = view()
        .h(px(26.0))
        .px_1p5()
        .flex_row()
        .items_center()
        .gap_1()
        .rounded(px(6.0))
        .hover(|s| s.bg(move || theme().accent))
        .tooltip(ui_tooltip(move || {
            SharedString::from(t!("composer.fmt_color"))
        }))
        .child(
            text("A")
                .text_xs()
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().primary),
        )
        .child(icon(UiIcon::ChevronDown, 10.0, move || {
            theme().muted_foreground
        }));

    let hl_trigger = view()
        .h(px(26.0))
        .px_1p5()
        .flex_row()
        .items_center()
        .gap_1()
        .rounded(px(6.0))
        .hover(|s| s.bg(move || theme().accent))
        .tooltip(ui_tooltip(move || {
            SharedString::from(t!("composer.fmt_highlight"))
        }))
        .child(
            view()
                .px_1()
                .rounded(px(3.0))
                .bg(move || hsla(48.0, 0.96, 0.56, 0.45))
                .child(
                    text("ab")
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                ),
        );

    let mut color_menu = ui_menu(color_trigger);
    for &(name, hex_val) in &TEXT_COLOR_SWATCHES {
        let h = h_color.clone();
        color_menu = color_menu.child(ui_menu_item(
            SharedString::from(name),
            None,
            None,
            move || {
                h.set_text_color(hex_val);
                rev.update(|n| *n += 1);
            },
        ));
    }

    let mut hl_menu = ui_menu(hl_trigger);
    for &(name, hex_val) in &HIGHLIGHT_SWATCHES {
        let h = h_hl.clone();
        hl_menu = hl_menu.child(ui_menu_item(
            SharedString::from(name),
            None,
            None,
            move || {
                h.set_highlight(hex_val);
                rev.update(|n| *n += 1);
            },
        ));
    }

    let mut bar = view()
        .test_id("rich-formatting-toolbar")
        .w_full()
        .min_w(px(0.0))
        .gap_1p5()
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_0p5()
                .px_2()
                .py_1()
                .rounded(px(8.0))
                .bg(move || theme().muted.opacity(0.45))
                .border_1()
                .border_color(move || theme().border.opacity(0.65))
                .child(fmt_chip(
                    "↩",
                    "composer.fmt_undo",
                    || false,
                    move || {
                        h_undo.undo();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_chip(
                    "↪",
                    "composer.fmt_redo",
                    || false,
                    move || {
                        h_redo.redo();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(toolbar_divider())
                .child(
                    ui_menu(style_trigger)
                        .child(ui_menu_item(
                            move || SharedString::from(t!("composer.fmt_paragraph")),
                            None,
                            None,
                            move || {
                                h_p.set_paragraph();
                                rev.update(|n| *n += 1);
                            },
                        ))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("composer.fmt_h1")),
                            None,
                            None,
                            move || {
                                h_h1_cmd.toggle_heading(1);
                                rev.update(|n| *n += 1);
                            },
                        ))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("composer.fmt_h2")),
                            None,
                            None,
                            move || {
                                h_h2_cmd.toggle_heading(2);
                                rev.update(|n| *n += 1);
                            },
                        ))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("composer.fmt_h3")),
                            None,
                            None,
                            move || {
                                h_h3_cmd.toggle_heading(3);
                                rev.update(|n| *n += 1);
                            },
                        )),
                )
                .child(toolbar_divider())
                .child(fmt_chip(
                    "B",
                    "composer.fmt_bold",
                    move || {
                        let _ = rev.get();
                        h_bold_chk.is_active("bold")
                    },
                    move || {
                        h_bold.toggle_bold();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_chip(
                    "I",
                    "composer.fmt_italic",
                    move || {
                        let _ = rev.get();
                        h_italic_chk.is_active("italic")
                    },
                    move || {
                        h_italic.toggle_italic();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_chip(
                    "U",
                    "composer.fmt_underline",
                    move || {
                        let _ = rev.get();
                        h_under_chk.is_active("underline")
                    },
                    move || {
                        h_under.toggle_underline();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_chip(
                    "S",
                    "composer.fmt_strike",
                    move || {
                        let _ = rev.get();
                        h_strike_chk.is_active("strike")
                    },
                    move || {
                        h_strike.toggle_strike();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_chip(
                    "</>",
                    "composer.fmt_code",
                    move || {
                        let _ = rev.get();
                        h_code_chk.is_active("code")
                    },
                    move || {
                        h_code.toggle_code();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(toolbar_divider())
                .child(color_menu)
                .child(hl_menu)
                .child(toolbar_divider())
                .child(fmt_chip(
                    "• List",
                    "composer.fmt_bullet_list",
                    move || {
                        let _ = rev.get();
                        h_ul_chk.is_active("bulletList")
                    },
                    move || {
                        h_ul.toggle_bullet_list();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_chip(
                    "1. List",
                    "composer.fmt_ordered_list",
                    move || {
                        let _ = rev.get();
                        h_ol_chk.is_active("orderedList")
                    },
                    move || {
                        h_ol.toggle_ordered_list();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(when(
                    move || !compact,
                    move || {
                        let h_t = h_task.clone();
                        let h_tc = h_task_chk.clone();
                        let h_q = h_quote.clone();
                        let h_qc = h_quote_chk.clone();
                        let h_rule = h_hr.clone();
                        let h_tbl = h_table.clone();
                        let h_al = h_align_l.clone();
                        let h_ac = h_align_c.clone();
                        let h_ar = h_align_r.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .gap_0p5()
                            .child(fmt_chip(
                                "☑",
                                "composer.fmt_task_list",
                                move || {
                                    let _ = rev.get();
                                    h_tc.is_active("taskList")
                                },
                                move || {
                                    h_t.toggle_task_list();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(fmt_chip(
                                "“ ”",
                                "composer.fmt_quote",
                                move || {
                                    let _ = rev.get();
                                    h_qc.is_active("blockquote")
                                },
                                move || {
                                    h_q.toggle_blockquote();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(fmt_chip(
                                "―",
                                "composer.fmt_hr",
                                || false,
                                move || {
                                    h_rule.insert_horizontal_rule();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(fmt_chip(
                                "⊞",
                                "composer.fmt_table",
                                || false,
                                move || {
                                    h_tbl.insert_table(3, 3);
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(toolbar_divider())
                            .child(fmt_chip(
                                "⫷",
                                "composer.fmt_align_left",
                                || false,
                                move || {
                                    h_al.set_text_align("left");
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(fmt_chip(
                                "☰",
                                "composer.fmt_align_center",
                                || false,
                                move || {
                                    h_ac.set_text_align("center");
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(fmt_chip(
                                "⫸",
                                "composer.fmt_align_right",
                                || false,
                                move || {
                                    h_ar.set_text_align("right");
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                ))
                .child(toolbar_divider())
                .child(fmt_chip(
                    "Link",
                    "composer.fmt_link",
                    move || {
                        let _ = rev.get();
                        h_link_chk.is_active("link") || link_popover_open.get()
                    },
                    move || link_popover_open.update(|v| *v = !*v),
                ))
                .child(fmt_chip(
                    "Img",
                    "composer.fmt_image",
                    || false,
                    on_insert_image,
                ))
                .child(fmt_chip(
                    "Tx",
                    "composer.fmt_clear",
                    || false,
                    move || {
                        h_clear.clear_formatting();
                        rev.update(|n| *n += 1);
                    },
                )),
        );

    bar = bar.child(when(link_popover_open, move || {
        let h_ok = h_link_apply.clone();
        let h_rm = h_link_remove.clone();
        view()
            .flex_row()
            .items_center()
            .gap_1p5()
            .px_2()
            .py_1()
            .rounded(px(8.0))
            .bg(move || theme().card)
            .border_1()
            .border_color(move || theme().border)
            .child(
                ui_input(
                    link_url_input,
                    move || SharedString::from(t!("composer.fmt_link_placeholder")),
                    ControlSize::Md,
                )
                .flex_1(),
            )
            .child(ui_button(
                move || SharedString::from(t!("composer.fmt_link_apply")),
                ButtonVariant::Primary,
                ControlSize::Md,
                Some(UiIcon::Check),
                move || {
                    h_ok.set_link(&link_url_input.get_untracked());
                    link_url_input.set(String::new());
                    link_popover_open.set(false);
                    rev.update(|n| *n += 1);
                },
            ))
            .child(ui_button(
                move || SharedString::from(t!("composer.fmt_link_remove")),
                ButtonVariant::Ghost,
                ControlSize::Md,
                Some(UiIcon::Close),
                move || {
                    h_rm.unset_link();
                    link_popover_open.set(false);
                    rev.update(|n| *n += 1);
                },
            ))
    }));

    bar
}

/// Renders a sleek contextual floating bubble menu above selected text inside `RichEditor`.
pub fn rich_bubble_menu(handle: RichHtmlEditorHandle, rev: Signal<u64>) -> impl IntoElement {
    let h_b = handle.clone();
    let h_bc = handle.clone();
    let h_i = handle.clone();
    let h_ic = handle.clone();
    let h_u = handle.clone();
    let h_uc = handle.clone();
    let h_c = handle.clone();
    let h_cc = handle.clone();
    let h_h = handle.clone();
    let h_hc = handle;

    view()
        .flex_row()
        .items_center()
        .gap_0p5()
        .px_1p5()
        .py_1()
        .rounded(px(8.0))
        .bg(move || theme().popover)
        .border_1()
        .border_color(move || theme().border)
        .child(fmt_chip(
            "B",
            "composer.fmt_bold",
            move || {
                let _ = rev.get();
                h_bc.is_active("bold")
            },
            move || {
                h_b.toggle_bold();
                rev.update(|n| *n += 1);
            },
        ))
        .child(fmt_chip(
            "I",
            "composer.fmt_italic",
            move || {
                let _ = rev.get();
                h_ic.is_active("italic")
            },
            move || {
                h_i.toggle_italic();
                rev.update(|n| *n += 1);
            },
        ))
        .child(fmt_chip(
            "U",
            "composer.fmt_underline",
            move || {
                let _ = rev.get();
                h_uc.is_active("underline")
            },
            move || {
                h_u.toggle_underline();
                rev.update(|n| *n += 1);
            },
        ))
        .child(fmt_chip(
            "</>",
            "composer.fmt_code",
            move || {
                let _ = rev.get();
                h_cc.is_active("code")
            },
            move || {
                h_c.toggle_code();
                rev.update(|n| *n += 1);
            },
        ))
        .child(fmt_chip(
            "Hi",
            "composer.fmt_highlight",
            move || {
                let _ = rev.get();
                h_hc.is_active("highlight")
            },
            move || {
                h_h.set_highlight("#fef08a");
                rev.update(|n| *n += 1);
            },
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_rich_html_and_extracts_clean_plaintext() {
        let ed = RichHtmlEditorHandle::from_html(
            "<h2>Release Update</h2><p>Hello <strong>world</strong> and <em>team</em>.</p><ul><li>Fast</li><li>Private</li></ul>",
        );
        let html = ed.to_html();
        assert!(html.contains("<h2>Release Update</h2>"));
        assert!(html.contains("<strong>world</strong>"));
        assert!(html.contains("<em>team</em>"));
        let plain = ed.to_plain_text();
        assert!(plain.contains("Release Update"));
        assert!(plain.contains("Hello world and team."));
        assert!(plain.contains("Fast"));
    }

    #[test]
    fn extracts_inline_data_uri_images_to_cid_parts() {
        let png_stub = [0x89u8, b'P', b'N', b'G', 1, 2, 3, 4];
        let b64 = base64::engine::general_purpose::STANDARD.encode(png_stub);
        let html =
            format!("<p>See diagram: <img src=\"data:image/png;base64,{b64}\" alt=\"x\"></p>");
        let (rewritten, parts) = extract_inline_cid_images(&html);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].mime_type, "image/png");
        assert_eq!(parts[0].bytes, png_stub);
        assert!(rewritten.contains(&format!("src=\"cid:{}\"", parts[0].content_id)));
        assert!(!rewritten.contains("data:image/png"));
    }

    #[test]
    fn signature_templates_render_safe_html() {
        for tpl in SignatureTemplate::ALL {
            let html = tpl.build_html("Ada <Admin>", "ada@example.org");
            assert!(html.contains("Ada &lt;Admin&gt;"));
            assert!(!html.contains("<script"));
            let wrapped = wrap_email_html_document("<p>Hi</p>", Some(&html));
            assert!(wrapped.contains("ecclesiamail-signature"));
        }
    }

    #[test]
    fn normalizes_safe_links_and_blocks_javascript_uris() {
        assert_eq!(
            normalize_link_href("ecclesiamail.org"),
            "https://ecclesiamail.org"
        );
        assert_eq!(
            normalize_link_href("ada@example.org"),
            "mailto:ada@example.org"
        );
        assert_eq!(normalize_link_href("javascript:alert(1)"), "");
        assert_eq!(normalize_link_href("data:text/html,hi"), "");
    }
}
