//! Blazing-fast pure-Rust WYSIWYG HTML Composer & Visual HTML Signature Engine built directly on
//! `nsh_base::rich_editor`'s ProseMirror/Tiptap kernel.
//!
//! Features zero WebView overhead, 120Hz native rendering, real HTML serialization (`doc_to_html`)
//! paired with clean plain-text extraction (`PlainTextFormat`) for RFC 5322
//! `multipart/alternative` delivery, inline `data:` -> `cid:` image extraction, floating
//! contextual formatting bubble menu, single-row intuitive formatting toolbar, and visual HTML
//! signature templates for Settings -> Accounts.

use std::fmt;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use ecclesiamail_core::{RichFormatGlyphStyle, RichToolbarStyle};
use nsh_base::rich_editor::commands::tiptap;
use nsh_base::rich_editor::extensions::{ExtensionManager, history, kit, link};
use nsh_base::rich_editor::formats::{
    DocFormat as _, DomParser, ParseOptions, PlainTextFormat, doc_to_html,
};
use nsh_base::rich_editor::model::{Attrs, Schema};
use nsh_base::rich_editor::state::{EditorState, EditorStateConfig};
use nsh_base::rich_editor::tables::commands as table_commands;
use nsh_base::rich_editor::view::{EditorSession, NodeViews};
use nsh_base::{
    ColorChannel, ColorFormat, ColorPickerEvent, ColorSpace, color_area, color_eye_dropper,
    color_field, color_picker, color_slider, color_swatch, theme,
};
use nsh_core::element::{ImageSrc, svg};
use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::state::AppStore;
use crate::ui::{
    ButtonVariant, ControlSize, UiIcon, icon, ui_button, ui_input, ui_menu, ui_menu_item,
    ui_tooltip,
};

/// Curated editorial text-color swatches (`label`, `css_hex`, `rgb24`) shown above the native NSH
/// color picker.
pub const TEXT_COLOR_SWATCHES: [(&str, &str, u32); 16] = [
    ("Charcoal Ink", "#18181b", 0x18_181b),
    ("Slate", "#475569", 0x47_5569),
    ("Cool Gray", "#64748b", 0x64_748b),
    ("Warm Stone", "#78716c", 0x78_716c),
    ("Crimson", "#dc2626", 0xdc_2626),
    ("Burnt Orange", "#ea580c", 0xea_580c),
    ("Deep Amber", "#b45309", 0xb4_5309),
    ("Forest Green", "#15803d", 0x15_803d),
    ("Teal", "#0f766e", 0x0f_766e),
    ("Sky Blue", "#0284c7", 0x02_84c7),
    ("Royal Blue", "#1d4ed8", 0x1d_4ed8),
    ("Indigo", "#4338ca", 0x43_38ca),
    ("Royal Violet", "#7c3aed", 0x7c_3aed),
    ("Berry Magenta", "#be185d", 0xbe_185d),
    ("Espresso", "#78350f", 0x78_350f),
    ("Pure White", "#ffffff", 0xff_ffff),
];

/// Curated readable marker highlight swatches (`label`, `css_hex`, `rgb24`), leading with Apple
/// Notes' 5 signature pastel tints plus Warm Sun and clean editorial pastels.
pub const HIGHLIGHT_SWATCHES: [(&str, &str, u32); 12] = [
    ("Purple", "#d8b4fe", 0xd8_b4fe),
    ("Pink", "#fbcfe8", 0xfb_cfe8),
    ("Orange", "#fed7aa", 0xfe_d7aa),
    ("Mint", "#bbf7d0", 0xbb_f7d0),
    ("Blue", "#bae6fd", 0xba_e6fd),
    ("Warm Sun", "#fef08a", 0xfe_f08a),
    ("Butter Gold", "#fde047", 0xfd_e047),
    ("Coral Glow", "#fca5a5", 0xfc_a5a5),
    ("Orchid Pink", "#f5d0fe", 0xf5_d0fe),
    ("Periwinkle", "#c7d2fe", 0xc7_d2fe),
    ("Aqua Breeze", "#99f6e4", 0x99_f6e4),
    ("Soft Stone", "#e2e8f0", 0xe2_e8f0),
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

/// Dedicated 14pt crisp vector icons for the rich HTML formatting toolbar and overflow menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RichToolIcon {
    Undo,
    Redo,
    Code,
    Highlighter,
    BulletList,
    OrderedList,
    /// Apple Notes `checkmark.circle` checklist icon (circle + checkmark).
    ChecklistAppleNotes,
    Quote,
    HorizontalRule,
    Table,
    AlignLeft,
    AlignCenter,
    AlignRight,
    Link,
    Image,
    ClearFormatting,
    More,
    Eyedropper,
}

fn rich_tool_svg_src(kind: RichToolIcon) -> ImageSrc {
    match kind {
        RichToolIcon::Undo => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5a5.5 5.5 0 0 1-5.5 5.5H11"/></svg>"#)).clone()
        }
        RichToolIcon::Redo => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="m15 14 5-5-5-5"/><path d="M20 9H9.5A5.5 5.5 0 0 0 4 14.5A5.5 5.5 0 0 0 9.5 20H13"/></svg>"#)).clone()
        }
        RichToolIcon::Code => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/><line x1="13.5" y1="5" x2="10.5" y2="19"/></svg>"#)).clone()
        }
        RichToolIcon::Highlighter => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m13.5 3.5 6 6-8 8-6-6 8-8Z"/><path d="M5.5 11.5 3.5 17l5.2-1 2.8-2.5"/></svg>"#)).clone()
        }
        RichToolIcon::BulletList => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><circle cx="3.5" cy="6" r="1" fill="currentColor" stroke="none"/><circle cx="3.5" cy="12" r="1" fill="currentColor" stroke="none"/><circle cx="3.5" cy="18" r="1" fill="currentColor" stroke="none"/></svg>"#)).clone()
        }
        RichToolIcon::OrderedList => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><line x1="10" y1="6" x2="21" y2="6"/><line x1="10" y1="12" x2="21" y2="12"/><line x1="10" y1="18" x2="21" y2="18"/><path d="M4 6h1v4"/><path d="M4 10h2"/><path d="M6 18H4c0-1 2-2 2-3s-1-1.5-2-1"/></svg>"#)).clone()
        }
        RichToolIcon::ChecklistAppleNotes => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="m8.4 12.2 2.4 2.4 4.9-5.1"/></svg>"#)).clone()
        }
        RichToolIcon::Quote => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M16 3a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2 1 1 0 0 1 1 1v1a2 2 0 0 1-2 2 1 1 0 0 0-1 1v2a1 1 0 0 0 1 1 6 6 0 0 0 6-6V5a2 2 0 0 0-2-2z"/><path d="M5 3a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2 1 1 0 0 1 1 1v1a2 2 0 0 1-2 2 1 1 0 0 0-1 1v2a1 1 0 0 0 1 1 6 6 0 0 0 6-6V5a2 2 0 0 0-2-2z"/></svg>"#)).clone()
        }
        RichToolIcon::HorizontalRule => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="12" x2="21" y2="12"/></svg>"#)).clone()
        }
        RichToolIcon::Table => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18"/><path d="M3 15h18"/><path d="M12 3v18"/></svg>"#)).clone()
        }
        RichToolIcon::AlignLeft => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round"><line x1="21" y1="6" x2="3" y2="6"/><line x1="15" y1="12" x2="3" y2="12"/><line x1="17" y1="18" x2="3" y2="18"/></svg>"#)).clone()
        }
        RichToolIcon::AlignCenter => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round"><line x1="21" y1="6" x2="3" y2="6"/><line x1="17" y1="12" x2="7" y2="12"/><line x1="19" y1="18" x2="5" y2="18"/></svg>"#)).clone()
        }
        RichToolIcon::AlignRight => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round"><line x1="21" y1="6" x2="3" y2="6"/><line x1="21" y1="12" x2="9" y2="12"/><line x1="21" y1="18" x2="7" y2="18"/></svg>"#)).clone()
        }
        RichToolIcon::Link => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>"#)).clone()
        }
        RichToolIcon::Image => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>"#)).clone()
        }
        RichToolIcon::ClearFormatting => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7V4h16v3"/><path d="M5 20h6"/><path d="M13 4 8 20"/><path d="m15 15 5 5"/><path d="m20 15-5 5"/></svg>"#)).clone()
        }
        RichToolIcon::More => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="12" r="1.5"/><circle cx="19" cy="12" r="1.5"/><circle cx="5" cy="12" r="1.5"/></svg>"#)).clone()
        }
        RichToolIcon::Eyedropper => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="m2 22 1-1h3l9-9"/><path d="M3 21v-3l9-9"/><path d="m15 6 3.4-3.4a2.1 2.1 0 1 1 3 3L18 9l.4.4a2.1 2.1 0 1 1-3 3l-3.8-3.8a2.1 2.1 0 1 1 3-3l.4.4Z"/></svg>"#)).clone()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FormatGlyphKind {
    Bold,
    Italic,
    Underline,
    Strike,
}

fn precision_vector_glyph_src(kind: FormatGlyphKind) -> ImageSrc {
    match kind {
        FormatGlyphKind::Bold => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M6.4 4h6.3c2.85 0 4.85 1.5 4.85 3.95 0 1.65-.95 2.95-2.55 3.55 1.95.5 3.2 2 3.2 4.05 0 2.75-2.15 4.45-5.3 4.45H6.4V4zm3.25 6.45h2.65c1.3 0 2.15-.65 2.15-1.8s-.85-1.8-2.15-1.8H9.65v3.6zm0 6.7h3.05c1.5 0 2.35-.7 2.35-1.95 0-1.25-.85-1.95-2.35-1.95H9.65v3.9z"/></svg>"#)).clone()
        }
        FormatGlyphKind::Italic => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M10.2 4.2h7.6v2.1h-2.55l-3.45 11.4h2.5v2.1H6.6v-2.1h2.55l3.45-11.4H10.2V4.2z"/></svg>"#)).clone()
        }
        FormatGlyphKind::Underline => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M6.5 4h2.55v7.4c0 2.2 1.2 3.45 2.95 3.45s2.95-1.25 2.95-3.45V4h2.55v7.55c0 3.55-2.2 5.65-5.5 5.65s-5.5-2.1-5.5-5.65V4z"/><rect fill="currentColor" x="4.5" y="19" width="15" height="2" rx="1"/></svg>"#)).clone()
        }
        FormatGlyphKind::Strike => {
            static S: OnceLock<ImageSrc> = OnceLock::new();
            S.get_or_init(|| ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M12.2 19.6c-3.15 0-5.4-1.35-5.75-3.85h2.55c.3 1.25 1.45 1.9 3.25 1.9 1.65 0 2.8-.65 2.8-1.75 0-.8-.45-1.3-1.45-1.65h2.9c.7.6 1.1 1.4 1.1 2.35 0 1.95-2.1 3-5.4 3zM7.15 9.8c-.25-.55-.4-1.15-.4-1.8 0-2.15 2.05-3.6 5.1-3.6 2.95 0 5.05 1.35 5.35 3.65h-2.55c-.25-1.1-1.25-1.75-2.8-1.75-1.5 0-2.55.6-2.55 1.6 0 .75.45 1.3 1.5 1.65l1.1.35H7.15z"/><rect fill="currentColor" x="3.5" y="11.1" width="17" height="1.8" rx="0.9"/></svg>"#)).clone()
        }
    }
}

fn rich_svg(
    kind: RichToolIcon,
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    svg(rich_tool_svg_src(kind))
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .text_color(tint)
        .accessibility_elements_hidden(true)
}

fn format_glyph_view(
    kind: FormatGlyphKind,
    glyph_style: Signal<RichFormatGlyphStyle>,
    tint: Arc<dyn Fn() -> AdaptiveColor + 'static>,
) -> impl IntoElement {
    dynamic(move || {
        let tint_inner = Arc::clone(&tint);
        match glyph_style.get() {
            RichFormatGlyphStyle::PrecisionVector => svg(precision_vector_glyph_src(kind))
                .w(px(14.0))
                .h(px(14.0))
                .flex_shrink(0.0)
                .text_color(move || tint_inner())
                .accessibility_elements_hidden(true)
                .into_element(),
            RichFormatGlyphStyle::ModernSans => {
                let tint_bar = Arc::clone(&tint);
                match kind {
                    FormatGlyphKind::Bold => text("B")
                        .text_size(px(13.0))
                        .font_weight(FontWeight::EXTRA_BOLD)
                        .text_color(move || tint_inner())
                        .into_element(),
                    FormatGlyphKind::Italic => text("I")
                        .font_family("Georgia")
                        .text_size(px(14.0))
                        .italic()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || tint_inner())
                        .into_element(),
                    FormatGlyphKind::Underline => view()
                        .items_center()
                        .justify_center()
                        .child(
                            text("U")
                                .text_size(px(12.2))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || tint_inner()),
                        )
                        .child(
                            view()
                                .w(px(10.0))
                                .h(px(1.4))
                                .rounded(px(0.7))
                                .bg(move || tint_bar()),
                        )
                        .into_element(),
                    FormatGlyphKind::Strike => view()
                        .relative()
                        .items_center()
                        .justify_center()
                        .child(
                            text("S")
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || tint_inner()),
                        )
                        .child(
                            view()
                                .absolute()
                                .w(px(12.0))
                                .h(px(1.3))
                                .rounded(px(0.65))
                                .bg(move || tint_bar()),
                        )
                        .into_element(),
                }
            }
            RichFormatGlyphStyle::EditorialSerif => {
                let tint_bar = Arc::clone(&tint);
                match kind {
                    FormatGlyphKind::Bold => text("B")
                        .font_family("Georgia")
                        .text_size(px(14.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || tint_inner())
                        .into_element(),
                    FormatGlyphKind::Italic => text("I")
                        .font_family("Georgia")
                        .text_size(px(14.5))
                        .italic()
                        .font_weight(FontWeight::NORMAL)
                        .text_color(move || tint_inner())
                        .into_element(),
                    FormatGlyphKind::Underline => view()
                        .items_center()
                        .justify_center()
                        .child(
                            text("U")
                                .font_family("Georgia")
                                .text_size(px(13.0))
                                .font_weight(FontWeight::NORMAL)
                                .text_color(move || tint_inner()),
                        )
                        .child(
                            view()
                                .w(px(10.0))
                                .h(px(1.15))
                                .rounded(px(0.6))
                                .bg(move || tint_bar()),
                        )
                        .into_element(),
                    FormatGlyphKind::Strike => view()
                        .relative()
                        .items_center()
                        .justify_center()
                        .child(
                            text("S")
                                .font_family("Georgia")
                                .text_size(px(13.5))
                                .font_weight(FontWeight::NORMAL)
                                .text_color(move || tint_inner()),
                        )
                        .child(
                            view()
                                .absolute()
                                .w(px(12.0))
                                .h(px(1.15))
                                .rounded(px(0.6))
                                .bg(move || tint_bar()),
                        )
                        .into_element(),
                }
            }
        }
    })
}

fn fmt_icon_btn(
    kind: RichToolIcon,
    tooltip_key: &'static str,
    toolbar_style: Signal<RichToolbarStyle>,
    active: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let active = Arc::new(active);
    let active_bg = Arc::clone(&active);
    let active_fg = active;
    let is_pill = move || toolbar_style.get() == RichToolbarStyle::OutlinePills;

    view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .label(move || SharedString::from(t!(tooltip_key)))
        .tooltip(ui_tooltip(move || SharedString::from(t!(tooltip_key))))
        .on_press(on_press)
        .w(px(24.0))
        .h(px(25.0))
        .items_center()
        .justify_center()
        .rounded(move || if is_pill() { px(4.0) } else { px(5.0) })
        .bg(move || {
            if active_bg() {
                theme().primary.opacity(0.15)
            } else {
                theme().background.opacity(0.0)
            }
        })
        .hover(|s| s.bg(move || theme().accent.opacity(0.85)))
        .active(|s| s.bg(move || theme().accent))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .child(
            svg(rich_tool_svg_src(kind))
                .w(px(14.0))
                .h(px(14.0))
                .flex_shrink(0.0)
                .text_color(move || {
                    if active_fg() {
                        theme().primary
                    } else {
                        theme().foreground
                    }
                })
                .accessibility_elements_hidden(true),
        )
}

fn fmt_glyph_btn(
    kind: FormatGlyphKind,
    tooltip_key: &'static str,
    glyph_style: Signal<RichFormatGlyphStyle>,
    toolbar_style: Signal<RichToolbarStyle>,
    active: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let active = Arc::new(active);
    let active_bg = Arc::clone(&active);
    let active_fg = active;
    let is_pill = move || toolbar_style.get() == RichToolbarStyle::OutlinePills;
    let tint: Arc<dyn Fn() -> AdaptiveColor + 'static> = Arc::new(move || {
        if active_fg() {
            theme().primary
        } else {
            theme().foreground
        }
    });

    view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .label(move || SharedString::from(t!(tooltip_key)))
        .tooltip(ui_tooltip(move || SharedString::from(t!(tooltip_key))))
        .on_press(on_press)
        .w(px(24.0))
        .h(px(25.0))
        .items_center()
        .justify_center()
        .rounded(move || if is_pill() { px(4.0) } else { px(5.0) })
        .bg(move || {
            if active_bg() {
                theme().primary.opacity(0.15)
            } else {
                theme().background.opacity(0.0)
            }
        })
        .hover(|s| s.bg(move || theme().accent.opacity(0.85)))
        .active(|s| s.bg(move || theme().accent))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .child(format_glyph_view(kind, glyph_style, tint))
}

fn toolbar_divider(toolbar_style: Signal<RichToolbarStyle>) -> impl IntoElement {
    when(
        move || toolbar_style.get() != RichToolbarStyle::OutlinePills,
        move || {
            view()
                .w(px(1.0))
                .h(px(14.0))
                .mx(px(1.0))
                .bg(move || theme().border.opacity(0.75))
        },
    )
}

fn pill_group(toolbar_style: Signal<RichToolbarStyle>) -> View {
    let is_pill = move || toolbar_style.get() == RichToolbarStyle::OutlinePills;
    view()
        .flex_row()
        .items_center()
        .gap(px(0.0))
        .rounded(move || if is_pill() { px(6.0) } else { px(0.0) })
        .bg(move || {
            if is_pill() {
                theme().card
            } else {
                theme().background.opacity(0.0)
            }
        })
        .border_1()
        .border_color(move || {
            if is_pill() {
                theme().border
            } else {
                theme().background.opacity(0.0)
            }
        })
}

fn pill_inner_sep(toolbar_style: Signal<RichToolbarStyle>) -> impl IntoElement {
    when(
        move || toolbar_style.get() == RichToolbarStyle::OutlinePills,
        move || {
            view()
                .w(px(1.0))
                .h(px(16.0))
                .bg(move || theme().border.opacity(0.65))
        },
    )
}

/// Renders an `nsh-ui` `Popover` containing NSH's built-in `ColorPicker` (`ColorArea`, Hue
/// `ColorSlider`, `ColorField`, `ColorSwatch` curated preset grid, `ColorEyeDropper`, and Reset /
/// Apply actions) for either inline text color or highlight color.
fn nsh_color_picker_popover(
    is_highlight: bool,
    handle: RichHtmlEditorHandle,
    rev: Signal<u64>,
    glyph_style: Signal<RichFormatGlyphStyle>,
    toolbar_style: Signal<RichToolbarStyle>,
) -> impl IntoElement {
    let open = signal(false);
    let default_hsla = Hsla::from(rgb(if is_highlight { 0xfe_f08a } else { 0x1d_4ed8 }));
    let picked = signal(default_hsla);
    let picked_hex = signal(if is_highlight {
        "#fef08a".to_owned()
    } else {
        "#1d4ed8".to_owned()
    });

    let h_change_end = handle.clone();
    let h_apply = handle.clone();
    let h_reset = handle;

    let tooltip_key = if is_highlight {
        "composer.fmt_highlight"
    } else {
        "composer.fmt_color"
    };
    let is_pill = move || toolbar_style.get() == RichToolbarStyle::OutlinePills;

    let trigger_view = view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .label(move || SharedString::from(t!(tooltip_key)))
        .tooltip(ui_tooltip(move || SharedString::from(t!(tooltip_key))))
        .w(px(24.0))
        .h(px(25.0))
        .items_center()
        .justify_center()
        .rounded(move || if is_pill() { px(4.0) } else { px(5.0) })
        .bg(move || {
            if open.get() {
                theme().primary.opacity(0.15)
            } else {
                theme().background.opacity(0.0)
            }
        })
        .hover(|s| s.bg(move || theme().accent.opacity(0.85)))
        .child(
            view()
                .items_center()
                .justify_center()
                .gap(px(1.5))
                .child(if is_highlight {
                    rich_svg(RichToolIcon::Highlighter, 12.5, move || theme().foreground)
                        .into_element()
                } else {
                    dynamic(move || match glyph_style.get() {
                        RichFormatGlyphStyle::EditorialSerif => text("A")
                            .font_family("Georgia")
                            .text_size(px(12.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(move || theme().foreground)
                            .into_element(),
                        RichFormatGlyphStyle::ModernSans
                        | RichFormatGlyphStyle::PrecisionVector => text("A")
                            .text_size(px(12.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(move || theme().foreground)
                            .into_element(),
                    })
                    .into_element()
                })
                .child(
                    view()
                        .w(px(12.0))
                        .h(px(2.5))
                        .rounded(px(1.25))
                        .bg(move || AdaptiveColor::from(picked.get())),
                ),
        );

    let swatches_view = if is_highlight {
        let row1 = &HIGHLIGHT_SWATCHES[..6];
        let row2 = &HIGHLIGHT_SWATCHES[6..];
        view()
            .gap(px(5.0))
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .children(row1.iter().map(|&(name, _, rgb_val)| {
                        color_swatch()
                            .color(Some(Hsla::from(rgb(rgb_val))))
                            .accessibility_label(SharedString::from(name))
                            .size(px(28.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(move || theme().border)
                    })),
            )
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .children(row2.iter().map(|&(name, _, rgb_val)| {
                        color_swatch()
                            .color(Some(Hsla::from(rgb(rgb_val))))
                            .accessibility_label(SharedString::from(name))
                            .size(px(28.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(move || theme().border)
                    })),
            )
            .into_element()
    } else {
        let row1 = &TEXT_COLOR_SWATCHES[..8];
        let row2 = &TEXT_COLOR_SWATCHES[8..];
        view()
            .gap(px(5.0))
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(5.0))
                    .children(row1.iter().map(|&(name, _, rgb_val)| {
                        color_swatch()
                            .color(Some(Hsla::from(rgb(rgb_val))))
                            .accessibility_label(SharedString::from(name))
                            .size(px(22.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(move || theme().border)
                    })),
            )
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(5.0))
                    .children(row2.iter().map(|&(name, _, rgb_val)| {
                        color_swatch()
                            .color(Some(Hsla::from(rgb(rgb_val))))
                            .accessibility_label(SharedString::from(name))
                            .size(px(22.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(move || theme().border)
                    })),
            )
            .into_element()
    };

    nsh_ui::popover()
        .open(move || Some(open.get()))
        .on_open_change(move |e: &nsh_ui::PopoverEvent| {
            if let nsh_ui::PopoverEvent::OpenChange(next, _) = e {
                open.set(*next);
            }
        })
        .placement(Placement::Bottom)
        .align(Align::Start)
        .style(|s| s.w(px(252.0)).p_3())
        .trigger(trigger_view)
        .child(
            color_picker()
                .value(move || Some(picked.get()))
                .format(ColorFormat::Hex)
                .on_change(move |e: &ColorPickerEvent| {
                    if let ColorPickerEvent::Change(val, hex) = e {
                        picked.set(*val);
                        picked_hex.set(hex.to_string());
                    }
                })
                .on_change_end(move |e: &ColorPickerEvent| {
                    if let ColorPickerEvent::ChangeEnd(val, hex) = e {
                        picked.set(*val);
                        picked_hex.set(hex.to_string());
                        if is_highlight {
                            h_change_end.set_highlight(hex.as_ref());
                        } else {
                            h_change_end.set_text_color(hex.as_ref());
                        }
                        rev.update(|n| *n += 1);
                    }
                })
                .gap_2p5()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            text(move || {
                                SharedString::from(t!(if is_highlight {
                                    "composer.fmt_highlight"
                                } else {
                                    "composer.fmt_color"
                                }))
                            })
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || theme().muted_foreground),
                        )
                        .child(
                            nsh_ui::button()
                                .variant(nsh_ui::ButtonVariant::Ghost)
                                .size(nsh_ui::Size::Xs)
                                .on_press(move |_: &nsh_ui::PressEvent| {
                                    if is_highlight {
                                        h_reset.set_highlight("");
                                    } else {
                                        h_reset.set_text_color("");
                                    }
                                    rev.update(|n| *n += 1);
                                    open.set(false);
                                })
                                .child(text(move || {
                                    SharedString::from(t!(if is_highlight {
                                        "composer.fmt_color_clear"
                                    } else {
                                        "composer.fmt_color_default"
                                    }))
                                })),
                        ),
                )
                .child(swatches_view)
                .child(
                    color_area()
                        .accessibility_label(SharedString::from(t!("composer.fmt_color_area")))
                        .w_full()
                        .h(px(116.0))
                        .panel_style(|s| s.rounded(px(8.0)))
                        .thumb_style(|s| {
                            s.size(px(16.0))
                                .rounded_full()
                                .border_2()
                                .border_color(white())
                        })
                        .fill_thumb(true),
                )
                .child(
                    color_slider()
                        .color_space(ColorSpace::Hsb)
                        .channel(ColorChannel::Hue)
                        .accessibility_label(SharedString::from(t!("composer.fmt_color_hue")))
                        .w_full()
                        .h(px(18.0))
                        .justify_center()
                        .px(px(8.0))
                        .track_style(|s| s.h(px(10.0)).rounded_full())
                        .thumb_style(|s| {
                            s.size(px(16.0))
                                .rounded_full()
                                .border_2()
                                .border_color(white())
                        })
                        .fill_thumb(true),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(
                            color_swatch()
                                .size(px(26.0))
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(move || theme().border),
                        )
                        .child(
                            color_field()
                                .format(ColorFormat::Hex)
                                .accessibility_label(SharedString::from(t!(
                                    "composer.fmt_color_hex"
                                )))
                                .flex_1()
                                .min_w(px(72.0))
                                .h(px(28.0))
                                .px_2()
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(move || theme().border)
                                .bg(move || theme().background)
                                .text_xs()
                                .text_color(move || theme().foreground),
                        )
                        .children(can_pick_screen_color().then(|| {
                            color_eye_dropper()
                                .accessibility_label(SharedString::from(t!(
                                    "composer.fmt_color_eyedropper"
                                )))
                                .size(px(28.0))
                                .items_center()
                                .justify_center()
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(move || theme().border)
                                .bg(move || theme().background)
                                .hover(|s| s.bg(move || theme().accent))
                                .child(rich_svg(RichToolIcon::Eyedropper, 13.0, move || {
                                    theme().foreground
                                }))
                        }))
                        .child(
                            nsh_ui::button()
                                .variant(nsh_ui::ButtonVariant::Default)
                                .size(nsh_ui::Size::Sm)
                                .on_press(move |_: &nsh_ui::PressEvent| {
                                    let hex = picked_hex.get_untracked();
                                    if is_highlight {
                                        h_apply.set_highlight(&hex);
                                    } else {
                                        h_apply.set_text_color(&hex);
                                    }
                                    rev.update(|n| *n += 1);
                                    open.set(false);
                                })
                                .child(text(move || {
                                    SharedString::from(t!("composer.fmt_link_apply"))
                                })),
                        ),
                ),
        )
}

/// Computes the progressive single-row visibility thresholds (in logical points) for optional
/// secondary tools so the toolbar always fills available horizontal space and folds ONLY tools
/// that would overflow into the `...` overflow dropdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ToolbarVisibility {
    strike: bool,
    image: bool,
    code: bool,
    checklist: bool,
    clear_fmt: bool,
    quote: bool,
    align_left: bool,
    align_center: bool,
    align_right: bool,
    hr: bool,
    table: bool,
    show_more: bool,
}

#[must_use]
fn compute_toolbar_visibility(width_pt: f32, style: RichToolbarStyle) -> ToolbarVisibility {
    let overhead = match style {
        RichToolbarStyle::OutlinePills => 48.0,
        RichToolbarStyle::UnifiedBar | RichToolbarStyle::AttachedCard => 0.0,
    };
    let w = width_pt - overhead;
    let vis = ToolbarVisibility {
        strike: w >= 372.0,
        image: w >= 398.0,
        code: w >= 424.0,
        checklist: w >= 450.0,
        clear_fmt: w >= 476.0,
        quote: w >= 502.0,
        align_left: w >= 530.0,
        align_center: w >= 556.0,
        align_right: w >= 582.0,
        hr: w >= 608.0,
        table: w >= 634.0,
        show_more: false,
    };
    let any_hidden = !(vis.strike
        && vis.image
        && vis.code
        && vis.checklist
        && vis.clear_fmt
        && vis.quote
        && vis.align_left
        && vis.align_center
        && vis.align_right
        && vis.hr
        && vis.table);
    ToolbarVisibility {
        show_more: any_hidden,
        ..vis
    }
}

fn overflow_item_row(
    icon_kind: RichToolIcon,
    label_key: &'static str,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .on_press(on_press)
        .w_full()
        .px_2()
        .py_1p5()
        .flex_row()
        .items_center()
        .gap_2()
        .rounded(px(6.0))
        .hover(|s| s.bg(move || theme().accent))
        .child(rich_svg(icon_kind, 13.5, move || theme().foreground))
        .child(
            text(move || SharedString::from(t!(label_key)))
                .text_xs()
                .text_color(move || theme().foreground),
        )
}

/// Renders the responsive, single-row `nsh-ui` rich HTML formatting toolbar used by both the
/// Email Composer and Visual HTML Signature Builder.
///
/// Honors `store.rich_toolbar_style` (`UnifiedBar` Option 1 default with 3px inset and 60% tighter
/// spacing, `OutlinePills` Option 2, `AttachedCard` Option 3) and `store.rich_format_glyph_style`
/// (`ModernSans` default, `PrecisionVector`, `EditorialSerif`), uses Apple Notes' `checkmark.circle`
/// icon for checklists, and embeds NSH's built-in `ColorPicker` inside `nsh_ui::popover()`.
pub fn rich_formatting_toolbar(
    handle: RichHtmlEditorHandle,
    store: AppStore,
    rev: Signal<u64>,
    compact: bool,
    on_insert_image: impl Fn() + 'static,
) -> impl IntoElement {
    let glyph_style = store.rich_format_glyph_style;
    let toolbar_style = store.rich_toolbar_style;
    let bar_width = signal(if compact { 548.0_f32 } else { 780.0_f32 });
    let link_popover_open = signal(false);
    let link_url_input = signal(String::new());
    let more_open = signal(false);
    let on_insert_image = Arc::new(on_insert_image);

    let vis = move || compute_toolbar_visibility(bar_width.get(), toolbar_style.get());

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
    let h_clear = handle.clone();
    let h_more = handle;

    let style_trigger = view()
        .h(px(25.0))
        .px(px(5.0))
        .flex_row()
        .items_center()
        .gap(px(2.0))
        .rounded(px(5.0))
        .border_1()
        .border_color(move || theme().border.opacity(0.8))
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
        .child(icon(UiIcon::ChevronDown, 12.0, move || {
            theme().muted_foreground
        }));

    let h_h1_cmd = h_p.clone();
    let h_h2_cmd = h_p.clone();
    let h_h3_cmd = h_p.clone();

    let is_pill = move || toolbar_style.get() == RichToolbarStyle::OutlinePills;

    let link_trigger = view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .label(move || SharedString::from(t!("composer.fmt_link")))
        .tooltip(ui_tooltip(move || {
            SharedString::from(t!("composer.fmt_link"))
        }))
        .w(px(24.0))
        .h(px(25.0))
        .items_center()
        .justify_center()
        .rounded(move || if is_pill() { px(4.0) } else { px(5.0) })
        .bg(move || {
            let _ = rev.get();
            if h_link_chk.is_active("link") || link_popover_open.get() {
                theme().primary.opacity(0.15)
            } else {
                theme().background.opacity(0.0)
            }
        })
        .hover(|s| s.bg(move || theme().accent.opacity(0.85)))
        .child(rich_svg(RichToolIcon::Link, 14.0, move || {
            theme().foreground
        }));

    let link_popover = nsh_ui::popover()
        .open(move || Some(link_popover_open.get()))
        .on_open_change(move |e: &nsh_ui::PopoverEvent| {
            if let nsh_ui::PopoverEvent::OpenChange(next, _) = e {
                link_popover_open.set(*next);
            }
        })
        .placement(Placement::Bottom)
        .align(Align::End)
        .style(|s| s.w(px(280.0)).p_2p5())
        .trigger(link_trigger)
        .child(
            view()
                .gap_2()
                .child(
                    text(move || SharedString::from(t!("composer.fmt_link")))
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().muted_foreground),
                )
                .child(ui_input(
                    link_url_input,
                    move || SharedString::from(t!("composer.fmt_link_placeholder")),
                    ControlSize::Sm,
                ))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_end()
                        .gap_1p5()
                        .child(ui_button(
                            move || SharedString::from(t!("composer.fmt_link_remove")),
                            ButtonVariant::Ghost,
                            ControlSize::Sm,
                            Some(UiIcon::Close),
                            move || {
                                h_link_remove.unset_link();
                                link_popover_open.set(false);
                                rev.update(|n| *n += 1);
                            },
                        ))
                        .child(ui_button(
                            move || SharedString::from(t!("composer.fmt_link_apply")),
                            ButtonVariant::Primary,
                            ControlSize::Sm,
                            Some(UiIcon::Check),
                            move || {
                                h_link_apply.set_link(&link_url_input.get_untracked());
                                link_url_input.set(String::new());
                                link_popover_open.set(false);
                                rev.update(|n| *n += 1);
                            },
                        )),
                ),
        );

    let img_bar = Arc::clone(&on_insert_image);
    let img_more = on_insert_image;

    let more_popover = when(
        move || vis().show_more,
        move || {
            let hm = h_more.clone();
            let im = Arc::clone(&img_more);
            let more_trigger = view()
                .focusable(true)
                .role(AccessibilityRole::Button)
                .label(move || SharedString::from(t!("composer.fmt_more")))
                .tooltip(ui_tooltip(move || {
                    SharedString::from(t!("composer.fmt_more"))
                }))
                .w(px(24.0))
                .h(px(25.0))
                .items_center()
                .justify_center()
                .rounded(px(5.0))
                .bg(move || {
                    if more_open.get() {
                        theme().primary.opacity(0.15)
                    } else if is_pill() {
                        theme().card
                    } else {
                        theme().background.opacity(0.0)
                    }
                })
                .border_1()
                .border_color(move || {
                    if is_pill() {
                        theme().border
                    } else {
                        theme().background.opacity(0.0)
                    }
                })
                .hover(|s| s.bg(move || theme().accent.opacity(0.85)))
                .child(rich_svg(RichToolIcon::More, 14.0, move || {
                    theme().foreground
                }));

            nsh_ui::popover()
                .open(move || Some(more_open.get()))
                .on_open_change(move |e: &nsh_ui::PopoverEvent| {
                    if let nsh_ui::PopoverEvent::OpenChange(next, _) = e {
                        more_open.set(*next);
                    }
                })
                .placement(Placement::Bottom)
                .align(Align::End)
                .style(|s| s.w(px(196.0)).p_1p5())
                .trigger(more_trigger)
                .child(dynamic(move || {
                    let v = vis();
                    let mut col = view().gap_0p5();
                    if !v.strike {
                        let h = hm.clone();
                        col = col.child(
                            view()
                                .focusable(true)
                                .role(AccessibilityRole::Button)
                                .on_press(move || {
                                    h.toggle_strike();
                                    rev.update(|n| *n += 1);
                                    more_open.set(false);
                                })
                                .w_full()
                                .px_2()
                                .py_1p5()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .rounded(px(6.0))
                                .hover(|s| s.bg(move || theme().accent))
                                .child(
                                    svg(precision_vector_glyph_src(FormatGlyphKind::Strike))
                                        .w(px(13.5))
                                        .h(px(13.5))
                                        .flex_shrink(0.0)
                                        .text_color(move || theme().foreground)
                                        .accessibility_elements_hidden(true),
                                )
                                .child(
                                    text(move || SharedString::from(t!("composer.fmt_strike")))
                                        .text_xs()
                                        .text_color(move || theme().foreground),
                                ),
                        );
                    }
                    if !v.code {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::Code,
                            "composer.fmt_code",
                            move || {
                                h.toggle_code();
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.checklist {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::ChecklistAppleNotes,
                            "composer.fmt_task_list",
                            move || {
                                h.toggle_task_list();
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.quote {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::Quote,
                            "composer.fmt_quote",
                            move || {
                                h.toggle_blockquote();
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.hr {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::HorizontalRule,
                            "composer.fmt_hr",
                            move || {
                                h.insert_horizontal_rule();
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.table {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::Table,
                            "composer.fmt_table",
                            move || {
                                h.insert_table(3, 3);
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.align_left {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::AlignLeft,
                            "composer.fmt_align_left",
                            move || {
                                h.set_text_align("left");
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.align_center {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::AlignCenter,
                            "composer.fmt_align_center",
                            move || {
                                h.set_text_align("center");
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.align_right {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::AlignRight,
                            "composer.fmt_align_right",
                            move || {
                                h.set_text_align("right");
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    if !v.image {
                        let im_cb = Arc::clone(&im);
                        col = col.child(overflow_item_row(
                            RichToolIcon::Image,
                            "composer.fmt_image",
                            move || {
                                more_open.set(false);
                                im_cb();
                            },
                        ));
                    }
                    if !v.clear_fmt {
                        let h = hm.clone();
                        col = col.child(overflow_item_row(
                            RichToolIcon::ClearFormatting,
                            "composer.fmt_clear",
                            move || {
                                h.clear_formatting();
                                rev.update(|n| *n += 1);
                                more_open.set(false);
                            },
                        ));
                    }
                    col.into_element()
                }))
        },
    );

    // Outer container adapts cleanly to Option 1 (Unified 3px inset bar), Option 2 (Outline Pill
    // Groups), or Option 3 (Attached Editor Card top strip).
    view()
        .test_id("rich-formatting-toolbar")
        .w_full()
        .min_w(px(0.0))
        .on_layout(move |bounds: &Bounds<Points>| {
            let w = bounds.size.width.0;
            if w > 40.0 && (w - bar_width.get_untracked()).abs() > 2.0 {
                bar_width.set(w);
            }
        })
        .flex_row()
        .items_center()
        .gap(move || match toolbar_style.get() {
            RichToolbarStyle::OutlinePills => px(4.0),
            RichToolbarStyle::UnifiedBar | RichToolbarStyle::AttachedCard => px(1.0),
        })
        .p(move || match toolbar_style.get() {
            RichToolbarStyle::OutlinePills => px(0.0),
            RichToolbarStyle::UnifiedBar | RichToolbarStyle::AttachedCard => px(3.0),
        })
        .rounded(move || match toolbar_style.get() {
            RichToolbarStyle::UnifiedBar => px(8.0),
            RichToolbarStyle::OutlinePills | RichToolbarStyle::AttachedCard => px(0.0),
        })
        .rounded_t(move || match toolbar_style.get() {
            RichToolbarStyle::AttachedCard => px(9.0),
            RichToolbarStyle::UnifiedBar => px(8.0),
            RichToolbarStyle::OutlinePills => px(0.0),
        })
        .bg(move || match toolbar_style.get() {
            RichToolbarStyle::UnifiedBar => theme().card,
            RichToolbarStyle::AttachedCard => theme().muted.opacity(0.45),
            RichToolbarStyle::OutlinePills => theme().background.opacity(0.0),
        })
        .border_1()
        .border_color(move || match toolbar_style.get() {
            RichToolbarStyle::UnifiedBar => theme().border.opacity(0.85),
            RichToolbarStyle::OutlinePills | RichToolbarStyle::AttachedCard => {
                theme().background.opacity(0.0)
            }
        })
        .border_b(move || match toolbar_style.get() {
            RichToolbarStyle::AttachedCard => px(1.0),
            RichToolbarStyle::UnifiedBar => px(1.0),
            RichToolbarStyle::OutlinePills => px(0.0),
        })
        .border_b_color(move || match toolbar_style.get() {
            RichToolbarStyle::UnifiedBar | RichToolbarStyle::AttachedCard => {
                theme().border.opacity(0.85)
            }
            RichToolbarStyle::OutlinePills => theme().background.opacity(0.0),
        })
        // 1. History (Undo / Redo)
        .child(
            pill_group(toolbar_style)
                .child(fmt_icon_btn(
                    RichToolIcon::Undo,
                    "composer.fmt_undo",
                    toolbar_style,
                    || false,
                    move || {
                        h_undo.undo();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(pill_inner_sep(toolbar_style))
                .child(fmt_icon_btn(
                    RichToolIcon::Redo,
                    "composer.fmt_redo",
                    toolbar_style,
                    || false,
                    move || {
                        h_redo.redo();
                        rev.update(|n| *n += 1);
                    },
                )),
        )
        .child(toolbar_divider(toolbar_style))
        // 2. Paragraph / Heading style dropdown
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
        .child(toolbar_divider(toolbar_style))
        // 3. Inline Formatting (B, I, U, S, </>)
        .child(
            pill_group(toolbar_style)
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Bold,
                    "composer.fmt_bold",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        h_bold_chk.is_active("bold")
                    },
                    move || {
                        h_bold.toggle_bold();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(pill_inner_sep(toolbar_style))
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Italic,
                    "composer.fmt_italic",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        h_italic_chk.is_active("italic")
                    },
                    move || {
                        h_italic.toggle_italic();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(pill_inner_sep(toolbar_style))
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Underline,
                    "composer.fmt_underline",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        h_under_chk.is_active("underline")
                    },
                    move || {
                        h_under.toggle_underline();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(when(
                    move || vis().strike,
                    move || {
                        let hs = h_strike.clone();
                        let hsc = h_strike_chk.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_glyph_btn(
                                FormatGlyphKind::Strike,
                                "composer.fmt_strike",
                                glyph_style,
                                toolbar_style,
                                move || {
                                    let _ = rev.get();
                                    hsc.is_active("strike")
                                },
                                move || {
                                    hs.toggle_strike();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                ))
                .child(when(
                    move || vis().code,
                    move || {
                        let hc = h_code.clone();
                        let hcc = h_code_chk.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::Code,
                                "composer.fmt_code",
                                toolbar_style,
                                move || {
                                    let _ = rev.get();
                                    hcc.is_active("code")
                                },
                                move || {
                                    hc.toggle_code();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                )),
        )
        .child(toolbar_divider(toolbar_style))
        // 4. Text Color & Highlight (built-in NSH ColorPicker inside nsh_ui::popover)
        .child(
            pill_group(toolbar_style)
                .child(nsh_color_picker_popover(
                    false,
                    h_color,
                    rev,
                    glyph_style,
                    toolbar_style,
                ))
                .child(pill_inner_sep(toolbar_style))
                .child(nsh_color_picker_popover(
                    true,
                    h_hl,
                    rev,
                    glyph_style,
                    toolbar_style,
                )),
        )
        .child(toolbar_divider(toolbar_style))
        // 5. Lists & Blocks (Bullet, Numbered, Apple Notes Checklist, Quote, Divider, Table)
        .child(
            pill_group(toolbar_style)
                .child(fmt_icon_btn(
                    RichToolIcon::BulletList,
                    "composer.fmt_bullet_list",
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        h_ul_chk.is_active("bulletList")
                    },
                    move || {
                        h_ul.toggle_bullet_list();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(pill_inner_sep(toolbar_style))
                .child(fmt_icon_btn(
                    RichToolIcon::OrderedList,
                    "composer.fmt_ordered_list",
                    toolbar_style,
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
                    move || vis().checklist,
                    move || {
                        let ht = h_task.clone();
                        let htc = h_task_chk.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::ChecklistAppleNotes,
                                "composer.fmt_task_list",
                                toolbar_style,
                                move || {
                                    let _ = rev.get();
                                    htc.is_active("taskList")
                                },
                                move || {
                                    ht.toggle_task_list();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                ))
                .child(when(
                    move || vis().quote,
                    move || {
                        let hq = h_quote.clone();
                        let hqc = h_quote_chk.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::Quote,
                                "composer.fmt_quote",
                                toolbar_style,
                                move || {
                                    let _ = rev.get();
                                    hqc.is_active("blockquote")
                                },
                                move || {
                                    hq.toggle_blockquote();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                ))
                .child(when(
                    move || vis().hr,
                    move || {
                        let hr = h_hr.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::HorizontalRule,
                                "composer.fmt_hr",
                                toolbar_style,
                                || false,
                                move || {
                                    hr.insert_horizontal_rule();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                ))
                .child(when(
                    move || vis().table,
                    move || {
                        let tbl = h_table.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::Table,
                                "composer.fmt_table",
                                toolbar_style,
                                || false,
                                move || {
                                    tbl.insert_table(3, 3);
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                )),
        )
        // 6. Alignment (shown progressively as space allows)
        .child(when(
            move || vis().align_left,
            move || {
                let hal = h_align_l.clone();
                let hac = h_align_c.clone();
                let har = h_align_r.clone();
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(1.0))
                    .child(toolbar_divider(toolbar_style))
                    .child(
                        pill_group(toolbar_style)
                            .child(fmt_icon_btn(
                                RichToolIcon::AlignLeft,
                                "composer.fmt_align_left",
                                toolbar_style,
                                || false,
                                move || {
                                    hal.set_text_align("left");
                                    rev.update(|n| *n += 1);
                                },
                            ))
                            .child(when(
                                move || vis().align_center,
                                move || {
                                    let hc = hac.clone();
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .child(pill_inner_sep(toolbar_style))
                                        .child(fmt_icon_btn(
                                            RichToolIcon::AlignCenter,
                                            "composer.fmt_align_center",
                                            toolbar_style,
                                            || false,
                                            move || {
                                                hc.set_text_align("center");
                                                rev.update(|n| *n += 1);
                                            },
                                        ))
                                },
                            ))
                            .child(when(
                                move || vis().align_right,
                                move || {
                                    let hr = har.clone();
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .child(pill_inner_sep(toolbar_style))
                                        .child(fmt_icon_btn(
                                            RichToolIcon::AlignRight,
                                            "composer.fmt_align_right",
                                            toolbar_style,
                                            || false,
                                            move || {
                                                hr.set_text_align("right");
                                                rev.update(|n| *n += 1);
                                            },
                                        ))
                                },
                            )),
                    )
            },
        ))
        .child(toolbar_divider(toolbar_style))
        // 7. Insert & Clear (Link, Image, Clear Formatting)
        .child(
            pill_group(toolbar_style)
                .child(link_popover)
                .child(when(
                    move || vis().image,
                    move || {
                        let im_cb = Arc::clone(&img_bar);
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::Image,
                                "composer.fmt_image",
                                toolbar_style,
                                || false,
                                move || im_cb(),
                            ))
                    },
                ))
                .child(when(
                    move || vis().clear_fmt,
                    move || {
                        let hc = h_clear.clone();
                        view()
                            .flex_row()
                            .items_center()
                            .child(pill_inner_sep(toolbar_style))
                            .child(fmt_icon_btn(
                                RichToolIcon::ClearFormatting,
                                "composer.fmt_clear",
                                toolbar_style,
                                || false,
                                move || {
                                    hc.clear_formatting();
                                    rev.update(|n| *n += 1);
                                },
                            ))
                    },
                )),
        )
        // 8. Dynamic Overflow "..." (ONLY shown when available width is exceeded)
        .child(view().flex_1().min_w(px(0.0)))
        .child(more_popover)
}

/// Renders a sleek contextual floating bubble menu above selected text inside `RichEditor`.
///
/// Strictly hidden whenever `has_selection` is `false` (or when `store.rich_bubble_menu_enabled`
/// is disabled in Settings) so the menu never floats over an unselected cursor.
pub fn rich_bubble_menu(
    handle: RichHtmlEditorHandle,
    store: AppStore,
    rev: Signal<u64>,
    has_selection: Signal<bool>,
) -> impl IntoElement {
    let glyph_style = store.rich_format_glyph_style;
    let toolbar_style = store.rich_toolbar_style;
    let h_b = handle.clone();
    let h_bc = handle.clone();
    let h_i = handle.clone();
    let h_ic = handle.clone();
    let h_u = handle.clone();
    let h_uc = handle.clone();
    let h_s = handle.clone();
    let h_sc = handle.clone();
    let h_c = handle.clone();
    let h_cc = handle.clone();
    let h_h = handle.clone();
    let h_hc = handle;

    when(
        move || store.rich_bubble_menu_enabled.get() && has_selection.get(),
        move || {
            let hb = h_b.clone();
            let hbc = h_bc.clone();
            let hi = h_i.clone();
            let hic = h_ic.clone();
            let hu = h_u.clone();
            let huc = h_uc.clone();
            let hs = h_s.clone();
            let hsc = h_sc.clone();
            let hc = h_c.clone();
            let hcc = h_cc.clone();
            let hh = h_h.clone();
            let hhc = h_hc.clone();
            view()
                .test_id("rich-selection-bubble")
                .flex_row()
                .items_center()
                .gap(px(1.0))
                .p(px(3.0))
                .rounded(px(8.0))
                .bg(move || theme().popover)
                .border_1()
                .border_color(move || theme().border)
                .shadow_md()
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Bold,
                    "composer.fmt_bold",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        hbc.is_active("bold")
                    },
                    move || {
                        hb.toggle_bold();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Italic,
                    "composer.fmt_italic",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        hic.is_active("italic")
                    },
                    move || {
                        hi.toggle_italic();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Underline,
                    "composer.fmt_underline",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        huc.is_active("underline")
                    },
                    move || {
                        hu.toggle_underline();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_glyph_btn(
                    FormatGlyphKind::Strike,
                    "composer.fmt_strike",
                    glyph_style,
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        hsc.is_active("strike")
                    },
                    move || {
                        hs.toggle_strike();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(fmt_icon_btn(
                    RichToolIcon::Code,
                    "composer.fmt_code",
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        hcc.is_active("code")
                    },
                    move || {
                        hc.toggle_code();
                        rev.update(|n| *n += 1);
                    },
                ))
                .child(
                    view()
                        .w(px(1.0))
                        .h(px(14.0))
                        .mx(px(1.0))
                        .bg(move || theme().border.opacity(0.75)),
                )
                .child(fmt_icon_btn(
                    RichToolIcon::Highlighter,
                    "composer.fmt_highlight",
                    toolbar_style,
                    move || {
                        let _ = rev.get();
                        hhc.is_active("highlight")
                    },
                    move || {
                        hh.set_highlight("#fef08a");
                        rev.update(|n| *n += 1);
                    },
                ))
        },
    )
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

    #[test]
    fn toolbar_visibility_fills_available_width_and_hides_more_when_all_fit() {
        let wide = compute_toolbar_visibility(780.0, RichToolbarStyle::UnifiedBar);
        assert!(wide.table && wide.hr && wide.align_right && wide.checklist);
        assert!(!wide.show_more);

        let mid = compute_toolbar_visibility(548.0, RichToolbarStyle::UnifiedBar);
        assert!(mid.strike && mid.code && mid.checklist && mid.quote && mid.align_left);
        assert!(!mid.table);
        assert!(mid.show_more);

        let narrow = compute_toolbar_visibility(360.0, RichToolbarStyle::UnifiedBar);
        assert!(!narrow.strike && !narrow.code && !narrow.checklist);
        assert!(narrow.show_more);

        assert_eq!(TEXT_COLOR_SWATCHES.len(), 16);
        assert_eq!(HIGHLIGHT_SWATCHES.len(), 12);
    }
}
