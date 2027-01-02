//! Pure-Rust Email Renderer and 5-Layer OHTTP Privacy Shield for EcclesiaMail.
//!
//! Compiles arbitrary RFC 5322 / MIME emails (including legacy CJK/Cyrillic charsets and Microsoft
//! `winmail.dat` TNEF containers) directly into native NSH Grid/Flex layout trees (Mode A) and
//! serene `680pt` Editorial Reader documents (Mode B) with **zero WebViews**:
//!
//! - [`mime`]: RFC 5322 / MIME decoding (`mail-parser` + `encoding_rs`), `List-Unsubscribe`
//!   (RFC 8058), `Authentication-Results` (SPF/DKIM/DMARC/BIMI), and TNEF (`winmail.dat`) parsing.
//! - [`css_scrubber`]: Strict CSS Syntax Level 3 AST scrubber stripping `@import`, remote
//!   `@font-face`, `behavior:`, `expression()`, and all external `url(...)` inside `@media` rules.
//! - [`sanitize`]: Arena-backed `html5ever` DOM scrubber neutralizing scripts, tracking pixels,
//!   known tracker hosts, tracking query parameters, high-Shannon-entropy per-recipient tokens,
//!   and UTS #39 Punycode / mixed-script homographs.
//! - [`ohttp_client`]: IETF RFC 9458 Oblivious HTTP over RFC 9292 Binary HTTP and RFC 9180 HPKE
//!   (`DHKEM(X25519, HKDF-SHA256)` + `ChaCha20Poly1305`) enforcing non-colluding blind relay fetch.
//! - [`transcode`]: Memory-safe `image` + `resvg` pixel transcoder stripping EXIF/IPTC/ICC/XMP
//!   metadata under strict `4096x4096` / `32 MiB` decompression-bomb caps and detecting QR/barcodes.
//! - [`oklab`]: Perceptual OKLab dark-mode contrast engine preserving saturated CTA buttons,
//!   QR-safe light padding, and auto-light surfaces for tickets, boarding passes, and receipts.
//! - [`layout_ast`]: Commercial HTML/`<table>` (`colspan`/`rowspan`) to NSH Grid/Flex AST compiler.
//! - [`editorial`]: Mode B Editorial Reader block extractor (`680pt` `text_view`).

#![forbid(unsafe_code)]

pub mod css_scrubber;
pub mod editorial;
pub mod layout_ast;
pub mod mime;
pub mod ohttp_client;
pub mod oklab;
pub mod sanitize;
pub mod transcode;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use css_scrubber::{
    CssScrubStats, CssStyleRule, ScrubbedCss, scrub_inline_style, scrub_stylesheet,
};
pub use editorial::{
    DEFAULT_EDITORIAL_MEASURE_PT, EditorialBlock, EditorialDoc, extract_editorial_blocks,
    extract_editorial_blocks_from_dom, extract_editorial_from_plain_text,
};
pub use layout_ast::{
    BoxStyle, CompileOptions, EdgeInsets, FlexDirection, GridCell, HorizontalAlign, ImageSource,
    NativeEmailDoc, NshEmailNode, RichTextRun, SurfaceMode, TextStyle, VerticalAlign,
    compile_html_to_nsh_tree, compile_plain_text_to_nsh_tree, compile_sanitized_html_to_nsh_tree,
};
pub use mime::{
    AttachmentPart, AuthVerdict, AuthenticationBadges, EmailAddress, InlinePart, ListUnsubscribe,
    MimeError, ParsedMimeEmail, TnefExtract, decode_bytes_with_charset, decode_rfc2047_str,
    extract_authserv_id, filter_untrusted_auth_results, parse_rfc5322, parse_tnef,
};
pub use ohttp_client::{
    AEAD_CHACHA20_POLY1305, BinaryHttpRequest, BinaryHttpResponse, DEFAULT_OHTTP_CONNECT_TIMEOUT,
    DEFAULT_OHTTP_READ_TIMEOUT, DEFAULT_OHTTP_TOTAL_TIMEOUT, FetchTrigger, ImageFetchPolicy,
    KDF_HKDF_SHA256, KEM_DHKEM_X25519_HKDF_SHA256, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ,
    MEDIA_TYPE_OHTTP_RES, OhttpClientResponse, OhttpError, OhttpGateway, OhttpGatewayResponse,
    OhttpImageClient, OhttpKeyConfig, encapsulate_ohttp_request, is_forbidden_ssrf_ip,
};
pub use oklab::{
    CTA_CHROMA_THRESHOLD, ColorRole, DarkSurfaceTheme, ImageTreatment, LightSurfaceReason, Oklab,
    Oklch, Srgb, SurfaceHint, WCAG_AA_TEXT_CONTRAST, adapt_color_for_dark_mode,
    classify_image_treatment, contrast_ratio, detect_surface_hint, ensure_text_contrast,
    is_saturated_cta_color, oklab_to_oklch, oklab_to_srgb, oklch_to_oklab, parse_css_color,
    relative_luminance, srgb_to_oklab,
};
pub use sanitize::{
    AlertSeverity, BlockedTracker, DomNode, DomNodeKind, DomTree, NodeId, PhishingAlert,
    PhishingReason, QuarantinedUrl, RemoteImageRequest, SanitizedHtml, ShieldReport,
    TrackerBlockReason, analyze_domain_homograph, analyze_url_phishing, confusable_skeleton,
    detect_high_entropy_token, is_known_tracker_url, sanitize_html, shannon_entropy_bits,
    strip_mso_conditional_comments, strip_tracking_query_params,
};
pub use transcode::{
    ImageHints, MAX_DECODED_BYTES, MAX_IMAGE_DIMENSION, MAX_INPUT_BYTES, SourceImageFormat,
    TranscodeError, TranscodedImage, analyze_image_pixels, sanitize_image_bytes,
};

/// Top-level error returned by [`render_raw_email`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RenderError {
    /// RFC 5322 / MIME parsing failed.
    #[error(transparent)]
    Mime(#[from] MimeError),
}

/// Options controlling end-to-end raw RFC 5322 rendering via [`render_raw_email`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderOptions {
    /// Target surface polarity (`Light` or `Dark`).
    pub surface_mode: SurfaceMode,
    /// Perceptual OKLab dark-mode theme tokens.
    pub dark_theme: DarkSurfaceTheme,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            surface_mode: SurfaceMode::Dark,
            dark_theme: DarkSurfaceTheme::default(),
        }
    }
}

/// Unified end-to-end rendered output combining MIME metadata, Mode A native layout AST, and
/// Mode B Editorial Reader blocks.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedEmail {
    /// Parsed RFC 5322 headers, bodies, inline `cid:` parts, attachments, and auth badges.
    pub mime: ParsedMimeEmail,
    /// Mode A pure-Rust NSH Grid/Flex AST document.
    pub native_doc: NativeEmailDoc,
    /// Mode B Editorial Reader document (`680pt` measure).
    pub editorial_doc: EditorialDoc,
    /// Clean transcoded inline `cid:` images keyed by normalized Content-ID.
    pub transcoded_inline_images: HashMap<String, TranscodedImage>,
}

/// Parses and compiles a raw RFC 5322 message end-to-end into Mode A and Mode B documents.
///
/// Transcodes inline `cid:` images safely to detect QR codes and dark-ink transparent artwork,
/// feeds those [`ImageTreatment`] hints into OKLab dark-mode adaptation, and preserves all Layer 1
/// Privacy Shield diagnostics.
///
/// # Errors
///
/// Returns [`RenderError::Mime`] if the raw message cannot be parsed.
pub fn render_raw_email(
    raw_rfc5322: &[u8],
    options: &RenderOptions,
) -> Result<RenderedEmail, RenderError> {
    let parsed = parse_rfc5322(raw_rfc5322)?;

    let mut transcoded_inline_images = HashMap::new();
    let mut known_image_treatments = HashMap::new();

    for inline in &parsed.inline_parts {
        if inline.mime_type.starts_with("image/")
            && let Ok(transcoded) = sanitize_image_bytes(&inline.data, Some(&inline.mime_type))
        {
            let treatment = classify_image_treatment(&transcoded.hints);
            known_image_treatments.insert(format!("cid:{}", inline.content_id), treatment);
            transcoded_inline_images.insert(inline.content_id.clone(), transcoded);
        }
    }

    let compile_opts = CompileOptions {
        surface_mode: options.surface_mode,
        dark_theme: options.dark_theme,
        subject_hint: if parsed.subject.is_empty() {
            None
        } else {
            Some(parsed.subject.clone())
        },
        known_image_treatments,
    };

    let byline = parsed
        .from
        .first()
        .map(|addr| addr.name.as_deref().unwrap_or(addr.address.as_str()));

    let (native_doc, editorial_doc) = if let Some(ref html) = parsed.text_html {
        let sanitized = sanitize_html(html);
        let editorial = extract_editorial_blocks_from_dom(
            &sanitized.dom,
            compile_opts.subject_hint.as_deref(),
            byline,
        );
        let native = compile_sanitized_html_to_nsh_tree(sanitized, &compile_opts);
        (native, editorial)
    } else {
        let plain = parsed.text_plain.as_deref().unwrap_or("");
        let native = compile_plain_text_to_nsh_tree(plain, &compile_opts);
        let editorial =
            extract_editorial_from_plain_text(plain, compile_opts.subject_hint.as_deref(), byline);
        (native, editorial)
    };

    Ok(RenderedEmail {
        mime: parsed,
        native_doc,
        editorial_doc,
        transcoded_inline_images,
    })
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OhttpImageClient>();
};
