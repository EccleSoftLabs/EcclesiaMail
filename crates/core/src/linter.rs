//! Pre-flight RFC 5322 deliverability linter and MIME message builder.
//!
//! Guarantees that every outbound message satisfies strict RFC 5322 / RFC 2045 / RFC 2047
//! deliverability requirements:
//! - valid RFC 2822 `Date` header,
//! - domain-only CSPRNG `Message-ID` that never leaks the local machine hostname,
//! - mandatory `multipart/alternative` containing both `text/plain` and `text/html`,
//! - every serialized line folded/encoded to `<= 78` octets,
//! - forgotten-attachment mention detection when the body references an attachment without files,
//! - header CR/LF injection protection, and
//! - exclusion of `Bcc` headers from serialized wire output.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::models::EmailAddress;

/// Hard RFC 5322 recommended line length limit (excluding trailing CRLF).
pub const RFC5322_MAX_LINE_OCTETS: usize = 78;

/// Maximum number of recent ancestor IDs retained after the root ID in outbound `References`.
///
/// Total outbound `References` entries are capped at `1 + MAX_REFERENCES_TAIL_IDS` (21 IDs:
/// the thread root plus the 20 most recent ancestors) per RFC 5322 section 3.6.4 and JWZ
/// threading best practice.
pub const MAX_REFERENCES_TAIL_IDS: usize = 20;

/// An attachment payload supplied with a [`ComposedDraft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftAttachment {
    /// Attachment filename displayed to recipients.
    pub filename: String,
    /// MIME media type (for example `application/pdf`).
    pub content_type: String,
    /// Raw attachment payload bytes.
    pub bytes: Vec<u8>,
}

/// An inline image attachment referenced inside an HTML message body via
/// `src="cid:<content_id>"` (RFC 2387 `multipart/related`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineImagePart {
    /// Content-ID token without enclosing angle brackets (for example `inline-a1b2c3d4@ecclesiamail.local`).
    pub content_id: String,
    /// Clean filename for the inline MIME part (for example `inline-a1b2c3d4.png`).
    pub filename: String,
    /// Validated MIME media type (for example `image/png`, `image/jpeg`, `image/gif`, `image/webp`).
    pub content_type: String,
    /// Raw decoded image payload bytes.
    pub bytes: Vec<u8>,
}

/// Outbound message draft submitted to [`build_and_lint_rfc5322`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposedDraft {
    /// Sender mailbox address.
    pub from: EmailAddress,
    /// Primary recipients.
    pub to: Vec<EmailAddress>,
    /// Carbon-copy recipients.
    pub cc: Vec<EmailAddress>,
    /// Blind carbon-copy recipients (omitted from transmitted headers).
    pub bcc: Vec<EmailAddress>,
    /// Optional `Reply-To` address.
    pub reply_to: Option<EmailAddress>,
    /// Subject line.
    pub subject: String,
    /// Optional plain-text body.
    pub body_plain: Option<String>,
    /// Optional HTML body.
    pub body_html: Option<String>,
    /// Optional `In-Reply-To` message ID.
    pub in_reply_to: Option<String>,
    /// Ordered `References` message IDs.
    pub references: Vec<String>,
    /// Outbound file attachments.
    pub attachments: Vec<DraftAttachment>,
    /// Optional explicit UTC timestamp for deterministic builds and tests.
    pub timestamp_utc: Option<DateTime<Utc>>,
    /// Additional custom headers `(name, value)`.
    pub extra_headers: Vec<(String, String)>,
}

/// Severity classification of a pre-flight lint notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Informational auto-fix applied by the linter.
    Info,
    /// Actionable user warning before dispatch.
    Warning,
}

/// Machine-readable identifier for a [`LintWarning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintCode {
    /// Subject line is empty.
    EmptySubject,
    /// Plain-text alternative was synthesized automatically from HTML.
    SynthesizedPlainText,
    /// HTML alternative was synthesized automatically from plain text.
    SynthesizedHtmlPart,
    /// Body text mentions an attachment while no files are attached.
    ForgottenAttachmentMention,
    /// One or more long headers were folded or RFC 2047 encoded to fit 78 octets.
    FoldedLongHeader,
}

/// Non-fatal diagnostic emitted during pre-flight message linting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintWarning {
    /// Machine-readable warning code.
    pub code: LintCode,
    /// Severity level.
    pub severity: LintSeverity,
    /// Human-readable description of the finding.
    pub message: String,
}

/// Fatal validation error preventing message assembly.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LintError {
    /// Draft has no `To`, `Cc`, or `Bcc` recipients.
    #[error("draft must contain at least one recipient")]
    MissingRecipients,
    /// `From` address is syntactically invalid or lacks a domain.
    #[error("invalid sender address: {0}")]
    InvalidFromAddress(String),
    /// One of the recipient addresses is syntactically invalid.
    #[error("invalid recipient address: {0}")]
    InvalidRecipientAddress(String),
    /// A header name or value contains illegal CR/LF or control characters.
    #[error("header injection blocked in {0}")]
    HeaderInjection(String),
}

/// Assembled, deliverability-checked RFC 5322 message ready for dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintedMessage {
    /// Generated domain-only CSPRNG `Message-ID` header value (with angle brackets).
    pub message_id: String,
    /// Formatted RFC 2822 `Date` header value.
    pub date_header: String,
    /// Complete CRLF-delimited RFC 5322 message bytes as UTF-8/ASCII text.
    pub raw_rfc5322: String,
    /// Non-fatal lint warnings and informational notices.
    pub warnings: Vec<LintWarning>,
}

/// Validates, lints, and assembles a [`ComposedDraft`] into a deliverable [`LintedMessage`].
///
/// # Errors
///
/// Returns [`LintError`] if the draft has no recipients, contains an invalid email address,
/// or attempts CR/LF/NUL header injection.
pub fn build_and_lint_rfc5322(draft: &ComposedDraft) -> Result<LintedMessage, LintError> {
    build_and_lint_rfc5322_with_inline(draft, &[])
}

/// Validates, lints, and assembles a [`ComposedDraft`] together with optional RFC 2387
/// `multipart/related` [`InlineImagePart`] payloads referenced by `cid:` links in the HTML body.
///
/// When `inline_images` is empty, the emitted MIME structure is identical to
/// [`build_and_lint_rfc5322`].
///
/// # Errors
///
/// Returns [`LintError`] if the draft has no recipients, contains an invalid email address,
/// or attempts CR/LF/NUL header injection.
pub fn build_and_lint_rfc5322_with_inline(
    draft: &ComposedDraft,
    inline_images: &[InlineImagePart],
) -> Result<LintedMessage, LintError> {
    // Reject CR, LF, NUL, and ASCII control characters across EVERY header field first so
    // injection attempts are always blocked cleanly regardless of downstream validation.
    reject_address_header_controls("From", &draft.from)?;
    for recipient in &draft.to {
        reject_address_header_controls("To", recipient)?;
    }
    for recipient in &draft.cc {
        reject_address_header_controls("Cc", recipient)?;
    }
    for recipient in &draft.bcc {
        reject_address_header_controls("Bcc", recipient)?;
    }
    if let Some(reply_to) = &draft.reply_to {
        reject_address_header_controls("Reply-To", reply_to)?;
    }
    reject_header_controls("Subject", &draft.subject)?;
    if let Some(irt) = &draft.in_reply_to {
        reject_header_controls("In-Reply-To", irt)?;
    }
    for r in &draft.references {
        reject_header_controls("References", r)?;
    }
    for (name, val) in &draft.extra_headers {
        if name.trim().is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(LintError::HeaderInjection(name.clone()));
        }
        reject_header_controls(name, val)?;
    }
    for attachment in &draft.attachments {
        reject_header_controls("Content-Disposition", &attachment.filename)?;
        reject_header_controls("Content-Type", &attachment.content_type)?;
    }
    for inline in inline_images {
        reject_header_controls("Content-ID", &inline.content_id)?;
        reject_header_controls("Content-Disposition", &inline.filename)?;
        reject_header_controls("Content-Type", &inline.content_type)?;
    }

    let from_domain = validate_email_address(&draft.from)
        .ok_or_else(|| LintError::InvalidFromAddress(draft.from.address.clone()))?;

    if draft.to.is_empty() && draft.cc.is_empty() && draft.bcc.is_empty() {
        return Err(LintError::MissingRecipients);
    }

    for recipient in draft.to.iter().chain(&draft.cc).chain(&draft.bcc) {
        if validate_email_address(recipient).is_none() {
            return Err(LintError::InvalidRecipientAddress(
                recipient.address.clone(),
            ));
        }
    }
    if let Some(reply_to) = &draft.reply_to
        && validate_email_address(reply_to).is_none()
    {
        return Err(LintError::InvalidRecipientAddress(reply_to.address.clone()));
    }

    let mut warnings = Vec::new();

    if draft.subject.trim().is_empty() {
        warnings.push(LintWarning {
            code: LintCode::EmptySubject,
            severity: LintSeverity::Warning,
            message: "Message has an empty subject line".to_owned(),
        });
    }

    let (plain_body, html_body) = match (&draft.body_plain, &draft.body_html) {
        (Some(p), Some(h)) => (p.clone(), h.clone()),
        (Some(p), None) => {
            warnings.push(LintWarning {
                code: LintCode::SynthesizedHtmlPart,
                severity: LintSeverity::Info,
                message: "Generated text/html alternative from plain text".to_owned(),
            });
            (p.clone(), plain_to_minimal_html(p))
        }
        (None, Some(h)) => {
            warnings.push(LintWarning {
                code: LintCode::SynthesizedPlainText,
                severity: LintSeverity::Info,
                message: "Generated text/plain alternative from HTML body".to_owned(),
            });
            (html_to_plain_text(h), h.clone())
        }
        (None, None) => {
            warnings.push(LintWarning {
                code: LintCode::SynthesizedHtmlPart,
                severity: LintSeverity::Info,
                message: "Generated empty multipart/alternative text and HTML parts".to_owned(),
            });
            (
                String::new(),
                "<!DOCTYPE html><html><body></body></html>".to_owned(),
            )
        }
    };

    if draft.attachments.is_empty() && body_mentions_attachment(&plain_body) {
        warnings.push(LintWarning {
            code: LintCode::ForgottenAttachmentMention,
            severity: LintSeverity::Warning,
            message: "Message body appears to mention an attachment, but none is attached"
                .to_owned(),
        });
    }

    let timestamp = draft.timestamp_utc.unwrap_or_else(Utc::now);
    let date_header = timestamp.to_rfc2822();
    let message_id = generate_domain_message_id(from_domain);
    let alt_boundary = generate_boundary("alt");
    let rel_boundary = generate_boundary("rel");
    let mixed_boundary = generate_boundary("mix");

    let mut raw = String::with_capacity(2048);
    let mut folded_any = false;

    folded_any |= push_folded_structured_header(&mut raw, "Date", &date_header);
    folded_any |= push_folded_structured_header(&mut raw, "Message-ID", &message_id);
    folded_any |= push_folded_address_header(&mut raw, "From", std::slice::from_ref(&draft.from));

    if !draft.to.is_empty() {
        folded_any |= push_folded_address_header(&mut raw, "To", &draft.to);
    }
    if !draft.cc.is_empty() {
        folded_any |= push_folded_address_header(&mut raw, "Cc", &draft.cc);
    }
    if let Some(reply_to) = &draft.reply_to {
        folded_any |=
            push_folded_address_header(&mut raw, "Reply-To", std::slice::from_ref(reply_to));
    }

    let encoded_subject = encode_header_value_rfc2047(&draft.subject);
    folded_any |= push_folded_unstructured_header(&mut raw, "Subject", &encoded_subject);

    if let Some(irt) = &draft.in_reply_to
        && let Some(formatted_irt) = normalize_angle_bracket_id(irt)
    {
        folded_any |= push_folded_msgid_list_header(&mut raw, "In-Reply-To", &[formatted_irt]);
    }
    if !draft.references.is_empty() {
        let capped_refs = cap_references_chain(&draft.references);
        if !capped_refs.is_empty() {
            folded_any |= push_folded_msgid_list_header(&mut raw, "References", &capped_refs);
        }
    }

    for (name, val) in &draft.extra_headers {
        // Prevent callers from accidentally leaking Bcc or overriding structural MIME headers.
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "bcc" | "resent-bcc" | "mime-version" | "content-type" | "date" | "message-id"
        ) {
            continue;
        }
        let encoded_val = encode_header_value_rfc2047(val);
        folded_any |= push_folded_unstructured_header(&mut raw, name, &encoded_val);
    }

    if folded_any {
        warnings.push(LintWarning {
            code: LintCode::FoldedLongHeader,
            severity: LintSeverity::Info,
            message: "Folded one or more headers to stay within the 78-character RFC 5322 limit"
                .to_owned(),
        });
    }

    raw.push_str("MIME-Version: 1.0\r\n");

    if draft.attachments.is_empty() && inline_images.is_empty() {
        let _ = push_folded_mime_header(
            &mut raw,
            "Content-Type",
            "multipart/alternative",
            &[format!("boundary=\"{alt_boundary}\"")],
        );
        raw.push_str("\r\n");
        append_multipart_alternative(&mut raw, &alt_boundary, &plain_body, &html_body);
    } else if draft.attachments.is_empty() {
        let _ = push_folded_mime_header(
            &mut raw,
            "Content-Type",
            "multipart/related",
            &[format!("boundary=\"{rel_boundary}\"")],
        );
        raw.push_str("\r\n");
        append_multipart_related(
            &mut raw,
            &rel_boundary,
            &alt_boundary,
            &plain_body,
            &html_body,
            inline_images,
        );
    } else {
        let _ = push_folded_mime_header(
            &mut raw,
            "Content-Type",
            "multipart/mixed",
            &[format!("boundary=\"{mixed_boundary}\"")],
        );
        raw.push_str("\r\n");

        raw.push_str(&format!("--{mixed_boundary}\r\n"));
        if inline_images.is_empty() {
            let _ = push_folded_mime_header(
                &mut raw,
                "Content-Type",
                "multipart/alternative",
                &[format!("boundary=\"{alt_boundary}\"")],
            );
            raw.push_str("\r\n");
            append_multipart_alternative(&mut raw, &alt_boundary, &plain_body, &html_body);
        } else {
            let _ = push_folded_mime_header(
                &mut raw,
                "Content-Type",
                "multipart/related",
                &[format!("boundary=\"{rel_boundary}\"")],
            );
            raw.push_str("\r\n");
            append_multipart_related(
                &mut raw,
                &rel_boundary,
                &alt_boundary,
                &plain_body,
                &html_body,
                inline_images,
            );
        }

        for attachment in &draft.attachments {
            raw.push_str(&format!("--{mixed_boundary}\r\n"));
            let safe_name = sanitize_filename(&attachment.filename);
            let safe_ct = sanitize_content_type(&attachment.content_type);
            let ct_params = build_mime_filename_params("name", &attachment.filename, &safe_name);
            let _ = push_folded_mime_header(&mut raw, "Content-Type", safe_ct, &ct_params);
            let cd_params =
                build_mime_filename_params("filename", &attachment.filename, &safe_name);
            let _ =
                push_folded_mime_header(&mut raw, "Content-Disposition", "attachment", &cd_params);
            raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            let encoded = BASE64_STANDARD.encode(&attachment.bytes);
            for chunk in encoded.as_bytes().chunks(76) {
                if let Ok(line) = std::str::from_utf8(chunk) {
                    raw.push_str(line);
                    raw.push_str("\r\n");
                }
            }
        }

        raw.push_str(&format!("--{mixed_boundary}--\r\n"));
    }

    Ok(LintedMessage {
        message_id,
        date_header,
        raw_rfc5322: raw,
        warnings,
    })
}

fn append_multipart_related(
    out: &mut String,
    rel_boundary: &str,
    alt_boundary: &str,
    plain_body: &str,
    html_body: &str,
    inline_images: &[InlineImagePart],
) {
    out.push_str(&format!("--{rel_boundary}\r\n"));
    let _ = push_folded_mime_header(
        out,
        "Content-Type",
        "multipart/alternative",
        &[format!("boundary=\"{alt_boundary}\"")],
    );
    out.push_str("\r\n");
    append_multipart_alternative(out, alt_boundary, plain_body, html_body);

    for inline in inline_images {
        out.push_str(&format!("--{rel_boundary}\r\n"));
        let safe_name = sanitize_filename(&inline.filename);
        let safe_ct = sanitize_content_type(&inline.content_type);
        let ct_params = build_mime_filename_params("name", &inline.filename, &safe_name);
        let _ = push_folded_mime_header(out, "Content-Type", safe_ct, &ct_params);
        let clean_cid = inline
            .content_id
            .trim()
            .trim_matches(|c| c == '<' || c == '>');
        let _ = push_folded_structured_header(out, "Content-ID", &format!("<{clean_cid}>"));
        let cd_params = build_mime_filename_params("filename", &inline.filename, &safe_name);
        let _ = push_folded_mime_header(out, "Content-Disposition", "inline", &cd_params);
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        let encoded = BASE64_STANDARD.encode(&inline.bytes);
        for chunk in encoded.as_bytes().chunks(76) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
    }

    out.push_str(&format!("--{rel_boundary}--\r\n"));
}

fn append_multipart_alternative(
    out: &mut String,
    boundary: &str,
    plain_body: &str,
    html_body: &str,
) {
    out.push_str(&format!("--{boundary}\r\n"));
    out.push_str("Content-Type: text/plain; charset=\"utf-8\"\r\n");
    out.push_str("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
    out.push_str(&encode_quoted_printable(plain_body));
    out.push_str("\r\n");

    out.push_str(&format!("--{boundary}\r\n"));
    out.push_str("Content-Type: text/html; charset=\"utf-8\"\r\n");
    out.push_str("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
    out.push_str(&encode_quoted_printable(html_body));
    out.push_str("\r\n");

    out.push_str(&format!("--{boundary}--\r\n"));
}

fn validate_email_address(addr: &EmailAddress) -> Option<&str> {
    let trimmed = addr.address.trim();
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'<' || b == b'>')
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    if domain.starts_with('.') || domain.ends_with('.') || !domain.contains('.') {
        return None;
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(domain)
}

fn reject_header_controls(header_name: &str, value: &str) -> Result<(), LintError> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(LintError::HeaderInjection(header_name.to_owned()));
    }
    Ok(())
}

fn reject_address_header_controls(header_name: &str, addr: &EmailAddress) -> Result<(), LintError> {
    reject_header_controls(header_name, &addr.address)?;
    if let Some(name) = &addr.display_name {
        reject_header_controls(header_name, name)?;
    }
    Ok(())
}

fn generate_domain_message_id(domain: &str) -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let token = hex_lower(&bytes);
    let domain_lower = domain.to_ascii_lowercase();
    format!("<{token}@{domain_lower}>")
}

fn generate_boundary(tag: &str) -> String {
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    format!("ecclesia_{tag}_{}", hex_lower(&bytes))
}

fn normalize_angle_bracket_id(id: &str) -> Option<String> {
    let stripped = id
        .trim()
        .trim_matches(|c: char| c == '<' || c == '>' || c.is_whitespace());
    if stripped.is_empty() {
        None
    } else {
        Some(format!("<{stripped}>"))
    }
}

fn cap_references_chain(raw_refs: &[String]) -> Vec<String> {
    let mut normalized = Vec::with_capacity(raw_refs.len());
    for raw in raw_refs {
        if let Some(id) = normalize_angle_bracket_id(raw)
            && !normalized.contains(&id)
        {
            normalized.push(id);
        }
    }

    let max_total = 1 + MAX_REFERENCES_TAIL_IDS;
    if normalized.len() <= max_total {
        return normalized;
    }

    let mut capped = Vec::with_capacity(max_total);
    capped.push(normalized[0].clone());
    let tail_start = normalized.len() - MAX_REFERENCES_TAIL_IDS;
    capped.extend_from_slice(&normalized[tail_start..]);
    capped
}

fn encode_display_name_tokens(display_name: &str) -> Vec<String> {
    let trimmed = display_name.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if !trimmed.is_ascii()
        || trimmed
            .split_ascii_whitespace()
            .any(|tok| tok.len() + 3 > RFC5322_MAX_LINE_OCTETS)
    {
        return force_rfc2047_chunks(trimmed)
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect();
    }
    let escaped = trimmed.replace('\\', "\\\\").replace('"', "\\\"");
    let quoted = format!("\"{escaped}\"");
    quoted.split_ascii_whitespace().map(str::to_owned).collect()
}

/// Appends a structured address header (`From`, `To`, `Cc`, `Reply-To`).
///
/// Only non-ASCII (or oversized) display-name phrases are RFC 2047 encoded; `<addr@domain>`
/// addr-spec tokens are NEVER RFC 2047 encoded per RFC 2047 section 5.
fn push_folded_address_header(out: &mut String, name: &str, addresses: &[EmailAddress]) -> bool {
    let mut tokens: Vec<String> = Vec::with_capacity(addresses.len() * 2);
    for (idx, addr) in addresses.iter().enumerate() {
        if let Some(display_name) = &addr.display_name {
            tokens.extend(encode_display_name_tokens(display_name));
        }
        let mut angle = format!("<{}>", addr.address.trim());
        if idx + 1 < addresses.len() {
            angle.push(',');
        }
        tokens.push(angle);
    }
    push_folded_structured_tokens(out, name, &tokens)
}

/// Appends a structured Message-ID list header (`In-Reply-To`, `References`) folded strictly
/// at FWS boundaries without ever applying RFC 2047 encoding.
fn push_folded_msgid_list_header(out: &mut String, name: &str, ids: &[String]) -> bool {
    push_folded_structured_tokens(out, name, ids)
}

/// Appends a structured header (`Date`, `Message-ID`) folded strictly at FWS boundaries without
/// ever applying RFC 2047 encoding.
fn push_folded_structured_header(out: &mut String, name: &str, value: &str) -> bool {
    let tokens: Vec<String> = value.split_ascii_whitespace().map(str::to_owned).collect();
    push_folded_structured_tokens(out, name, &tokens)
}

/// Appends a structured MIME header (`Content-Type`, `Content-Disposition`) folding cleanly
/// on `; ` parameter boundaries without ever applying RFC 2047 encoding.
fn push_folded_mime_header(
    out: &mut String,
    name: &str,
    main_value: &str,
    params: &[String],
) -> bool {
    let prefix = format!("{name}: ");
    out.push_str(&prefix);
    out.push_str(main_value);
    let mut current_len = prefix.len() + main_value.len();
    let mut folded = false;

    for param in params {
        // Adding "; <param>" on current line requires 2 + param.len() bytes.
        if current_len + 2 + param.len() <= RFC5322_MAX_LINE_OCTETS {
            out.push_str("; ");
            out.push_str(param);
            current_len += 2 + param.len();
        } else {
            out.push_str(";\r\n ");
            out.push_str(param);
            current_len = 1 + param.len();
            folded = true;
        }
    }

    out.push_str("\r\n");
    folded
}

fn push_folded_structured_tokens(out: &mut String, name: &str, tokens: &[String]) -> bool {
    let prefix = format!("{name}: ");
    out.push_str(&prefix);
    let mut current_len = prefix.len();
    let mut first_token = true;
    let mut folded = false;

    for token in tokens {
        let added = if first_token {
            token.len()
        } else {
            1 + token.len()
        };

        if !first_token && current_len + added > RFC5322_MAX_LINE_OCTETS {
            out.push_str("\r\n ");
            out.push_str(token);
            current_len = 1 + token.len();
            folded = true;
        } else if first_token && current_len + token.len() > RFC5322_MAX_LINE_OCTETS {
            out.push_str("\r\n ");
            out.push_str(token);
            current_len = 1 + token.len();
            folded = true;
            first_token = false;
        } else {
            if !first_token {
                out.push(' ');
                current_len += 1;
            }
            out.push_str(token);
            current_len += token.len();
            first_token = false;
        }
    }

    out.push_str("\r\n");
    folded
}

fn sanitize_content_type(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'+' | b'.'))
        || !trimmed.contains('/')
    {
        "application/octet-stream"
    } else {
        trimmed
    }
}

/// Builds ASCII fallback and optional RFC 2231 `param*=UTF-8''...` parameters (never RFC 2047).
fn build_mime_filename_params(param_name: &str, original: &str, safe_ascii: &str) -> Vec<String> {
    let mut params = vec![format!("{param_name}=\"{safe_ascii}\"")];
    let stripped_path: String = original
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\')
        .collect();
    if stripped_path.is_empty() || stripped_path == safe_ascii {
        return params;
    }

    let pct_encoded = rfc2231_percent_encode(&stripped_path);
    let single = format!("{param_name}*=UTF-8''{pct_encoded}");
    // Keep every continuation line strictly under the 78-octet limit.
    if single.len() + 2 <= RFC5322_MAX_LINE_OCTETS {
        params.push(single);
        return params;
    }

    // RFC 2231 section 4.1 parameter continuations: `filename*0*=UTF-8''...`, `filename*1*=...`
    let mut section = 0usize;
    let mut pos = 0usize;
    let bytes = pct_encoded.as_bytes();
    while pos < bytes.len() {
        let prefix = if section == 0 {
            format!("{param_name}*0*=UTF-8''")
        } else {
            format!("{param_name}*{section}*=")
        };
        let budget = RFC5322_MAX_LINE_OCTETS.saturating_sub(prefix.len() + 4);
        let mut end = (pos + budget.max(6)).min(bytes.len());
        // Never split in the middle of a `%XX` triplet.
        if end < bytes.len() {
            if bytes[end.saturating_sub(1)] == b'%' {
                end = end.saturating_sub(1);
            } else if end >= 2 && bytes[end - 2] == b'%' {
                end -= 2;
            }
        }
        if end <= pos {
            end = (pos + 3).min(bytes.len());
        }
        if let Ok(chunk) = std::str::from_utf8(&bytes[pos..end]) {
            params.push(format!("{prefix}{chunk}"));
        }
        pos = end;
        section += 1;
    }

    params
}

fn rfc2231_percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        // RFC 2231 section 7 attr-char allowlist.
        if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn encode_header_value_rfc2047(value: &str) -> String {
    if value.is_ascii() {
        return value.to_owned();
    }
    force_rfc2047_chunks(value)
}

/// Appends an unstructured header (`Subject`, custom `X-*` headers), folding onto continuation
/// lines (`\r\n `) so every emitted line is strictly `<= RFC5322_MAX_LINE_OCTETS` octets.
///
/// Returns `true` if folding was applied.
fn push_folded_unstructured_header(out: &mut String, name: &str, value: &str) -> bool {
    let prefix = format!("{name}: ");
    if prefix.len() + value.len() <= RFC5322_MAX_LINE_OCTETS {
        out.push_str(&prefix);
        out.push_str(value);
        out.push_str("\r\n");
        return false;
    }

    // In unstructured headers only, encode oversized unbroken tokens into <= 75-octet
    // RFC 2047 encoded-words so every folded line stays strictly <= 78 octets.
    let safe_value = if value
        .split_ascii_whitespace()
        .any(|tok| tok.len() + 1 > RFC5322_MAX_LINE_OCTETS)
    {
        force_rfc2047_chunks(value)
    } else {
        value.to_owned()
    };

    let tokens: Vec<String> = safe_value
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    push_folded_structured_tokens(out, name, &tokens)
}

fn force_rfc2047_chunks(value: &str) -> String {
    let mut words = Vec::new();
    let mut start = 0usize;
    let bytes = value.as_bytes();
    while start < bytes.len() {
        let mut end = (start + 36).min(bytes.len());
        while end > start && !value.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            if let Some(ch) = value[start..].chars().next() {
                end = start + ch.len_utf8();
            } else {
                break;
            }
        }
        let b64 = BASE64_STANDARD.encode(&bytes[start..end]);
        words.push(format!("=?UTF-8?B?{b64}?="));
        start = end;
    }
    words.join(" ")
}

/// Encodes UTF-8 text using RFC 2045 Quoted-Printable with soft line breaks (`=\r\n`)
/// ensuring every output line is at most 76 octets (`<= 78` RFC 5322 limit).
fn encode_quoted_printable(input: &str) -> String {
    const MAX_QP_LINE: usize = 75;
    let mut out = String::with_capacity(input.len() + input.len() / 8);
    let mut line_len = 0usize;

    // Normalize line endings to LF before emitting CRLF.
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();

    for (line_idx, line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let is_last_on_line = i + 1 == bytes.len();
            let needs_escape = b < 32
                || b == b'='
                || b > 126
                || (is_last_on_line && (b == b' ' || b == b'\t'))
                || (line_len == 0 && b == b'.');

            if needs_escape {
                if line_len + 3 > MAX_QP_LINE {
                    out.push_str("=\r\n");
                    line_len = 0;
                }
                push_qp_hex(&mut out, b);
                line_len += 3;
            } else {
                if line_len + 1 > MAX_QP_LINE {
                    out.push_str("=\r\n");
                    line_len = 0;
                }
                out.push(b as char);
                line_len += 1;
            }
        }

        if line_idx + 1 < lines.len() {
            out.push_str("\r\n");
            line_len = 0;
        }
    }

    out
}

fn push_qp_hex(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('=');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

fn plain_to_minimal_html(plain: &str) -> String {
    let mut html = String::with_capacity(plain.len() + 64);
    html.push_str("<!DOCTYPE html><html><body>");
    let normalized = plain.replace("\r\n", "\n").replace('\r', "\n");
    for para in normalized.split("\n\n") {
        html.push_str("<p>");
        let mut first_line = true;
        for line in para.split('\n') {
            if !first_line {
                html.push_str("<br>");
            }
            first_line = false;
            for ch in line.chars() {
                match ch {
                    '&' => html.push_str("&amp;"),
                    '<' => html.push_str("&lt;"),
                    '>' => html.push_str("&gt;"),
                    '"' => html.push_str("&quot;"),
                    _ => html.push(ch),
                }
            }
        }
        html.push_str("</p>");
    }
    html.push_str("</body></html>");
    html
}

fn html_to_plain_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    let mut tag_buf = String::new();

    for ch in html.chars() {
        if in_tag {
            if ch == '>' {
                in_tag = false;
                let tag_lower = tag_buf.trim().to_ascii_lowercase();
                if (tag_lower.starts_with("br")
                    || tag_lower.starts_with("/p")
                    || tag_lower.starts_with("/div")
                    || tag_lower.starts_with("/li")
                    || tag_lower.starts_with("/h"))
                    && !out.ends_with('\n')
                {
                    out.push('\n');
                }
                tag_buf.clear();
            } else {
                tag_buf.push(ch);
            }
        } else if ch == '<' {
            in_tag = true;
            tag_buf.clear();
        } else {
            out.push(ch);
        }
    }

    out.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .trim()
        .to_owned()
}

fn body_mentions_attachment(plain_body: &str) -> bool {
    const CUES: &[&str] = &[
        "attached",
        "attachment",
        "please find attached",
        "see enclosed",
        "enclosed file",
        "sending the file",
    ];

    // Ignore quoted reply lines starting with `>` to avoid false positives from previous messages.
    let authored: String = plain_body
        .lines()
        .filter(|line| !line.trim_start().starts_with('>'))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();

    CUES.iter().any(|cue| contains_word_phrase(&authored, cue))
}

fn contains_word_phrase(haystack: &str, phrase: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(phrase) {
        let start = search_from + rel;
        let end = start + phrase.len();
        let before_ok = start == 0
            || !haystack[..start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let after_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if before_ok && after_ok {
            return true;
        }
        search_from = end;
    }
    false
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|&c| {
            c.is_ascii() && !c.is_control() && c != '"' && c != '\\' && c != '/' && c != ';'
        })
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "attachment.bin".to_owned()
    } else {
        cleaned
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod inline_cid_tests {
    use super::*;

    #[test]
    fn emits_multipart_related_with_content_id_for_inline_images() {
        let draft = ComposedDraft {
            from: EmailAddress::bare("alice@example.org"),
            to: vec![EmailAddress::bare("bob@example.org")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            subject: "Inline screenshot".to_owned(),
            body_plain: Some("See screenshot.".to_owned()),
            body_html: Some("<p>See <img src=\"cid:shot-1@ecclesiamail.local\"></p>".to_owned()),
            in_reply_to: None,
            references: Vec::new(),
            attachments: vec![DraftAttachment {
                filename: "report.pdf".to_owned(),
                content_type: "application/pdf".to_owned(),
                bytes: b"%PDF-1.7".to_vec(),
            }],
            timestamp_utc: None,
            extra_headers: Vec::new(),
        };
        let inline = vec![InlineImagePart {
            content_id: "shot-1@ecclesiamail.local".to_owned(),
            filename: "shot-1.png".to_owned(),
            content_type: "image/png".to_owned(),
            bytes: vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4],
        }];

        let linted =
            build_and_lint_rfc5322_with_inline(&draft, &inline).expect("inline MIME builds");
        assert!(linted.raw_rfc5322.contains("multipart/mixed"));
        assert!(linted.raw_rfc5322.contains("multipart/related"));
        assert!(linted.raw_rfc5322.contains("multipart/alternative"));
        assert!(
            linted
                .raw_rfc5322
                .contains("Content-ID: <shot-1@ecclesiamail.local>")
        );
        assert!(linted.raw_rfc5322.contains("Content-Disposition: inline"));
        assert!(
            linted
                .raw_rfc5322
                .contains("Content-Disposition: attachment")
        );
    }
}
