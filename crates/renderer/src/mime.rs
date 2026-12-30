//! Full RFC 5322 / MIME parser with legacy charset decoding, authentication badges, RFC 8058
//! one-click unsubscribe extraction, and Microsoft `application/ms-tnef` (`winmail.dat`) parsing.

use base64::Engine;
use encoding_rs::Encoding;
use mail_parser::{AddressList, MessageParser, MessagePart, MessageRef};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum recursion depth when extracting nested `message/rfc822` attached emails.
const MAX_NESTED_MESSAGE_DEPTH: usize = 8;

/// Errors returned when decoding malformed MIME or TNEF payloads.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MimeError {
    /// Input could not be parsed as an RFC 5322 message.
    #[error("unable to parse rfc 5322 message")]
    InvalidMessage,
    /// TNEF stream is missing the required `0x223E9F78` signature or header bytes.
    #[error("invalid tnef signature or truncated header")]
    InvalidTnefHeader,
    /// TNEF attribute record exceeded the available input length.
    #[error("truncated tnef attribute stream")]
    TruncatedTnef,
}

/// A parsed RFC 5322 mailbox address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    /// Optional human-readable display name.
    pub name: Option<String>,
    /// Normalized mailbox address (`local@domain`).
    pub address: String,
}

/// An inline MIME resource referenced by `cid:` inside an HTML body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlinePart {
    /// Content-ID normalized without surrounding `<` `>` brackets.
    pub content_id: String,
    /// MIME media type (`type/subtype`).
    pub mime_type: String,
    /// Optional filename parameter.
    pub filename: Option<String>,
    /// Transfer-decoded raw bytes.
    pub data: Vec<u8>,
}

/// A downloadable message attachment (including attachments extracted from `winmail.dat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentPart {
    /// Suggested filename, if present.
    pub filename: Option<String>,
    /// MIME media type (`type/subtype`).
    pub mime_type: String,
    /// Optional Content-ID header.
    pub content_id: Option<String>,
    /// Byte length of `data`.
    pub size: usize,
    /// Transfer-decoded raw bytes.
    pub data: Vec<u8>,
}

/// Parsed RFC 2369 / RFC 8058 `List-Unsubscribe` metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListUnsubscribe {
    /// HTTPS unsubscribe target URLs.
    pub https_urls: Vec<String>,
    /// `mailto:` unsubscribe target URIs.
    pub mailto_urls: Vec<String>,
    /// `true` when `List-Unsubscribe-Post: List-Unsubscribe=One-Click` is present.
    pub one_click_post: bool,
}

/// Authentication outcome extracted from an RFC 8601 `Authentication-Results` header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthVerdict {
    /// Verification succeeded (`pass`).
    Pass,
    /// Verification failed (`fail` / `hardfail` / `policy`).
    Fail,
    /// Verification returned soft failure (`softfail`).
    SoftFail,
    /// Sender policy was neutral (`neutral`).
    Neutral,
    /// Temporary verification failure (`temperror`).
    TempError,
    /// Permanent policy/record syntax error (`permerror`).
    PermError,
    /// Method was absent or reported `none`.
    #[default]
    None,
}

/// SPF, DKIM, DMARC, and BIMI badge verdicts extracted from message headers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationBadges {
    /// SPF verdict.
    pub spf: AuthVerdict,
    /// DKIM verdict.
    pub dkim: AuthVerdict,
    /// DMARC verdict.
    pub dmarc: AuthVerdict,
    /// BIMI verdict.
    pub bimi: AuthVerdict,
    /// Optional `BIMI-Location` SVG indicator URL.
    pub bimi_location: Option<String>,
    /// Raw `Authentication-Results` header lines preserved for audit inspection.
    pub raw_headers: Vec<String>,
}

/// Data extracted from a Microsoft `application/ms-tnef` (`winmail.dat`) stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TnefExtract {
    /// Subject attribute (`attSubject` or MAPI `PR_SUBJECT`).
    pub subject: Option<String>,
    /// Plain text body (`attBody`, MAPI `PR_BODY`, or decompressed RTF fallback).
    pub body_text: Option<String>,
    /// HTML body (`PR_BODY_HTML`), if present in MAPI properties.
    pub body_html: Option<String>,
    /// Embedded file attachments carried inside the TNEF container.
    pub attachments: Vec<AttachmentPart>,
}

/// Structured result returned by [`parse_rfc5322`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMimeEmail {
    /// RFC 5322 `Message-ID` without angle brackets.
    pub message_id: Option<String>,
    /// Parent `In-Reply-To` message IDs.
    pub in_reply_to: Vec<String>,
    /// `References` chain message IDs.
    pub references: Vec<String>,
    /// Decoded `Subject` header.
    pub subject: String,
    /// `From` mailboxes.
    pub from: Vec<EmailAddress>,
    /// `To` mailboxes.
    pub to: Vec<EmailAddress>,
    /// `Cc` mailboxes.
    pub cc: Vec<EmailAddress>,
    /// `Reply-To` mailboxes.
    pub reply_to: Vec<EmailAddress>,
    /// ISO-8601 / RFC 3339 date string if `Date` header parsed cleanly.
    pub date_rfc3339: Option<String>,
    /// Decoded `text/plain` body (if any).
    pub text_plain: Option<String>,
    /// Decoded `text/html` body (if any).
    pub text_html: Option<String>,
    /// Inline `cid:` parts.
    pub inline_parts: Vec<InlinePart>,
    /// Regular attachments (including TNEF-extracted attachments).
    pub attachments: Vec<AttachmentPart>,
    /// Recursively parsed nested `message/rfc822` / `message/global` attached emails.
    #[serde(default)]
    pub attached_messages: Vec<ParsedMimeEmail>,
    /// RFC 2369 / RFC 8058 unsubscribe metadata, if declared.
    pub list_unsubscribe: Option<ListUnsubscribe>,
    /// SPF/DKIM/DMARC/BIMI authentication badges.
    pub auth_badges: AuthenticationBadges,
    /// Normalized charset names observed across text parts.
    pub detected_charsets: Vec<String>,
    /// `true` if a `winmail.dat` / `application/ms-tnef` part was parsed.
    pub has_tnef: bool,
    /// Non-fatal warnings recorded during decoding (e.g. truncated TNEF or invalid charset).
    pub decode_warnings: Vec<String>,
}

/// Parses an RFC 5322 / MIME byte slice into a [`ParsedMimeEmail`].
///
/// Handles legacy charsets (`GB18030`, `EUC-KR`, `KOI8-R`, `Windows-1251`, `Shift_JIS`,
/// `ISO-2022-JP`), RFC 2047 encoded-words, inline `cid:` parts, `List-Unsubscribe` /
/// `List-Unsubscribe-Post` (RFC 8058), `Authentication-Results`, and Microsoft TNEF
/// (`application/ms-tnef` / `winmail.dat`) streams. Never panics on malformed input.
///
/// # Errors
///
/// Returns [`MimeError::InvalidMessage`] only when `raw` cannot be interpreted by the MIME parser.
pub fn parse_rfc5322(raw: &[u8]) -> Result<ParsedMimeEmail, MimeError> {
    parse_rfc5322_with_depth(raw, 0)
}

fn parse_rfc5322_with_depth(raw: &[u8], depth: usize) -> Result<ParsedMimeEmail, MimeError> {
    let message = MessageParser::new()
        .parse(raw)
        .ok_or(MimeError::InvalidMessage)?;
    let root = message.messages().next().ok_or(MimeError::InvalidMessage)?;
    Ok(parse_message_ref(root, depth))
}

fn parse_message_ref(message: MessageRef<'_>, depth: usize) -> ParsedMimeEmail {
    let mut parsed = ParsedMimeEmail {
        message_id: message.message_id().map(ToString::to_string),
        in_reply_to: message
            .in_reply_to()
            .map(|tl| tl.iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
        references: message
            .references()
            .map(|tl| tl.iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
        subject: decode_subject(&message),
        from: extract_addresses(message.from()),
        to: extract_addresses(message.to()),
        cc: extract_addresses(message.cc()),
        reply_to: extract_addresses(message.reply_to()),
        date_rfc3339: message.date().map(|dt| dt.to_rfc3339()),
        ..ParsedMimeEmail::default()
    };

    // Inspect raw headers for Authentication-Results, ARC-Seal / ARC-Authentication-Results,
    // BIMI-Location, and List-Unsubscribe(-Post).
    //
    // Security invariant (RFC 8601): Only the topmost (receiving-MX-added) Authentication-Results
    // header is trusted for SPF/DKIM/DMARC/BIMI verdicts. Lower attacker-injected headers can
    // never overwrite Fail/SoftFail/PermError/TempError/Neutral to Pass or forge missing Pass
    // verdicts. ARC-Authentication-Results is only consulted as a fallback when no
    // Authentication-Results header exists AND a matching ARC-Seal carries cv=pass.
    let mut unsub_raw_values = Vec::new();
    let mut one_click_post = false;
    let mut saw_topmost_auth_results = false;
    let mut arc_auth_results: Vec<String> = Vec::new();
    let mut arc_seal_cv_pass = false;
    let mut arc_seal_cv_fail = false;

    for header in message.headers().iter() {
        let name_lower = header.raw_name().to_ascii_lowercase();
        let raw_val = String::from_utf8_lossy(header.raw_value())
            .replace("\r\n", " ")
            .replace('\n', " ")
            .trim()
            .to_string();

        match name_lower.as_str() {
            "authentication-results" => {
                if !raw_val.is_empty() {
                    if !saw_topmost_auth_results {
                        saw_topmost_auth_results = true;
                        apply_authentication_results(&raw_val, &mut parsed.auth_badges);
                    }
                    parsed.auth_badges.raw_headers.push(raw_val);
                }
            }
            "arc-authentication-results" => {
                if !raw_val.is_empty() {
                    arc_auth_results.push(raw_val.clone());
                    parsed.auth_badges.raw_headers.push(raw_val);
                }
            }
            "arc-seal" => {
                let lower = raw_val.to_ascii_lowercase();
                if find_method_token(&lower, "cv=fail").is_some() {
                    arc_seal_cv_fail = true;
                } else if find_method_token(&lower, "cv=pass").is_some() {
                    arc_seal_cv_pass = true;
                }
            }
            "bimi-location" => {
                if parsed.auth_badges.bimi_location.is_none()
                    && let Some(loc) = extract_bimi_location(&raw_val)
                {
                    parsed.auth_badges.bimi_location = Some(loc);
                }
            }
            "list-unsubscribe" => {
                if !raw_val.is_empty() {
                    unsub_raw_values.push(raw_val);
                }
            }
            "list-unsubscribe-post"
                if raw_val
                    .to_ascii_lowercase()
                    .contains("list-unsubscribe=one-click") =>
            {
                one_click_post = true;
            }
            _ => {}
        }
    }

    if !saw_topmost_auth_results
        && arc_seal_cv_pass
        && !arc_seal_cv_fail
        && let Some(topmost_arc) = arc_auth_results.first()
    {
        apply_authentication_results(topmost_arc, &mut parsed.auth_badges);
    }

    if !unsub_raw_values.is_empty() {
        parsed.list_unsubscribe = Some(parse_list_unsubscribe(&unsub_raw_values, one_click_post));
    }

    // Walk every MIME part belonging to this message (excluding parts owned by nested messages)
    // to decode text bodies with explicit encoding_rs charset fidelity, collect inline cid:
    // resources, regular attachments, nested message/rfc822 emails, and TNEF winmail.dat streams.
    let mut plain_chunks: Vec<String> = Vec::new();
    let mut html_chunks: Vec<String> = Vec::new();

    for part in message.parts() {
        if part.is_multipart() {
            continue;
        }

        let (ctype, subtype, charset_param) = part_content_type_info(&part);
        let mime_type = format!("{ctype}/{subtype}");
        let filename = part
            .attachment_name()
            .map(decode_rfc2047_str)
            .filter(|s| !s.is_empty());

        // Handle nested `message/rfc822` and `message/global` attached emails cleanly.
        let is_nested_email = part.is_message()
            || (ctype == "message" && matches!(subtype.as_str(), "rfc822" | "global"));
        if is_nested_email {
            let nested_parsed = if depth < MAX_NESTED_MESSAGE_DEPTH {
                if let Some(nested_ref) = part.nested() {
                    Some(parse_message_ref(nested_ref, depth + 1))
                } else {
                    let raw_nested = part.decoded();
                    parse_rfc5322_with_depth(&raw_nested, depth + 1).ok()
                }
            } else {
                parsed.decode_warnings.push(format!(
                    "nested message/rfc822 exceeded max depth ({MAX_NESTED_MESSAGE_DEPTH})"
                ));
                None
            };

            let raw_eml_bytes = if let Some(nested_ref) = part.nested() {
                nested_ref.raw().to_vec()
            } else {
                part.decoded().into_owned()
            };
            let derived_name = filename.or_else(|| {
                nested_parsed
                    .as_ref()
                    .filter(|m| !m.subject.is_empty())
                    .map(|m| format!("{}.eml", sanitize_attachment_stem(&m.subject)))
                    .or_else(|| Some("forwarded-message.eml".to_string()))
            });
            let size = raw_eml_bytes.len();
            if size > 0 {
                parsed.attachments.push(AttachmentPart {
                    filename: derived_name,
                    mime_type: if ctype == "message" {
                        mime_type
                    } else {
                        "message/rfc822".to_string()
                    },
                    content_id: None,
                    size,
                    data: raw_eml_bytes,
                });
            }
            if let Some(nested_email) = nested_parsed {
                parsed.attached_messages.push(nested_email);
            }
            continue;
        }

        let is_tnef = mime_type.eq_ignore_ascii_case("application/ms-tnef")
            || filename
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case("winmail.dat"));

        if is_tnef {
            let bytes = part.decoded();
            match parse_tnef(&bytes) {
                Ok(tnef) => {
                    parsed.has_tnef = true;
                    if parsed.subject.is_empty()
                        && let Some(subj) = tnef.subject
                    {
                        parsed.subject = subj;
                    }
                    if let Some(html) = tnef.body_html
                        && !html.trim().is_empty()
                    {
                        html_chunks.push(html);
                    }
                    if let Some(text) = tnef.body_text
                        && !text.trim().is_empty()
                    {
                        plain_chunks.push(text);
                    }
                    parsed.attachments.extend(tnef.attachments);
                }
                Err(err) => {
                    parsed
                        .decode_warnings
                        .push(format!("tnef decode error: {err}"));
                }
            }
            continue;
        }

        let is_attachment_disp = part
            .content_disposition()
            .is_some_and(|cd| cd.is_attachment());
        let cid = part
            .content_id()
            .map(|c| {
                c.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string()
            })
            .filter(|c| !c.is_empty());

        if ctype == "text" && !is_attachment_disp && cid.is_none() {
            let decoded_bytes = part.decoded();
            let effective_charset = charset_param.or_else(|| {
                if subtype == "html" {
                    sniff_html_meta_charset(&decoded_bytes)
                } else {
                    None
                }
            });
            let (text, used_charset) =
                decode_bytes_with_charset(&decoded_bytes, effective_charset.as_deref());
            if let Some(cs) = used_charset
                && !parsed
                    .detected_charsets
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&cs))
            {
                parsed.detected_charsets.push(cs);
            }
            match subtype.as_str() {
                "plain" => plain_chunks.push(text),
                "html" => html_chunks.push(text),
                _ => {
                    if plain_chunks.is_empty() && !text.trim().is_empty() {
                        plain_chunks.push(text);
                    }
                }
            }
            continue;
        }

        let data = part.decoded().into_owned();
        if let Some(content_id) = cid {
            if !is_attachment_disp {
                parsed.inline_parts.push(InlinePart {
                    content_id,
                    mime_type,
                    filename,
                    data,
                });
                continue;
            }
            let size = data.len();
            parsed.attachments.push(AttachmentPart {
                filename,
                mime_type,
                content_id: Some(content_id),
                size,
                data,
            });
            continue;
        }

        if is_attachment_disp || filename.is_some() || ctype != "text" {
            let size = data.len();
            parsed.attachments.push(AttachmentPart {
                filename,
                mime_type,
                content_id: None,
                size,
                data,
            });
        }
    }

    if !plain_chunks.is_empty() {
        parsed.text_plain = Some(plain_chunks.join("\n"));
    }
    if !html_chunks.is_empty() {
        parsed.text_html = Some(html_chunks.join("\n"));
    }

    parsed
}

fn sanitize_attachment_stem(subject: &str) -> String {
    let cleaned: String = subject
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "forwarded-message".to_string()
    } else {
        cleaned
    }
}

fn decode_subject(message: &MessageRef<'_>) -> String {
    // Check raw Subject header first if it contains RFC 2047 legacy-charset encoded words so
    // GB18030, EUC-KR, KOI8-R, Windows-1251, Shift_JIS, and ISO-2022-JP always decode cleanly.
    for header in message.headers().iter() {
        if header.raw_name().eq_ignore_ascii_case("subject") {
            let raw_str = String::from_utf8_lossy(header.raw_value());
            if raw_str.contains("=?") {
                return decode_rfc2047_str(&raw_str);
            }
        }
    }
    message
        .subject()
        .map(decode_rfc2047_str)
        .unwrap_or_default()
}

fn extract_addresses(list: Option<AddressList<'_>>) -> Vec<EmailAddress> {
    let Some(list) = list else {
        return Vec::new();
    };
    list.mailboxes()
        .filter_map(|mb| {
            let address = mb.address()?.trim().to_string();
            if address.is_empty() {
                return None;
            }
            let name = mb
                .name()
                .map(decode_rfc2047_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            Some(EmailAddress { name, address })
        })
        .collect()
}

fn part_content_type_info(part: &MessagePart<'_>) -> (String, String, Option<String>) {
    if let Some(ct) = part.content_type() {
        let ctype = ct.ctype().to_ascii_lowercase();
        let subtype = ct.subtype().unwrap_or("plain").to_ascii_lowercase();
        let charset = ct.attribute("charset").map(ToString::to_string);
        (ctype, subtype, charset)
    } else {
        ("text".to_string(), "plain".to_string(), None)
    }
}

/// Decodes raw bytes using an optional IANA charset label via `encoding_rs`.
///
/// Supports `GB18030`, `GBK`, `GB2312`, `EUC-KR`, `KOI8-R`, `KOI8-U`, `Windows-1251`,
/// `Shift_JIS`, `ISO-2022-JP`, `Big5`, `EUC-JP`, `ISO-8859-*`, `UTF-8`, and `UTF-16`.
#[must_use]
pub fn decode_bytes_with_charset(bytes: &[u8], charset: Option<&str>) -> (String, Option<String>) {
    if let Some(label) = charset {
        let trimmed = label.trim().trim_matches('"').trim_matches('\'');
        if let Some(enc) = resolve_encoding(trimmed) {
            let (cow, _, _) = enc.decode(bytes);
            return (cow.into_owned(), Some(enc.name().to_string()));
        }
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return (utf8.to_string(), Some("UTF-8".to_string()));
    }
    // Check BOM before falling back to Windows-1252.
    if let Some((enc, bom_len)) = Encoding::for_bom(bytes) {
        let (cow, _, _) = enc.decode(&bytes[bom_len..]);
        return (cow.into_owned(), Some(enc.name().to_string()));
    }
    let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
    (cow.into_owned(), Some("windows-1252".to_string()))
}

fn resolve_encoding(label: &str) -> Option<&'static Encoding> {
    if let Some(enc) = Encoding::for_label(label.as_bytes()) {
        return Some(enc);
    }
    match label.to_ascii_lowercase().as_str() {
        "gb18030" | "gb-18030" => Some(encoding_rs::GB18030),
        "gbk" | "gb2312" | "cp936" | "ms936" => Some(encoding_rs::GBK),
        "euc-kr" | "euckr" | "ks_c_5601-1987" | "cp949" => Some(encoding_rs::EUC_KR),
        "koi8-r" | "koi8r" => Some(encoding_rs::KOI8_R),
        "koi8-u" | "koi8u" => Some(encoding_rs::KOI8_U),
        "windows-1251" | "cp1251" | "win-1251" => Some(encoding_rs::WINDOWS_1251),
        "shift_jis" | "shift-jis" | "sjis" | "cp932" => Some(encoding_rs::SHIFT_JIS),
        "iso-2022-jp" | "csiso2022jp" => Some(encoding_rs::ISO_2022_JP),
        "euc-jp" | "eucjp" => Some(encoding_rs::EUC_JP),
        "big5" | "cp950" => Some(encoding_rs::BIG5),
        _ => None,
    }
}

fn sniff_html_meta_charset(bytes: &[u8]) -> Option<String> {
    let prefix_len = bytes.len().min(2048);
    let head = String::from_utf8_lossy(&bytes[..prefix_len]).to_ascii_lowercase();
    let idx = head.find("charset=")?;
    let rest = head[idx + 8..].trim_start();
    let rest = rest.trim_start_matches('"').trim_start_matches('\'');
    let end = rest
        .find(['"', '\'', ';', ' ', '>', '/', '\r', '\n'])
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim();
    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_string())
    }
}

/// Decodes RFC 2047 encoded-words (`=?charset?B|Q?payload?=`) using `encoding_rs`.
#[must_use]
pub fn decode_rfc2047_str(input: &str) -> String {
    let unfolded = input.replace("\r\n", " ").replace('\n', " ");
    if !unfolded.contains("=?") {
        return unfolded.trim().to_string();
    }

    let mut out = String::with_capacity(unfolded.len());
    let mut rest = unfolded.as_str();
    let mut last_was_encoded = false;

    while let Some(start) = rest.find("=?") {
        let prefix = &rest[..start];
        if !(last_was_encoded && prefix.chars().all(char::is_whitespace)) {
            out.push_str(prefix);
        }
        let after_start = &rest[start + 2..];
        if let Some((decoded, consumed)) = parse_single_rfc2047_word(after_start) {
            out.push_str(&decoded);
            rest = &after_start[consumed..];
            last_was_encoded = true;
        } else {
            out.push_str("=?");
            rest = after_start;
            last_was_encoded = false;
        }
    }
    out.push_str(rest);
    out.trim().to_string()
}

fn parse_single_rfc2047_word(after_start: &str) -> Option<(String, usize)> {
    let q1 = after_start.find('?')?;
    let charset = &after_start[..q1];
    let after_q1 = &after_start[q1 + 1..];
    let q2 = after_q1.find('?')?;
    let enc_flag = &after_q1[..q2];
    let after_q2 = &after_q1[q2 + 1..];
    let end_marker = after_q2.find("?=")?;
    let payload = &after_q2[..end_marker];

    let raw_bytes = if enc_flag.eq_ignore_ascii_case("b") {
        let cleaned: String = payload
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(payload.trim()))
            .ok()?
    } else if enc_flag.eq_ignore_ascii_case("q") {
        decode_q_encoding(payload)
    } else {
        return None;
    };

    let (decoded, _) = decode_bytes_with_charset(&raw_bytes, Some(charset));
    let consumed = q1 + 1 + q2 + 1 + end_marker + 2;
    Some((decoded, consumed))
}

fn decode_q_encoding(payload: &str) -> Vec<u8> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'=');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn parse_list_unsubscribe(raw_headers: &[String], one_click_post: bool) -> ListUnsubscribe {
    let mut https_urls = Vec::new();
    let mut mailto_urls = Vec::new();

    for raw in raw_headers {
        let mut rest = raw.as_str();
        while let Some(open) = rest.find('<') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('>') else {
                break;
            };
            let candidate = after[..close].trim();
            let lower = candidate.to_ascii_lowercase();
            if lower.starts_with("https://") {
                https_urls.push(candidate.to_string());
            } else if lower.starts_with("mailto:") {
                mailto_urls.push(candidate.to_string());
            }
            rest = &after[close + 1..];
        }
    }

    let one_click_post = one_click_post && !https_urls.is_empty();
    ListUnsubscribe {
        https_urls,
        mailto_urls,
        one_click_post,
    }
}

fn verdict_severity(verdict: AuthVerdict) -> u8 {
    match verdict {
        AuthVerdict::None => 0,
        AuthVerdict::Pass => 1,
        AuthVerdict::Neutral => 2,
        AuthVerdict::TempError => 3,
        AuthVerdict::SoftFail => 4,
        AuthVerdict::PermError => 5,
        AuthVerdict::Fail => 6,
    }
}

fn apply_authentication_results(header_val: &str, badges: &mut AuthenticationBadges) {
    for segment in header_val.split(';') {
        let trimmed = segment.trim();
        let lower = trimmed.to_ascii_lowercase();
        for (method, slot) in [
            ("spf=", &mut badges.spf),
            ("dkim=", &mut badges.dkim),
            ("dmarc=", &mut badges.dmarc),
            ("bimi=", &mut badges.bimi),
        ] {
            if let Some(pos) = find_method_token(&lower, method) {
                let after = &lower[pos + method.len()..];
                let token: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let verdict = parse_auth_verdict(&token);
                if verdict_severity(verdict) > verdict_severity(*slot) {
                    *slot = verdict;
                }
            }
        }
    }
}

fn find_method_token(haystack: &str, needle: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let nb = needle.as_bytes();
    if bytes.len() < nb.len() {
        return None;
    }
    for i in 0..=(bytes.len() - nb.len()) {
        if &bytes[i..i + nb.len()] == nb {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';';
            if prev_ok {
                return Some(i);
            }
        }
    }
    None
}

fn parse_auth_verdict(token: &str) -> AuthVerdict {
    match token {
        "pass" | "bestguesspass" => AuthVerdict::Pass,
        "fail" | "hardfail" | "policy" | "discard" => AuthVerdict::Fail,
        "softfail" => AuthVerdict::SoftFail,
        "neutral" => AuthVerdict::Neutral,
        "temperror" => AuthVerdict::TempError,
        "permerror" => AuthVerdict::PermError,
        _ => AuthVerdict::None,
    }
}

/// Extracts the RFC 8601 `authserv-id` hostname from an `Authentication-Results` header value.
#[must_use]
pub fn extract_authserv_id(header_val: &str) -> Option<String> {
    let first_segment = header_val.split(';').next()?.trim();
    if first_segment.is_empty() {
        return None;
    }
    // Strip optional RFC 5322 comments `( ... )` and take the first whitespace-delimited token.
    let mut cleaned = String::with_capacity(first_segment.len());
    let mut depth: usize = 0;
    for ch in first_segment.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => cleaned.push(ch),
            _ => {}
        }
    }
    let token = cleaned
        .split_whitespace()
        .next()?
        .trim_matches(['"', '\'', '<', '>', '.'])
        .to_ascii_lowercase();
    if token.is_empty() || token.contains('=') {
        None
    } else {
        Some(token)
    }
}

/// Downgrades `Pass` verdicts in `badges` to [`AuthVerdict::None`] whenever the topmost
/// `Authentication-Results` header's `authserv-id` does not belong to any trusted receiving
/// server domain in `trusted_domains`.
///
/// Explicit failure verdicts (`Fail`, `SoftFail`, `PermError`, `TempError`, `Neutral`) are
/// preserved so spoofing warnings are never silenced.
pub fn filter_untrusted_auth_results(
    badges: &mut AuthenticationBadges,
    trusted_domains: &[String],
) {
    let Some(top_raw) = badges.raw_headers.first() else {
        return;
    };
    let trusted = extract_authserv_id(top_raw).is_some_and(|authserv| {
        trusted_domains.iter().any(|allowed| {
            let norm = allowed.trim().trim_matches('.').to_ascii_lowercase();
            !norm.is_empty() && (authserv == norm || authserv.ends_with(&format!(".{norm}")))
        })
    });
    if !trusted {
        for slot in [
            &mut badges.spf,
            &mut badges.dkim,
            &mut badges.dmarc,
            &mut badges.bimi,
        ] {
            if *slot == AuthVerdict::Pass {
                *slot = AuthVerdict::None;
            }
        }
    }
}

fn extract_bimi_location(header_val: &str) -> Option<String> {
    for part in header_val.split(';') {
        let trimmed = part.trim();
        if let Some(url) = trimmed
            .strip_prefix("a=")
            .or_else(|| trimmed.strip_prefix("A="))
        {
            let clean = url.trim();
            if clean.to_ascii_lowercase().starts_with("https://") {
                return Some(clean.to_string());
            }
        }
    }
    None
}

// ============================================================================
// Microsoft MS-OXTNEF (`application/ms-tnef` / `winmail.dat`) Binary Parser
// ============================================================================

const TNEF_SIGNATURE: u32 = 0x223E_9F78;
const LVL_MESSAGE: u8 = 0x01;
const LVL_ATTACHMENT: u8 = 0x02;

const ATT_SUBJECT: u16 = 0x8004;
const ATT_BODY: u16 = 0x800C;
const ATT_ATTACH_DATA: u16 = 0x800F;
const ATT_ATTACH_TITLE: u16 = 0x8010;
const ATT_ATTACH_RENDDATA: u16 = 0x9002;
const ATT_MAPI_PROPS: u16 = 0x9003;
const ATT_ATTACHMENT: u16 = 0x9005;
const ATT_OEM_CODEPAGE: u16 = 0x9007;

// MAPI property types
const PT_SHORT: u16 = 0x0002;
const PT_LONG: u16 = 0x0003;
const PT_FLOAT: u16 = 0x0004;
const PT_DOUBLE: u16 = 0x0005;
const PT_CURRENCY: u16 = 0x0006;
const PT_APPTIME: u16 = 0x0007;
const PT_BOOLEAN: u16 = 0x000B;
const PT_OBJECT: u16 = 0x000D;
const PT_I8: u16 = 0x0014;
const PT_STRING8: u16 = 0x001E;
const PT_UNICODE: u16 = 0x001F;
const PT_SYSTIME: u16 = 0x0040;
const PT_CLSID: u16 = 0x0048;
const PT_BINARY: u16 = 0x0102;
const MV_FLAG: u16 = 0x1000;

// MAPI property IDs
const PR_SUBJECT: u16 = 0x0037;
const PR_BODY: u16 = 0x1000;
const PR_RTF_COMPRESSED: u16 = 0x1009;
const PR_BODY_HTML: u16 = 0x1013;
const PR_ATTACH_DATA_BIN: u16 = 0x3701;
const PR_ATTACH_FILENAME: u16 = 0x3704;
const PR_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PR_ATTACH_MIME_TAG: u16 = 0x370E;

#[derive(Default)]
struct PendingAttachment {
    filename: Option<String>,
    mime_type: Option<String>,
    data: Option<Vec<u8>>,
}

/// Parses a Microsoft `application/ms-tnef` (`winmail.dat`) binary container.
///
/// Extracts subject, plain/HTML/RTF body properties, and embedded attachments without panicking on
/// truncated or corrupted streams.
///
/// # Errors
///
/// Returns [`MimeError::InvalidTnefHeader`] if the TNEF magic signature is missing or invalid, or
/// [`MimeError::TruncatedTnef`] if an attribute header is truncated mid-record.
pub fn parse_tnef(data: &[u8]) -> Result<TnefExtract, MimeError> {
    if data.len() < 6 {
        return Err(MimeError::InvalidTnefHeader);
    }
    let sig = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if sig != TNEF_SIGNATURE {
        return Err(MimeError::InvalidTnefHeader);
    }

    let mut extract = TnefExtract::default();
    let mut current_att: Option<PendingAttachment> = None;
    let mut codepage: u32 = 1252;
    let mut offset: usize = 6; // 4-byte signature + 2-byte legacy key

    while offset < data.len() {
        // Each TNEF attribute header is 1 (level) + 4 (attr_id) + 4 (length) = 9 bytes.
        if offset + 9 > data.len() {
            return Err(MimeError::TruncatedTnef);
        }
        let level = data[offset];
        let attr_full = u32::from_le_bytes([
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
        ]);
        let attr_id = (attr_full & 0xFFFF) as u16;
        let len = u32::from_le_bytes([
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
            data[offset + 8],
        ]) as usize;
        offset += 9;

        // Require payload + 2-byte checksum within bounds.
        let Some(payload_end) = offset.checked_add(len) else {
            return Err(MimeError::TruncatedTnef);
        };
        let Some(record_end) = payload_end.checked_add(2) else {
            return Err(MimeError::TruncatedTnef);
        };
        if record_end > data.len() {
            return Err(MimeError::TruncatedTnef);
        }
        let payload = &data[offset..payload_end];
        offset = record_end;

        match level {
            LVL_MESSAGE => match attr_id {
                ATT_OEM_CODEPAGE => {
                    if payload.len() >= 4 {
                        codepage =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    }
                }
                ATT_SUBJECT => {
                    let s = decode_tnef_cstr(payload, codepage);
                    if !s.is_empty() {
                        extract.subject = Some(s);
                    }
                }
                ATT_BODY => {
                    let s = decode_tnef_cstr(payload, codepage);
                    if !s.is_empty() {
                        extract.body_text = Some(s);
                    }
                }
                ATT_MAPI_PROPS => {
                    parse_mapi_props(payload, codepage, &mut extract, None);
                }
                _ => {}
            },
            LVL_ATTACHMENT => match attr_id {
                ATT_ATTACH_RENDDATA => {
                    flush_pending_attachment(&mut current_att, &mut extract.attachments);
                    current_att = Some(PendingAttachment::default());
                }
                ATT_ATTACH_TITLE => {
                    let slot = current_att.get_or_insert_with(PendingAttachment::default);
                    let name = decode_tnef_cstr(payload, codepage);
                    if !name.is_empty() {
                        slot.filename = Some(name);
                    }
                }
                ATT_ATTACH_DATA => {
                    let slot = current_att.get_or_insert_with(PendingAttachment::default);
                    slot.data = Some(payload.to_vec());
                }
                ATT_ATTACHMENT => {
                    let slot = current_att.get_or_insert_with(PendingAttachment::default);
                    parse_mapi_props(payload, codepage, &mut extract, Some(slot));
                }
                _ => {}
            },
            _ => {
                // Unknown level byte: stop gracefully without panicking.
                break;
            }
        }
    }

    flush_pending_attachment(&mut current_att, &mut extract.attachments);
    Ok(extract)
}

fn flush_pending_attachment(
    pending: &mut Option<PendingAttachment>,
    out: &mut Vec<AttachmentPart>,
) {
    let Some(att) = pending.take() else {
        return;
    };
    let Some(bytes) = att.data else {
        return;
    };
    let size = bytes.len();
    out.push(AttachmentPart {
        filename: att.filename,
        mime_type: att
            .mime_type
            .unwrap_or_else(|| "application/octet-stream".to_string()),
        content_id: None,
        size,
        data: bytes,
    });
}

fn parse_mapi_props(
    payload: &[u8],
    codepage: u32,
    extract: &mut TnefExtract,
    mut attachment: Option<&mut PendingAttachment>,
) {
    if payload.len() < 4 {
        return;
    }
    let count = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let mut off = 4usize;

    for _ in 0..count.min(4096) {
        if off + 4 > payload.len() {
            break;
        }
        let prop_type = u16::from_le_bytes([payload[off], payload[off + 1]]);
        let prop_id = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
        off += 4;

        // Named properties (>= 0x8000) carry a 16-byte GUID + kind + ID/string header.
        if prop_id >= 0x8000 {
            if off + 20 > payload.len() {
                break;
            }
            off += 16; // GUID
            let kind = u32::from_le_bytes([
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ]);
            off += 4;
            if kind == 0 {
                if off + 4 > payload.len() {
                    break;
                }
                off += 4;
            } else if kind == 1 {
                if off + 4 > payload.len() {
                    break;
                }
                let name_len = u32::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ]) as usize;
                off += 4;
                let padded = align4(name_len);
                let Some(next) = off.checked_add(padded) else {
                    break;
                };
                if next > payload.len() {
                    break;
                }
                off = next;
            } else {
                break;
            }
        }

        let is_multi = (prop_type & MV_FLAG) != 0;
        let base_type = prop_type & !MV_FLAG;
        let num_values =
            if is_multi || matches!(base_type, PT_STRING8 | PT_UNICODE | PT_BINARY | PT_OBJECT) {
                if off + 4 > payload.len() {
                    break;
                }
                let n = u32::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ]) as usize;
                off += 4;
                n
            } else {
                1
            };

        for val_idx in 0..num_values.min(1024) {
            let val_slice: &[u8] = match base_type {
                PT_SHORT | PT_LONG | PT_FLOAT | PT_BOOLEAN => {
                    if off + 4 > payload.len() {
                        return;
                    }
                    let s = &payload[off..off + 4];
                    off += 4;
                    s
                }
                PT_DOUBLE | PT_CURRENCY | PT_APPTIME | PT_I8 | PT_SYSTIME => {
                    if off + 8 > payload.len() {
                        return;
                    }
                    let s = &payload[off..off + 8];
                    off += 8;
                    s
                }
                PT_CLSID => {
                    if off + 16 > payload.len() {
                        return;
                    }
                    let s = &payload[off..off + 16];
                    off += 16;
                    s
                }
                PT_STRING8 | PT_UNICODE | PT_BINARY | PT_OBJECT => {
                    if off + 4 > payload.len() {
                        return;
                    }
                    let vlen = u32::from_le_bytes([
                        payload[off],
                        payload[off + 1],
                        payload[off + 2],
                        payload[off + 3],
                    ]) as usize;
                    off += 4;
                    let padded = align4(vlen);
                    let Some(end) = off.checked_add(vlen) else {
                        return;
                    };
                    let Some(next) = off.checked_add(padded) else {
                        return;
                    };
                    if next > payload.len() {
                        return;
                    }
                    let s = &payload[off..end];
                    off = next;
                    s
                }
                _ => return,
            };

            if val_idx != 0 {
                continue;
            }

            if let Some(att) = attachment.as_deref_mut() {
                match prop_id {
                    PR_ATTACH_LONG_FILENAME | PR_ATTACH_FILENAME => {
                        let name = decode_mapi_text(val_slice, base_type, codepage);
                        if !name.is_empty()
                            && (prop_id == PR_ATTACH_LONG_FILENAME || att.filename.is_none())
                        {
                            att.filename = Some(name);
                        }
                    }
                    PR_ATTACH_MIME_TAG => {
                        let mime = decode_mapi_text(val_slice, base_type, codepage);
                        if !mime.is_empty() {
                            att.mime_type = Some(mime);
                        }
                    }
                    PR_ATTACH_DATA_BIN => {
                        att.data = Some(val_slice.to_vec());
                    }
                    _ => {}
                }
            } else {
                match prop_id {
                    PR_SUBJECT => {
                        let subj = decode_mapi_text(val_slice, base_type, codepage);
                        if !subj.is_empty() {
                            extract.subject = Some(subj);
                        }
                    }
                    PR_BODY => {
                        let body = decode_mapi_text(val_slice, base_type, codepage);
                        if !body.is_empty() {
                            extract.body_text = Some(body);
                        }
                    }
                    PR_BODY_HTML => {
                        let html = decode_mapi_text(val_slice, base_type, codepage);
                        if !html.is_empty() {
                            extract.body_html = Some(html);
                        }
                    }
                    PR_RTF_COMPRESSED => {
                        if let Some(rtf) = decompress_ms_rtf(val_slice) {
                            let rtf_str = String::from_utf8_lossy(&rtf);
                            if extract.body_text.is_none() {
                                let plain = strip_basic_rtf(&rtf_str);
                                if !plain.is_empty() {
                                    extract.body_text = Some(plain);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn decode_tnef_cstr(bytes: &[u8], codepage: u32) -> String {
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    let enc = codepage_to_encoding(codepage);
    let (cow, _, _) = enc.decode(trimmed);
    cow.trim_end_matches('\0').to_string()
}

fn decode_mapi_text(bytes: &[u8], base_type: u16, codepage: u32) -> String {
    if base_type == PT_UNICODE {
        let mut units = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string()
    } else {
        decode_tnef_cstr(bytes, codepage)
    }
}

fn codepage_to_encoding(codepage: u32) -> &'static Encoding {
    match codepage {
        932 => encoding_rs::SHIFT_JIS,
        936 | 54936 => encoding_rs::GB18030,
        949 => encoding_rs::EUC_KR,
        950 => encoding_rs::BIG5,
        1251 => encoding_rs::WINDOWS_1251,
        20866 => encoding_rs::KOI8_R,
        65001 => encoding_rs::UTF_8,
        _ => encoding_rs::WINDOWS_1252,
    }
}

/// Decompresses MS-OXRTFCP compressed RTF streams (`MELA` uncompressed or `LZFu` compressed).
fn decompress_ms_rtf(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 16 {
        return None;
    }
    let comp_size = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let raw_size = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let magic = &input[8..12];
    if raw_size > 16 * 1024 * 1024 || comp_size < 12 {
        return None;
    }
    let body = &input[16..input.len().min(comp_size.saturating_add(4))];
    if magic == b"MELA" {
        return Some(body[..body.len().min(raw_size)].to_vec());
    }
    if magic != b"LZFu" {
        return None;
    }

    const INIT_DICT: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
    let mut dict = [0u8; 4096];
    let init_len = INIT_DICT.len().min(dict.len());
    dict[..init_len].copy_from_slice(&INIT_DICT[..init_len]);
    let mut write_pos = init_len;
    let mut out = Vec::with_capacity(raw_size.min(65_536));
    let mut cursor = 0usize;

    while cursor < body.len() && out.len() < raw_size {
        let flags = body[cursor];
        cursor += 1;
        for bit in 0..8 {
            if cursor >= body.len() || out.len() >= raw_size {
                break;
            }
            if (flags & (1 << bit)) != 0 {
                if cursor + 1 >= body.len() {
                    break;
                }
                let hi = usize::from(body[cursor]);
                let lo = usize::from(body[cursor + 1]);
                cursor += 2;
                let ref_offset = (hi << 4) | (lo >> 4);
                let ref_len = (lo & 0x0F) + 2;
                if ref_offset == write_pos {
                    return Some(out);
                }
                for k in 0..ref_len {
                    if out.len() >= raw_size {
                        break;
                    }
                    let b = dict[(ref_offset + k) & 0x0FFF];
                    out.push(b);
                    dict[write_pos & 0x0FFF] = b;
                    write_pos = (write_pos + 1) & 0x0FFF;
                }
            } else {
                let b = body[cursor];
                cursor += 1;
                out.push(b);
                dict[write_pos & 0x0FFF] = b;
                write_pos = (write_pos + 1) & 0x0FFF;
            }
        }
    }
    Some(out)
}

fn strip_basic_rtf(rtf: &str) -> String {
    let mut out = String::new();
    let mut chars = rtf.chars().peekable();
    let mut skip_group_depth: usize = 0;

    while let Some(c) = chars.next() {
        match c {
            '{' => {
                if skip_group_depth > 0 {
                    skip_group_depth += 1;
                } else if chars.peek() == Some(&'\\') {
                    // Check for metadata groups like {\fonttbl ...} or {\colortbl ...}
                    let mut clone = chars.clone();
                    clone.next();
                    let word: String = clone
                        .take_while(|ch| ch.is_ascii_alphabetic() || *ch == '*')
                        .collect();
                    if matches!(word.as_str(), "fonttbl" | "colortbl" | "stylesheet" | "*") {
                        skip_group_depth = 1;
                    }
                }
            }
            '}' => {
                skip_group_depth = skip_group_depth.saturating_sub(1);
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    if next == '\\' || next == '{' || next == '}' {
                        if skip_group_depth == 0 {
                            out.push(next);
                        }
                    } else if next == '\'' {
                        let h1 = chars.next().unwrap_or('0');
                        let h2 = chars.next().unwrap_or('0');
                        let hex = format!("{h1}{h2}");
                        if let Ok(b) = u8::from_str_radix(&hex, 16)
                            && skip_group_depth == 0
                        {
                            out.push(b as char);
                        }
                    } else {
                        let mut word = String::new();
                        word.push(next);
                        while chars
                            .peek()
                            .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
                        {
                            if let Some(ch) = chars.next() {
                                word.push(ch);
                            }
                        }
                        if chars.peek() == Some(&' ') {
                            chars.next();
                        }
                        if skip_group_depth == 0 && matches!(word.as_str(), "par" | "line") {
                            out.push('\n');
                        }
                    }
                }
            }
            '\r' | '\n' => {}
            other => {
                if skip_group_depth == 0 {
                    out.push(other);
                }
            }
        }
    }
    out.trim().to_string()
}
