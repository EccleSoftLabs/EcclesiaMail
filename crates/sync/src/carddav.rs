//! RFC 6352 CardDAV XML codecs and RFC 6350 vCard 4.0 parser & serializer.

use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};

use crate::{SyncError, SyncResult};

/// Structured RFC 6350 vCard 4.0 contact card.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VCardContact {
    /// Persistent contact UID (`UID`).
    pub uid: String,
    /// Formatted display name (`FN`).
    pub formatted_name: String,
    /// Structured family name (component 0 of `N`).
    pub family_name: Option<String>,
    /// Structured given name (component 1 of `N`).
    pub given_name: Option<String>,
    /// Email addresses associated with this contact (`EMAIL`).
    pub emails: Vec<String>,
    /// Telephone numbers (`TEL`).
    pub phones: Vec<String>,
    /// Organization name (`ORG`).
    pub organization: Option<String>,
    /// Job title (`TITLE`).
    pub title: Option<String>,
    /// Timezone identifier or UTC offset (`TZ`).
    pub timezone: Option<String>,
    /// Free-form contact notes (`NOTE`).
    pub note: Option<String>,
    /// Revision timestamp (`REV`).
    pub revision: Option<String>,
}

/// Individual CardDAV resource parsed from a `207 Multi-Status` XML response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardDavResource {
    /// Resource URL/path (`D:href`).
    pub href: String,
    /// Entity tag (`D:getetag`).
    pub etag: Option<String>,
    /// Raw vCard 4.0 text (`CR:address-data`).
    pub address_data: Option<String>,
}

/// Builds an RFC 6352 `REPORT` `addressbook-query` XML request.
#[must_use]
pub fn build_carddav_addressbook_query_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<CR:addressbook-query xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <CR:address-data content-type="text/vcard" version="4.0"/>
  </D:prop>
</CR:addressbook-query>"#
        .to_owned()
}

/// Builds an RFC 6352 `REPORT` `addressbook-multiget` XML request for specific `hrefs`.
#[must_use]
pub fn build_carddav_multiget_xml(hrefs: &[String]) -> String {
    let mut items = String::new();
    for h in hrefs {
        let escaped = h
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        items.push_str(&format!("  <D:href>{escaped}</D:href>\n"));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<CR:addressbook-multiget xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <CR:address-data content-type="text/vcard" version="4.0"/>
  </D:prop>
{items}</CR:addressbook-multiget>"#
    )
}

/// Parses a CardDAV `207 Multi-Status` XML response into [`CardDavResource`] entries.
///
/// # Errors
/// Returns [`SyncError::Parse`] if XML parsing fails.
pub fn parse_carddav_multistatus(xml: &str) -> SyncResult<Vec<CardDavResource>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut out = Vec::new();
    let mut in_response = false;
    let mut current_tag = String::new();
    let mut href = String::new();
    let mut etag: Option<String> = None;
    let mut address_data = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().as_ref().to_owned();
                if local.eq_ignore_ascii_case("response") {
                    in_response = true;
                    href.clear();
                    etag = None;
                    address_data.clear();
                }
                current_tag = local;
            }
            Ok(Event::Text(e)) if in_response => {
                let raw = e.xml10_content();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| SyncError::Parse(format!("carddav xml text: {err}")))?
                    .into_owned();
                if current_tag.eq_ignore_ascii_case("href") {
                    href.push_str(text.trim());
                } else if current_tag.eq_ignore_ascii_case("getetag") {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        etag = Some(trimmed.to_owned());
                    }
                } else if current_tag.eq_ignore_ascii_case("address-data") {
                    address_data.push_str(&text);
                }
            }
            Ok(Event::CData(e)) if in_response => {
                if current_tag.eq_ignore_ascii_case("address-data") {
                    address_data.push_str(&e.xml10_content());
                }
            }
            Ok(Event::End(e)) => {
                let local_name = e.local_name();
                let local = local_name.as_ref();
                if local.eq_ignore_ascii_case("response") {
                    if !href.is_empty() {
                        let data = address_data.trim().to_owned();
                        out.push(CardDavResource {
                            href: std::mem::take(&mut href),
                            etag: etag.take(),
                            address_data: if data.is_empty() { None } else { Some(data) },
                        });
                    }
                    in_response = false;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(SyncError::Parse(format!("carddav multistatus xml: {err}"))),
            _ => {}
        }
    }

    Ok(out)
}

/// Unfolds RFC 6350 / RFC 5545 folded content lines (CRLF + single space or tab).
#[must_use]
pub fn unfold_content_lines(raw: &str) -> Vec<String> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(cont) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            if let Some(prev) = unfolded.last_mut() {
                prev.push_str(cont);
            } else {
                unfolded.push(cont.to_owned());
            }
        } else if !line.is_empty() {
            unfolded.push(line.to_owned());
        }
    }
    unfolded
}

/// Parses an RFC 6350 vCard 4.0 (or compatible vCard 3.0) text block into [`VCardContact`].
///
/// # Errors
/// Returns [`SyncError::Parse`] if `BEGIN:VCARD` / `END:VCARD` or `FN` is missing.
pub fn parse_vcard(raw: &str) -> SyncResult<VCardContact> {
    let lines = unfold_content_lines(raw);
    let mut saw_begin = false;
    let mut saw_end = false;
    let mut card = VCardContact::default();

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VCARD") {
            saw_begin = true;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCARD") {
            saw_end = true;
            break;
        }
        if !saw_begin {
            continue;
        }
        let Some((lhs, val)) = line.split_once(':') else {
            continue;
        };
        let prop_name = lhs
            .split(';')
            .next()
            .unwrap_or_default()
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let unescaped = unescape_vcard_text(val);

        match prop_name.as_str() {
            "UID" => card.uid = unescaped,
            "FN" => card.formatted_name = unescaped,
            "N" => {
                let mut parts = val.split(';');
                let family = parts.next().unwrap_or_default().trim();
                let given = parts.next().unwrap_or_default().trim();
                if !family.is_empty() {
                    card.family_name = Some(unescape_vcard_text(family));
                }
                if !given.is_empty() {
                    card.given_name = Some(unescape_vcard_text(given));
                }
            }
            "EMAIL" => {
                let normalized = unescaped.trim().to_ascii_lowercase();
                if !normalized.is_empty() {
                    card.emails.push(normalized);
                }
            }
            "TEL" => {
                let cleaned = unescaped.trim().trim_start_matches("tel:").to_owned();
                if !cleaned.is_empty() {
                    card.phones.push(cleaned);
                }
            }
            "ORG" => card.organization = Some(unescaped),
            "TITLE" => card.title = Some(unescaped),
            "TZ" => card.timezone = Some(unescaped),
            "NOTE" => card.note = Some(unescaped),
            "REV" => card.revision = Some(unescaped),
            _ => {}
        }
    }

    if !saw_begin || !saw_end {
        return Err(SyncError::Parse(
            "vCard missing BEGIN:VCARD or END:VCARD delimiters".to_owned(),
        ));
    }
    if card.formatted_name.is_empty() {
        return Err(SyncError::Parse(
            "vCard 4.0 missing mandatory FN property".to_owned(),
        ));
    }
    Ok(card)
}

/// Serializes a [`VCardContact`] into RFC 6350 vCard 4.0 wire format with CRLF line endings.
#[must_use]
pub fn serialize_vcard_4(card: &VCardContact) -> String {
    let mut out = String::new();
    out.push_str("BEGIN:VCARD\r\n");
    out.push_str("VERSION:4.0\r\n");
    if !card.uid.is_empty() {
        out.push_str(&format!("UID:{}\r\n", escape_vcard_text(&card.uid)));
    }
    out.push_str(&format!(
        "FN:{}\r\n",
        escape_vcard_text(&card.formatted_name)
    ));
    if card.family_name.is_some() || card.given_name.is_some() {
        let fam = card.family_name.as_deref().unwrap_or("");
        let giv = card.given_name.as_deref().unwrap_or("");
        out.push_str(&format!(
            "N:{};{};;;\r\n",
            escape_vcard_text(fam),
            escape_vcard_text(giv)
        ));
    }
    for email in &card.emails {
        out.push_str(&format!("EMAIL:{}\r\n", escape_vcard_text(email)));
    }
    for tel in &card.phones {
        out.push_str(&format!("TEL:{}\r\n", escape_vcard_text(tel)));
    }
    if let Some(ref org) = card.organization {
        out.push_str(&format!("ORG:{}\r\n", escape_vcard_text(org)));
    }
    if let Some(ref title) = card.title {
        out.push_str(&format!("TITLE:{}\r\n", escape_vcard_text(title)));
    }
    if let Some(ref tz) = card.timezone {
        out.push_str(&format!("TZ:{}\r\n", escape_vcard_text(tz)));
    }
    if let Some(ref note) = card.note {
        out.push_str(&format!("NOTE:{}\r\n", escape_vcard_text(note)));
    }
    if let Some(ref rev) = card.revision {
        out.push_str(&format!("REV:{}\r\n", escape_vcard_text(rev)));
    }
    out.push_str("END:VCARD\r\n");
    out
}

fn escape_vcard_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

fn unescape_vcard_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}
