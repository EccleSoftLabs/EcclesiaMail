//! RFC 4791 CalDAV XML request builder and HTTP `207 Multi-Status` response parser.
//!
//! Supports `PROPFIND` (`calendar-home-set`, `getctag`, `getetag`), `REPORT` (`calendar-query`
//! with time-range filter and `calendar-multiget`), and optimistic concurrency `PUT`/`DELETE`
//! headers (`If-Match` / `If-None-Match`).

use chrono::{DateTime, Utc};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};

use crate::{SyncError, SyncResult};

/// Discovered CalDAV calendar collection metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalDavCalendar {
    /// Collection URL or path (`href`).
    pub href: String,
    /// Human-readable calendar display name (`D:displayname`).
    pub display_name: String,
    /// Collection change tag (`cs:getctag` or `D:sync-token`) for rapid delta detection.
    pub ctag: Option<String>,
    /// Optional calendar display color (`apple:calendar-color` or standard CSS color token).
    pub color: Option<String>,
}

/// Individual calendar object resource returned inside a `207 Multi-Status` XML response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalDavResource {
    /// Resource URL or path (`D:href`).
    pub href: String,
    /// HTTP entity tag (`D:getetag`) used for `If-Match` optimistic concurrency.
    pub etag: Option<String>,
    /// Raw RFC 5545 `.ics` payload (`C:calendar-data`), present for `REPORT` responses.
    pub calendar_data: Option<String>,
}

/// Builds a CalDAV `PROPFIND` XML body discovering calendars and `getctag` change tokens.
#[must_use]
pub fn build_caldav_propfind_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/">
  <D:prop>
    <D:resourcetype/>
    <D:displayname/>
    <CS:getctag/>
    <D:sync-token/>
  </D:prop>
</D:propfind>"#
        .to_owned()
}

/// Builds an RFC 4791 `REPORT` `calendar-query` XML body filtering `VEVENT`s in `[start, end]`.
#[must_use]
pub fn build_caldav_time_range_report_xml(start: DateTime<Utc>, end: DateTime<Utc>) -> String {
    let start_str = start.format("%Y%m%dT%H%M%SZ");
    let end_str = end.format("%Y%m%dT%H%M%SZ");
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT">
        <C:time-range start="{start_str}" end="{end_str}"/>
      </C:comp-filter>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>"#
    )
}

/// Builds an RFC 4791 `REPORT` `calendar-multiget` XML body fetching specific resource `hrefs`.
#[must_use]
pub fn build_caldav_multiget_xml(hrefs: &[String]) -> String {
    let mut href_xml = String::new();
    for h in hrefs {
        href_xml.push_str("  <D:href>");
        href_xml.push_str(&escape_xml(h));
        href_xml.push_str("</D:href>\n");
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
{href_xml}</C:calendar-multiget>"#
    )
}

/// Optimistic concurrency precondition for CalDAV `PUT` / `DELETE` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DavWritePrecondition {
    /// Create new resource only (`If-None-Match: *`).
    CreateOnly,
    /// Update existing resource only if remote ETag still matches (`If-Match: <etag>`).
    MatchEtag(String),
}

/// Formats the HTTP conditional header `(name, value)` for a [`DavWritePrecondition`].
#[must_use]
pub fn dav_precondition_header(precondition: &DavWritePrecondition) -> (&'static str, String) {
    match precondition {
        DavWritePrecondition::CreateOnly => ("If-None-Match", "*".to_owned()),
        DavWritePrecondition::MatchEtag(etag) => ("If-Match", etag.clone()),
    }
}

/// Parses a CalDAV `207 Multi-Status` XML response into [`CalDavCalendar`] collections.
///
/// # Errors
/// Returns [`SyncError::Parse`] if XML parsing fails.
pub fn parse_caldav_collections_multistatus(xml: &str) -> SyncResult<Vec<CalDavCalendar>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut calendars = Vec::new();
    let mut in_response = false;
    let mut is_calendar = false;
    let mut current_tag = String::new();
    let mut href = String::new();
    let mut display_name = String::new();
    let mut ctag: Option<String> = None;
    let mut color: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().as_ref().to_owned();
                if local.eq_ignore_ascii_case("response") {
                    in_response = true;
                    is_calendar = false;
                    href.clear();
                    display_name.clear();
                    ctag = None;
                    color = None;
                } else if local.eq_ignore_ascii_case("calendar") {
                    is_calendar = true;
                }
                current_tag = local;
            }
            Ok(Event::Empty(e)) => {
                let local_name = e.local_name();
                let local = local_name.as_ref();
                if local.eq_ignore_ascii_case("calendar") {
                    is_calendar = true;
                }
            }
            Ok(Event::Text(e)) if in_response => {
                let raw = e.xml10_content();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| SyncError::Parse(format!("caldav xml text: {err}")))?
                    .into_owned();
                if text.is_empty() {
                    continue;
                }
                if current_tag.eq_ignore_ascii_case("href") {
                    href = text;
                } else if current_tag.eq_ignore_ascii_case("displayname") {
                    display_name = text;
                } else if current_tag.eq_ignore_ascii_case("getctag")
                    || current_tag.eq_ignore_ascii_case("sync-token")
                {
                    ctag = Some(text);
                } else if current_tag.eq_ignore_ascii_case("calendar-color") {
                    color = Some(text);
                }
            }
            Ok(Event::End(e)) => {
                let local_name = e.local_name();
                let local = local_name.as_ref();
                if local.eq_ignore_ascii_case("response") {
                    if is_calendar && !href.is_empty() {
                        calendars.push(CalDavCalendar {
                            href: std::mem::take(&mut href),
                            display_name: if display_name.is_empty() {
                                "Calendar".to_owned()
                            } else {
                                std::mem::take(&mut display_name)
                            },
                            ctag: ctag.take(),
                            color: color.take(),
                        });
                    }
                    in_response = false;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(SyncError::Parse(format!("caldav multistatus xml: {err}"))),
            _ => {}
        }
    }

    Ok(calendars)
}

/// Parses a CalDAV `REPORT` `207 Multi-Status` XML response into [`CalDavResource`] entries.
///
/// # Errors
/// Returns [`SyncError::Parse`] if XML parsing fails.
pub fn parse_caldav_resources_multistatus(xml: &str) -> SyncResult<Vec<CalDavResource>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut resources = Vec::new();
    let mut in_response = false;
    let mut current_tag = String::new();
    let mut href = String::new();
    let mut etag: Option<String> = None;
    let mut calendar_data = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().as_ref().to_owned();
                if local.eq_ignore_ascii_case("response") {
                    in_response = true;
                    href.clear();
                    etag = None;
                    calendar_data.clear();
                }
                current_tag = local;
            }
            Ok(Event::Text(e)) if in_response => {
                let raw = e.xml10_content();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| SyncError::Parse(format!("caldav resource text: {err}")))?
                    .into_owned();
                if current_tag.eq_ignore_ascii_case("href") {
                    href.push_str(text.trim());
                } else if current_tag.eq_ignore_ascii_case("getetag") {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        etag = Some(trimmed.to_owned());
                    }
                } else if current_tag.eq_ignore_ascii_case("calendar-data") {
                    calendar_data.push_str(&text);
                }
            }
            Ok(Event::CData(e)) if in_response => {
                if current_tag.eq_ignore_ascii_case("calendar-data") {
                    calendar_data.push_str(&e.xml10_content());
                }
            }
            Ok(Event::End(e)) => {
                let local_name = e.local_name();
                let local = local_name.as_ref();
                if local.eq_ignore_ascii_case("response") {
                    if !href.is_empty() {
                        let data = calendar_data.trim().to_owned();
                        resources.push(CalDavResource {
                            href: std::mem::take(&mut href),
                            etag: etag.take(),
                            calendar_data: if data.is_empty() { None } else { Some(data) },
                        });
                    }
                    in_response = false;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(SyncError::Parse(format!("caldav resource xml: {err}"))),
            _ => {}
        }
    }

    Ok(resources)
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
