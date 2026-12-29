//! RFC 5545 iCalendar (`.ics`) parser, serializer, and RFC 5546 one-click RSVP generator
//! (`ACCEPTED`, `DECLINED`, `TENTATIVE`).

use chrono::{DateTime, Datelike as _, NaiveDate, NaiveDateTime, Timelike as _, Utc, Weekday};
use serde::{Deserialize, Serialize};

use crate::carddav::unfold_content_lines;
use crate::{SyncError, SyncResult};

/// Participation status (`PARTSTAT`) for an event attendee or one-click RSVP reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RsvpStatus {
    /// Attendee has not responded yet (`NEEDS-ACTION`).
    NeedsAction,
    /// Attendee accepted the invitation (`ACCEPTED`).
    Accepted,
    /// Attendee declined the invitation (`DECLINED`).
    Declined,
    /// Attendee tentatively accepted (`TENTATIVE`).
    Tentative,
}

impl RsvpStatus {
    /// Returns the RFC 5545 `PARTSTAT` token string.
    #[must_use]
    pub const fn as_partstat(self) -> &'static str {
        match self {
            Self::NeedsAction => "NEEDS-ACTION",
            Self::Accepted => "ACCEPTED",
            Self::Declined => "DECLINED",
            Self::Tentative => "TENTATIVE",
        }
    }

    /// Parses an RFC 5545 `PARTSTAT` token string.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ACCEPTED" => Self::Accepted,
            "DECLINED" => Self::Declined,
            "TENTATIVE" => Self::Tentative,
            _ => Self::NeedsAction,
        }
    }
}

/// Attendee entry inside an RFC 5545 `VEVENT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsAttendee {
    /// Lowercase attendee email address (without `mailto:` prefix).
    pub email: String,
    /// Optional common name (`CN`).
    pub name: Option<String>,
    /// Current participation status (`PARTSTAT`).
    pub status: RsvpStatus,
}

/// Parsed RFC 5545 `VEVENT` calendar event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsEvent {
    /// Globally unique event identifier (`UID`).
    pub uid: String,
    /// Event title (`SUMMARY`).
    pub summary: String,
    /// Optional description (`DESCRIPTION`).
    pub description: Option<String>,
    /// Optional physical or virtual meeting location (`LOCATION`).
    pub location: Option<String>,
    /// Event start timestamp in UTC (`DTSTART`).
    pub start_utc: DateTime<Utc>,
    /// Event end timestamp in UTC (`DTEND`).
    pub end_utc: DateTime<Utc>,
    /// Optional original `TZID` parameter on `DTSTART`.
    pub tzid: Option<String>,
    /// Optional recurrence rule (`RRULE`).
    pub rrule: Option<String>,
    /// Optional organizer email address (`ORGANIZER`).
    pub organizer_email: Option<String>,
    /// Event attendees (`ATTENDEE`).
    pub attendees: Vec<IcsAttendee>,
    /// Revision sequence number (`SEQUENCE`).
    pub sequence: u32,
    /// Calendar iTIP method (e.g., `"REQUEST"`, `"REPLY"`, `"CANCEL"`).
    pub method: Option<String>,
}

/// Parses an RFC 5545 `.ics` payload and extracts all `VEVENT` components.
///
/// Handles RFC 5545 §3.1 CRLF line folding, `TZID` parameters, UTC `Z` timestamps, and all-day dates.
///
/// # Errors
/// Returns [`SyncError::Parse`] if `BEGIN:VCALENDAR` is absent or an event lacks `UID`/`DTSTART`.
pub fn parse_ics(raw: &str) -> SyncResult<Vec<IcsEvent>> {
    let lines = unfold_content_lines(raw);
    let mut in_vcal = false;
    let mut in_vevent = false;
    let mut cal_method: Option<String> = None;
    let mut events = Vec::new();

    let mut uid = String::new();
    let mut summary = String::new();
    let mut description: Option<String> = None;
    let mut location: Option<String> = None;
    let mut start_utc: Option<DateTime<Utc>> = None;
    let mut end_utc: Option<DateTime<Utc>> = None;
    let mut tzid: Option<String> = None;
    let mut rrule: Option<String> = None;
    let mut organizer_email: Option<String> = None;
    let mut attendees: Vec<IcsAttendee> = Vec::new();
    let mut sequence: u32 = 0;

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VCALENDAR") {
            in_vcal = true;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCALENDAR") {
            break;
        }
        if !in_vcal {
            continue;
        }
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            in_vevent = true;
            uid.clear();
            summary.clear();
            description = None;
            location = None;
            start_utc = None;
            end_utc = None;
            tzid = None;
            rrule = None;
            organizer_email = None;
            attendees.clear();
            sequence = 0;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VEVENT") {
            if in_vevent {
                let start = start_utc.ok_or_else(|| {
                    SyncError::Parse(format!("VEVENT `{uid}` missing valid DTSTART"))
                })?;
                if uid.is_empty() {
                    return Err(SyncError::Parse("VEVENT missing mandatory UID".to_owned()));
                }
                let end = end_utc.unwrap_or_else(|| start + chrono::Duration::hours(1));
                events.push(IcsEvent {
                    uid: std::mem::take(&mut uid),
                    summary: std::mem::take(&mut summary),
                    description: description.take(),
                    location: location.take(),
                    start_utc: start,
                    end_utc: end,
                    tzid: tzid.take(),
                    rrule: rrule.take(),
                    organizer_email: organizer_email.take(),
                    attendees: std::mem::take(&mut attendees),
                    sequence,
                    method: cal_method.clone(),
                });
            }
            in_vevent = false;
            continue;
        }

        let Some((lhs, val)) = line.split_once(':') else {
            continue;
        };
        let mut lhs_parts = lhs.split(';');
        let prop = lhs_parts.next().unwrap_or_default().to_ascii_uppercase();
        let params: Vec<(&str, &str)> = lhs_parts.filter_map(|p| p.split_once('=')).collect();

        if !in_vevent {
            if prop == "METHOD" {
                cal_method = Some(val.trim().to_ascii_uppercase());
            }
            continue;
        }

        match prop.as_str() {
            "UID" => uid = val.trim().to_owned(),
            "SUMMARY" => summary = unescape_ics_text(val),
            "DESCRIPTION" => description = Some(unescape_ics_text(val)),
            "LOCATION" => location = Some(unescape_ics_text(val)),
            "DTSTART" => {
                tzid = find_param(&params, "TZID");
                start_utc = Some(parse_ics_datetime(val.trim())?);
            }
            "DTEND" => {
                end_utc = Some(parse_ics_datetime(val.trim())?);
            }
            "RRULE" => rrule = Some(val.trim().to_owned()),
            "SEQUENCE" => {
                sequence = val.trim().parse::<u32>().unwrap_or(0);
            }
            "ORGANIZER" => {
                organizer_email = Some(strip_mailto(val));
            }
            "ATTENDEE" => {
                let email = strip_mailto(val);
                let name = find_param(&params, "CN");
                let status = find_param(&params, "PARTSTAT")
                    .map(|p| RsvpStatus::parse(&p))
                    .unwrap_or(RsvpStatus::NeedsAction);
                attendees.push(IcsAttendee {
                    email,
                    name,
                    status,
                });
            }
            _ => {}
        }
    }

    if !in_vcal {
        return Err(SyncError::Parse(
            "iCalendar payload missing BEGIN:VCALENDAR".to_owned(),
        ));
    }
    Ok(events)
}

/// Serializes an [`IcsEvent`] into a complete RFC 5545 `VCALENDAR` document.
#[must_use]
pub fn serialize_ics_event(event: &IcsEvent, now_utc: DateTime<Utc>) -> String {
    let mut out = String::new();
    out.push_str("BEGIN:VCALENDAR\r\n");
    out.push_str("VERSION:2.0\r\n");
    out.push_str("PRODID:-//EccleSoftLabs//EcclesiaMail//EN\r\n");
    if let Some(ref method) = event.method {
        out.push_str(&format!("METHOD:{method}\r\n"));
    }
    out.push_str("BEGIN:VEVENT\r\n");
    out.push_str(&format!("UID:{}\r\n", event.uid));
    out.push_str(&format!("DTSTAMP:{}\r\n", now_utc.format("%Y%m%dT%H%M%SZ")));
    out.push_str(&format!(
        "DTSTART:{}\r\n",
        event.start_utc.format("%Y%m%dT%H%M%SZ")
    ));
    out.push_str(&format!(
        "DTEND:{}\r\n",
        event.end_utc.format("%Y%m%dT%H%M%SZ")
    ));
    out.push_str(&format!("SUMMARY:{}\r\n", escape_ics_text(&event.summary)));
    if let Some(ref desc) = event.description {
        out.push_str(&format!("DESCRIPTION:{}\r\n", escape_ics_text(desc)));
    }
    if let Some(ref loc) = event.location {
        out.push_str(&format!("LOCATION:{}\r\n", escape_ics_text(loc)));
    }
    if let Some(ref rrule) = event.rrule {
        out.push_str(&format!("RRULE:{rrule}\r\n"));
    }
    if let Some(ref org) = event.organizer_email {
        out.push_str(&format!("ORGANIZER:mailto:{org}\r\n"));
    }
    for att in &event.attendees {
        let cn = match &att.name {
            Some(n) => format!(";CN={}", escape_ics_text(n)),
            None => String::new(),
        };
        out.push_str(&format!(
            "ATTENDEE;PARTSTAT={}{cn}:mailto:{}\r\n",
            att.status.as_partstat(),
            att.email
        ));
    }
    out.push_str(&format!("SEQUENCE:{}\r\n", event.sequence));
    out.push_str("END:VEVENT\r\n");
    out.push_str("END:VCALENDAR\r\n");
    out
}

/// Generates a one-click RFC 5546 iTIP `METHOD:REPLY` `.ics` payload for `ACCEPTED`, `DECLINED`, or `TENTATIVE`.
///
/// Preserves the invitation `UID`, `ORGANIZER`, `DTSTART`, `DTEND`, and `SEQUENCE`, sets
/// `METHOD:REPLY`, and emits the responding attendee with updated `PARTSTAT`.
///
/// # Errors
/// Returns [`SyncError::InvalidInput`] if `response` is [`RsvpStatus::NeedsAction`] or `attendee_email` is empty.
pub fn generate_rsvp_reply_ics(
    invite: &IcsEvent,
    attendee_email: &str,
    attendee_name: Option<&str>,
    response: RsvpStatus,
    now_utc: DateTime<Utc>,
) -> SyncResult<String> {
    if matches!(response, RsvpStatus::NeedsAction) {
        return Err(SyncError::InvalidInput(
            "RSVP reply status must be Accepted, Declined, or Tentative".to_owned(),
        ));
    }
    let clean_email = attendee_email.trim().to_ascii_lowercase();
    if clean_email.is_empty() || !clean_email.contains('@') {
        return Err(SyncError::InvalidInput(format!(
            "invalid RSVP attendee email: {attendee_email}"
        )));
    }

    let reply_event = IcsEvent {
        uid: invite.uid.clone(),
        summary: invite.summary.clone(),
        description: None,
        location: invite.location.clone(),
        start_utc: invite.start_utc,
        end_utc: invite.end_utc,
        tzid: invite.tzid.clone(),
        rrule: None,
        organizer_email: invite.organizer_email.clone(),
        attendees: vec![IcsAttendee {
            email: clean_email,
            name: attendee_name.map(str::to_owned),
            status: response,
        }],
        sequence: invite.sequence,
        method: Some("REPLY".to_owned()),
    };

    Ok(serialize_ics_event(&reply_event, now_utc))
}

/// Recurrence frequency parsed from an RFC 5545 `RRULE` property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RRuleFrequency {
    /// Recurs every `interval` days (`FREQ=DAILY`).
    Daily,
    /// Recurs every `interval` weeks (`FREQ=WEEKLY`), optionally filtered by `BYDAY`.
    Weekly,
    /// Recurs every `interval` months (`FREQ=MONTHLY`), optionally filtered by `BYMONTHDAY`.
    Monthly,
    /// Recurs every `interval` years (`FREQ=YEARLY`).
    Yearly,
}

/// Structured RFC 5545 `RRULE` recurrence specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRRule {
    /// Recurrence frequency (`DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`).
    pub freq: RRuleFrequency,
    /// Positive recurrence step interval (defaults to `1`).
    pub interval: u32,
    /// Optional total occurrence count cap (`COUNT=n`).
    pub count: Option<u32>,
    /// Optional inclusive UTC end timestamp (`UNTIL=...`).
    pub until: Option<DateTime<Utc>>,
    /// Optional weekday filter (`BYDAY=MO,WE,FR`).
    pub by_day: Vec<Weekday>,
    /// Optional day-of-month filter (`BYMONTHDAY=1,15`).
    pub by_month_day: Vec<u32>,
}

/// Maximum recurrence instances emitted by a single expansion call (anti-DoS cap).
pub const MAX_RRULE_INSTANCES: usize = 10_000;

/// Parses an RFC 5545 `RRULE` value string (e.g., `"FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=6"`).
///
/// # Errors
/// Returns [`SyncError::Parse`] if `FREQ` is missing/unsupported, `INTERVAL`/`COUNT` is zero or
/// non-numeric, `UNTIL` is invalid, or `COUNT` and `UNTIL` are both set (forbidden by RFC 5545 §3.3.10).
pub fn parse_rrule(rrule: &str) -> SyncResult<ParsedRRule> {
    let trimmed = rrule
        .trim()
        .strip_prefix("RRULE:")
        .or_else(|| rrule.trim().strip_prefix("rrule:"))
        .unwrap_or(rrule.trim());
    if trimmed.is_empty() {
        return Err(SyncError::Parse("empty RRULE string".to_owned()));
    }

    let mut freq: Option<RRuleFrequency> = None;
    let mut interval: u32 = 1;
    let mut count: Option<u32> = None;
    let mut until: Option<DateTime<Utc>> = None;
    let mut by_day: Vec<Weekday> = Vec::new();
    let mut by_month_day: Vec<u32> = Vec::new();

    for part in trimmed.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = part.split_once('=') else {
            return Err(SyncError::Parse(format!("malformed RRULE part `{part}`")));
        };
        let key = raw_k.trim().to_ascii_uppercase();
        let val = raw_v.trim();

        match key.as_str() {
            "FREQ" => {
                freq = Some(match val.to_ascii_uppercase().as_str() {
                    "DAILY" => RRuleFrequency::Daily,
                    "WEEKLY" => RRuleFrequency::Weekly,
                    "MONTHLY" => RRuleFrequency::Monthly,
                    "YEARLY" => RRuleFrequency::Yearly,
                    other => {
                        return Err(SyncError::Parse(format!(
                            "unsupported RRULE FREQ `{other}`"
                        )));
                    }
                });
            }
            "INTERVAL" => {
                let parsed = val.parse::<u32>().map_err(|err| {
                    SyncError::Parse(format!("invalid RRULE INTERVAL `{val}`: {err}"))
                })?;
                if parsed == 0 {
                    return Err(SyncError::Parse("RRULE INTERVAL must be >= 1".to_owned()));
                }
                interval = parsed;
            }
            "COUNT" => {
                let parsed = val.parse::<u32>().map_err(|err| {
                    SyncError::Parse(format!("invalid RRULE COUNT `{val}`: {err}"))
                })?;
                if parsed == 0 {
                    return Err(SyncError::Parse("RRULE COUNT must be >= 1".to_owned()));
                }
                count = Some(parsed);
            }
            "UNTIL" => {
                let mut dt = parse_ics_datetime(val)?;
                // Date-only UNTIL includes the entire end day (23:59:59 UTC).
                if val.len() == 8 {
                    dt += chrono::Duration::hours(23)
                        + chrono::Duration::minutes(59)
                        + chrono::Duration::seconds(59);
                }
                until = Some(dt);
            }
            "BYDAY" => {
                for tok in val.split(',') {
                    let clean = tok.trim().to_ascii_uppercase();
                    let day_code = clean
                        .get(clean.len().saturating_sub(2)..)
                        .unwrap_or(clean.as_str());
                    let wd = match day_code {
                        "MO" => Weekday::Mon,
                        "TU" => Weekday::Tue,
                        "WE" => Weekday::Wed,
                        "TH" => Weekday::Thu,
                        "FR" => Weekday::Fri,
                        "SA" => Weekday::Sat,
                        "SU" => Weekday::Sun,
                        other => {
                            return Err(SyncError::Parse(format!(
                                "invalid RRULE BYDAY token `{other}`"
                            )));
                        }
                    };
                    if !by_day.contains(&wd) {
                        by_day.push(wd);
                    }
                }
            }
            "BYMONTHDAY" => {
                for tok in val.split(',') {
                    let dom = tok.trim().parse::<u32>().map_err(|err| {
                        SyncError::Parse(format!("invalid RRULE BYMONTHDAY `{tok}`: {err}"))
                    })?;
                    if !(1..=31).contains(&dom) {
                        return Err(SyncError::Parse(format!(
                            "RRULE BYMONTHDAY `{dom}` out of 1..=31 range"
                        )));
                    }
                    if !by_month_day.contains(&dom) {
                        by_month_day.push(dom);
                    }
                }
                by_month_day.sort_unstable();
            }
            _ => {}
        }
    }

    let freq = freq.ok_or_else(|| SyncError::Parse("RRULE missing required FREQ".to_owned()))?;
    if count.is_some() && until.is_some() {
        return Err(SyncError::Parse(
            "RRULE cannot specify both COUNT and UNTIL per RFC 5545".to_owned(),
        ));
    }

    Ok(ParsedRRule {
        freq,
        interval,
        count,
        until,
        by_day,
        by_month_day,
    })
}

/// Expands an [`IcsEvent`]'s `RRULE` (`DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`, `INTERVAL`,
/// `COUNT`, `UNTIL`, `BYDAY`, `BYMONTHDAY`) into concrete occurrences overlapping
/// `[window_start, window_end]`.
///
/// If `event.rrule` is `None`, returns `vec![event.clone()]` when it overlaps the window, or empty.
///
/// # Errors
/// Returns [`SyncError::Parse`] if `event.rrule` is malformed, or [`SyncError::InvalidInput`] if
/// `window_end < window_start`.
pub fn expand_rrule_occurrences(
    event: &IcsEvent,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    max_instances: usize,
) -> SyncResult<Vec<IcsEvent>> {
    expand_rrule_occurrences_excluding(event, &[], window_start, window_end, max_instances)
}

/// Expands an [`IcsEvent`]'s `RRULE` while excluding any timestamps listed in `exdates`.
///
/// # Errors
/// Returns [`SyncError::Parse`] if `event.rrule` is malformed, or [`SyncError::InvalidInput`] if
/// `window_end < window_start`.
pub fn expand_rrule_occurrences_excluding(
    event: &IcsEvent,
    exdates: &[DateTime<Utc>],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    max_instances: usize,
) -> SyncResult<Vec<IcsEvent>> {
    if window_end < window_start {
        return Err(SyncError::InvalidInput(
            "RRULE expansion window_end must be >= window_start".to_owned(),
        ));
    }
    let cap = max_instances.min(MAX_RRULE_INSTANCES);
    if cap == 0 {
        return Ok(Vec::new());
    }

    let Some(ref rrule_str) = event.rrule else {
        if event.end_utc >= window_start && event.start_utc <= window_end {
            return Ok(vec![event.clone()]);
        }
        return Ok(Vec::new());
    };

    let rule = parse_rrule(rrule_str)?;
    let duration = event.end_utc.signed_duration_since(event.start_utc);
    let effective_end = match rule.until {
        Some(u) if u < window_end => u,
        _ => window_end,
    };

    let mut results = Vec::new();
    let mut emitted_total: u32 = 0;
    let max_steps: u32 = 100_000;

    let mut push_candidate = |cand_start: DateTime<Utc>| -> bool {
        if cand_start < event.start_utc {
            return true;
        }
        if let Some(until) = rule.until
            && cand_start > until
        {
            return false;
        }
        if cand_start > effective_end && rule.count.is_none() {
            return false;
        }
        if let Some(max_count) = rule.count
            && emitted_total >= max_count
        {
            return false;
        }
        emitted_total = emitted_total.saturating_add(1);

        if !exdates.contains(&cand_start) {
            let cand_end = cand_start + duration;
            if cand_end >= window_start && cand_start <= window_end && results.len() < cap {
                let mut occ = event.clone();
                occ.start_utc = cand_start;
                occ.end_utc = cand_end;
                results.push(occ);
            }
        }
        if let Some(max_count) = rule.count
            && emitted_total >= max_count
        {
            return false;
        }
        cand_start <= effective_end && results.len() < cap
    };

    let base_date = event.start_utc.date_naive();
    let base_time = event.start_utc.time();

    match rule.freq {
        RRuleFrequency::Daily => {
            for step in 0..max_steps {
                let offset_days = i64::from(step).saturating_mul(i64::from(rule.interval));
                let cand = event.start_utc + chrono::Duration::days(offset_days);
                if !push_candidate(cand) {
                    break;
                }
            }
        }
        RRuleFrequency::Weekly => {
            let mut days = if rule.by_day.is_empty() {
                vec![base_date.weekday()]
            } else {
                rule.by_day.clone()
            };
            days.sort_by_key(Weekday::num_days_from_monday);

            let monday_offset = i64::from(base_date.weekday().num_days_from_monday());
            let week0_monday = base_date - chrono::Duration::days(monday_offset);

            'outer: for step in 0..max_steps {
                let week_start = week0_monday
                    + chrono::Duration::weeks(
                        i64::from(step).saturating_mul(i64::from(rule.interval)),
                    );
                for &wd in &days {
                    let day_date =
                        week_start + chrono::Duration::days(i64::from(wd.num_days_from_monday()));
                    let Some(naive_dt) = day_date.and_hms_opt(
                        base_time.hour(),
                        base_time.minute(),
                        base_time.second(),
                    ) else {
                        continue;
                    };
                    let cand = DateTime::<Utc>::from_naive_utc_and_offset(naive_dt, Utc);
                    if cand < event.start_utc {
                        continue;
                    }
                    if !push_candidate(cand) {
                        break 'outer;
                    }
                }
            }
        }
        RRuleFrequency::Monthly => {
            let anchor_doms: Vec<u32> = if rule.by_month_day.is_empty() {
                vec![base_date.day()]
            } else {
                rule.by_month_day.clone()
            };
            let start_total_months =
                i64::from(base_date.year()) * 12 + i64::from(base_date.month0());

            'outer_m: for step in 0..max_steps {
                let total_months =
                    start_total_months + i64::from(step).saturating_mul(i64::from(rule.interval));
                let year = total_months.div_euclid(12) as i32;
                let month = (total_months.rem_euclid(12) + 1) as u32;
                let max_dom = days_in_month(year, month);

                for &dom in &anchor_doms {
                    let clamped_dom = dom.min(max_dom);
                    let Some(d) = NaiveDate::from_ymd_opt(year, month, clamped_dom) else {
                        continue;
                    };
                    let Some(naive_dt) =
                        d.and_hms_opt(base_time.hour(), base_time.minute(), base_time.second())
                    else {
                        continue;
                    };
                    let cand = DateTime::<Utc>::from_naive_utc_and_offset(naive_dt, Utc);
                    if cand < event.start_utc {
                        continue;
                    }
                    if !push_candidate(cand) {
                        break 'outer_m;
                    }
                }
            }
        }
        RRuleFrequency::Yearly => {
            let month = base_date.month();
            let day = base_date.day();
            for step in 0..max_steps {
                let year = base_date
                    .year()
                    .saturating_add((step.saturating_mul(rule.interval)) as i32);
                let clamped_day = day.min(days_in_month(year, month));
                let Some(d) = NaiveDate::from_ymd_opt(year, month, clamped_day) else {
                    break;
                };
                let Some(naive_dt) =
                    d.and_hms_opt(base_time.hour(), base_time.minute(), base_time.second())
                else {
                    break;
                };
                let cand = DateTime::<Utc>::from_naive_utc_and_offset(naive_dt, Utc);
                if !push_candidate(cand) {
                    break;
                }
            }
        }
    }

    Ok(results)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 30,
    }
}

fn find_param(params: &[(&str, &str)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim_matches('"').to_owned())
}

fn strip_mailto(val: &str) -> String {
    const PREFIX: &str = "mailto:";
    let trimmed = val.trim();
    if trimmed
        .get(..PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
    {
        trimmed
            .get(PREFIX.len()..)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn parse_ics_datetime(val: &str) -> SyncResult<DateTime<Utc>> {
    if let Some(stripped) = val.strip_suffix('Z') {
        let naive = NaiveDateTime::parse_from_str(stripped, "%Y%m%dT%H%M%S")
            .map_err(|err| SyncError::Parse(format!("invalid ICS UTC datetime `{val}`: {err}")))?;
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if val.len() == 15 && val.as_bytes().get(8) == Some(&b'T') {
        let naive = NaiveDateTime::parse_from_str(val, "%Y%m%dT%H%M%S").map_err(|err| {
            SyncError::Parse(format!("invalid ICS floating datetime `{val}`: {err}"))
        })?;
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if val.len() == 8 {
        let date = NaiveDate::parse_from_str(val, "%Y%m%d")
            .map_err(|err| SyncError::Parse(format!("invalid ICS date `{val}`: {err}")))?;
        let naive = date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| SyncError::Parse("invalid midnight time".to_owned()))?;
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    Err(SyncError::Parse(format!(
        "unrecognized RFC 5545 timestamp format `{val}`"
    )))
}

fn escape_ics_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

fn unescape_ics_text(s: &str) -> String {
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
