//! Integration tests for RFC 4791 CalDAV, RFC 6352 CardDAV / vCard 4.0,
//! RFC 5545 `.ics` parsing & one-click RSVP replies, sender Contact Dossier aggregation,
//! multi-timezone Availability Booking Links, and Zero-Knowledge Relay blind push & CRDT queues.

use std::collections::BTreeSet;

use chrono::{NaiveDate, NaiveTime, TimeZone as _, Utc, Weekday};
use ecclesiamail_protocols::{EmailAddress, FlagSet, MessageEnvelope};
use ecclesiamail_sync::SyncError;
use ecclesiamail_sync::availability::{
    AvailabilityBooker, AvailabilityRule, BusyInterval, SlotReservationRequest,
    compute_available_slots,
};
use ecclesiamail_sync::caldav::{
    DavWritePrecondition, build_caldav_multiget_xml, build_caldav_propfind_xml,
    build_caldav_time_range_report_xml, dav_precondition_header,
    parse_caldav_collections_multistatus, parse_caldav_resources_multistatus,
};
use ecclesiamail_sync::carddav::{
    VCardContact, build_carddav_addressbook_query_xml, build_carddav_multiget_xml,
    parse_carddav_multistatus, parse_vcard, serialize_vcard_4,
};
use ecclesiamail_sync::dossier::{RelationshipCadence, SharedAttachmentRef, build_contact_dossier};
use ecclesiamail_sync::ics::{
    IcsEvent, RRuleFrequency, RsvpStatus, expand_rrule_occurrences,
    expand_rrule_occurrences_excluding, generate_rsvp_reply_ics, parse_ics, parse_rrule,
};
use ecclesiamail_sync::relay::{
    UidNextWatchRegistration, ZeroKnowledgeRelayStore, blind_identifier_hash,
    open_blind_push_envelope,
};
use ecclesiamail_sync::unsubscribe::{
    RFC8058_ONE_CLICK_BODY, UnsubscribeHostPolicy, execute_one_click_unsubscribe_with_policy,
    parse_rfc8058_one_click, parse_rfc8058_one_click_with_policy,
};

#[test]
fn caldav_and_carddav_xml_and_vcard4_roundtrip() {
    let start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let end = Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 59).unwrap();
    assert!(build_caldav_propfind_xml().contains("getctag"));
    assert!(build_caldav_time_range_report_xml(start, end).contains("20261201T000000Z"));
    assert!(build_caldav_multiget_xml(&["/cal/ev1.ics".to_owned()]).contains("/cal/ev1.ics"));
    assert_eq!(
        dav_precondition_header(&DavWritePrecondition::MatchEtag("\"etag-9\"".to_owned())),
        ("If-Match", "\"etag-9\"".to_owned())
    );

    let cal_multistatus = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/">
      <D:response>
        <D:href>/dav/calendars/work/</D:href>
        <D:propstat><D:prop>
          <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
          <D:displayname>Work</D:displayname>
          <CS:getctag>ctag-42</CS:getctag>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let cals = parse_caldav_collections_multistatus(cal_multistatus).expect("caldav collections");
    assert_eq!(cals.len(), 1);
    assert_eq!(cals[0].display_name, "Work");
    assert_eq!(cals[0].ctag.as_deref(), Some("ctag-42"));

    let res_multistatus = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/dav/calendars/work/ev1.ics</D:href>
        <D:propstat><D:prop>
          <D:getetag>"v3"</D:getetag>
          <C:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:ev-1
DTSTART:20261222T150000Z
DTEND:20261222T160000Z
SUMMARY:Architecture Review
END:VEVENT
END:VCALENDAR</C:calendar-data>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let resources = parse_caldav_resources_multistatus(res_multistatus).expect("caldav resources");
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].etag.as_deref(), Some("\"v3\""));
    assert!(
        resources[0]
            .calendar_data
            .as_deref()
            .unwrap()
            .contains("Architecture Review")
    );

    // CardDAV + vCard 4.0 roundtrip
    assert!(build_carddav_addressbook_query_xml().contains("version=\"4.0\""));
    assert!(build_carddav_multiget_xml(&["/dav/c1.vcf".to_owned()]).contains("/dav/c1.vcf"));

    let card = VCardContact {
        uid: "urn:uuid:contact-1".to_owned(),
        formatted_name: "Ada Lovelace".to_owned(),
        family_name: Some("Lovelace".to_owned()),
        given_name: Some("Ada".to_owned()),
        emails: vec!["ada@analytical.org".to_owned()],
        phones: vec!["+44-20-7946-0958".to_owned()],
        organization: Some("Analytical Engine Labs".to_owned()),
        title: Some("Chief Architect".to_owned()),
        timezone: Some("Europe/London".to_owned()),
        note: Some("Line 1\nLine 2, with comma; semi".to_owned()),
        revision: Some("20261222T120000Z".to_owned()),
    };
    let vcf = serialize_vcard_4(&card);
    let parsed_card = parse_vcard(&vcf).expect("vcard 4.0 parsed");
    assert_eq!(parsed_card, card);

    let card_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">
          <D:response>
            <D:href>/dav/ab/ada.vcf</D:href>
            <D:propstat><D:prop><D:getetag>"c1"</D:getetag><CR:address-data>{vcf}</CR:address-data></D:prop></D:propstat>
          </D:response>
        </D:multistatus>"#
    );
    let card_res = parse_carddav_multistatus(&card_xml).expect("carddav multistatus");
    assert_eq!(card_res.len(), 1);
    assert_eq!(
        parse_vcard(card_res[0].address_data.as_deref().unwrap()).expect("nested vcard"),
        card
    );
}

#[test]
fn ics_parsing_and_one_click_rsvp_accepted_declined_tentative() {
    let invite_ics = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
METHOD:REQUEST\r\n\
BEGIN:VEVENT\r\n\
UID:evt-sync-42@example.org\r\n\
DTSTART:20261223T140000Z\r\n\
DTEND:20261223T150000Z\r\n\
SUMMARY:Q1 Roadmap \r\n Alignment\r\n\
ORGANIZER:mailto:lead@example.org\r\n\
ATTENDEE;CN=Grace;PARTSTAT=NEEDS-ACTION:mailto:grace@example.org\r\n\
SEQUENCE:2\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let events = parse_ics(invite_ics).expect("ics parsed");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].summary, "Q1 Roadmap Alignment");
    assert_eq!(events[0].sequence, 2);

    let now = Utc.with_ymd_and_hms(2026, 12, 22, 18, 0, 0).unwrap();
    for status in [
        RsvpStatus::Accepted,
        RsvpStatus::Declined,
        RsvpStatus::Tentative,
    ] {
        let reply =
            generate_rsvp_reply_ics(&events[0], "grace@example.org", Some("Grace"), status, now)
                .expect("RSVP generated");
        let reparsed = parse_ics(&reply).expect("RSVP reparsed");
        assert_eq!(reparsed[0].method.as_deref(), Some("REPLY"));
        assert_eq!(reparsed[0].uid, "evt-sync-42@example.org");
        assert_eq!(reparsed[0].attendees[0].status, status);
    }
}

#[test]
fn contact_dossier_and_multi_timezone_availability_booking_engine() {
    let base = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let envelopes = vec![
        MessageEnvelope {
            remote_id: "1".to_owned(),
            remote_uid: Some(1),
            canonical_msg_id: "<m1@partner.org>".to_owned(),
            remote_thread_id: None,
            mailbox_ids: BTreeSet::new(),
            from: Some(EmailAddress::new(
                "partner@partner.org",
                Some("Dana".to_owned()),
            )),
            to: vec![EmailAddress::new("me@ecclesiamail.org", None)],
            cc: Vec::new(),
            subject: "Contract Draft".to_owned(),
            date: base,
            snippet: None,
            flags: FlagSet::new(),
            size_bytes: 1000,
            mod_seq: None,
            in_reply_to: None,
            references: Vec::new(),
            has_attachments: true,
        },
        MessageEnvelope {
            remote_id: "2".to_owned(),
            remote_uid: Some(2),
            canonical_msg_id: "<m2@ecclesiamail.org>".to_owned(),
            remote_thread_id: None,
            mailbox_ids: BTreeSet::new(),
            from: Some(EmailAddress::new("me@ecclesiamail.org", None)),
            to: vec![EmailAddress::new("partner@partner.org", None)],
            cc: Vec::new(),
            subject: "Re: Contract Draft".to_owned(),
            date: base + chrono::Duration::hours(24),
            snippet: None,
            flags: FlagSet::new(),
            size_bytes: 900,
            mod_seq: None,
            in_reply_to: None,
            references: Vec::new(),
            has_attachments: false,
        },
    ];
    let attachments = vec![SharedAttachmentRef {
        canonical_msg_id: "<m1@partner.org>".to_owned(),
        filename: "contract.pdf".to_owned(),
        mime_type: "application/pdf".to_owned(),
        size_bytes: 84_000,
        sent_at: base,
    }];

    let dossier = build_contact_dossier(
        "partner@partner.org",
        "me@ecclesiamail.org",
        &envelopes,
        &attachments,
        &[],
        None,
    );
    assert_eq!(dossier.received_count, 1);
    assert_eq!(dossier.sent_count, 1);
    assert_eq!(dossier.cadence, RelationshipCadence::Frequent);
    assert_eq!(dossier.shared_attachments.len(), 1);
    assert_eq!(dossier.shared_attachments[0].filename, "contract.pdf");

    // Availability Booking Links: Organizer in UTC-5 (09:00-11:00 = 14:00-16:00 UTC),
    // busy 14:30-15:00 UTC with 15 min buffer -> only 15:30-16:00 UTC free (projected into Tokyo UTC+9)
    let rule = AvailabilityRule {
        organizer_email: "me@ecclesiamail.org".to_owned(),
        organizer_name: "Abel".to_owned(),
        organizer_offset_secs: -5 * 3600,
        working_days: vec![Weekday::Wed],
        work_start_local: NaiveTime::from_hms_opt(9, 0, 0).unwrap(),
        work_end_local: NaiveTime::from_hms_opt(11, 0, 0).unwrap(),
        slot_duration_mins: 30,
        buffer_mins: 15,
        min_notice_mins: 60,
    };
    let target_day = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap(); // Wednesday
    let now = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap();
    let busy = vec![BusyInterval {
        start_utc: Utc.with_ymd_and_hms(2026, 12, 23, 14, 30, 0).unwrap(),
        end_utc: Utc.with_ymd_and_hms(2026, 12, 23, 15, 0, 0).unwrap(),
    }];

    let slots = compute_available_slots(&rule, &busy, target_day, target_day, now, 9 * 3600)
        .expect("slots computed");
    // 14:00-14:30 blocked by 15m pre-buffer (14:15..14:30); 14:30-15:00 busy; 15:00-15:30 blocked by post-buffer (15:00..15:15);
    // 15:30-16:00 UTC == 00:30+09:00 next day in Tokyo!
    assert_eq!(slots.len(), 1);
    assert_eq!(
        slots[0].start_utc,
        Utc.with_ymd_and_hms(2026, 12, 23, 15, 30, 0).unwrap()
    );
    assert!(slots[0].guest_start_iso.ends_with("+09:00"));

    let signing_key = [0x5Au8; 32];
    let link = AvailabilityBooker::issue_booking_link(
        "me@ecclesiamail.org",
        30,
        now + chrono::Duration::days(7),
        &signing_key,
    )
    .expect("booking link issued");
    AvailabilityBooker::verify_booking_link(&link, now, &signing_key).expect("link valid");

    let mut booker = AvailabilityBooker::new(busy);
    let confirmed = booker
        .reserve_slot(
            &rule,
            &SlotReservationRequest {
                start_utc: slots[0].start_utc,
                end_utc: slots[0].end_utc,
                guest_email: "guest@tokyo.jp",
                guest_name: Some("Kenji"),
                title: "Architecture Sync",
            },
            now,
        )
        .expect("first reservation succeeds");
    assert!(confirmed.invite_ics.contains("METHOD:REQUEST"));

    // Double-booking the same slot must be rejected
    assert!(matches!(
        booker.reserve_slot(
            &rule,
            &SlotReservationRequest {
                start_utc: slots[0].start_utc,
                end_utc: slots[0].end_utc,
                guest_email: "other@example.org",
                guest_name: None,
                title: "Double Book",
            },
            now,
        ),
        Err(SyncError::Conflict(_))
    ));
}

#[test]
fn zero_knowledge_relay_blind_uidnext_push_and_crdt_store_and_forward() {
    let device_key = [0x77u8; 32];
    let now = Utc.with_ymd_and_hms(2026, 12, 22, 20, 0, 0).unwrap();
    let salt = b"random-device-salt";

    let acct_hash = blind_identifier_hash("acct", salt, "secret-user@private.org");
    let mbox_hash = blind_identifier_hash("mbox", salt, "INBOX");
    assert!(!acct_hash.contains("secret-user"));
    assert!(!mbox_hash.contains("INBOX"));

    let mut relay = ZeroKnowledgeRelayStore::new();
    relay.register_watcher(UidNextWatchRegistration {
        account_hash: acct_hash.clone(),
        mailbox_hash: mbox_hash.clone(),
        last_uid_next: 120,
        device_push_token: "opaque-apns-token".to_owned(),
    });

    // Unchanged UIDNEXT emits no push
    assert!(
        relay
            .check_uid_next_and_seal(&acct_hash, &mbox_hash, 120, now, &device_key)
            .expect("unchanged check")
            .is_none()
    );

    // Incremented UIDNEXT emits authenticated blind push envelope containing zero email metadata
    let env = relay
        .check_uid_next_and_seal(&acct_hash, &mbox_hash, 121, now, &device_key)
        .expect("incremented check")
        .expect("push envelope generated");
    let wire_json = serde_json::to_string(&env).expect("serialize envelope");
    assert!(!wire_json.contains("secret-user"));
    assert!(!wire_json.contains("INBOX"));

    let opened = open_blind_push_envelope(&env, &device_key).expect("envelope opened");
    assert_eq!(opened.uid_next, 121);
    assert_eq!(opened.mailbox_hash, mbox_hash);

    // Wrong key fails envelope decryption
    assert!(matches!(
        open_blind_push_envelope(&env, &[0x11u8; 32]),
        Err(SyncError::Crypto(_))
    ));

    // Store-and-forward E2EE CRDT frames with cursor pagination & TTL purge
    let f1 = relay.enqueue_crdt_frame("chan-1", "peer-a", "nonce1", "ct1", now, 3600);
    let f2 = relay.enqueue_crdt_frame("chan-1", "peer-b", "nonce2", "ct2", now, 7200);
    assert_eq!(f1.seq, 1);
    assert_eq!(f2.seq, 2);

    let after_1 = relay.fetch_frames_since("chan-1", 1, now + chrono::Duration::seconds(10));
    assert_eq!(after_1.len(), 1);
    assert_eq!(after_1[0].seq, 2);

    // After 4000s, f1 (TTL 3600s) is purged while f2 (TTL 7200s) remains
    let purged = relay.purge_expired(now + chrono::Duration::seconds(4000));
    assert_eq!(purged, 1);
    let remaining = relay.fetch_frames_since("chan-1", 0, now + chrono::Duration::seconds(4000));
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].seq, 2);
}

#[test]
fn ics_rrule_daily_weekly_monthly_count_until_and_exdate_expansion() {
    // 1. DAILY with COUNT=4 and INTERVAL=2
    let daily_parsed = parse_rrule("FREQ=DAILY;INTERVAL=2;COUNT=4").expect("daily rrule");
    assert_eq!(daily_parsed.freq, RRuleFrequency::Daily);
    assert_eq!(daily_parsed.interval, 2);
    assert_eq!(daily_parsed.count, Some(4));

    let base_event = IcsEvent {
        uid: "rec-1@example.org".to_owned(),
        summary: "Standup".to_owned(),
        description: None,
        location: None,
        start_utc: Utc.with_ymd_and_hms(2026, 1, 5, 9, 0, 0).unwrap(), // Monday
        end_utc: Utc.with_ymd_and_hms(2026, 1, 5, 9, 30, 0).unwrap(),
        tzid: None,
        rrule: Some("FREQ=DAILY;INTERVAL=2;COUNT=4".to_owned()),
        organizer_email: None,
        attendees: Vec::new(),
        sequence: 0,
        method: None,
    };
    let daily_occs = expand_rrule_occurrences(
        &base_event,
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap(),
        100,
    )
    .expect("daily expanded");
    assert_eq!(daily_occs.len(), 4);
    assert_eq!(
        daily_occs[3].start_utc,
        Utc.with_ymd_and_hms(2026, 1, 11, 9, 0, 0).unwrap()
    );

    // 2. WEEKLY with BYDAY=MO,WE,FR and COUNT=5 (plus EXDATE skipping Wednesday Jan 7)
    let mut weekly_event = base_event.clone();
    weekly_event.rrule = Some("FREQ=WEEKLY;BYDAY=MO,WE,FR;COUNT=5".to_owned());
    let skip_wed = Utc.with_ymd_and_hms(2026, 1, 7, 9, 0, 0).unwrap();
    let weekly_occs = expand_rrule_occurrences_excluding(
        &weekly_event,
        &[skip_wed],
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap(),
        100,
    )
    .expect("weekly expanded");
    assert_eq!(weekly_occs.len(), 4); // 5 occurrences minus 1 EXDATE
    assert!(!weekly_occs.iter().any(|e| e.start_utc == skip_wed));
    assert_eq!(
        weekly_occs[3].start_utc,
        Utc.with_ymd_and_hms(2026, 1, 14, 9, 0, 0).unwrap() // next Wednesday
    );

    // 3. MONTHLY starting Jan 31 with UNTIL (clamps Feb -> 28, preserves Mar -> 31)
    let mut monthly_event = base_event.clone();
    monthly_event.start_utc = Utc.with_ymd_and_hms(2026, 1, 31, 10, 0, 0).unwrap();
    monthly_event.end_utc = Utc.with_ymd_and_hms(2026, 1, 31, 11, 0, 0).unwrap();
    monthly_event.rrule = Some("FREQ=MONTHLY;UNTIL=20260401T000000Z".to_owned());
    let monthly_occs = expand_rrule_occurrences(
        &monthly_event,
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap(),
        100,
    )
    .expect("monthly expanded");
    assert_eq!(monthly_occs.len(), 3);
    assert_eq!(
        monthly_occs[0].start_utc,
        Utc.with_ymd_and_hms(2026, 1, 31, 10, 0, 0).unwrap()
    );
    assert_eq!(
        monthly_occs[1].start_utc,
        Utc.with_ymd_and_hms(2026, 2, 28, 10, 0, 0).unwrap()
    );
    assert_eq!(
        monthly_occs[2].start_utc,
        Utc.with_ymd_and_hms(2026, 3, 31, 10, 0, 0).unwrap()
    );

    // Reject invalid RRULE combining COUNT and UNTIL
    assert!(parse_rrule("FREQ=DAILY;COUNT=3;UNTIL=20260401T000000Z").is_err());
    assert!(parse_rrule("FREQ=DAILY;INTERVAL=0").is_err());
}

#[tokio::test]
async fn rfc8058_one_click_unsubscribe_parsing_ssrf_guards_and_live_http_post() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    // Valid RFC 8058 headers with mailto + https
    let target = parse_rfc8058_one_click(
        "<mailto:unsub@news.example.org>, <https://news.example.org/unsubscribe?id=42>",
        "List-Unsubscribe=One-Click",
    )
    .expect("valid RFC 8058 target");
    assert_eq!(
        target.https_url,
        "https://news.example.org/unsubscribe?id=42"
    );
    assert_eq!(target.post_body, RFC8058_ONE_CLICK_BODY);

    // Reject missing One-Click authorization, non-HTTPS, and SSRF targets
    assert!(parse_rfc8058_one_click("<https://news.example.org/u>", "Other=Value").is_err());
    assert!(
        parse_rfc8058_one_click("<http://news.example.org/u>", "List-Unsubscribe=One-Click")
            .is_err()
    );
    assert!(
        parse_rfc8058_one_click("<https://127.0.0.1/u>", "List-Unsubscribe=One-Click").is_err()
    );
    assert!(
        parse_rfc8058_one_click(
            "<https://[::ffff:169.254.169.254]/latest>",
            "List-Unsubscribe=One-Click"
        )
        .is_err()
    );

    // Live loopback HTTP POST test proving exact RFC 8058 wire request
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind unsub");
    let port = listener.local_addr().expect("addr").port();
    let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let cap_srv = std::sync::Arc::clone(&captured);

    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            *cap_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = s
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let local_target = parse_rfc8058_one_click_with_policy(
        &format!("<http://127.0.0.1:{port}/one-click?tok=abc>"),
        "List-Unsubscribe=One-Click",
        UnsubscribeHostPolicy::LoopbackTestOnly,
    )
    .expect("loopback target parsed");

    let status = execute_one_click_unsubscribe_with_policy(
        &local_target,
        UnsubscribeHostPolicy::LoopbackTestOnly,
    )
    .await
    .expect("RFC 8058 POST succeeded");
    assert_eq!(status, 202);
    srv.await.expect("unsub server task");

    let wire = captured.lock().unwrap().clone();
    assert!(wire.starts_with("POST /one-click?tok=abc HTTP/1.1"));
    assert!(
        wire.to_ascii_lowercase()
            .contains("content-type: application/x-www-form-urlencoded")
    );
    assert!(wire.ends_with(RFC8058_ONE_CLICK_BODY));
}

#[test]
fn ics_strip_mailto_handles_multibyte_utf8_without_panicking() {
    let ics = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:utf8-mailto-regression\r\n",
        "DTSTART:20261223T100000Z\r\n",
        "DTEND:20261223T110000Z\r\n",
        "SUMMARY:Unicode Organizer Test\r\n",
        "ORGANIZER:€€€\r\n",
        "ATTENDEE;CN=Euro:€€€\r\n",
        "ATTENDEE;CN=Alice:MAILTO:Alice@Example.ORG\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n"
    );
    let events = parse_ics(ics).expect("ICS with multi-byte UTF-8 organizer/attendee parses");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].organizer_email.as_deref(), Some("€€€"));
    assert_eq!(events[0].attendees.len(), 2);
    assert_eq!(events[0].attendees[0].email, "€€€");
    assert_eq!(events[0].attendees[1].email, "alice@example.org");
}
