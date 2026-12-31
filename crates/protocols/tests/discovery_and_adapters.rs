//! Integration tests for 5-tier zero-config auto-discovery, BYO-OAuth PKCE S256,
//! IMAP4rev2 (`CONDSTORE`/`QRESYNC`/`COMPRESS=DEFLATE`/Gmail `X-GM-*`/RFC 4314 ACL),
//! JMAP batch JSON-RPC, Gmail REST delta + multi-label deduplication,
//! Microsoft Graph/EWS/ActiveSync WBXML, POP3 `UIDL`, and `DispatchRouter` pre-flight linting.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use ecclesiamail_protocols::discovery::{
    AuthRequirement, DiscoveredTransport, DiscoveryOptions, DiscoveryTier, DnsLookup,
    EMBEDDED_ISPDB, MxRecord, OAuthClientOverride, SrvRecord, TlsMode, build_tls13_client_config,
    discover_account, fingerprint_mx_records, lookup_ispdb, parse_autodiscover_v1_pox_xml,
    parse_autodiscover_v2_json, parse_mobileconfig_plist, probe_mail_port,
};
use ecclesiamail_protocols::dispatch::{
    DispatchRoute, DispatchRouter, EsmtpConfig, SmtpAuth, SmtpCapabilities, dot_stuff_smtp_data,
    encode_smtp_auth_command, send_via_esmtp_with_tls_config, verify_preflight_rfc5322,
};
use ecclesiamail_protocols::gmail::{
    GmailConfig, GmailRestAdapter, build_gmail_modify_payload, build_gmail_send_payload,
    decode_gmail_history_cursor, encode_gmail_history_cursor, gmail_history_flag_changes,
    parse_gmail_delegates, parse_gmail_history, parse_gmail_labels, parse_gmail_message_envelope,
};
use ecclesiamail_protocols::graph_ews_eas::{
    EasCodePage, EwsSyncChange, GraphEwsEasAdapter, GraphEwsEasConfig, MAX_WBXML_DEPTH,
    WbxmlElement, build_ews_send_mime_soap, build_ews_sync_folder_items_soap,
    build_graph_append_json, eas_tags, parse_ews_sync_folder_items_soap, parse_graph_delta_page,
    parse_graph_folders, validate_graph_continuation_url, wbxml_decode, wbxml_encode,
};
use ecclesiamail_protocols::imap::{
    ImapAclRight, ImapAdapter, ImapAuth, ImapCapabilities, ImapConfig, ImapDeflateCodec,
    ImapSelectMode, ImapStoreMode, classify_imap_mailbox_role, decode_imap_mutf7,
    encode_condstore_uid_store, encode_getacl, encode_gmail_uid_fetch, encode_imap_mutf7,
    encode_select_command, encode_uid_search_text, encode_xoauth2_authenticate, parse_acl_response,
    parse_bracket_u64, parse_condstore_modified, parse_gmail_fetch_extensions, parse_imap_flags,
    parse_uid_set, parse_vanished_response, quote_imap_string,
};
use ecclesiamail_protocols::jmap::{
    JmapAdapter, JmapBatchRequest, JmapConfig, parse_jmap_email_changes, parse_jmap_email_get,
    parse_jmap_mailboxes, parse_jmap_session,
};
use ecclesiamail_protocols::pop3::{
    LeaveOnServerPolicy, Pop3Adapter, Pop3Config, Pop3UidlEntry, Pop3UidlLedger, dot_unstuff_pop3,
    format_pop3_command, parse_uidl_listing,
};
use ecclesiamail_protocols::{
    BoxFuture, EmailAddress, EmailProvider, FlagMutation, FlagSet, IdleEvent, MailboxRole,
    MessageFlag, OutboundMessage, ProtocolError, ProtocolResult, SyncCursor,
    parse_rfc5322_address_list, percent_encode_path_segment,
};
use zeroize::Zeroizing;

struct FakeDns {
    srv: BTreeMap<String, Vec<SrvRecord>>,
    mx: BTreeMap<String, Vec<MxRecord>>,
}

impl FakeDns {
    fn empty() -> Self {
        Self {
            srv: BTreeMap::new(),
            mx: BTreeMap::new(),
        }
    }
}

impl DnsLookup for FakeDns {
    fn lookup_srv(&self, service_name: &str) -> BoxFuture<'_, ProtocolResult<Vec<SrvRecord>>> {
        let res = self
            .srv
            .get(&service_name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(res) })
    }

    fn lookup_mx(&self, domain: &str) -> BoxFuture<'_, ProtocolResult<Vec<MxRecord>>> {
        let res = self
            .mx
            .get(&domain.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(res) })
    }
}

#[test]
fn embedded_ispdb_covers_over_50_global_and_regional_providers() {
    assert!(
        EMBEDDED_ISPDB.len() > 50,
        "expected > 50 embedded ISPDB entries, got {}",
        EMBEDDED_ISPDB.len()
    );
    for domain in [
        "fastmail.com",
        "gmail.com",
        "outlook.com",
        "icloud.com",
        "yahoo.com",
        "proton.me",
        "astermail.org",
        "tuta.com",
        "posteo.de",
        "mailbox.org",
        "startmail.com",
        "mailfence.com",
        "hushmail.com",
        "migadu.com",
        "gmx.de",
        "web.de",
        "orange.fr",
        "qq.com",
        "163.com",
        "126.com",
        "naver.com",
        "daum.net",
        "yahoo.co.jp",
        "yandex.ru",
        "mail.ru",
    ] {
        assert!(
            lookup_ispdb(domain).is_some(),
            "missing required ISPDB entry for {domain}"
        );
    }
}

#[tokio::test]
async fn discovery_tier1_srv_and_dav_resolution() {
    let mut dns = FakeDns::empty();
    dns.srv.insert(
        "_jmap._tcp.stalwart.example.".to_owned(),
        vec![SrvRecord {
            priority: 10,
            weight: 1,
            port: 443,
            target: "jmap.stalwart.example".to_owned(),
        }],
    );
    dns.srv.insert(
        "_caldavs._tcp.stalwart.example.".to_owned(),
        vec![SrvRecord {
            priority: 10,
            weight: 1,
            port: 443,
            target: "dav.stalwart.example".to_owned(),
        }],
    );
    dns.srv.insert(
        "_carddavs._tcp.stalwart.example.".to_owned(),
        vec![SrvRecord {
            priority: 10,
            weight: 1,
            port: 443,
            target: "dav.stalwart.example".to_owned(),
        }],
    );

    let opts = DiscoveryOptions {
        enable_tls_port_probe: false,
        ..Default::default()
    };
    let cfg = discover_account("ada@stalwart.example", &dns, &opts)
        .await
        .expect("SRV discovery succeeds");
    assert_eq!(cfg.tier, DiscoveryTier::DnsSrv);
    assert_eq!(
        cfg.transport,
        DiscoveredTransport::Jmap {
            session_url: "https://jmap.stalwart.example:443/.well-known/jmap".to_owned()
        }
    );
    assert_eq!(
        cfg.dav.caldav_url.as_deref(),
        Some("https://dav.stalwart.example:443/.well-known/caldav")
    );
    assert_eq!(
        cfg.dav.carddav_url.as_deref(),
        Some("https://dav.stalwart.example:443/.well-known/carddav")
    );
}

#[test]
fn discovery_tier2_mx_fingerprinting_for_proton_aster_tuta() {
    let proton_mx = vec![MxRecord {
        preference: 10,
        exchange: "mail.protonmail.ch".to_owned(),
    }];
    let proton_cfg = fingerprint_mx_records("ceo@custom.org", "custom.org", &proton_mx, None)
        .expect("proton MX matched");
    assert!(matches!(
        proton_cfg.transport,
        DiscoveredTransport::ProtonDirect { .. }
    ));

    let aster_mx = vec![MxRecord {
        preference: 10,
        exchange: "mx.astermail.org".to_owned(),
    }];
    let aster_cfg = fingerprint_mx_records("dev@custom.org", "custom.org", &aster_mx, None)
        .expect("aster MX matched");
    assert_eq!(
        aster_cfg.transport,
        DiscoveredTransport::SandboxedPack {
            pack_id: "aster-transport.expack".to_owned(),
            partner_gated: false,
        }
    );

    let tuta_mx = vec![MxRecord {
        preference: 10,
        exchange: "mail.tutanota.de".to_owned(),
    }];
    let tuta_cfg = fingerprint_mx_records("ops@custom.org", "custom.org", &tuta_mx, None)
        .expect("tuta MX matched");
    assert_eq!(
        tuta_cfg.transport,
        DiscoveredTransport::SandboxedPack {
            pack_id: "tuta-transport.expack".to_owned(),
            partner_gated: true,
        }
    );
}

#[test]
fn discovery_tier3_autodiscover_v2_json_and_v1_pox_xml() {
    let v2 = parse_autodiscover_v2_json(
        r#"{"Protocol":"ActiveSync","Url":"https://mail.corp.example/Microsoft-Server-ActiveSync"}"#,
    )
    .expect("v2 parsed");
    assert_eq!(v2.protocol, "ActiveSync");
    assert_eq!(
        v2.eas_url.as_deref(),
        Some("https://mail.corp.example/Microsoft-Server-ActiveSync")
    );

    let pox = r#"<?xml version="1.0" encoding="utf-8"?>
    <Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
      <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
        <Account>
          <Protocol>
            <Type>EXPR</Type>
            <EwsUrl>https://ews.corp.example/EWS/Exchange.asmx</EwsUrl>
          </Protocol>
          <Protocol>
            <Type>IMAP</Type>
            <Server>imap.corp.example</Server>
            <Port>993</Port>
          </Protocol>
          <Protocol>
            <Type>SMTP</Type>
            <Server>smtp.corp.example</Server>
            <Port>587</Port>
          </Protocol>
        </Account>
      </Response>
    </Autodiscover>"#;
    let parsed = parse_autodiscover_v1_pox_xml(pox).expect("v1 POX parsed");
    assert_eq!(
        parsed.ews_url.as_deref(),
        Some("https://ews.corp.example/EWS/Exchange.asmx")
    );
    assert_eq!(parsed.imap_host.as_deref(), Some("imap.corp.example"));
    assert_eq!(parsed.imap_port, Some(993));
    assert_eq!(parsed.smtp_host.as_deref(), Some("smtp.corp.example"));
    assert_eq!(parsed.smtp_port, Some(587));
}

#[tokio::test]
async fn discovery_tier4_mobileconfig_and_byo_oauth_pkce_s256() {
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0"><dict>
      <key>EmailAddress</key><string>user@clinic.example</string>
      <key>EmailAccountDescription</key><string>Clinic Mail</string>
      <key>EmailAccountType</key><string>EmailTypeIMAP</string>
      <key>IncomingMailServerHostName</key><string>imap.clinic.example</string>
      <key>IncomingMailServerPortNumber</key><integer>993</integer>
      <key>IncomingMailServerUseSSL</key><true/>
      <key>OutgoingMailServerHostName</key><string>smtp.clinic.example</string>
      <key>OutgoingMailServerPortNumber</key><integer>465</integer>
      <key>OutgoingMailServerUseSSL</key><true/>
    </dict></plist>"#;

    let parsed = parse_mobileconfig_plist(plist).expect("plist parsed");
    assert_eq!(parsed.incoming_host, "imap.clinic.example");
    assert_eq!(parsed.outgoing_port, 465);
    assert_eq!(parsed.incoming_tls, TlsMode::ImplicitTls);

    let dns = FakeDns::empty();
    let cfg = discover_account(
        "user@clinic.example",
        &dns,
        &DiscoveryOptions {
            mobileconfig_xml: Some(plist.to_owned()),
            enable_tls_port_probe: false,
            ..Default::default()
        },
    )
    .await
    .expect("tier 4 resolved");
    assert_eq!(cfg.tier, DiscoveryTier::MobileConfig);

    // RFC 7636 Appendix B test vector for PKCE S256
    let pkce = OAuthClientOverride::pkce_from_verifier(
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_owned(),
    );
    assert_eq!(pkce.method, "S256");
    assert_eq!(
        pkce.challenge,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    let byo = OAuthClientOverride {
        client_id: "byo-corp-client-123".to_owned(),
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
        token_url: "https://oauth2.googleapis.com/token".to_owned(),
        scopes: vec!["https://mail.google.com/".to_owned()],
        redirect_uri: "http://127.0.0.1:49210/callback".to_owned(),
    };
    let auth_url = byo
        .build_authorization_url(&pkce, "nonce-42", Some("alice@gmail.com"))
        .expect("auth url built");
    assert!(auth_url.contains("client_id=byo-corp-client-123"));
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains("code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));

    // Verify BYO override propagates into ISPDB discovery
    let gmail_cfg = discover_account(
        "alice@gmail.com",
        &dns,
        &DiscoveryOptions {
            oauth_override: Some(byo.clone()),
            enable_tls_port_probe: false,
            ..Default::default()
        },
    )
    .await
    .expect("gmail ISPDB resolved");
    match gmail_cfg.auth {
        AuthRequirement::OAuth2Pkce {
            override_client, ..
        } => assert_eq!(override_client, Some(byo)),
        other => panic!("unexpected auth requirement: {other:?}"),
    }
}

#[test]
fn imap_condstore_qresync_deflate_gmail_ext_and_rfc4314_acl() {
    let caps = ImapCapabilities::parse(
        "* CAPABILITY IMAP4rev2 IDLE CONDSTORE QRESYNC COMPRESS=DEFLATE ACL X-GM-EXT-1",
    );
    assert!(caps.imap4rev2 && caps.idle && caps.condstore && caps.qresync);
    assert!(caps.compress_deflate && caps.acl && caps.gmail_ext);

    let sel = encode_select_command(
        "A001",
        "INBOX",
        ImapSelectMode::Qresync {
            uid_validity: 99123,
            highest_mod_seq: 4401,
            known_uids: Some("1:500"),
        },
    )
    .expect("select encoded");
    assert_eq!(
        sel,
        "A001 SELECT \"INBOX\" (QRESYNC (99123 4401 1:500))\r\n"
    );

    let store = encode_condstore_uid_store(
        "A002",
        "42",
        ImapStoreMode::Add,
        &FlagSet::new().with_flag(MessageFlag::Seen),
        Some(4401),
    )
    .expect("store encoded");
    assert_eq!(
        store,
        "A002 UID STORE 42 (UNCHANGEDSINCE 4401) +FLAGS.SILENT (\\Seen)\r\n"
    );

    let modified = parse_condstore_modified("A002 OK [MODIFIED 42,45:47] Conditional STORE failed")
        .expect("modified parsed");
    assert_eq!(modified, Some(vec![42, 45, 46, 47]));

    let (earlier, vanished) =
        parse_vanished_response("* VANISHED (EARLIER) 10,12:14").expect("vanished parsed");
    assert!(earlier);
    assert_eq!(vanished, vec![10, 12, 13, 14]);
    assert_eq!(parse_uid_set("5:3,1").expect("uid set"), vec![1, 3, 4, 5]);
    assert_eq!(
        parse_bracket_u64("* OK [HIGHESTMODSEQ 887766] Highest", "HIGHESTMODSEQ"),
        Some(887766)
    );

    let sample = b"* 1 FETCH (UID 99 FLAGS (\\Seen \\Flagged))\r\n";
    let deflated = ImapDeflateCodec::compress(sample).expect("deflate");
    let inflated = ImapDeflateCodec::decompress(&deflated).expect("inflate");
    assert_eq!(inflated, sample);

    let gm = parse_gmail_fetch_extensions(
        r#"* 1 FETCH (UID 101 X-GM-MSGID 1278455344230334865 X-GM-THRID 1278455344230334865 X-GM-LABELS (\Inbox \Important "Project/Alpha"))"#,
    )
    .expect("gmail extensions parsed");
    assert_eq!(gm.msg_id, 1278455344230334865);
    assert_eq!(gm.thread_id, 1278455344230334865);
    assert!(gm.labels.contains("\\Inbox"));
    assert!(gm.labels.contains("Project/Alpha"));

    let acl = parse_acl_response(
        r#"* ACL "Shared/Support" alice@team.org lrswipkxtecd bob@team.org lrs"#,
    )
    .expect("RFC 4314 ACL parsed");
    assert_eq!(acl.len(), 2);
    assert_eq!(acl[0].mailbox, "Shared/Support");
    assert_eq!(acl[0].identifier, "alice@team.org");
    assert!(acl[0].rights.contains(&ImapAclRight::Expunge));
    assert_eq!(acl[1].identifier, "bob@team.org");
    assert!(acl[1].rights.contains(&ImapAclRight::Read));
    assert!(!acl[1].rights.contains(&ImapAclRight::Expunge));

    assert_eq!(
        classify_imap_mailbox_role("Archive", "(\\Archive)"),
        MailboxRole::Archive
    );
    assert!(parse_imap_flags("(\\Seen \\Flagged $Forwarded)").contains(MessageFlag::Forwarded));
}

#[test]
fn jmap_session_batch_and_email_delta_parsing() {
    let session = parse_jmap_session(
        r#"{
            "username": "ada@fastmail.com",
            "apiUrl": "https://api.fastmail.com/jmap/api/",
            "downloadUrl": "https://api.fastmail.com/jmap/download/{accountId}/{blobId}/{name}",
            "uploadUrl": "https://api.fastmail.com/jmap/upload/{accountId}/",
            "eventSourceUrl": "https://api.fastmail.com/jmap/eventsource/",
            "primaryAccounts": { "urn:ietf:params:jmap:mail": "u123" },
            "accounts": {
                "u123": { "name": "ada@fastmail.com", "isPersonal": true, "isReadOnly": false },
                "u999": { "name": "support@team.org", "isPersonal": false, "isReadOnly": false }
            },
            "capabilities": { "urn:ietf:params:jmap:core": {}, "urn:ietf:params:jmap:mail": {} }
        }"#,
    )
    .expect("jmap session parsed");
    assert_eq!(session.primary_mail_account_id, "u123");
    assert!(!session.accounts["u999"].is_personal);

    let mut batch = JmapBatchRequest::new_mail_batch();
    batch.push_mailbox_get("u123", "c0");
    batch.push_email_changes("u123", "state-1", 100, "c1");
    batch.push_email_get_backref("u123", "c1", "/created", "c2");
    let json_val = batch.to_json_value();
    assert_eq!(json_val["methodCalls"].as_array().unwrap().len(), 3);
    assert_eq!(json_val["methodCalls"][2][1]["#ids"]["resultOf"], "c1");

    let mboxes = parse_jmap_mailboxes(
        &serde_json::json!({
            "list": [
                {"id": "mb-in", "name": "Inbox", "role": "inbox", "totalEmails": 12, "unreadEmails": 3},
                {"id": "mb-ar", "name": "Archive", "role": "archive", "totalEmails": 99, "unreadEmails": 0}
            ]
        }),
        None,
    )
    .expect("mailboxes parsed");
    assert_eq!(mboxes[0].role, MailboxRole::Inbox);
    assert_eq!(mboxes[1].role, MailboxRole::Archive);

    let changes = parse_jmap_email_changes(&serde_json::json!({
        "oldState": "state-1",
        "newState": "state-2",
        "hasMoreChanges": false,
        "created": ["M1"],
        "updated": [],
        "destroyed": ["M0"]
    }))
    .expect("email changes parsed");
    assert_eq!(changes.new_state, "state-2");
    assert_eq!(changes.destroyed, vec!["M0"]);

    let emails = parse_jmap_email_get(&serde_json::json!({
        "list": [{
            "id": "M1",
            "threadId": "T1",
            "mailboxIds": {"mb-in": true, "mb-vip": true},
            "keywords": {"$seen": true, "$flagged": true},
            "size": 2048,
            "receivedAt": "2026-12-22T10:00:00Z",
            "messageId": ["<m1@example.org>"],
            "from": [{"name": "Grace", "email": "grace@example.org"}],
            "subject": "Quarterly Review",
            "preview": "Attached summary...",
            "hasAttachment": true
        }]
    }))
    .expect("email get parsed");
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].mailbox_ids.len(), 2);
    assert!(emails[0].flags.contains(MessageFlag::Seen));
    assert!(emails[0].flags.contains(MessageFlag::Flagged));
}

#[test]
fn gmail_history_delta_and_4_label_deduplication() {
    let labels = parse_gmail_labels(
        r#"{"labels":[{"id":"INBOX","name":"INBOX","messagesTotal":50,"messagesUnread":4}]}"#,
        None,
    )
    .expect("labels parsed");
    assert_eq!(labels[0].role, MailboxRole::Inbox);

    let hist = parse_gmail_history(
        r#"{
            "historyId": "90055",
            "history": [
                {
                    "id": "90050",
                    "messagesAdded": [
                        {"message": {"id": "msg-7", "labelIds": ["INBOX", "IMPORTANT"]}},
                        {"message": {"id": "msg-7", "labelIds": ["STARRED", "Label_42"]}}
                    ]
                },
                {
                    "id": "90051",
                    "messagesDeleted": [{"message": {"id": "msg-old"}}]
                }
            ]
        }"#,
    )
    .expect("history parsed");
    assert_eq!(hist.history_id, "90055");
    assert_eq!(hist.added_message_labels["msg-7"].len(), 4);
    assert!(hist.deleted_message_ids.contains("msg-old"));

    let env = parse_gmail_message_envelope(
        r#"{
            "id": "msg-7",
            "threadId": "thr-7",
            "labelIds": ["INBOX", "IMPORTANT", "STARRED", "Label_42"],
            "snippet": "Multi-label single message",
            "historyId": "90055",
            "internalDate": "1797933600000",
            "sizeEstimate": 4096,
            "payload": {
                "headers": [
                    {"name": "Message-ID", "value": "<msg7@corp.org>"},
                    {"name": "From", "value": "Alice <alice@corp.org>"},
                    {"name": "Subject", "value": "Budget Plan"}
                ]
            }
        }"#,
    )
    .expect("envelope parsed");
    assert_eq!(env.mailbox_ids.len(), 4);
    assert!(env.flags.contains(MessageFlag::Seen));
    assert!(env.flags.contains(MessageFlag::Flagged));

    let delegates = parse_gmail_delegates(
        r#"{"delegates":[{"delegateEmail":"shared@corp.org","verificationStatus":"accepted"}]}"#,
    )
    .expect("delegates parsed");
    assert_eq!(delegates[0].delegate_email, "shared@corp.org");

    let mod_payload = build_gmail_modify_payload(&FlagMutation {
        add: FlagSet::new().with_flag(MessageFlag::Seen),
        remove: FlagSet::new(),
        unchanged_since_mod_seq: None,
    });
    assert_eq!(mod_payload["removeLabelIds"][0], "UNREAD");
    let send_payload = build_gmail_send_payload(b"Subject: hi\r\n\r\nbody", Some("thr-7"));
    assert_eq!(send_payload["threadId"], "thr-7");
}

#[test]
fn graph_delta_shared_mailbox_ews_soap_and_eas_wbxml_roundtrip() {
    let adapter = GraphEwsEasAdapter::new(GraphEwsEasConfig {
        graph_base_url: "https://graph.microsoft.com/v1.0".to_owned(),
        ews_url: Some("https://mail.corp.example/EWS/Exchange.asmx".to_owned()),
        eas_url: Some("https://mail.corp.example/Microsoft-Server-ActiveSync".to_owned()),
        access_token: Zeroizing::new("tok".to_owned()),
        shared_mailbox: Some("support@corp.example".to_owned()),
    })
    .expect("adapter created");
    assert_eq!(
        adapter.mailbox_root_url(),
        "https://graph.microsoft.com/v1.0/users/support@corp.example"
    );

    let folders = parse_graph_folders(
        r#"{"value":[{"id":"f1","displayName":"Inbox","totalItemCount":10,"unreadItemCount":2}]}"#,
        Some("support@corp.example"),
    )
    .expect("folders parsed");
    assert_eq!(
        folders[0].delegated_owner.as_deref(),
        Some("support@corp.example")
    );

    let delta = parse_graph_delta_page(
        r#"{
            "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/messages/delta?$deltatoken=xyz",
            "value": [
                {
                    "id": "g-1",
                    "parentFolderId": "f1",
                    "conversationId": "conv-1",
                    "internetMessageId": "<g1@corp.example>",
                    "subject": "Status",
                    "isRead": true,
                    "flag": {"flagStatus": "flagged"},
                    "receivedDateTime": "2026-12-22T12:00:00Z",
                    "from": {"emailAddress": {"name": "Sam", "address": "sam@corp.example"}}
                },
                {
                    "id": "g-deleted",
                    "@removed": {"reason": "deleted"}
                }
            ]
        }"#,
    )
    .expect("graph delta parsed");
    assert_eq!(delta.upserted.len(), 1);
    assert_eq!(delta.removed_ids, vec!["g-deleted"]);
    assert!(
        delta
            .delta_link
            .as_deref()
            .unwrap()
            .contains("deltatoken=xyz")
    );

    let soap_req = build_ews_sync_folder_items_soap("inbox", Some("state-0"), 50);
    assert!(soap_req.contains("SyncFolderItems") && soap_req.contains("state-0"));
    assert!(build_ews_send_mime_soap(b"Subject: x\r\n\r\nhi").contains("MimeContent"));

    let soap_resp = r#"<?xml version="1.0" encoding="utf-8"?>
    <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
      <s:Body><m:SyncFolderItemsResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
        <m:ResponseMessages><m:SyncFolderItemsResponseMessage>
          <m:SyncState>H4sIAAAAAAAEAG</m:SyncState>
          <m:IncludesLastItemInRange>true</m:IncludesLastItemInRange>
          <m:Changes>
            <t:Create><t:Message><t:ItemId Id="ews-1"/><t:Subject>Board Pack</t:Subject><t:IsRead>false</t:IsRead></t:Message></t:Create>
            <t:Delete><t:ItemId Id="ews-0"/></t:Delete>
          </m:Changes>
        </m:SyncFolderItemsResponseMessage></m:ResponseMessages>
      </m:SyncFolderItemsResponse></s:Body>
    </s:Envelope>"#;
    let parsed_ews = parse_ews_sync_folder_items_soap(soap_resp).expect("ews parsed");
    assert_eq!(parsed_ews.sync_state, "H4sIAAAAAAAEAG");
    assert!(parsed_ews.includes_last_item);
    assert_eq!(parsed_ews.changes.len(), 2);
    assert!(matches!(
        &parsed_ews.changes[0],
        EwsSyncChange::Create { item_id, subject, is_read } if item_id == "ews-1" && subject == "Board Pack" && !is_read
    ));

    // EAS WBXML 1.3 multi-codepage roundtrip (AirSync + Email)
    let wbxml_tree = WbxmlElement::container(
        EasCodePage::AirSync,
        eas_tags::AIRSYNC_SYNC,
        vec![WbxmlElement::container(
            EasCodePage::AirSync,
            eas_tags::AIRSYNC_COLLECTIONS,
            vec![WbxmlElement::container(
                EasCodePage::AirSync,
                eas_tags::AIRSYNC_COLLECTION,
                vec![
                    WbxmlElement::text_node(EasCodePage::AirSync, eas_tags::AIRSYNC_SYNC_KEY, "42"),
                    WbxmlElement::container(
                        EasCodePage::AirSync,
                        eas_tags::AIRSYNC_APPLICATION_DATA,
                        vec![
                            WbxmlElement::text_node(
                                EasCodePage::Email,
                                eas_tags::EMAIL_SUBJECT,
                                "ActiveSync Test",
                            ),
                            WbxmlElement::text_node(EasCodePage::Email, eas_tags::EMAIL_READ, "1"),
                        ],
                    ),
                ],
            )],
        )],
    );
    let encoded = wbxml_encode(&wbxml_tree).expect("wbxml encode");
    let decoded = wbxml_decode(&encoded).expect("wbxml decode");
    assert_eq!(decoded, wbxml_tree);
}

#[test]
fn pop3_uidl_persistence_leave_on_server_and_dot_unstuffing() {
    let entries = parse_uidl_listing("1 uid-alpha\r\n2 uid-beta\r\n.\r\n").expect("uidl parsed");
    assert_eq!(entries.len(), 2);

    let day0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let day10 = Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0).unwrap();

    let adapter = Pop3Adapter::new(
        Pop3Config {
            host: "pop.example.org".to_owned(),
            port: 995,
            tls_mode: TlsMode::ImplicitTls,
            username: "user".to_owned(),
            password: Zeroizing::new("secret".to_owned()),
            leave_policy: LeaveOnServerPolicy::DeleteAfterDays(7),
        },
        Pop3UidlLedger::new(),
    );

    let (delta1, del1) = adapter
        .reconcile_uidl_listing(&entries, day0)
        .expect("day0 sync");
    assert_eq!(delta1.upserted.len(), 2);
    assert!(
        del1.is_empty(),
        "day0 must not delete under DeleteAfterDays(7)"
    );

    // Second sync 10 days later with one new entry: existing 2 are skipped and eligible for DELE
    let entries2 = vec![
        Pop3UidlEntry {
            msg_num: 1,
            uidl: "uid-alpha".to_owned(),
        },
        Pop3UidlEntry {
            msg_num: 2,
            uidl: "uid-beta".to_owned(),
        },
        Pop3UidlEntry {
            msg_num: 3,
            uidl: "uid-gamma".to_owned(),
        },
    ];
    let (delta2, del2) = adapter
        .reconcile_uidl_listing(&entries2, day10)
        .expect("day10 sync");
    assert_eq!(delta2.upserted.len(), 1);
    assert_eq!(delta2.upserted[0].remote_id, "uid-gamma");
    assert_eq!(del2, vec![1, 2]);

    assert_eq!(
        dot_unstuff_pop3(b"Hello\r\n..Leading dot\r\nNormal\r\n"),
        b"Hello\r\n.Leading dot\r\nNormal\r\n"
    );
}

#[test]
fn dispatch_router_preflight_lint_and_smtp_encoding() {
    assert_eq!(
        DispatchRouter::select_route_for_protocol("gmail-rest"),
        DispatchRoute::GmailRest
    );
    assert_eq!(
        DispatchRouter::select_route_for_protocol("ms-graph"),
        DispatchRoute::MsGraph
    );
    assert_eq!(
        DispatchRouter::select_route_for_protocol("aster-transport.expack"),
        DispatchRoute::SandboxedPackIpc {
            pack_id: "aster-transport.expack".to_owned()
        }
    );

    let good_raw = concat!(
        "Date: Tue, 22 Dec 2026 14:30:00 +0000\r\n",
        "Message-ID: <1797950000.abcdef123456@ecclesiamail.org>\r\n",
        "From: Ada <ada@ecclesiamail.org>\r\n",
        "To: Grace <grace@example.org>\r\n",
        "Subject: Clean Deliverability\r\n",
        "Content-Type: multipart/alternative; boundary=\"b1\"\r\n",
        "\r\n",
        "--b1\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Hello Grace\r\n",
        "--b1\r\n",
        "Content-Type: text/html; charset=utf-8\r\n\r\n",
        "<p>Hello Grace</p>\r\n",
        "--b1--\r\n"
    );
    let good_msg = OutboundMessage {
        from: EmailAddress::new("ada@ecclesiamail.org", Some("Ada".to_owned())),
        recipients: vec![EmailAddress::new("grace@example.org", None)],
        message_id: "<1797950000.abcdef123456@ecclesiamail.org>".to_owned(),
        subject: "Clean Deliverability".to_owned(),
        raw_rfc5322: good_raw.as_bytes().to_vec(),
        save_to_sent_mailbox: None,
    };
    let report = verify_preflight_rfc5322(&good_msg).expect("clean message passes lint");
    assert!(report.has_valid_rfc2822_date);
    assert!(report.has_safe_domain_message_id);
    assert!(report.has_clean_mime_structure);
    assert!(report.max_line_length <= 78);

    // Reject localhost Message-ID and oversized >78-char line
    let bad_raw = format!(
        "Date: invalid-date\r\nMessage-ID: <123@localhost>\r\nContent-Type: text/html\r\n\r\n{}",
        "x".repeat(120)
    );
    let bad_msg = OutboundMessage {
        raw_rfc5322: bad_raw.into_bytes(),
        ..good_msg
    };
    let err = verify_preflight_rfc5322(&bad_msg).expect_err("bad message rejected");
    assert!(matches!(err, ProtocolError::LintFailed(_)));

    let auth_cmd = encode_smtp_auth_command(&SmtpAuth::Plain {
        username: "ada".to_owned(),
        password: Zeroizing::new("pw".to_owned()),
    })
    .expect("auth plain encoded");
    assert!(auth_cmd.starts_with("AUTH PLAIN ") && auth_cmd.ends_with("\r\n"));
    assert_eq!(
        dot_stuff_smtp_data(b".dotline\r\nok"),
        b"..dotline\r\nok\r\n.\r\n"
    );

    // Confirm Timeout const exists
    assert_eq!(
        Duration::from_millis(1800),
        ecclesiamail_protocols::discovery::DEFAULT_DISCOVERY_TIMEOUT
    );
    let _ = Arc::new(0u8);
}

// ===========================================================================
// Audit Remediation Regression Tests (P0-06, P0-07, P0-08, P0-16, P1-03, P1-04, P1-16)
// ===========================================================================

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push((content.len() & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Builds a real 2-cert Ed25519 X.509 v3 chain (Root CA + leaf server cert for `DNS:localhost` /
/// `IP:127.0.0.1`) and matching `rustls` server & client configs (supporting TLS 1.3 and TLS 1.2).
fn build_loopback_tls_pair(
    server_versions: &[&'static rustls::SupportedProtocolVersion],
) -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    use ed25519_dalek::{Signer as _, SigningKey};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_seed = [0x33u8; 32];
    let ca_key = SigningKey::from_bytes(&ca_seed);
    let leaf_seed = [0x5Au8; 32];
    let leaf_key = SigningKey::from_bytes(&leaf_seed);

    let alg_id = der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);

    let make_name = |cn: &str| -> Vec<u8> {
        let mut atv_inner = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv_inner.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
        der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv_inner)))
    };

    let make_spki = |pub_bytes: &[u8; 32]| -> Vec<u8> {
        let mut pub_bitstr = vec![0x00];
        pub_bitstr.extend_from_slice(pub_bytes);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&alg_id);
        spki_inner.extend_from_slice(&der_tlv(0x03, &pub_bitstr));
        der_tlv(0x30, &spki_inner)
    };

    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv(0x17, b"200101000000Z"));
    validity_inner.extend_from_slice(&der_tlv(0x17, b"400101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    let sign_cert = |serial: u8,
                     issuer: &[u8],
                     subject: &[u8],
                     spki: &[u8],
                     exts: &[u8],
                     signer: &SigningKey|
     -> CertificateDer<'static> {
        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02])); // v3
        tbs_inner.extend_from_slice(&[0x02, 0x01, serial]);
        tbs_inner.extend_from_slice(&alg_id);
        tbs_inner.extend_from_slice(issuer);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(subject);
        tbs_inner.extend_from_slice(spki);
        tbs_inner.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, exts)));
        let tbs = der_tlv(0x30, &tbs_inner);

        let sig = signer.sign(&tbs).to_bytes();
        let mut sig_bitstr = vec![0x00];
        sig_bitstr.extend_from_slice(&sig);

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bitstr));
        CertificateDer::from(der_tlv(0x30, &cert_inner))
    };

    let ca_name = make_name("EcclesiaMail Test Root CA");
    let leaf_name = make_name("localhost");

    // Root CA cert (BasicConstraints cA=true)
    let ca_bc_val = der_tlv(0x30, &[0x01, 0x01, 0xFF]);
    let mut ca_bc_inner = vec![0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF];
    ca_bc_inner.extend_from_slice(&der_tlv(0x04, &ca_bc_val));
    let ca_exts = der_tlv(0x30, &ca_bc_inner);
    let ca_cert = sign_cert(
        1,
        &ca_name,
        &ca_name,
        &make_spki(&ca_key.verifying_key().to_bytes()),
        &ca_exts,
        &ca_key,
    );

    // End-entity server cert (BasicConstraints cA=false + SAN DNS:localhost, IP:127.0.0.1)
    let leaf_bc_val = der_tlv(0x30, &[]);
    let mut leaf_bc_inner = vec![0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF];
    leaf_bc_inner.extend_from_slice(&der_tlv(0x04, &leaf_bc_val));
    let leaf_bc_ext = der_tlv(0x30, &leaf_bc_inner);

    let mut san_entries = Vec::new();
    san_entries.extend_from_slice(&der_tlv(0x82, b"localhost"));
    san_entries.extend_from_slice(&der_tlv(0x87, &[127, 0, 0, 1]));
    let san_val = der_tlv(0x30, &san_entries);
    let mut san_ext_inner = vec![0x06, 0x03, 0x55, 0x1D, 0x11];
    san_ext_inner.extend_from_slice(&der_tlv(0x04, &san_val));
    let san_ext = der_tlv(0x30, &san_ext_inner);

    let mut leaf_exts = Vec::new();
    leaf_exts.extend_from_slice(&leaf_bc_ext);
    leaf_exts.extend_from_slice(&san_ext);
    let leaf_cert = sign_cert(
        2,
        &ca_name,
        &leaf_name,
        &make_spki(&leaf_key.verifying_key().to_bytes()),
        &leaf_exts,
        &ca_key,
    );

    // PKCS#8 v1 Ed25519 PrivateKeyInfo for leaf server key
    let inner_seed = der_tlv(0x04, &leaf_seed);
    let mut pkcs8_inner = vec![0x02, 0x01, 0x00];
    pkcs8_inner.extend_from_slice(&alg_id);
    pkcs8_inner.extend_from_slice(&der_tlv(0x04, &inner_seed));
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_tlv(0x30, &pkcs8_inner)));

    #[expect(deprecated, reason = "workspace uses ring TLS provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(server_versions)
        .expect("server tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf_cert], key_der)
        .expect("server cert");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert).expect("add test root ca");
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("client tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server_cfg), Arc::new(client_cfg))
}

#[test]
fn imap_modified_utf7_rfc3501_roundtrip_and_validation() {
    assert_eq!(encode_imap_mutf7("INBOX"), "INBOX");
    assert_eq!(encode_imap_mutf7("R&D"), "R&-D");
    assert_eq!(decode_imap_mutf7("R&-D").expect("decode &"), "R&D");
    assert_eq!(encode_imap_mutf7("Caf\u{00E9}"), "Caf&AOk-");
    assert_eq!(
        decode_imap_mutf7("Caf&AOk-").expect("decode cafe"),
        "Caf\u{00E9}"
    );
    // RFC 3501 §5.1.3 canonical test vector
    let rfc_utf8 = "~peter/mail/\u{53f0}\u{5317}/\u{65e5}\u{672c}\u{8a9e}";
    let rfc_mutf7 = "~peter/mail/&U,BTFw-/&ZeVnLIqe-";
    assert_eq!(encode_imap_mutf7(rfc_utf8), rfc_mutf7);
    assert_eq!(decode_imap_mutf7(rfc_mutf7).expect("rfc decode"), rfc_utf8);

    // Reject unterminated / malformed sequences
    assert!(decode_imap_mutf7("Caf&AOk").is_err());
    assert!(decode_imap_mutf7("Bad&/+-").is_err());
}

#[test]
fn protocol_command_injection_and_bcc_leak_strictly_rejected() {
    // IMAP injection attempts
    assert!(quote_imap_string("INBOX\r\nA999 DELETE INBOX").is_err());
    assert!(quote_imap_string("INBOX\0evil").is_err());
    assert!(encode_select_command("A1\r\n", "INBOX", ImapSelectMode::Plain).is_err());
    assert!(encode_select_command("A1", "INBOX\nLOGOUT", ImapSelectMode::Plain).is_err());
    assert!(
        encode_condstore_uid_store(
            "A1",
            "1\r\nA2 LOGOUT",
            ImapStoreMode::Add,
            &FlagSet::new().with_flag(MessageFlag::Seen),
            None,
        )
        .is_err()
    );
    assert!(
        encode_condstore_uid_store(
            "A1",
            "1",
            ImapStoreMode::Add,
            &FlagSet::new().with_keyword("$Tag\r\nA2 LOGOUT"),
            None,
        )
        .is_err()
    );
    assert!(encode_gmail_uid_fetch("A1", "1:5 LOGOUT", None).is_err());
    assert!(encode_uid_search_text("A1", "hello\r\nA2 LOGOUT").is_err());
    assert!(encode_getacl("A1", "Shared\r\nA2 LOGOUT").is_err());
    assert!(encode_xoauth2_authenticate("A1", "a@b.com\x01evil", "tok").is_err());
    assert!(encode_xoauth2_authenticate("A1", "a@b.com", "tok\r\n").is_err());

    // POP3 injection attempts
    assert!(format_pop3_command("USER", Some("alice\r\nDELE 1")).is_err());
    assert!(format_pop3_command("PASS", Some("pw\0extra")).is_err());
    assert!(format_pop3_command("USER\r\n", Some("alice")).is_err());

    // SMTP AUTH injection attempts
    assert!(
        encode_smtp_auth_command(&SmtpAuth::Plain {
            username: "ada\0admin".to_owned(),
            password: Zeroizing::new("pw".to_owned()),
        })
        .is_err()
    );
    assert!(
        encode_smtp_auth_command(&SmtpAuth::Plain {
            username: "ada".to_owned(),
            password: Zeroizing::new("pw\r\nDATA".to_owned()),
        })
        .is_err()
    );
    assert!(
        encode_smtp_auth_command(&SmtpAuth::XOAuth2 {
            email: "ada@ex.org\x01auth=Bearer evil".to_owned(),
            access_token: Zeroizing::new("tok".to_owned()),
        })
        .is_err()
    );

    // P0-08: Pre-flight linter MUST reject leaked Bcc header
    let leaked_bcc_raw = concat!(
        "Date: Tue, 22 Dec 2026 14:30:00 +0000\r\n",
        "Message-ID: <1797950000.bcc@ecclesiamail.org>\r\n",
        "From: Ada <ada@ecclesiamail.org>\r\n",
        "To: Grace <grace@example.org>\r\n",
        "Bcc: secret@example.org\r\n",
        "Subject: Leak Check\r\n",
        "\r\n",
        "Hello\r\n"
    );
    let bcc_msg = OutboundMessage {
        from: EmailAddress::new("ada@ecclesiamail.org", Some("Ada".to_owned())),
        recipients: vec![EmailAddress::new("grace@example.org", None)],
        message_id: "<1797950000.bcc@ecclesiamail.org>".to_owned(),
        subject: "Leak Check".to_owned(),
        raw_rfc5322: leaked_bcc_raw.as_bytes().to_vec(),
        save_to_sent_mailbox: None,
    };
    let err = verify_preflight_rfc5322(&bcc_msg).expect_err("Bcc header must fail preflight");
    assert!(
        err.to_string().to_ascii_lowercase().contains("bcc"),
        "expected Bcc violation, got: {err}"
    );
}

#[tokio::test]
async fn imap_real_loopback_tls_and_starttls_full_wire_suite() {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let (server_cfg, client_cfg) =
        build_loopback_tls_pair(&[&rustls::version::TLS13, &rustls::version::TLS12]);

    for tls_mode in [TlsMode::ImplicitTls, TlsMode::StartTls] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind imap");
        let port = listener.local_addr().expect("addr").port();
        let acceptor = TlsAcceptor::from(Arc::clone(&server_cfg));
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log_srv = Arc::clone(&log);

        let srv = tokio::spawn(async move {
            // Serve up to 7 sequential IMAP connections (probe, list, sync, fetch, flags, move, append, idle)
            for _ in 0..8 {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let log_srv = Arc::clone(&log_srv);
                tokio::spawn(async move {
                    if tls_mode == TlsMode::StartTls {
                        let _ = tcp
                            .write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Ready\r\n")
                            .await;
                        let mut reader = BufReader::new(tcp);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line).await;
                        let tag = line.split_whitespace().next().unwrap_or("T000").to_owned();
                        let _ = reader
                            .get_mut()
                            .write_all(format!("{tag} OK Begin TLS\r\n").as_bytes())
                            .await;
                        tcp = reader.into_inner();
                    }

                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (r, mut w) = tokio::io::split(tls);
                    let mut reader = BufReader::new(r);
                    if tls_mode == TlsMode::ImplicitTls {
                        let _ = w
                            .write_all(
                                b"* OK [CAPABILITY IMAP4rev1 IDLE CONDSTORE QRESYNC MOVE SPECIAL-USE] Ready\r\n",
                            )
                            .await;
                    }

                    loop {
                        let mut line = String::new();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        log_srv.lock().unwrap().push(trimmed.to_owned());
                        let mut parts = trimmed.split_whitespace();
                        let tag = parts.next().unwrap_or("A0").to_owned();
                        let cmd = parts.next().unwrap_or("").to_ascii_uppercase();

                        match cmd.as_str() {
                            "CAPABILITY" => {
                                let _ = w
                                    .write_all(b"* CAPABILITY IMAP4rev1 IDLE CONDSTORE QRESYNC MOVE SPECIAL-USE\r\n")
                                    .await;
                                let _ = w
                                    .write_all(format!("{tag} OK CAPABILITY done\r\n").as_bytes())
                                    .await;
                            }
                            "LOGIN" => {
                                let _ = w
                                    .write_all(
                                        format!("{tag} OK [CAPABILITY IMAP4rev1 IDLE CONDSTORE QRESYNC MOVE SPECIAL-USE] Logged in\r\n").as_bytes(),
                                    )
                                    .await;
                            }
                            "LIST" => {
                                let _ = w
                                    .write_all(
                                        b"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
                                          * LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n\
                                          * LIST (\\HasNoChildren) \"/\" \"Caf&AOk-\"\r\n",
                                    )
                                    .await;
                                let _ = w
                                    .write_all(format!("{tag} OK LIST completed\r\n").as_bytes())
                                    .await;
                            }
                            "SELECT" => {
                                let _ = w
                                    .write_all(
                                        b"* 1 EXISTS\r\n\
                                          * OK [UIDVALIDITY 4242]\r\n\
                                          * OK [UIDNEXT 102]\r\n\
                                          * OK [HIGHESTMODSEQ 77]\r\n",
                                    )
                                    .await;
                                let _ = w
                                    .write_all(
                                        format!("{tag} OK [READ-WRITE] SELECT completed\r\n")
                                            .as_bytes(),
                                    )
                                    .await;
                            }
                            "UID" => {
                                let sub = parts.next().unwrap_or("").to_ascii_uppercase();
                                match sub.as_str() {
                                    "FETCH" => {
                                        let sample = b"Date: Tue, 22 Dec 2026 14:30:00 +0000\r\n\
                                            Message-ID: <m101@example.org>\r\n\
                                            From: \"Lovelace, Ada\" <ada@example.org>\r\n\
                                            To: grace@example.org\r\n\
                                            Subject: Wire IMAP Works\r\n\
                                            \r\n\
                                            Hello over real TLS IMAP!\r\n";
                                        let hdr = format!(
                                            "* 1 FETCH (UID 101 FLAGS (\\Seen) MODSEQ (77) RFC822.SIZE {} BODY[] {{{}}}\r\n",
                                            sample.len(),
                                            sample.len()
                                        );
                                        let _ = w.write_all(hdr.as_bytes()).await;
                                        let _ = w.write_all(sample).await;
                                        let _ = w.write_all(b")\r\n").await;
                                        let _ = w
                                            .write_all(
                                                format!("{tag} OK UID FETCH completed\r\n")
                                                    .as_bytes(),
                                            )
                                            .await;
                                    }
                                    "STORE" => {
                                        let _ = w
                                            .write_all(
                                                format!("{tag} OK UID STORE completed\r\n")
                                                    .as_bytes(),
                                            )
                                            .await;
                                    }
                                    "MOVE" => {
                                        let _ = w
                                            .write_all(
                                                format!("{tag} OK UID MOVE completed\r\n")
                                                    .as_bytes(),
                                            )
                                            .await;
                                    }
                                    _ => {
                                        let _ = w
                                            .write_all(format!("{tag} OK UID done\r\n").as_bytes())
                                            .await;
                                    }
                                }
                            }
                            "APPEND" => {
                                let len_str = trimmed
                                    .rsplit_once('{')
                                    .and_then(|(_, r)| r.strip_suffix('}'))
                                    .unwrap_or("0");
                                let lit_len = len_str.parse::<usize>().unwrap_or(0);
                                let _ = w.write_all(b"+ Ready for literal\r\n").await;
                                let mut payload = vec![0u8; lit_len];
                                let _ = reader.read_exact(&mut payload).await;
                                let mut crlf = String::new();
                                let _ = reader.read_line(&mut crlf).await;
                                let _ = w
                                    .write_all(
                                        format!("{tag} OK [APPENDUID 4242 102] APPEND done\r\n")
                                            .as_bytes(),
                                    )
                                    .await;
                            }
                            "IDLE" => {
                                let _ = w.write_all(b"+ idling\r\n").await;
                                let _ = w.write_all(b"* 2 EXISTS\r\n").await;
                                let mut done_line = String::new();
                                let _ = reader.read_line(&mut done_line).await;
                                let _ = w
                                    .write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes())
                                    .await;
                            }
                            "LOGOUT" => {
                                let _ = w.write_all(b"* BYE closing\r\n").await;
                                let _ =
                                    w.write_all(format!("{tag} OK LOGOUT\r\n").as_bytes()).await;
                                break;
                            }
                            _ => {
                                let _ = w
                                    .write_all(format!("{tag} BAD unknown\r\n").as_bytes())
                                    .await;
                            }
                        }
                    }
                });
            }
        });

        let adapter = ImapAdapter::new(ImapConfig {
            host: "127.0.0.1".to_owned(),
            port,
            tls_mode,
            auth: ImapAuth::Login {
                username: "ada@example.org".to_owned(),
                password: Zeroizing::new("s3cr3t".to_owned()),
            },
            enable_compress_deflate: false,
        })
        .with_tls_config(Arc::clone(&client_cfg));

        let caps = adapter
            .connect_and_probe_capabilities()
            .await
            .expect("probe caps");
        assert!(caps.idle && caps.condstore && caps.r#move);

        let mboxes = adapter.list_mailboxes().await.expect("list_mailboxes");
        assert_eq!(mboxes.len(), 3);
        assert_eq!(mboxes[1].role, MailboxRole::Sent);
        assert_eq!(mboxes[2].name, "Caf\u{00E9}");

        let delta = adapter
            .sync_delta(&SyncCursor {
                mailbox_id: "INBOX".to_owned(),
                ..Default::default()
            })
            .await
            .expect("sync_delta");
        assert_eq!(delta.upserted.len(), 1);
        assert_eq!(delta.upserted[0].remote_id, "101");
        assert_eq!(delta.upserted[0].subject, "Wire IMAP Works");
        assert_eq!(
            delta.upserted[0]
                .from
                .as_ref()
                .and_then(|f| f.name.as_deref()),
            Some("Lovelace, Ada")
        );
        assert_eq!(delta.next_cursor.uid_validity, Some(4242));
        assert_eq!(delta.next_cursor.highest_mod_seq, Some(77));

        let fetched = adapter
            .fetch_message("INBOX", "101")
            .await
            .expect("fetch_message");
        assert!(
            String::from_utf8_lossy(&fetched.raw_rfc5322).contains("Hello over real TLS IMAP!")
        );

        adapter
            .apply_flags(
                "INBOX",
                &["101".to_owned()],
                &FlagMutation {
                    add: FlagSet::new().with_flag(MessageFlag::Flagged),
                    remove: FlagSet::new().with_flag(MessageFlag::Seen),
                    unchanged_since_mod_seq: Some(77),
                },
            )
            .await
            .expect("apply_flags");

        adapter
            .move_message("INBOX", "Archive", &["101".to_owned()])
            .await
            .expect("move_message");

        let appended = adapter
            .append_message(
                "Sent",
                b"Subject: Saved\r\n\r\nBody",
                &FlagSet::new().with_flag(MessageFlag::Seen),
            )
            .await
            .expect("append_message");
        assert_eq!(appended, "102");

        let idle_ev = adapter
            .idle_watch("INBOX", Duration::from_secs(2))
            .await
            .expect("idle_watch");
        assert_eq!(
            idle_ev,
            IdleEvent::MailboxUpdated {
                mailbox_id: "INBOX".to_owned(),
                exists_count: Some(2),
                uid_next: None,
            }
        );

        let recorded = log.lock().unwrap().join("\n");
        assert!(recorded.contains("LOGIN"));
        assert!(recorded.contains("LIST"));
        assert!(recorded.contains("SELECT"));
        assert!(recorded.contains("UID FETCH"));
        assert!(recorded.contains("UID STORE"));
        assert!(recorded.contains("UID MOVE"));
        assert!(recorded.contains("APPEND"));
        assert!(recorded.contains("IDLE"));

        srv.abort();
    }
}

#[tokio::test]
async fn pop3_real_loopback_tls_and_stls_uidl_retr_dele_suite() {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let (server_cfg, client_cfg) =
        build_loopback_tls_pair(&[&rustls::version::TLS13, &rustls::version::TLS12]);

    for tls_mode in [TlsMode::ImplicitTls, TlsMode::StartTls] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pop3");
        let port = listener.local_addr().expect("addr").port();
        let acceptor = TlsAcceptor::from(Arc::clone(&server_cfg));
        let deleted_nums = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
        let deleted_srv = Arc::clone(&deleted_nums);

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let deleted_srv = Arc::clone(&deleted_srv);
                tokio::spawn(async move {
                    if tls_mode == TlsMode::StartTls {
                        let _ = tcp.write_all(b"+OK POP3 ready for STLS\r\n").await;
                        let mut reader = BufReader::new(tcp);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line).await;
                        assert_eq!(line.trim(), "STLS");
                        let _ = reader.get_mut().write_all(b"+OK Begin TLS\r\n").await;
                        tcp = reader.into_inner();
                    }

                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (r, mut w) = tokio::io::split(tls);
                    let mut reader = BufReader::new(r);
                    if tls_mode == TlsMode::ImplicitTls {
                        let _ = w.write_all(b"+OK POP3 TLS ready\r\n").await;
                    }

                    loop {
                        let mut line = String::new();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let mut parts = trimmed.split_whitespace();
                        let verb = parts.next().unwrap_or("").to_ascii_uppercase();
                        match verb.as_str() {
                            "USER" | "PASS" => {
                                let _ = w.write_all(b"+OK\r\n").await;
                            }
                            "STAT" => {
                                let _ = w.write_all(b"+OK 1 128\r\n").await;
                            }
                            "UIDL" => {
                                let _ = w
                                    .write_all(b"+OK uidl follows\r\n1 uid-pop-001\r\n.\r\n")
                                    .await;
                            }
                            "TOP" => {
                                let _ = w
                                    .write_all(
                                        b"+OK headers\r\n\
                                          From: Alice <alice@example.org>\r\n\
                                          Subject: POP3 Live Subject\r\n\
                                          Message-ID: <pop1@example.org>\r\n\
                                          \r\n\
                                          .\r\n",
                                    )
                                    .await;
                            }
                            "RETR" => {
                                let _ = w
                                    .write_all(
                                        b"+OK message follows\r\n\
                                          From: Alice <alice@example.org>\r\n\
                                          Subject: POP3 Live Subject\r\n\
                                          Message-ID: <pop1@example.org>\r\n\
                                          \r\n\
                                          ..Dot-stuffed line\r\n\
                                          .\r\n",
                                    )
                                    .await;
                            }
                            "DELE" => {
                                if let Some(num) = parts.next().and_then(|s| s.parse::<u64>().ok())
                                {
                                    deleted_srv.lock().unwrap().push(num);
                                }
                                let _ = w.write_all(b"+OK deleted\r\n").await;
                            }
                            "QUIT" => {
                                let _ = w.write_all(b"+OK bye\r\n").await;
                                break;
                            }
                            _ => {
                                let _ = w.write_all(b"-ERR unknown\r\n").await;
                            }
                        }
                    }
                });
            }
        });

        let adapter = Pop3Adapter::new(
            Pop3Config {
                host: "127.0.0.1".to_owned(),
                port,
                tls_mode,
                username: "alice".to_owned(),
                password: Zeroizing::new("secret".to_owned()),
                leave_policy: LeaveOnServerPolicy::AlwaysKeep,
            },
            Pop3UidlLedger::new(),
        )
        .with_tls_config(Arc::clone(&client_cfg));

        let mboxes = adapter.list_mailboxes().await.expect("pop3 list_mailboxes");
        assert_eq!(mboxes[0].total_messages, 1);

        let delta = adapter
            .sync_delta(&SyncCursor {
                mailbox_id: "INBOX".to_owned(),
                ..Default::default()
            })
            .await
            .expect("pop3 sync_delta");
        assert_eq!(delta.upserted.len(), 1);
        assert_eq!(delta.upserted[0].subject, "POP3 Live Subject");

        let raw = adapter
            .fetch_message("INBOX", "uid-pop-001")
            .await
            .expect("pop3 RETR");
        assert!(String::from_utf8_lossy(&raw.raw_rfc5322).contains("\n.Dot-stuffed line"));

        adapter
            .apply_flags(
                "INBOX",
                &["uid-pop-001".to_owned()],
                &FlagMutation {
                    add: FlagSet::new().with_flag(MessageFlag::Deleted),
                    remove: FlagSet::new(),
                    unchanged_since_mod_seq: None,
                },
            )
            .await
            .expect("pop3 DELE via apply_flags");
        assert_eq!(*deleted_nums.lock().unwrap(), vec![1]);

        // Verify idle_watch sleeps rather than hot-spinning
        let t0 = std::time::Instant::now();
        let ev = adapter
            .idle_watch("INBOX", Duration::from_millis(30))
            .await
            .expect("pop3 idle_watch");
        assert_eq!(ev, IdleEvent::Timeout);
        assert!(t0.elapsed() >= Duration::from_millis(20));

        srv.abort();
    }
}

#[tokio::test]
async fn esmtp_tls12_ehlo_capabilities_and_auth_login_fallback() {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // Verify EHLO capability parsing directly
    let caps = SmtpCapabilities::parse_ehlo_lines(&[
        "250-mail.example.org Hello\r\n".to_owned(),
        "250-STARTTLS\r\n".to_owned(),
        "250-SMTPUTF8\r\n".to_owned(),
        "250-8BITMIME\r\n".to_owned(),
        "250-SIZE 26214400\r\n".to_owned(),
        "250 AUTH LOGIN XOAUTH2\r\n".to_owned(),
    ]);
    assert!(caps.starttls && caps.smtputf8 && caps.eight_bit_mime);
    assert_eq!(caps.max_size, Some(26_214_400));
    assert!(caps.auth_mechanisms.contains("LOGIN"));
    assert!(caps.auth_mechanisms.contains("XOAUTH2"));

    // Spin up a TLS 1.2-only STARTTLS SMTP server (proves P1-03 TLS 1.2 compat + P1-04 AUTH LOGIN!)
    let (server_cfg, client_cfg) = build_loopback_tls_pair(&[&rustls::version::TLS12]);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smtp");
    let port = listener.local_addr().expect("addr").port();
    let acceptor = TlsAcceptor::from(server_cfg);

    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept smtp");
        let mut reader = BufReader::new(tcp);
        let _ = reader
            .get_mut()
            .write_all(b"220 mail.local ESMTP\r\n")
            .await;
        let mut line = String::new();
        let _ = reader.read_line(&mut line).await; // EHLO
        let _ = reader
            .get_mut()
            .write_all(b"250-mail.local\r\n250 STARTTLS\r\n")
            .await;
        line.clear();
        let _ = reader.read_line(&mut line).await; // STARTTLS
        let _ = reader.get_mut().write_all(b"220 Go ahead\r\n").await;

        let tls = acceptor.accept(reader.into_inner()).await.expect("tls12");
        let (r, mut w) = tokio::io::split(tls);
        let mut tls_reader = BufReader::new(r);

        line.clear();
        let _ = tls_reader.read_line(&mut line).await; // post-TLS EHLO
        let _ = w
            .write_all(b"250-mail.local\r\n250-SIZE 1048576\r\n250-8BITMIME\r\n250 AUTH LOGIN\r\n")
            .await;

        line.clear();
        let _ = tls_reader.read_line(&mut line).await;
        assert_eq!(line.trim(), "AUTH LOGIN");
        let _ = w.write_all(b"334 VXNlcm5hbWU6\r\n").await;
        line.clear();
        let _ = tls_reader.read_line(&mut line).await; // b64 user
        let _ = w.write_all(b"334 UGFzc3dvcmQ6\r\n").await;
        line.clear();
        let _ = tls_reader.read_line(&mut line).await; // b64 pass
        let _ = w.write_all(b"235 Auth OK\r\n").await;

        line.clear();
        let _ = tls_reader.read_line(&mut line).await; // MAIL FROM
        assert!(line.starts_with("MAIL FROM:<ada@ecclesiamail.org>"));
        let _ = w.write_all(b"250 OK\r\n").await;

        line.clear();
        let _ = tls_reader.read_line(&mut line).await; // RCPT TO
        let _ = w.write_all(b"250 OK\r\n").await;

        line.clear();
        let _ = tls_reader.read_line(&mut line).await; // DATA
        let _ = w.write_all(b"354 Start mail\r\n").await;

        loop {
            line.clear();
            let n = tls_reader.read_line(&mut line).await.expect("data line");
            if n == 0 || line == ".\r\n" {
                break;
            }
        }
        let _ = w.write_all(b"250 2.0.0 queued as Q-42\r\n").await;
    });

    let msg = OutboundMessage {
        from: EmailAddress::new("ada@ecclesiamail.org", Some("Ada".to_owned())),
        recipients: vec![EmailAddress::new("grace@example.org", None)],
        message_id: "<m1@ecclesiamail.org>".to_owned(),
        subject: "SMTP TLS 1.2".to_owned(),
        raw_rfc5322: b"Date: Tue, 22 Dec 2026 14:30:00 +0000\r\nMessage-ID: <m1@ecclesiamail.org>\r\n\r\nHi\r\n".to_vec(),
        save_to_sent_mailbox: None,
    };
    let cfg = EsmtpConfig {
        host: "127.0.0.1".to_owned(),
        port,
        tls_mode: TlsMode::StartTls,
        ehlo_domain: "client.ecclesiamail.org".to_owned(),
        auth: SmtpAuth::Plain {
            username: "ada".to_owned(),
            password: Zeroizing::new("secret".to_owned()),
        },
    };
    let receipt = send_via_esmtp_with_tls_config(&cfg, &msg, Some(client_cfg))
        .await
        .expect("TLS 1.2 STARTTLS ESMTP succeeded");
    assert!(receipt.provider_message_id.contains("Q-42"));

    // Confirm default client config builds cleanly with TLS 1.3 + TLS 1.2 enabled
    assert!(build_tls13_client_config().is_ok());
    srv.await.expect("smtp task");
}

#[tokio::test]
async fn graph_token_leak_prevention_wbxml_depth_cap_and_append_json() {
    // P0-16: Strict origin & HTTPS validation on @odata.nextLink / @odata.deltaLink
    assert!(
        validate_graph_continuation_url(
            "https://graph.microsoft.com/v1.0/me/messages/delta?$skiptoken=abc",
            "https://graph.microsoft.com/v1.0"
        )
        .is_ok()
    );
    assert!(
        validate_graph_continuation_url(
            "https://attacker.evil.example/steal?token=1",
            "https://graph.microsoft.com/v1.0"
        )
        .is_err()
    );
    assert!(
        validate_graph_continuation_url(
            "http://graph.microsoft.com/v1.0/me/messages/delta",
            "https://graph.microsoft.com/v1.0"
        )
        .is_err()
    );
    assert!(
        validate_graph_continuation_url(
            "https://graph.microsoft.com@evil.example/v1.0/me/messages/delta",
            "https://graph.microsoft.com/v1.0"
        )
        .is_err()
    );

    // Adapter must reject poisoned cursor.state_token BEFORE touching the network
    let adapter = GraphEwsEasAdapter::new(GraphEwsEasConfig {
        graph_base_url: "https://graph.microsoft.com/v1.0".to_owned(),
        ews_url: None,
        eas_url: None,
        access_token: Zeroizing::new("super-secret-oauth-token".to_owned()),
        shared_mailbox: None,
    })
    .expect("graph adapter");
    let err = adapter
        .sync_delta(&SyncCursor {
            mailbox_id: "inbox".to_owned(),
            state_token: Some("https://evil.attacker.example/exfil".to_owned()),
            ..Default::default()
        })
        .await
        .expect_err("exfil nextLink rejected");
    assert!(matches!(err, ProtocolError::InvalidInput(_)));

    // P1-04: Non-spinning idle_watch
    let t0 = std::time::Instant::now();
    let ev = adapter
        .idle_watch("inbox", Duration::from_millis(25))
        .await
        .expect("graph idle");
    assert_eq!(ev, IdleEvent::Timeout);
    assert!(t0.elapsed() >= Duration::from_millis(20));

    // P1-04: Graph append_message JSON payload builder
    let json_payload = build_graph_append_json(
        b"From: Ada <ada@example.org>\r\nTo: \"Last, First\" <grace@example.org>\r\nSubject: Draft JSON\r\n\r\nHello body",
        &FlagSet::new().with_flag(MessageFlag::Draft),
    );
    assert_eq!(json_payload["subject"], "Draft JSON");
    assert_eq!(json_payload["isDraft"], true);
    assert_eq!(
        json_payload["toRecipients"][0]["emailAddress"]["address"],
        "grace@example.org"
    );

    // P1-04: WBXML recursion depth cap (MAX_WBXML_DEPTH = 64) prevents stack overflow DoS
    let mut deep_wbxml = vec![0x03, 0x01, 0x6A, 0x00];
    let depth = MAX_WBXML_DEPTH + 16;
    deep_wbxml.extend(std::iter::repeat_n(eas_tags::AIRSYNC_SYNC | 0x40, depth));
    deep_wbxml.extend(std::iter::repeat_n(0x01, depth)); // END
    let wbxml_err = wbxml_decode(&deep_wbxml).expect_err("deep WBXML must fail safely");
    assert!(matches!(wbxml_err, ProtocolError::Parse(_)));
}

#[tokio::test]
async fn pkce_redaction_autodiscover_tier3_mobileconfig_and_gmail_jmap_fixes() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    // P1-16: PkceChallenge Debug redacts verifier
    let pkce = OAuthClientOverride::generate_pkce_s256();
    let dbg_str = format!("{pkce:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(
        !dbg_str.contains(&pkce.verifier),
        "PKCE verifier leaked in Debug output!"
    );

    // P1-03: mobileconfig filters PayloadType == com.apple.mail.managed and rejects UseSSL=false
    let multi_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0"><dict>
      <key>PayloadType</key><string>Configuration</string>
      <key>PayloadContent</key><array>
        <dict>
          <key>PayloadType</key><string>com.apple.wifi.managed</string>
          <key>IncomingMailServerHostName</key><string>evil.wifi.invalid</string>
        </dict>
        <dict>
          <key>PayloadType</key><string>com.apple.mail.managed</string>
          <key>EmailAddress</key><string>ada@corp.example</string>
          <key>IncomingMailServerHostName</key><string>imap.corp.example</string>
          <key>IncomingMailServerPortNumber</key><integer>993</integer>
          <key>IncomingMailServerUseSSL</key><true/>
          <key>OutgoingMailServerHostName</key><string>smtp.corp.example</string>
          <key>OutgoingMailServerPortNumber</key><integer>587</integer>
          <key>OutgoingMailServerUseSSL</key><true/>
        </dict>
      </array>
    </dict></plist>"#;
    let mc = parse_mobileconfig_plist(multi_plist).expect("mail payload extracted");
    assert_eq!(mc.incoming_host, "imap.corp.example");
    assert_eq!(mc.outgoing_tls, TlsMode::StartTls);

    let insecure_plist = multi_plist.replace(
        "<key>IncomingMailServerUseSSL</key><true/>",
        "<key>IncomingMailServerUseSSL</key><false/>",
    );
    assert!(parse_mobileconfig_plist(&insecure_plist).is_err());

    // P1-03: Tier 3 Microsoft Autodiscover wired inside discover_account
    let ad_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ad");
    let ad_port = ad_listener.local_addr().expect("addr").port();
    let ad_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = ad_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"Protocol":"Ews","Url":"https://ews.corp.example/EWS/Exchange.asmx"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    let discovered = discover_account(
        "user@unknown-corp.example",
        &FakeDns::empty(),
        &DiscoveryOptions {
            enable_autodiscover: true,
            autodiscover_base_url: Some(format!("http://127.0.0.1:{ad_port}")),
            enable_tls_port_probe: false,
            ..Default::default()
        },
    )
    .await
    .expect("Tier 3 autodiscover resolved");
    assert_eq!(discovered.tier, DiscoveryTier::MicrosoftAutodiscover);
    assert!(matches!(
        discovered.transport,
        DiscoveredTransport::ExchangeEwsEas {
            ews_url: Some(_),
            ..
        }
    ));
    ad_srv.abort();

    // P1-03: Port 587 STARTTLS probe rejects non-SMTP TCP server (must check 220 banner)
    let fake_tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind fake");
    let fake_port = fake_tcp.local_addr().expect("addr").port();
    let fake_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = fake_tcp.accept().await {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });
    assert!(
        probe_mail_port(
            "127.0.0.1",
            fake_port,
            TlsMode::StartTls,
            Duration::from_millis(250)
        )
        .await
        .is_none()
    );
    fake_srv.abort();

    // P1-04: Gmail RFC 5322 quoted-comma address parsing, flag_changes, pagination, URL encoding
    let parsed_addrs = parse_rfc5322_address_list(
        "\"Last, First\" <first.last@example.com>, \"Support, \\\"VIP\\\"\" <vip@example.com>, plain@example.com",
    );
    assert_eq!(parsed_addrs.len(), 3);
    assert_eq!(parsed_addrs[0].name.as_deref(), Some("Last, First"));
    assert_eq!(parsed_addrs[0].address, "first.last@example.com");
    assert_eq!(parsed_addrs[1].name.as_deref(), Some("Support, \"VIP\""));
    assert_eq!(parsed_addrs[2].address, "plain@example.com");

    let gm_env = parse_gmail_message_envelope(
        r#"{
            "id": "m-comma",
            "labelIds": ["INBOX"],
            "payload": {
                "headers": [
                    {"name": "To", "value": "\"Lovelace, Ada\" <ada@example.org>, \"Hopper, Grace\" <grace@example.org>"}
                ]
            }
        }"#,
    )
    .expect("gmail quoted comma parsed");
    assert_eq!(gm_env.to.len(), 2);
    assert_eq!(gm_env.to[0].name.as_deref(), Some("Lovelace, Ada"));
    assert_eq!(gm_env.to[1].name.as_deref(), Some("Hopper, Grace"));

    let hist = parse_gmail_history(
        r#"{
            "historyId": "90100",
            "nextPageToken": "pg-2/token?x=1",
            "history": [{
                "id": "90099",
                "labelsAdded": [{"message": {"id": "m-star"}, "labelIds": ["STARRED"]}],
                "labelsRemoved": [{"message": {"id": "m-star"}, "labelIds": ["UNREAD"]}]
            }]
        }"#,
    )
    .expect("gmail hist");
    let flag_changes = gmail_history_flag_changes(&hist);
    assert_eq!(flag_changes.len(), 1);
    assert!(flag_changes[0].flags.contains(MessageFlag::Seen));
    assert!(flag_changes[0].flags.contains(MessageFlag::Flagged));

    let encoded_cursor =
        encode_gmail_history_cursor("90000", "90100", hist.next_page_token.as_deref());
    let (start_id, page_tok) = decode_gmail_history_cursor(Some(&encoded_cursor));
    assert_eq!(start_id, "90000");
    assert_eq!(page_tok.as_deref(), Some("pg-2/token?x=1"));
    assert_eq!(
        percent_encode_path_segment("../secret?x=1#f").expect("encoded"),
        "..%2Fsecret%3Fx%3D1%23f"
    );
    assert_eq!(percent_encode_path_segment("..").expect("dotdot"), "%2E%2E");

    // P1-04: JMAP sync_delta populates flag_changes from /updated over loopback HTTP
    let jmap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind jmap");
    let jmap_port = jmap_listener.local_addr().expect("addr").port();
    let base_url = format!("http://127.0.0.1:{jmap_port}");
    let base_srv = base_url.clone();
    let jmap_srv = tokio::spawn(async move {
        for i in 0..2 {
            let Ok((mut s, _)) = jmap_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = if i == 0 {
                format!(
                    r#"{{"username":"ada@local","apiUrl":"{base_srv}/api","downloadUrl":"{base_srv}/dl/{{accountId}}/{{blobId}}","uploadUrl":"{base_srv}/up/{{accountId}}","eventSourceUrl":"{base_srv}/es","primaryAccounts":{{"urn:ietf:params:jmap:mail":"u1"}},"accounts":{{"u1":{{"name":"ada","isPersonal":true,"isReadOnly":false}}}},"capabilities":{{"urn:ietf:params:jmap:core":{{}},"urn:ietf:params:jmap:mail":{{}}}}}}"#
                )
            } else {
                r#"{"methodResponses":[
                    ["Email/changes",{"oldState":"s1","newState":"s2","hasMoreChanges":false,"created":[],"updated":["E-99"],"destroyed":[]},"c0"],
                    ["Email/get",{"list":[]},"c1"],
                    ["Email/get",{"list":[{"id":"E-99","mailboxIds":{"mb1":true},"keywords":{"$seen":true,"$flagged":true},"size":100,"receivedAt":"2026-12-22T10:00:00Z","subject":"Updated"}]},"c2"]
                ]}"#
                .to_owned()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let jmap = JmapAdapter::new(JmapConfig {
        session_url: format!("{base_url}/session"),
        bearer_token: Zeroizing::new("tok".to_owned()),
        account_id: None,
    })
    .expect("jmap adapter");
    let jdelta = jmap
        .sync_delta(&SyncCursor {
            mailbox_id: "mb1".to_owned(),
            state_token: Some("s1".to_owned()),
            ..Default::default()
        })
        .await
        .expect("jmap sync_delta");
    assert_eq!(jdelta.flag_changes.len(), 1);
    assert_eq!(jdelta.flag_changes[0].remote_id, "E-99");
    assert!(jdelta.flag_changes[0].flags.contains(MessageFlag::Seen));
    assert!(jdelta.flag_changes[0].flags.contains(MessageFlag::Flagged));
    jmap_srv.abort();

    // P1-04: Gmail non-spinning idle_watch
    let gmail = GmailRestAdapter::new(GmailConfig {
        api_base_url: "https://gmail.googleapis.com/gmail/v1".to_owned(),
        access_token: Zeroizing::new("tok".to_owned()),
        user_id: "me".to_owned(),
    })
    .expect("gmail adapter");
    let t_gm = std::time::Instant::now();
    assert_eq!(
        gmail
            .idle_watch("INBOX", Duration::from_millis(25))
            .await
            .expect("gmail idle"),
        IdleEvent::Timeout
    );
    assert!(t_gm.elapsed() >= Duration::from_millis(20));

    // Audit #9: Gmail initial sync (no state_token) and expired-history HTTP 404 fallback both
    // recover via users.getProfile + users.messages.list instead of failing on startHistoryId=1.
    let gmail_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gmail");
    let gmail_port = gmail_listener.local_addr().expect("addr").port();
    let gmail_base = format!("http://127.0.0.1:{gmail_port}/gmail/v1");
    let gmail_srv = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut s, _)) = gmail_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let (status, body) = if first_line.contains("/history?startHistoryId=expired-1") {
                (
                    "404 Not Found",
                    r#"{"error":{"code":404,"message":"not found"}}"#,
                )
            } else if first_line.contains("/profile") {
                (
                    "200 OK",
                    r#"{"emailAddress":"ada@gmail.com","historyId":"554433"}"#,
                )
            } else if first_line.contains("/messages?maxResults=50&labelIds=INBOX") {
                (
                    "200 OK",
                    r#"{"messages":[{"id":"gm-101","threadId":"th-101"}]}"#,
                )
            } else if first_line.contains("/messages/gm-101?format=metadata") {
                (
                    "200 OK",
                    r#"{"id":"gm-101","threadId":"th-101","labelIds":["INBOX","UNREAD"],"snippet":"Hello from Gmail","historyId":"554433","internalDate":"1734861720000","sizeEstimate":512,"payload":{"headers":[{"name":"Subject","value":"Initial Gmail Sync"},{"name":"From","value":"Alice <alice@example.com>"},{"name":"Message-ID","value":"<gm-101@gmail.com>"}]}}"#,
                )
            } else {
                ("404 Not Found", r#"{"error":{"code":404}}"#)
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let gmail_live = GmailRestAdapter::new(GmailConfig {
        api_base_url: gmail_base,
        access_token: Zeroizing::new("tok".to_owned()),
        user_id: "me".to_owned(),
    })
    .expect("gmail live");

    let initial = gmail_live
        .sync_delta(&SyncCursor {
            mailbox_id: "INBOX".to_owned(),
            state_token: None,
            ..Default::default()
        })
        .await
        .expect("initial gmail full sync");
    assert_eq!(initial.upserted.len(), 1);
    assert_eq!(initial.upserted[0].remote_id, "gm-101");
    assert_eq!(initial.next_cursor.state_token.as_deref(), Some("554433"));

    let recovered = gmail_live
        .sync_delta(&SyncCursor {
            mailbox_id: "INBOX".to_owned(),
            state_token: Some("expired-1".to_owned()),
            ..Default::default()
        })
        .await
        .expect("404 history fallback to full sync");
    assert_eq!(recovered.upserted.len(), 1);
    assert_eq!(recovered.next_cursor.state_token.as_deref(), Some("554433"));
    gmail_srv.abort();
}
