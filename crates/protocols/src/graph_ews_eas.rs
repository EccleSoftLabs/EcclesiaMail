//! Microsoft Graph Mail API v1.0 (`deltaLink` pagination & Shared Mailboxes),
//! Exchange Web Services (EWS) SOAP XML builder/parser, and Exchange ActiveSync (EAS) WBXML 1.3 codec.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    BoxFuture, EmailAddress, EmailProvider, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    parse_rfc5322_headers_to_envelope, percent_encode_path_segment, validate_same_origin_url,
};

/// Default Microsoft Graph v1.0 base URL.
pub const DEFAULT_GRAPH_API_BASE: &str = "https://graph.microsoft.com/v1.0";

/// Maximum nested element depth permitted while encoding or decoding EAS WBXML 1.3 trees.
pub const MAX_WBXML_DEPTH: usize = 64;

/// Validates that a server-supplied Graph continuation URL (`@odata.nextLink` / `@odata.deltaLink`)
/// uses `https` (or matches a loopback test origin) and matches the configured `graph_base_url`
/// origin before attaching `Authorization: Bearer` credentials.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] on scheme downgrade, embedded credentials, or host mismatch.
pub fn validate_graph_continuation_url(
    candidate: &str,
    graph_base_url: &str,
) -> ProtocolResult<url::Url> {
    validate_same_origin_url(candidate, graph_base_url)
}

/// Builds a Microsoft Graph JSON message creation payload for `POST /mailFolders/{id}/messages`
/// from raw RFC 5322 bytes and initial [`FlagSet`].
#[must_use]
pub fn build_graph_append_json(raw_rfc5322: &[u8], flags: &FlagSet) -> Value {
    let env = parse_rfc5322_headers_to_envelope(
        raw_rfc5322,
        "draft".to_owned(),
        None,
        "drafts",
        flags.clone(),
        None,
        raw_rfc5322.len() as u64,
    );
    let raw_text = String::from_utf8_lossy(raw_rfc5322);
    let body_content = raw_text
        .split_once("\r\n\r\n")
        .or_else(|| raw_text.split_once("\n\n"))
        .map_or(raw_text.as_ref(), |(_, b)| b)
        .to_owned();

    let encode_recips = |list: &[EmailAddress]| -> Vec<Value> {
        list.iter()
            .map(|a| {
                json!({
                    "emailAddress": {
                        "address": a.address,
                        "name": a.name.clone().unwrap_or_default()
                    }
                })
            })
            .collect()
    };

    let mut msg = json!({
        "subject": env.subject,
        "body": {
            "contentType": "Text",
            "content": body_content
        },
        "toRecipients": encode_recips(&env.to),
        "ccRecipients": encode_recips(&env.cc),
        "isRead": flags.contains(MessageFlag::Seen),
        "isDraft": flags.contains(MessageFlag::Draft),
    });
    if let Some(ref from) = env.from
        && let Some(obj) = msg.as_object_mut()
    {
        obj.insert(
            "from".to_owned(),
            json!({
                "emailAddress": {
                    "address": from.address,
                    "name": from.name.clone().unwrap_or_default()
                }
            }),
        );
    }
    if flags.contains(MessageFlag::Flagged)
        && let Some(obj) = msg.as_object_mut()
    {
        obj.insert("flag".to_owned(), json!({ "flagStatus": "flagged" }));
    }
    msg
}

/// Configuration for [`GraphEwsEasAdapter`].
#[derive(Clone)]
pub struct GraphEwsEasConfig {
    /// Microsoft Graph API base URL (defaults to [`DEFAULT_GRAPH_API_BASE`]).
    pub graph_base_url: String,
    /// Optional on-premises EWS SOAP URL.
    pub ews_url: Option<String>,
    /// Optional Exchange ActiveSync endpoint URL.
    pub eas_url: Option<String>,
    /// OAuth2 bearer access token (zeroized on drop).
    pub access_token: Zeroizing<String>,
    /// Optional delegated / shared mailbox UPN (routes `/users/{shared}/...` instead of `/me/...`).
    pub shared_mailbox: Option<String>,
}

impl std::fmt::Debug for GraphEwsEasConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphEwsEasConfig")
            .field("graph_base_url", &self.graph_base_url)
            .field("ews_url", &self.ews_url)
            .field("eas_url", &self.eas_url)
            .field("access_token", &"[REDACTED]")
            .field("shared_mailbox", &self.shared_mailbox)
            .finish()
    }
}

/// Parsed page from a Microsoft Graph `/messages/delta` endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphDeltaPage {
    /// Upserted message envelopes in this page.
    pub upserted: Vec<MessageEnvelope>,
    /// IDs marked with `@removed` in this delta page.
    pub removed_ids: Vec<String>,
    /// Continuation URL if additional pages remain (`@odata.nextLink`).
    pub next_link: Option<String>,
    /// Final delta checkpoint URL to store (`@odata.deltaLink`).
    pub delta_link: Option<String>,
}

/// Parses a Microsoft Graph `mailFolders` response JSON into [`Mailbox`] records.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the JSON is invalid.
pub fn parse_graph_folders(
    json_str: &str,
    shared_mailbox: Option<&str>,
) -> ProtocolResult<Vec<Mailbox>> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("graph folders json: {err}")))?;
    let Some(arr) = root["value"].as_array() else {
        return Ok(Vec::new());
    };
    let mut folders = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item["id"].as_str().unwrap_or_default().to_owned();
        let name = item["displayName"].as_str().unwrap_or(&id).to_owned();
        let role = match name.to_ascii_lowercase().as_str() {
            "inbox" => MailboxRole::Inbox,
            "sent items" => MailboxRole::Sent,
            "drafts" => MailboxRole::Drafts,
            "archive" => MailboxRole::Archive,
            "deleted items" => MailboxRole::Trash,
            "junk email" => MailboxRole::Spam,
            _ => MailboxRole::Custom,
        };
        folders.push(Mailbox {
            id,
            name,
            delimiter: Some('/'),
            role,
            uid_validity: None,
            uid_next: None,
            highest_mod_seq: None,
            total_messages: item["totalItemCount"].as_u64().unwrap_or(0),
            unread_messages: item["unreadItemCount"].as_u64().unwrap_or(0),
            selectable: true,
            delegated_owner: shared_mailbox.map(str::to_owned),
        });
    }
    Ok(folders)
}

/// Parses a Microsoft Graph `/messages/delta` JSON page including `@odata.nextLink`,
/// `@odata.deltaLink`, and `@removed` deletions.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the JSON is invalid.
pub fn parse_graph_delta_page(json_str: &str) -> ProtocolResult<GraphDeltaPage> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("graph delta json: {err}")))?;
    let next_link = root["@odata.nextLink"].as_str().map(str::to_owned);
    let delta_link = root["@odata.deltaLink"].as_str().map(str::to_owned);

    let mut page = GraphDeltaPage {
        upserted: Vec::new(),
        removed_ids: Vec::new(),
        next_link,
        delta_link,
    };

    if let Some(items) = root["value"].as_array() {
        for item in items {
            let id = item["id"].as_str().unwrap_or_default().to_owned();
            if id.is_empty() {
                continue;
            }
            if !item["@removed"].is_null() {
                page.removed_ids.push(id);
                continue;
            }
            let mut mailbox_ids = BTreeSet::new();
            if let Some(pf) = item["parentFolderId"].as_str() {
                mailbox_ids.insert(pf.to_owned());
            }
            let mut flags = FlagSet::new();
            if item["isRead"].as_bool() == Some(true) {
                flags.standard.insert(MessageFlag::Seen);
            }
            if item["flag"]["flagStatus"].as_str() == Some("flagged") {
                flags.standard.insert(MessageFlag::Flagged);
            }
            if item["isDraft"].as_bool() == Some(true) {
                flags.standard.insert(MessageFlag::Draft);
            }

            let from = parse_graph_recipient(&item["from"]);
            let to = item["toRecipients"]
                .as_array()
                .map(|a| a.iter().filter_map(parse_graph_recipient).collect())
                .unwrap_or_default();
            let cc = item["ccRecipients"]
                .as_array()
                .map(|a| a.iter().filter_map(parse_graph_recipient).collect())
                .unwrap_or_default();

            let canonical_msg_id = item["internetMessageId"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("graph:{id}"));
            let date = item["receivedDateTime"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(Utc::now);

            page.upserted.push(MessageEnvelope {
                remote_id: id,
                remote_uid: None,
                canonical_msg_id,
                remote_thread_id: item["conversationId"].as_str().map(str::to_owned),
                mailbox_ids,
                from,
                to,
                cc,
                subject: item["subject"].as_str().unwrap_or_default().to_owned(),
                date,
                snippet: item["bodyPreview"].as_str().map(str::to_owned),
                flags,
                size_bytes: 0,
                mod_seq: None,
                in_reply_to: None,
                references: Vec::new(),
                has_attachments: item["hasAttachments"].as_bool().unwrap_or(false),
            });
        }
    }

    Ok(page)
}

fn parse_graph_recipient(val: &Value) -> Option<EmailAddress> {
    let ea = &val["emailAddress"];
    let address = ea["address"].as_str()?;
    let name = ea["name"].as_str().map(str::to_owned);
    Some(EmailAddress::new(address, name))
}

/// Builds a Microsoft Graph MIME `sendMail` payload (Base64-encoded RFC 5322 `text/plain` body).
#[must_use]
pub fn encode_graph_mime_sendmail(raw_rfc5322: &[u8]) -> String {
    STANDARD.encode(raw_rfc5322)
}

// ---------------------------------------------------------------------------
// Exchange Web Services (EWS) SOAP 1.1 XML Builder & Parser
// ---------------------------------------------------------------------------

/// Builds an Exchange EWS `SyncFolderItems` SOAP 1.1 XML envelope.
#[must_use]
pub fn build_ews_sync_folder_items_soap(
    folder_id: &str,
    sync_state: Option<&str>,
    max_changes: u32,
) -> String {
    let escaped_folder = xml_escape(folder_id);
    let state_elem = match sync_state {
        Some(s) if !s.is_empty() => format!("<m:SyncState>{}</m:SyncState>", xml_escape(s)),
        _ => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" \
xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\" \
xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\">\
<soap:Header><t:RequestServerVersion Version=\"Exchange2016\"/></soap:Header>\
<soap:Body><m:SyncFolderItems>\
<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
<t:AdditionalProperties>\
<t:FieldURI FieldURI=\"item:Subject\"/>\
<t:FieldURI FieldURI=\"message:IsRead\"/>\
<t:FieldURI FieldURI=\"message:InternetMessageId\"/>\
</t:AdditionalProperties></m:ItemShape>\
<m:SyncFolderId><t:DistinguishedFolderId Id=\"{escaped_folder}\"/></m:SyncFolderId>\
{state_elem}\
<m:MaxChangesReturned>{max_changes}</m:MaxChangesReturned>\
</m:SyncFolderItems></soap:Body></soap:Envelope>"
    )
}

/// Builds an Exchange EWS `CreateItem` SOAP 1.1 XML envelope sending a base64 MIME message.
#[must_use]
pub fn build_ews_send_mime_soap(raw_rfc5322: &[u8]) -> String {
    let mime_b64 = STANDARD.encode(raw_rfc5322);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" \
xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\" \
xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\">\
<soap:Header><t:RequestServerVersion Version=\"Exchange2016\"/></soap:Header>\
<soap:Body><m:CreateItem MessageDisposition=\"SendAndSaveCopy\">\
<m:Items><t:Message><t:MimeContent CharacterSet=\"UTF-8\">{mime_b64}</t:MimeContent></t:Message></m:Items>\
</m:CreateItem></soap:Body></soap:Envelope>"
    )
}

/// Single change entry parsed from an EWS `SyncFolderItemsResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum EwsSyncChange {
    /// Newly created item.
    Create {
        /// EWS `ItemId`.
        item_id: String,
        /// Optional subject.
        subject: String,
        /// Read state.
        is_read: bool,
    },
    /// Updated item.
    Update {
        /// EWS `ItemId`.
        item_id: String,
        /// Updated read state.
        is_read: bool,
    },
    /// Deleted item.
    Delete {
        /// Deleted EWS `ItemId`.
        item_id: String,
    },
    /// Read flag change event.
    ReadFlagChange {
        /// Target EWS `ItemId`.
        item_id: String,
        /// New read flag value.
        is_read: bool,
    },
}

/// Parsed EWS `SyncFolderItemsResponse` document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EwsSyncResponse {
    /// New opaque `SyncState` token.
    pub sync_state: String,
    /// `true` when no further sync pages remain.
    pub includes_last_item: bool,
    /// Ordered change events.
    pub changes: Vec<EwsSyncChange>,
}

/// Parses an Exchange EWS `SyncFolderItemsResponse` SOAP XML document.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if XML parsing fails or `SyncState` is missing.
pub fn parse_ews_sync_folder_items_soap(xml: &str) -> ProtocolResult<EwsSyncResponse> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut resp = EwsSyncResponse::default();
    let mut current_tag = String::new();
    let mut change_kind: Option<String> = None;
    let mut item_id = String::new();
    let mut subject = String::new();
    let mut is_read = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().as_ref().to_owned();
                if matches!(
                    local.as_str(),
                    "Create" | "Update" | "Delete" | "ReadFlagChange"
                ) {
                    change_kind = Some(local.clone());
                    item_id.clear();
                    subject.clear();
                    is_read = false;
                }
                if local == "ItemId" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "Id" {
                            item_id = attr.value.into_owned();
                        }
                    }
                }
                current_tag = local;
            }
            Ok(Event::Empty(e)) => {
                let local_name = e.local_name();
                let local = local_name.as_ref();
                if local == "ItemId" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "Id" {
                            item_id = attr.value.into_owned();
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let raw = e.xml10_content();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| ProtocolError::Parse(format!("ews xml text: {err}")))?
                    .into_owned();
                match current_tag.as_str() {
                    "SyncState" => resp.sync_state = text,
                    "IncludesLastItemInRange" => {
                        resp.includes_last_item = text.eq_ignore_ascii_case("true");
                    }
                    "Subject" => subject = text,
                    "IsRead" => is_read = text.eq_ignore_ascii_case("true"),
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let local_name = e.local_name();
                let local = local_name.as_ref();
                if change_kind.as_deref() == Some(local) {
                    let change = match local {
                        "Create" => Some(EwsSyncChange::Create {
                            item_id: std::mem::take(&mut item_id),
                            subject: std::mem::take(&mut subject),
                            is_read,
                        }),
                        "Update" => Some(EwsSyncChange::Update {
                            item_id: std::mem::take(&mut item_id),
                            is_read,
                        }),
                        "Delete" => Some(EwsSyncChange::Delete {
                            item_id: std::mem::take(&mut item_id),
                        }),
                        "ReadFlagChange" => Some(EwsSyncChange::ReadFlagChange {
                            item_id: std::mem::take(&mut item_id),
                            is_read,
                        }),
                        _ => None,
                    };
                    if let Some(c) = change {
                        resp.changes.push(c);
                    }
                    change_kind = None;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(ProtocolError::Parse(format!("ews soap xml error: {err}"))),
            _ => {}
        }
    }

    if resp.sync_state.is_empty() {
        return Err(ProtocolError::Parse(
            "EWS SyncFolderItemsResponse missing SyncState".to_owned(),
        ));
    }
    Ok(resp)
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ---------------------------------------------------------------------------
// Exchange ActiveSync (EAS) WBXML 1.3 Binary Encoder & Decoder (MS-ASWBXML)
// ---------------------------------------------------------------------------

const WBXML_SWITCH_PAGE: u8 = 0x00;
const WBXML_END: u8 = 0x01;
const WBXML_STR_I: u8 = 0x03;
const WBXML_VERSION_1_3: u8 = 0x03;
const WBXML_PUBLIC_ID_UNKNOWN: u8 = 0x01;
const WBXML_CHARSET_UTF8: u8 = 0x6A;

/// MS-ASWBXML ActiveSync code page identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[non_exhaustive]
pub enum EasCodePage {
    /// Code page 0: `AirSync`.
    AirSync = 0x00,
    /// Code page 2: `Email`.
    Email = 0x02,
    /// Code page 7: `FolderHierarchy`.
    FolderHierarchy = 0x07,
}

impl TryFrom<u8> for EasCodePage {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::AirSync),
            0x02 => Ok(Self::Email),
            0x07 => Ok(Self::FolderHierarchy),
            other => Err(ProtocolError::Parse(format!(
                "unsupported EAS WBXML code page 0x{other:02X}"
            ))),
        }
    }
}

/// Tree node representing an Exchange ActiveSync WBXML 1.3 element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WbxmlElement {
    /// Code page owning `tag`.
    pub page: EasCodePage,
    /// Tag token ID (`0x05..=0x3F`, without content/attribute flags).
    pub tag: u8,
    /// Optional inline UTF-8 text content (`STR_I`).
    pub text: Option<String>,
    /// Nested child WBXML elements.
    pub children: Vec<WbxmlElement>,
}

impl WbxmlElement {
    /// Creates a leaf WBXML element containing inline text.
    #[must_use]
    pub fn text_node(page: EasCodePage, tag: u8, text: impl Into<String>) -> Self {
        Self {
            page,
            tag,
            text: Some(text.into()),
            children: Vec::new(),
        }
    }

    /// Creates a container WBXML element with child elements.
    #[must_use]
    pub fn container(page: EasCodePage, tag: u8, children: Vec<WbxmlElement>) -> Self {
        Self {
            page,
            tag,
            text: None,
            children,
        }
    }
}

/// Common AirSync (page 0x00) WBXML tag constants per MS-ASWBXML.
pub mod eas_tags {
    /// AirSync `Sync` (`0x05`).
    pub const AIRSYNC_SYNC: u8 = 0x05;
    /// AirSync `Collections` (`0x1C`).
    pub const AIRSYNC_COLLECTIONS: u8 = 0x1C;
    /// AirSync `Collection` (`0x0F`).
    pub const AIRSYNC_COLLECTION: u8 = 0x0F;
    /// AirSync `SyncKey` (`0x0B`).
    pub const AIRSYNC_SYNC_KEY: u8 = 0x0B;
    /// AirSync `CollectionId` (`0x12`).
    pub const AIRSYNC_COLLECTION_ID: u8 = 0x12;
    /// AirSync `Commands` (`0x16`).
    pub const AIRSYNC_COMMANDS: u8 = 0x16;
    /// AirSync `Add` (`0x07`).
    pub const AIRSYNC_ADD: u8 = 0x07;
    /// AirSync `ServerId` (`0x0D`).
    pub const AIRSYNC_SERVER_ID: u8 = 0x0D;
    /// AirSync `ApplicationData` (`0x1D`).
    pub const AIRSYNC_APPLICATION_DATA: u8 = 0x1D;
    /// Email (page 0x02) `Subject` (`0x14`).
    pub const EMAIL_SUBJECT: u8 = 0x14;
    /// Email (page 0x02) `From` (`0x18`).
    pub const EMAIL_FROM: u8 = 0x18;
    /// Email (page 0x02) `Read` (`0x15`).
    pub const EMAIL_READ: u8 = 0x15;
    /// FolderHierarchy (page 0x07) `FolderSync` (`0x16`).
    pub const FOLDER_SYNC: u8 = 0x16;
    /// FolderHierarchy (page 0x07) `SyncKey` (`0x12`).
    pub const FOLDER_SYNC_KEY: u8 = 0x12;
}

/// Encodes a [`WbxmlElement`] root into a compliant MS-ASWBXML 1.3 binary document.
///
/// Enforces a maximum nesting depth of [`MAX_WBXML_DEPTH`] (`64`) to prevent stack exhaustion.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if any tag exceeds `0x3F`, nesting exceeds
/// [`MAX_WBXML_DEPTH`], or text contains NUL bytes.
pub fn wbxml_encode(root: &WbxmlElement) -> ProtocolResult<Vec<u8>> {
    let mut buf = vec![
        WBXML_VERSION_1_3,
        WBXML_PUBLIC_ID_UNKNOWN,
        WBXML_CHARSET_UTF8,
        0x00, // string table length = 0
    ];
    let mut active_page = EasCodePage::AirSync;
    encode_wbxml_elem(root, &mut active_page, &mut buf, 0)?;
    Ok(buf)
}

fn encode_wbxml_elem(
    elem: &WbxmlElement,
    active_page: &mut EasCodePage,
    out: &mut Vec<u8>,
    depth: usize,
) -> ProtocolResult<()> {
    if depth >= MAX_WBXML_DEPTH {
        return Err(ProtocolError::InvalidInput(format!(
            "WBXML element nesting exceeded maximum depth {MAX_WBXML_DEPTH}"
        )));
    }
    if elem.tag > 0x3F || elem.tag < 0x05 {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid WBXML tag id 0x{:02X}",
            elem.tag
        )));
    }
    if *active_page != elem.page {
        out.push(WBXML_SWITCH_PAGE);
        out.push(elem.page as u8);
        *active_page = elem.page;
    }
    let has_content = elem.text.is_some() || !elem.children.is_empty();
    let tag_byte = if has_content {
        elem.tag | 0x40
    } else {
        elem.tag
    };
    out.push(tag_byte);
    if has_content {
        if let Some(ref text) = elem.text {
            if text.as_bytes().contains(&0) {
                return Err(ProtocolError::InvalidInput(
                    "WBXML inline string cannot contain NUL byte".to_owned(),
                ));
            }
            out.push(WBXML_STR_I);
            out.extend_from_slice(text.as_bytes());
            out.push(0x00);
        }
        for child in &elem.children {
            encode_wbxml_elem(child, active_page, out, depth + 1)?;
        }
        out.push(WBXML_END);
    }
    Ok(())
}

/// Decodes an MS-ASWBXML 1.3 binary document into a [`WbxmlElement`] tree.
///
/// Enforces a maximum nesting depth of [`MAX_WBXML_DEPTH`] (`64`) to defend against
/// deeply nested adversarial payloads causing stack overflow DoS.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the header is truncated, malformed, unbalanced,
/// or exceeds [`MAX_WBXML_DEPTH`].
pub fn wbxml_decode(bytes: &[u8]) -> ProtocolResult<WbxmlElement> {
    if bytes.len() < 4 {
        return Err(ProtocolError::Parse(
            "WBXML payload shorter than 4-byte header".to_owned(),
        ));
    }
    if bytes[0] != WBXML_VERSION_1_3 {
        return Err(ProtocolError::Parse(format!(
            "unsupported WBXML version 0x{:02X}",
            bytes[0]
        )));
    }
    let mut pos = 1usize;
    let _public_id = read_mb_u32(bytes, &mut pos)?;
    let _charset = read_mb_u32(bytes, &mut pos)?;
    let strtbl_len = read_mb_u32(bytes, &mut pos)? as usize;
    pos = pos
        .checked_add(strtbl_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| ProtocolError::Parse("WBXML string table out of bounds".to_owned()))?;

    let mut active_page = EasCodePage::AirSync;
    decode_wbxml_elem(bytes, &mut pos, &mut active_page, 0)
}

fn read_mb_u32(bytes: &[u8], pos: &mut usize) -> ProtocolResult<u32> {
    let mut acc = 0u32;
    for _ in 0..5 {
        let &b = bytes
            .get(*pos)
            .ok_or_else(|| ProtocolError::Parse("truncated WBXML mb_u_int32".to_owned()))?;
        *pos += 1;
        acc = (acc << 7) | u32::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Ok(acc);
        }
    }
    Err(ProtocolError::Parse(
        "WBXML mb_u_int32 exceeded 5 octets".to_owned(),
    ))
}

fn decode_wbxml_elem(
    bytes: &[u8],
    pos: &mut usize,
    active_page: &mut EasCodePage,
    depth: usize,
) -> ProtocolResult<WbxmlElement> {
    if depth >= MAX_WBXML_DEPTH {
        return Err(ProtocolError::Parse(format!(
            "WBXML nesting depth exceeded safety limit {MAX_WBXML_DEPTH}"
        )));
    }

    while *pos < bytes.len() && bytes[*pos] == WBXML_SWITCH_PAGE {
        *pos += 1;
        let page_byte = *bytes
            .get(*pos)
            .ok_or_else(|| ProtocolError::Parse("truncated WBXML SWITCH_PAGE".to_owned()))?;
        *pos += 1;
        *active_page = EasCodePage::try_from(page_byte)?;
    }

    let token = *bytes
        .get(*pos)
        .ok_or_else(|| ProtocolError::Parse("unexpected EOF reading WBXML element".to_owned()))?;
    *pos += 1;

    let has_content = (token & 0x40) != 0;
    let tag = token & 0x3F;
    let page = *active_page;
    let mut text = None;
    let mut children = Vec::new();

    if has_content {
        loop {
            let next = *bytes
                .get(*pos)
                .ok_or_else(|| ProtocolError::Parse("unclosed WBXML element".to_owned()))?;
            match next {
                WBXML_END => {
                    *pos += 1;
                    break;
                }
                WBXML_SWITCH_PAGE => {
                    *pos += 1;
                    let page_byte = *bytes.get(*pos).ok_or_else(|| {
                        ProtocolError::Parse("truncated WBXML SWITCH_PAGE".to_owned())
                    })?;
                    *pos += 1;
                    *active_page = EasCodePage::try_from(page_byte)?;
                }
                WBXML_STR_I => {
                    *pos += 1;
                    let start = *pos;
                    while *pos < bytes.len() && bytes[*pos] != 0x00 {
                        *pos += 1;
                    }
                    if *pos >= bytes.len() {
                        return Err(ProtocolError::Parse(
                            "unterminated WBXML inline string".to_owned(),
                        ));
                    }
                    let s = std::str::from_utf8(&bytes[start..*pos]).map_err(|err| {
                        ProtocolError::Parse(format!("invalid UTF-8 in WBXML STR_I: {err}"))
                    })?;
                    *pos += 1; // consume NUL
                    text = Some(s.to_owned());
                }
                _ => {
                    let child = decode_wbxml_elem(bytes, pos, active_page, depth + 1)?;
                    children.push(child);
                }
            }
        }
    }

    Ok(WbxmlElement {
        page,
        tag,
        text,
        children,
    })
}

/// Microsoft Graph + Exchange EWS/EAS [`EmailProvider`] adapter.
#[derive(Clone)]
pub struct GraphEwsEasAdapter {
    config: GraphEwsEasConfig,
    http: Arc<reqwest::Client>,
}

impl std::fmt::Debug for GraphEwsEasAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphEwsEasAdapter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GraphEwsEasAdapter {
    /// Creates a new [`GraphEwsEasAdapter`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the HTTP client fails to initialize.
    pub fn new(config: GraphEwsEasConfig) -> ProtocolResult<Self> {
        crate::discovery::ensure_rustls_ring_provider();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| ProtocolError::Transport(format!("graph http init: {err}")))?;
        Ok(Self {
            config,
            http: Arc::new(http),
        })
    }

    /// Computes the Graph mailbox prefix (`/me` or `/users/{shared_mailbox}`), percent-encoding
    /// any special characters in the shared mailbox identifier.
    #[must_use]
    pub fn mailbox_root_url(&self) -> String {
        let base = self.config.graph_base_url.trim_end_matches('/');
        match &self.config.shared_mailbox {
            Some(shared) if !shared.is_empty() => {
                let encoded = percent_encode_path_segment(shared)
                    .unwrap_or_else(|_| crate::percent_encode_query_value(shared));
                format!("{base}/users/{encoded}")
            }
            _ => format!("{base}/me"),
        }
    }

    fn mailbox_root_url_checked(&self) -> ProtocolResult<String> {
        let base = self.config.graph_base_url.trim_end_matches('/');
        match &self.config.shared_mailbox {
            Some(shared) if !shared.is_empty() => {
                let encoded = percent_encode_path_segment(shared)?;
                Ok(format!("{base}/users/{encoded}"))
            }
            _ => Ok(format!("{base}/me")),
        }
    }
}

fn check_graph_status(status: u16) -> ProtocolResult<()> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(ProtocolError::AuthenticationFailed(format!(
            "microsoft graph auth rejected: HTTP {status}"
        ))),
        404 => Err(ProtocolError::NotFound(
            "microsoft graph resource not found".to_owned(),
        )),
        429 => Err(ProtocolError::RateLimited {
            message: "microsoft graph throttled request (HTTP 429)".to_owned(),
            retry_after: Some(Duration::from_secs(10)),
        }),
        other => Err(ProtocolError::Transport(format!(
            "microsoft graph returned HTTP {other}"
        ))),
    }
}

impl EmailProvider for GraphEwsEasAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "ms-graph".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: false,
            supports_server_search: true,
            supports_delegation: true,
            supports_native_send: true,
            max_message_bytes: Some(35 * 1024 * 1024),
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async move {
            let url = format!("{}/mailFolders?$top=100", self.mailbox_root_url_checked()?);
            let resp = self
                .http
                .get(&url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph folders GET: {err}")))?;
            check_graph_status(resp.status().as_u16())?;
            let body = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph folders body: {err}")))?;
            parse_graph_folders(&body, self.config.shared_mailbox.as_deref())
        })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let cursor = cursor.clone();
        Box::pin(async move {
            let url = match cursor.state_token.as_deref() {
                Some(link) => {
                    validate_graph_continuation_url(link, &self.config.graph_base_url)?;
                    link.to_owned()
                }
                None => {
                    let encoded_mb = percent_encode_path_segment(&cursor.mailbox_id)?;
                    format!(
                        "{}/mailFolders/{encoded_mb}/messages/delta",
                        self.mailbox_root_url_checked()?
                    )
                }
            };
            let resp = self
                .http
                .get(&url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph delta GET: {err}")))?;
            check_graph_status(resp.status().as_u16())?;
            let body = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph delta body: {err}")))?;
            let page = parse_graph_delta_page(&body)?;
            if let Some(ref next) = page.next_link {
                validate_graph_continuation_url(next, &self.config.graph_base_url)?;
            }
            if let Some(ref delta_link) = page.delta_link {
                validate_graph_continuation_url(delta_link, &self.config.graph_base_url)?;
            }
            let has_more = page.next_link.is_some();
            let next_token = page.next_link.or(page.delta_link);
            Ok(SyncDelta {
                upserted: page.upserted,
                flag_changes: Vec::new(),
                vanished_ids: page.removed_ids,
                next_cursor: SyncCursor {
                    mailbox_id: cursor.mailbox_id,
                    uid_validity: None,
                    highest_uid: None,
                    highest_mod_seq: None,
                    state_token: next_token,
                },
                has_more,
            })
        })
    }

    fn fetch_message(
        &self,
        _mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
        let remote_id = remote_id.to_owned();
        Box::pin(async move {
            let encoded_id = percent_encode_path_segment(&remote_id)?;
            let meta_url = format!("{}/messages/{encoded_id}", self.mailbox_root_url_checked()?);
            let mime_url = format!("{meta_url}/$value");
            let meta_resp = self
                .http
                .get(&meta_url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph msg GET: {err}")))?;
            check_graph_status(meta_resp.status().as_u16())?;
            let meta_val: Value = meta_resp
                .json()
                .await
                .map_err(|err| ProtocolError::Parse(format!("graph msg json: {err}")))?;
            let wrapped = json!({ "value": [meta_val] }).to_string();
            let page = parse_graph_delta_page(&wrapped)?;
            let envelope = page
                .upserted
                .into_iter()
                .next()
                .ok_or_else(|| ProtocolError::NotFound(format!("graph msg {remote_id}")))?;

            let mime_resp = self
                .http
                .get(&mime_url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph mime GET: {err}")))?;
            check_graph_status(mime_resp.status().as_u16())?;
            let raw_rfc5322 = mime_resp
                .bytes()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph mime bytes: {err}")))?
                .to_vec();

            Ok(RawMessage {
                envelope,
                raw_rfc5322,
            })
        })
    }

    fn apply_flags(
        &self,
        _mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let ids = remote_ids.to_vec();
        let mut patch = serde_json::Map::new();
        if mutation.add.contains(MessageFlag::Seen) {
            patch.insert("isRead".to_owned(), json!(true));
        } else if mutation.remove.contains(MessageFlag::Seen) {
            patch.insert("isRead".to_owned(), json!(false));
        }
        if mutation.add.contains(MessageFlag::Flagged) {
            patch.insert("flag".to_owned(), json!({ "flagStatus": "flagged" }));
        } else if mutation.remove.contains(MessageFlag::Flagged) {
            patch.insert("flag".to_owned(), json!({ "flagStatus": "notFlagged" }));
        }
        let body = Value::Object(patch);
        Box::pin(async move {
            let root = self.mailbox_root_url_checked()?;
            for id in ids {
                let encoded_id = percent_encode_path_segment(&id)?;
                let url = format!("{root}/messages/{encoded_id}");
                let resp = self
                    .http
                    .patch(&url)
                    .bearer_auth(self.config.access_token.as_str())
                    .json(&body)
                    .send()
                    .await
                    .map_err(|err| ProtocolError::Transport(format!("graph PATCH: {err}")))?;
                check_graph_status(resp.status().as_u16())?;
            }
            Ok(())
        })
    }

    fn move_message(
        &self,
        _source_mailbox_id: &str,
        target_mailbox_id: &str,
        remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let target = target_mailbox_id.to_owned();
        let ids = remote_ids.to_vec();
        Box::pin(async move {
            let root = self.mailbox_root_url_checked()?;
            for id in ids {
                let encoded_id = percent_encode_path_segment(&id)?;
                let url = format!("{root}/messages/{encoded_id}/move");
                let resp = self
                    .http
                    .post(&url)
                    .bearer_auth(self.config.access_token.as_str())
                    .json(&json!({ "destinationId": target }))
                    .send()
                    .await
                    .map_err(|err| ProtocolError::Transport(format!("graph move POST: {err}")))?;
                check_graph_status(resp.status().as_u16())?;
            }
            Ok(())
        })
    }

    fn append_message(
        &self,
        mailbox_id: &str,
        raw_rfc5322: &[u8],
        flags: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        let mailbox_id = mailbox_id.to_owned();
        let payload = build_graph_append_json(raw_rfc5322, flags);
        Box::pin(async move {
            let encoded_mb = percent_encode_path_segment(&mailbox_id)?;
            let url = format!(
                "{}/mailFolders/{encoded_mb}/messages",
                self.mailbox_root_url_checked()?
            );
            let resp = self
                .http
                .post(&url)
                .bearer_auth(self.config.access_token.as_str())
                .json(&payload)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph append POST: {err}")))?;
            check_graph_status(resp.status().as_u16())?;
            let val: Value = resp
                .json()
                .await
                .map_err(|err| ProtocolError::Parse(format!("graph append json: {err}")))?;
            val["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| ProtocolError::Parse("graph append missing id".to_owned()))
        })
    }

    fn send_message(
        &self,
        message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        let mime_b64 = encode_graph_mime_sendmail(&message.raw_rfc5322);
        let msg_id = message.message_id.clone();
        Box::pin(async move {
            let url = format!("{}/sendMail", self.mailbox_root_url_checked()?);
            let resp = self
                .http
                .post(&url)
                .bearer_auth(self.config.access_token.as_str())
                .header("Content-Type", "text/plain")
                .body(mime_b64)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("graph sendMail POST: {err}")))?;
            check_graph_status(resp.status().as_u16())?;
            Ok(SendReceipt {
                provider_message_id: msg_id,
                accepted_at: Utc::now(),
                transport_used: "ms-graph".to_owned(),
            })
        })
    }

    fn idle_watch(
        &self,
        _mailbox_id: &str,
        watch_timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        Box::pin(async move {
            tokio::time::sleep(watch_timeout).await;
            Ok(IdleEvent::Timeout)
        })
    }
}
