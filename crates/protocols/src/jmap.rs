//! JMAP (RFC 8620 / RFC 8621) session, batch JSON-RPC client, and [`EmailProvider`] adapter.
//!
//! Supports `Mailbox/get`, `Email/changes`, `Email/get`, `Email/set`, `EmailSubmission/set`,
//! result back-references (`#ref`), multi-mailbox deduplication, and shared/delegated JMAP accounts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{
    BoxFuture, EmailAddress, EmailProvider, FlagChange, FlagMutation, FlagSet, IdleEvent, Mailbox,
    MailboxRole, MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    percent_encode_path_segment, validate_same_origin_url,
};

/// JMAP Core capability URN (RFC 8620).
pub const JMAP_CAP_CORE: &str = "urn:ietf:params:jmap:core";
/// JMAP Mail capability URN (RFC 8621).
pub const JMAP_CAP_MAIL: &str = "urn:ietf:params:jmap:mail";
/// JMAP Submission capability URN (RFC 8621).
pub const JMAP_CAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// Maximum concurrent JMAP blob downloads issued per wave in `fetch_messages_batch`.
const JMAP_BLOB_CONCURRENCY: usize = 8;

/// Upper bound on cached JMAP sessions retained process-wide before resetting.
const JMAP_SESSION_CACHE_MAX_ENTRIES: usize = 128;

fn jmap_session_cache() -> &'static Mutex<HashMap<String, JmapSession>> {
    static CACHE: OnceLock<Mutex<HashMap<String, JmapSession>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn jmap_session_cache_key(session_url: &str, bearer_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(session_url.as_bytes());
    hasher.update([0u8]);
    hasher.update(bearer_token.as_bytes());
    let digest = hasher.finalize();
    let mut key = String::with_capacity(session_url.len() + 1 + 64);
    key.push_str(session_url);
    key.push('|');
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(key, "{byte:02x}");
    }
    key
}

/// Connection configuration for [`JmapAdapter`].
#[derive(Clone)]
pub struct JmapConfig {
    /// JMAP session endpoint (e.g., `https://api.fastmail.com/jmap/session`).
    pub session_url: String,
    /// OAuth2 bearer token or JMAP API token (zeroized on drop).
    pub bearer_token: Zeroizing<String>,
    /// Optional explicit JMAP account ID (defaults to `primaryAccounts[mail]`).
    pub account_id: Option<String>,
}

impl std::fmt::Debug for JmapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JmapConfig")
            .field("session_url", &self.session_url)
            .field("bearer_token", &"[REDACTED]")
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// Parsed JMAP RFC 8620 session object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapSession {
    /// Authenticated username / primary address.
    pub username: String,
    /// JSON-RPC API endpoint URL (`apiUrl`).
    pub api_url: String,
    /// Blob download URI template (`downloadUrl`).
    pub download_url: String,
    /// Blob upload URI template (`uploadUrl`).
    pub upload_url: String,
    /// EventSource push URL (`eventSourceUrl`).
    pub event_source_url: String,
    /// Primary mail account ID (`primaryAccounts["urn:ietf:params:jmap:mail"]`).
    pub primary_mail_account_id: String,
    /// All accessible account IDs mapped to display name (includes shared/delegated accounts).
    pub accounts: BTreeMap<String, JmapAccountInfo>,
    /// Server capabilities advertised in the session.
    pub capabilities: BTreeSet<String>,
}

/// Summary of an individual JMAP account (personal or shared/delegated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapAccountInfo {
    /// Account display name or email.
    pub name: String,
    /// Whether this is the user's personal account (`false` indicates a delegated/shared account).
    pub is_personal: bool,
    /// Whether the account is read-only.
    pub is_read_only: bool,
}

/// Single JMAP method invocation `[name, args, callId]` inside a batch request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapMethodCall {
    /// Method name (e.g., `"Mailbox/get"`, `"Email/changes"`).
    pub name: String,
    /// JSON argument object.
    pub args: Value,
    /// Client correlation identifier (e.g., `"c0"`).
    pub call_id: String,
}

/// Batch JMAP JSON-RPC request envelope (RFC 8620 §3.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JmapBatchRequest {
    /// Capability URNs declared in `using`.
    pub using: Vec<String>,
    /// Ordered method calls executed in a single HTTP roundtrip.
    pub calls: Vec<JmapMethodCall>,
}

impl JmapBatchRequest {
    /// Creates a standard JMAP Mail + Submission batch request.
    #[must_use]
    pub fn new_mail_batch() -> Self {
        Self {
            using: vec![
                JMAP_CAP_CORE.to_owned(),
                JMAP_CAP_MAIL.to_owned(),
                JMAP_CAP_SUBMISSION.to_owned(),
            ],
            calls: Vec::new(),
        }
    }

    /// Appends a `Mailbox/get` call.
    pub fn push_mailbox_get(&mut self, account_id: &str, call_id: &str) {
        self.calls.push(JmapMethodCall {
            name: "Mailbox/get".to_owned(),
            args: json!({
                "accountId": account_id,
                "ids": null
            }),
            call_id: call_id.to_owned(),
        });
    }

    /// Appends an `Email/changes` call from `since_state`.
    pub fn push_email_changes(
        &mut self,
        account_id: &str,
        since_state: &str,
        max_changes: u32,
        call_id: &str,
    ) {
        self.calls.push(JmapMethodCall {
            name: "Email/changes".to_owned(),
            args: json!({
                "accountId": account_id,
                "sinceState": since_state,
                "maxChanges": max_changes
            }),
            call_id: call_id.to_owned(),
        });
    }

    /// Appends an `Email/get` call using a `#ids` back-reference to an earlier `Email/changes` call.
    pub fn push_email_get_backref(
        &mut self,
        account_id: &str,
        ref_call_id: &str,
        ref_path: &str,
        call_id: &str,
    ) {
        self.calls.push(JmapMethodCall {
            name: "Email/get".to_owned(),
            args: json!({
                "accountId": account_id,
                "#ids": {
                    "resultOf": ref_call_id,
                    "name": "Email/changes",
                    "path": ref_path
                },
                "properties": [
                    "id", "blobId", "threadId", "mailboxIds", "keywords",
                    "size", "receivedAt", "messageId", "inReplyTo", "references",
                    "from", "to", "cc", "subject", "preview", "hasAttachment"
                ]
            }),
            call_id: call_id.to_owned(),
        });
    }

    /// Appends an `Email/set` keyword patch call for flag updates.
    pub fn push_email_set_flags(
        &mut self,
        account_id: &str,
        email_ids: &[String],
        mutation: &FlagMutation,
        call_id: &str,
    ) {
        let mut update_map = serde_json::Map::new();
        for id in email_ids {
            let mut patch = serde_json::Map::new();
            for flag in &mutation.add.standard {
                patch.insert(
                    format!("keywords/{}", flag_to_jmap_keyword(*flag)),
                    json!(true),
                );
            }
            for kw in &mutation.add.keywords {
                patch.insert(format!("keywords/{kw}"), json!(true));
            }
            for flag in &mutation.remove.standard {
                patch.insert(
                    format!("keywords/{}", flag_to_jmap_keyword(*flag)),
                    Value::Null,
                );
            }
            for kw in &mutation.remove.keywords {
                patch.insert(format!("keywords/{kw}"), Value::Null);
            }
            update_map.insert(id.clone(), Value::Object(patch));
        }
        self.calls.push(JmapMethodCall {
            name: "Email/set".to_owned(),
            args: json!({
                "accountId": account_id,
                "update": update_map
            }),
            call_id: call_id.to_owned(),
        });
    }

    /// Appends an `EmailSubmission/set` call creating a submission for `email_id`.
    pub fn push_email_submission_set(
        &mut self,
        account_id: &str,
        identity_id: &str,
        email_id: &str,
        from: &str,
        recipients: &[String],
        call_id: &str,
    ) {
        let rcpt_to: Vec<Value> = recipients
            .iter()
            .map(|addr| json!({ "email": addr }))
            .collect();
        self.calls.push(JmapMethodCall {
            name: "EmailSubmission/set".to_owned(),
            args: json!({
                "accountId": account_id,
                "create": {
                    "sub1": {
                        "identityId": identity_id,
                        "emailId": email_id,
                        "envelope": {
                            "mailFrom": { "email": from },
                            "rcptTo": rcpt_to
                        }
                    }
                }
            }),
            call_id: call_id.to_owned(),
        });
    }

    /// Serializes the batch request to an RFC 8620 JSON payload.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let method_calls: Vec<Value> = self
            .calls
            .iter()
            .map(|c| json!([c.name, c.args, c.call_id]))
            .collect();
        json!({
            "using": self.using,
            "methodCalls": method_calls
        })
    }
}

/// Converts a normalized [`MessageFlag`] into its RFC 8621 JMAP keyword string.
#[must_use]
pub fn flag_to_jmap_keyword(flag: MessageFlag) -> &'static str {
    match flag {
        MessageFlag::Seen => "$seen",
        MessageFlag::Flagged => "$flagged",
        MessageFlag::Answered => "$answered",
        MessageFlag::Draft => "$draft",
        MessageFlag::Deleted => "$deleted",
        MessageFlag::Forwarded => "$forwarded",
        MessageFlag::Junk => "$junk",
    }
}

/// Converts JMAP keyword map (`{"$seen": true, ...}`) into a [`FlagSet`].
#[must_use]
pub fn flags_from_jmap_keywords(keywords: &serde_json::Map<String, Value>) -> FlagSet {
    let mut set = FlagSet::new();
    for (k, v) in keywords {
        if v.as_bool() != Some(true) {
            continue;
        }
        match k.as_str() {
            "$seen" => {
                set.standard.insert(MessageFlag::Seen);
            }
            "$flagged" => {
                set.standard.insert(MessageFlag::Flagged);
            }
            "$answered" => {
                set.standard.insert(MessageFlag::Answered);
            }
            "$draft" => {
                set.standard.insert(MessageFlag::Draft);
            }
            "$deleted" => {
                set.standard.insert(MessageFlag::Deleted);
            }
            "$forwarded" => {
                set.standard.insert(MessageFlag::Forwarded);
            }
            "$junk" => {
                set.standard.insert(MessageFlag::Junk);
            }
            other => {
                set.keywords.insert(other.to_owned());
            }
        }
    }
    set
}

/// Parses an RFC 8620 JMAP session JSON document.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if mandatory session fields (`apiUrl`, `primaryAccounts`) are missing.
pub fn parse_jmap_session(json_str: &str) -> ProtocolResult<JmapSession> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("jmap session json: {err}")))?;
    let api_url = root["apiUrl"]
        .as_str()
        .ok_or_else(|| ProtocolError::Parse("jmap session missing apiUrl".to_owned()))?
        .to_owned();
    let download_url = root["downloadUrl"].as_str().unwrap_or_default().to_owned();
    let upload_url = root["uploadUrl"].as_str().unwrap_or_default().to_owned();
    let event_source_url = root["eventSourceUrl"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let username = root["username"].as_str().unwrap_or_default().to_owned();

    let primary_mail_account_id = root["primaryAccounts"][JMAP_CAP_MAIL]
        .as_str()
        .ok_or_else(|| {
            ProtocolError::Parse("jmap session missing primary mail accountId".to_owned())
        })?
        .to_owned();

    let mut accounts = BTreeMap::new();
    if let Some(acct_map) = root["accounts"].as_object() {
        for (id, info) in acct_map {
            accounts.insert(
                id.clone(),
                JmapAccountInfo {
                    name: info["name"].as_str().unwrap_or(id).to_owned(),
                    is_personal: info["isPersonal"].as_bool().unwrap_or(true),
                    is_read_only: info["isReadOnly"].as_bool().unwrap_or(false),
                },
            );
        }
    }

    let mut capabilities = BTreeSet::new();
    if let Some(caps) = root["capabilities"].as_object() {
        for k in caps.keys() {
            capabilities.insert(k.clone());
        }
    }

    Ok(JmapSession {
        username,
        api_url,
        download_url,
        upload_url,
        event_source_url,
        primary_mail_account_id,
        accounts,
        capabilities,
    })
}

/// Parses a `Mailbox/get` method response object into normalized [`Mailbox`] entries.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the `list` array is missing.
pub fn parse_jmap_mailboxes(
    response_args: &Value,
    delegated_owner: Option<&str>,
) -> ProtocolResult<Vec<Mailbox>> {
    let list = response_args["list"]
        .as_array()
        .ok_or_else(|| ProtocolError::Parse("Mailbox/get response missing list".to_owned()))?;
    let mut mailboxes = Vec::with_capacity(list.len());
    for item in list {
        let id = item["id"].as_str().unwrap_or_default().to_owned();
        let name = item["name"].as_str().unwrap_or(&id).to_owned();
        let role = match item["role"].as_str() {
            Some("inbox") => MailboxRole::Inbox,
            Some("sent") => MailboxRole::Sent,
            Some("drafts") => MailboxRole::Drafts,
            Some("archive") => MailboxRole::Archive,
            Some("trash") => MailboxRole::Trash,
            Some("junk") => MailboxRole::Spam,
            Some("flagged") => MailboxRole::Flagged,
            Some("all") => MailboxRole::AllMail,
            _ => MailboxRole::Custom,
        };
        mailboxes.push(Mailbox {
            id,
            name,
            delimiter: None,
            role,
            uid_validity: None,
            uid_next: None,
            highest_mod_seq: None,
            total_messages: item["totalEmails"].as_u64().unwrap_or(0),
            unread_messages: item["unreadEmails"].as_u64().unwrap_or(0),
            selectable: true,
            delegated_owner: delegated_owner.map(str::to_owned),
        });
    }
    Ok(mailboxes)
}

/// Parsed output of a JMAP `Email/changes` method response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapEmailChanges {
    /// Previous state string passed to the server.
    pub old_state: String,
    /// New state string to persist.
    pub new_state: String,
    /// Whether additional change pages exist.
    pub has_more_changes: bool,
    /// Newly created Email IDs.
    pub created: Vec<String>,
    /// Updated Email IDs (flags/mailboxes changed).
    pub updated: Vec<String>,
    /// Permanently destroyed Email IDs.
    pub destroyed: Vec<String>,
}

/// Parses an `Email/changes` method response JSON object.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if `newState` is missing.
pub fn parse_jmap_email_changes(response_args: &Value) -> ProtocolResult<JmapEmailChanges> {
    let new_state = response_args["newState"]
        .as_str()
        .ok_or_else(|| ProtocolError::Parse("Email/changes missing newState".to_owned()))?
        .to_owned();
    let old_state = response_args["oldState"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let has_more_changes = response_args["hasMoreChanges"].as_bool().unwrap_or(false);
    let collect_strings = |field: &str| -> Vec<String> {
        response_args[field]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(JmapEmailChanges {
        old_state,
        new_state,
        has_more_changes,
        created: collect_strings("created"),
        updated: collect_strings("updated"),
        destroyed: collect_strings("destroyed"),
    })
}

/// Parses an `Email/get` method response JSON object into deduplicated [`MessageEnvelope`] values.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the `list` array is missing.
pub fn parse_jmap_email_get(response_args: &Value) -> ProtocolResult<Vec<MessageEnvelope>> {
    let list = response_args["list"]
        .as_array()
        .ok_or_else(|| ProtocolError::Parse("Email/get response missing list".to_owned()))?;
    let mut envelopes = Vec::with_capacity(list.len());
    for item in list {
        let remote_id = item["id"].as_str().unwrap_or_default().to_owned();
        let canonical_msg_id = item["messageId"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("jmap:{remote_id}"));
        let remote_thread_id = item["threadId"].as_str().map(str::to_owned);

        let mut mailbox_ids = BTreeSet::new();
        if let Some(mboxes) = item["mailboxIds"].as_object() {
            for (mid, active) in mboxes {
                if active.as_bool() == Some(true) {
                    mailbox_ids.insert(mid.clone());
                }
            }
        }

        let flags = item["keywords"]
            .as_object()
            .map(flags_from_jmap_keywords)
            .unwrap_or_default();

        let from = parse_jmap_addresses(&item["from"]).into_iter().next();
        let to = parse_jmap_addresses(&item["to"]);
        let cc = parse_jmap_addresses(&item["cc"]);
        let subject = item["subject"].as_str().unwrap_or_default().to_owned();
        let snippet = item["preview"].as_str().map(str::to_owned);
        let date = item["receivedAt"]
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);
        let size_bytes = item["size"].as_u64().unwrap_or(0);
        let in_reply_to = item["inReplyTo"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(str::to_owned);
        let references = item["references"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let has_attachments = item["hasAttachment"].as_bool().unwrap_or(false);

        envelopes.push(MessageEnvelope {
            remote_id,
            remote_uid: None,
            canonical_msg_id,
            remote_thread_id,
            mailbox_ids,
            from,
            to,
            cc,
            subject,
            date,
            snippet,
            flags,
            size_bytes,
            mod_seq: None,
            in_reply_to,
            references,
            has_attachments,
        });
    }
    Ok(envelopes)
}

fn parse_jmap_addresses(val: &Value) -> Vec<EmailAddress> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| {
                    let email = entry["email"].as_str()?;
                    let name = entry["name"].as_str().map(str::to_owned);
                    Some(EmailAddress::new(email, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn check_jmap_status(status: u16, context: &str) -> ProtocolResult<()> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(ProtocolError::AuthenticationFailed(format!(
            "{context}: auth rejected (HTTP {status})"
        ))),
        404 => Err(ProtocolError::NotFound(format!(
            "{context}: resource not found (HTTP 404)"
        ))),
        429 => Err(ProtocolError::RateLimited {
            message: format!("{context}: rate limited (HTTP 429)"),
            retry_after: Some(Duration::from_secs(10)),
        }),
        other => Err(ProtocolError::Transport(format!(
            "{context}: unexpected HTTP {other}"
        ))),
    }
}

/// Maximum buffered bytes allowed for a single JMAP SSE push event frame (`64 KiB`).
const MAX_JMAP_SSE_FRAME_BYTES: usize = 64 * 1024;

/// Expands an RFC 8620 §7.3 JMAP `eventSourceUrl` URI template (`{types}`, `{closeafter}`,
/// `{ping}`), falling back cleanly when the server supplies an already-expanded URL.
#[must_use]
pub fn expand_jmap_event_source_url(
    template: &str,
    types: &str,
    closeafter: &str,
    ping_secs: u64,
) -> String {
    let trimmed = template.trim();
    if trimmed.contains("{types}") || trimmed.contains("{closeafter}") || trimmed.contains("{ping}")
    {
        return trimmed
            .replace("{types}", types)
            .replace("{closeafter}", closeafter)
            .replace("{ping}", &ping_secs.to_string());
    }
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        let has_types = parsed.query_pairs().any(|(k, _)| k == "types");
        if !has_types {
            let mut pairs = parsed.query_pairs_mut();
            pairs.append_pair("types", types);
            pairs.append_pair("closeafter", closeafter);
            pairs.append_pair("ping", &ping_secs.to_string());
        }
        return parsed.into();
    }
    trimmed.to_owned()
}

/// Evaluates a parsed RFC 8620 §7.3 Server-Sent Event (`event_name`, `data`) and returns `true`
/// when it reports a mail-relevant JMAP `StateChange` (`Email` or `Mailbox`) for
/// `target_account_id` (or any account when `target_account_id` is `None`).
///
/// Keepalive pings (`event: ping`), empty frames, and non-mail updates (e.g. `CalendarEvent`
/// only) return `false` so idle watchers do not trigger redundant mail syncs.
#[must_use]
pub fn parse_jmap_sse_state_change(
    event_name: &str,
    data: &str,
    target_account_id: Option<&str>,
) -> bool {
    let trimmed_event = event_name.trim();
    let trimmed_data = data.trim();
    if trimmed_event.eq_ignore_ascii_case("ping") || trimmed_data.is_empty() {
        return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed_data) else {
        return false;
    };
    let is_state_event =
        trimmed_event.eq_ignore_ascii_case("state") || val["@type"].as_str() == Some("StateChange");
    if !is_state_event {
        return false;
    }
    let Some(changed) = val["changed"].as_object() else {
        return trimmed_event.eq_ignore_ascii_case("state");
    };
    if changed.is_empty() {
        return false;
    }
    for (acct_id, type_map) in changed {
        if let Some(target) = target_account_id
            && acct_id != target
        {
            continue;
        }
        let Some(obj) = type_map.as_object() else {
            continue;
        };
        if obj.contains_key("Email") || obj.contains_key("Mailbox") {
            return true;
        }
    }
    false
}

fn process_sse_lines(
    pending: &mut String,
    current_event: &mut String,
    current_data: &mut String,
    target_account_id: Option<&str>,
) -> bool {
    while let Some(nl_pos) = pending.find('\n') {
        let line = pending[..nl_pos].trim_end_matches('\r').to_owned();
        pending.drain(..=nl_pos);

        if line.is_empty() {
            let triggered =
                parse_jmap_sse_state_change(current_event, current_data, target_account_id);
            current_event.clear();
            current_data.clear();
            if triggered {
                return true;
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        match field {
            "event" => {
                current_event.clear();
                current_event.push_str(raw_val);
            }
            "data" => {
                if current_data.len().saturating_add(raw_val.len()) <= MAX_JMAP_SSE_FRAME_BYTES {
                    if !current_data.is_empty() {
                        current_data.push('\n');
                    }
                    current_data.push_str(raw_val);
                }
            }
            _ => {}
        }
    }
    false
}

/// JMAP (RFC 8620/8621) [`EmailProvider`] implementation over HTTPS JSON-RPC.
#[derive(Clone)]
pub struct JmapAdapter {
    config: JmapConfig,
    http: reqwest::Client,
    sse_http: reqwest::Client,
}

impl std::fmt::Debug for JmapAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JmapAdapter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl JmapAdapter {
    /// Creates a new [`JmapAdapter`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the HTTP client cannot be initialized.
    pub fn new(config: JmapConfig) -> ProtocolResult<Self> {
        let http = crate::discovery::shared_http_client()?;
        let sse_http = crate::discovery::shared_sse_http_client()?;
        Ok(Self {
            config,
            http,
            sse_http,
        })
    }

    /// Creates a [`JmapAdapter`] strictly for a localhost desktop bridge (`127.0.0.1`, `::1`, or
    /// `localhost`, such as Aster Bridge port `1080`) that serves a local self-signed certificate.
    ///
    /// # Errors
    /// Refuses any non-loopback `session_url` so public internet TLS validation is never weakened.
    pub fn new_for_loopback_bridge(config: JmapConfig) -> ProtocolResult<Self> {
        let parsed = url::Url::parse(&config.session_url)
            .map_err(|err| ProtocolError::InvalidInput(format!("invalid JMAP URL: {err}")))?;
        let host = parsed.host_str().unwrap_or_default();
        if !crate::discovery::is_loopback_host(host) {
            return Err(ProtocolError::Transport(
                "loopback bridge JMAP trust is restricted strictly to 127.0.0.1 / localhost"
                    .to_owned(),
            ));
        }
        crate::discovery::ensure_rustls_ring_provider();
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .tcp_nodelay(true)
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(|err| ProtocolError::Transport(format!("jmap bridge http init: {err}")))?;
        let sse_http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .tcp_nodelay(true)
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(|err| ProtocolError::Transport(format!("jmap bridge sse init: {err}")))?;
        Ok(Self {
            config,
            http,
            sse_http,
        })
    }

    fn session_cache_key(&self) -> String {
        jmap_session_cache_key(&self.config.session_url, self.config.bearer_token.as_str())
    }

    fn invalidate_cached_session(&self) {
        let key = self.session_cache_key();
        if let Ok(mut guard) = jmap_session_cache().lock() {
            guard.remove(&key);
        }
    }

    async fn cached_session(&self) -> ProtocolResult<JmapSession> {
        let key = self.session_cache_key();
        if let Ok(guard) = jmap_session_cache().lock()
            && let Some(session) = guard.get(&key)
        {
            return Ok(session.clone());
        }
        self.fetch_session().await
    }

    async fn download_blob(
        &self,
        session: &JmapSession,
        account_id: &str,
        blob_id: &str,
    ) -> ProtocolResult<Vec<u8>> {
        let enc_acct = percent_encode_path_segment(account_id)?;
        let enc_blob = percent_encode_path_segment(blob_id)?;
        let download_url = session
            .download_url
            .replace("{accountId}", &enc_acct)
            .replace("{blobId}", &enc_blob)
            .replace("{name}", "message.eml")
            .replace("{type}", "message%2Frfc822");
        validate_same_origin_url(&download_url, &self.config.session_url)?;
        let resp = self
            .http
            .get(&download_url)
            .bearer_auth(self.config.bearer_token.as_str())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("jmap blob download: {err}")))?;
        if let Err(err) = check_jmap_status(resp.status().as_u16(), "jmap blob download") {
            if matches!(err, ProtocolError::AuthenticationFailed(_)) {
                self.invalidate_cached_session();
            }
            return Err(err);
        }
        let raw_bytes = resp
            .bytes()
            .await
            .map_err(|err| ProtocolError::Transport(format!("jmap blob bytes: {err}")))?
            .to_vec();
        Ok(raw_bytes)
    }

    /// Fetches and parses the JMAP session document from `session_url`, refreshing the
    /// process-wide session cache on success.
    ///
    /// # Errors
    /// Returns [`ProtocolError::AuthenticationFailed`], [`ProtocolError::Transport`], or [`ProtocolError::Parse`].
    pub async fn fetch_session(&self) -> ProtocolResult<JmapSession> {
        let resp = self
            .http
            .get(&self.config.session_url)
            .bearer_auth(self.config.bearer_token.as_str())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("jmap session GET: {err}")))?;
        if let Err(err) = check_jmap_status(resp.status().as_u16(), "jmap session GET") {
            if matches!(err, ProtocolError::AuthenticationFailed(_)) {
                self.invalidate_cached_session();
            }
            return Err(err);
        }
        let body = resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("jmap session body: {err}")))?;
        let session = parse_jmap_session(&body)?;
        validate_same_origin_url(&session.api_url, &self.config.session_url)?;
        let key = self.session_cache_key();
        if let Ok(mut guard) = jmap_session_cache().lock() {
            if guard.len() >= JMAP_SESSION_CACHE_MAX_ENTRIES {
                guard.clear();
            }
            guard.insert(key, session.clone());
        }
        Ok(session)
    }

    /// Executes a [`JmapBatchRequest`] against `api_url` and returns `methodResponses`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`], [`ProtocolError::AuthenticationFailed`], or [`ProtocolError::Parse`].
    pub async fn execute_batch(
        &self,
        api_url: &str,
        batch: &JmapBatchRequest,
    ) -> ProtocolResult<Vec<(String, Value, String)>> {
        validate_same_origin_url(api_url, &self.config.session_url)?;
        let resp = self
            .http
            .post(api_url)
            .bearer_auth(self.config.bearer_token.as_str())
            .json(&batch.to_json_value())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("jmap batch POST: {err}")))?;
        if let Err(err) = check_jmap_status(resp.status().as_u16(), "jmap batch POST") {
            if matches!(err, ProtocolError::AuthenticationFailed(_)) {
                self.invalidate_cached_session();
            }
            return Err(err);
        }
        let payload: Value = resp
            .json()
            .await
            .map_err(|err| ProtocolError::Parse(format!("jmap batch response json: {err}")))?;
        let responses = payload["methodResponses"].as_array().ok_or_else(|| {
            ProtocolError::Parse("jmap response missing methodResponses".to_owned())
        })?;

        let mut parsed = Vec::with_capacity(responses.len());
        for entry in responses {
            let arr = entry.as_array().ok_or_else(|| {
                ProtocolError::Parse("jmap methodResponse entry is not an array".to_owned())
            })?;
            if arr.len() < 3 {
                return Err(ProtocolError::Parse(
                    "jmap methodResponse entry has fewer than 3 elements".to_owned(),
                ));
            }
            let name = arr[0].as_str().unwrap_or_default().to_owned();
            let args = arr[1].clone();
            let call_id = arr[2].as_str().unwrap_or_default().to_owned();
            if name == "error" {
                let err_type = args["type"].as_str().unwrap_or("unknown");
                return Err(ProtocolError::Transport(format!(
                    "jmap method error on {call_id}: {err_type}"
                )));
            }
            parsed.push((name, args, call_id));
        }
        Ok(parsed)
    }
}

impl EmailProvider for JmapAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "jmap".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: true,
            supports_server_search: true,
            supports_delegation: true,
            supports_native_send: true,
            max_message_bytes: Some(50 * 1024 * 1024),
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async move {
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.push_mailbox_get(account_id, "m0");
            let responses = self.execute_batch(&session.api_url, &batch).await?;
            let (_, args, _) = responses
                .into_iter()
                .next()
                .ok_or_else(|| ProtocolError::Parse("empty Mailbox/get response".to_owned()))?;
            let delegated_owner = session
                .accounts
                .get(account_id)
                .filter(|a| !a.is_personal)
                .map(|a| a.name.as_str());
            parse_jmap_mailboxes(&args, delegated_owner)
        })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let cursor = cursor.clone();
        Box::pin(async move {
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let since_state = cursor.state_token.as_deref().unwrap_or("0");
            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.push_email_changes(account_id, since_state, 200, "c0");
            batch.push_email_get_backref(account_id, "c0", "/created", "c1");
            batch.push_email_get_backref(account_id, "c0", "/updated", "c2");
            let responses = self.execute_batch(&session.api_url, &batch).await?;

            let mut changes: Option<JmapEmailChanges> = None;
            let mut upserted = Vec::new();
            let mut flag_changes = Vec::new();
            for (name, args, call_id) in responses {
                if name == "Email/changes" {
                    changes = Some(parse_jmap_email_changes(&args)?);
                } else if name == "Email/get" && call_id == "c1" {
                    upserted = parse_jmap_email_get(&args)?;
                } else if name == "Email/get" && call_id == "c2" {
                    let updated_envs = parse_jmap_email_get(&args)?;
                    for env in updated_envs {
                        flag_changes.push(FlagChange {
                            remote_id: env.remote_id,
                            remote_uid: env.remote_uid,
                            flags: env.flags,
                            mod_seq: env.mod_seq,
                        });
                    }
                }
            }
            let ch = changes
                .ok_or_else(|| ProtocolError::Parse("missing Email/changes in batch".to_owned()))?;
            Ok(SyncDelta {
                upserted,
                flag_changes,
                vanished_ids: ch.destroyed,
                next_cursor: SyncCursor {
                    mailbox_id: cursor.mailbox_id,
                    uid_validity: None,
                    highest_uid: None,
                    highest_mod_seq: None,
                    state_token: Some(ch.new_state),
                },
                has_more: ch.has_more_changes,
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
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.calls.push(JmapMethodCall {
                name: "Email/get".to_owned(),
                args: json!({
                    "accountId": account_id,
                    "ids": [remote_id]
                }),
                call_id: "g0".to_owned(),
            });
            let responses = self.execute_batch(&session.api_url, &batch).await?;
            let (_, args, _) = responses
                .into_iter()
                .next()
                .ok_or_else(|| ProtocolError::NotFound(format!("JMAP email {remote_id}")))?;
            let blob_id = args["list"][0]["blobId"]
                .as_str()
                .ok_or_else(|| ProtocolError::NotFound(format!("JMAP blobId for {remote_id}")))?
                .to_owned();
            let envelopes = parse_jmap_email_get(&args)?;
            let envelope = envelopes
                .into_iter()
                .next()
                .ok_or_else(|| ProtocolError::NotFound(format!("JMAP email {remote_id}")))?;

            let raw_bytes = self.download_blob(&session, account_id, &blob_id).await?;

            Ok(RawMessage {
                envelope,
                raw_rfc5322: raw_bytes,
            })
        })
    }

    fn fetch_messages_batch<'a>(
        &'a self,
        _mailbox_id: &'a str,
        remote_ids: &'a [String],
    ) -> BoxFuture<'a, ProtocolResult<Vec<(String, ProtocolResult<RawMessage>)>>> {
        Box::pin(async move {
            if remote_ids.is_empty() {
                return Ok(Vec::new());
            }

            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);

            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.calls.push(JmapMethodCall {
                name: "Email/get".to_owned(),
                args: json!({
                    "accountId": account_id,
                    "ids": remote_ids
                }),
                call_id: "g0".to_owned(),
            });
            let responses = self.execute_batch(&session.api_url, &batch).await?;
            let (_, args, _) = responses
                .into_iter()
                .next()
                .ok_or_else(|| ProtocolError::Parse("empty Email/get batch response".to_owned()))?;

            let mut blob_ids: HashMap<String, String> = HashMap::new();
            if let Some(list) = args["list"].as_array() {
                for item in list {
                    if let (Some(id), Some(blob_id)) =
                        (item["id"].as_str(), item["blobId"].as_str())
                    {
                        blob_ids.insert(id.to_owned(), blob_id.to_owned());
                    }
                }
            }

            let envelopes = parse_jmap_email_get(&args)?;
            let mut meta_by_id: HashMap<String, (MessageEnvelope, String)> =
                HashMap::with_capacity(envelopes.len());
            for env in envelopes {
                if let Some(blob_id) = blob_ids.remove(&env.remote_id) {
                    meta_by_id.insert(env.remote_id.clone(), (env, blob_id));
                }
            }

            let mut results = Vec::with_capacity(remote_ids.len());
            for chunk in remote_ids.chunks(JMAP_BLOB_CONCURRENCY) {
                let futs: Vec<BoxFuture<'_, (String, ProtocolResult<RawMessage>)>> = chunk
                    .iter()
                    .map(
                        |id| -> BoxFuture<'_, (String, ProtocolResult<RawMessage>)> {
                            let id_owned = id.clone();
                            let entry = meta_by_id.get(id).cloned();
                            let session_ref = &session;
                            Box::pin(async move {
                                let Some((envelope, blob_id)) = entry else {
                                    let err =
                                        ProtocolError::NotFound(format!("JMAP email {id_owned}"));
                                    return (id_owned, Err(err));
                                };
                                let res = self
                                    .download_blob(session_ref, account_id, &blob_id)
                                    .await
                                    .map(|raw_rfc5322| RawMessage {
                                        envelope,
                                        raw_rfc5322,
                                    });
                                (id_owned, res)
                            })
                        },
                    )
                    .collect();
                results.extend(crate::join_all_futures(futs).await);
            }

            Ok(results)
        })
    }

    fn apply_flags(
        &self,
        _mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let ids = remote_ids.to_vec();
        let mutation = mutation.clone();
        Box::pin(async move {
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.push_email_set_flags(account_id, &ids, &mutation, "f0");
            let _ = self.execute_batch(&session.api_url, &batch).await?;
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
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let mut update_map = serde_json::Map::new();
            for id in ids {
                update_map.insert(id, json!({ "mailboxIds": { target.clone(): true } }));
            }
            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.calls.push(JmapMethodCall {
                name: "Email/set".to_owned(),
                args: json!({
                    "accountId": account_id,
                    "update": update_map
                }),
                call_id: "mv0".to_owned(),
            });
            let _ = self.execute_batch(&session.api_url, &batch).await?;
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
        let raw = raw_rfc5322.to_vec();
        let flags = flags.clone();
        Box::pin(async move {
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let enc_acct = percent_encode_path_segment(account_id)?;
            let upload_url = session.upload_url.replace("{accountId}", &enc_acct);
            validate_same_origin_url(&upload_url, &self.config.session_url)?;
            let resp = self
                .http
                .post(&upload_url)
                .bearer_auth(self.config.bearer_token.as_str())
                .header("Content-Type", "message/rfc822")
                .body(raw)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("jmap upload: {err}")))?;
            if let Err(err) = check_jmap_status(resp.status().as_u16(), "jmap upload") {
                if matches!(err, ProtocolError::AuthenticationFailed(_)) {
                    self.invalidate_cached_session();
                }
                return Err(err);
            }
            let up_resp: Value = resp
                .json()
                .await
                .map_err(|err| ProtocolError::Parse(format!("jmap upload json: {err}")))?;
            let blob_id = up_resp["blobId"]
                .as_str()
                .ok_or_else(|| ProtocolError::Parse("jmap upload missing blobId".to_owned()))?
                .to_owned();

            let mut keywords = serde_json::Map::new();
            for flag in &flags.standard {
                keywords.insert(flag_to_jmap_keyword(*flag).to_owned(), json!(true));
            }
            for kw in &flags.keywords {
                keywords.insert(kw.clone(), json!(true));
            }

            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.calls.push(JmapMethodCall {
                name: "Email/import".to_owned(),
                args: json!({
                    "accountId": account_id,
                    "emails": {
                        "imp1": {
                            "blobId": blob_id,
                            "mailboxIds": { mailbox_id: true },
                            "keywords": Value::Object(keywords)
                        }
                    }
                }),
                call_id: "imp0".to_owned(),
            });
            let responses = self.execute_batch(&session.api_url, &batch).await?;
            let new_id = responses
                .first()
                .and_then(|(_, args, _)| args["created"]["imp1"]["id"].as_str())
                .ok_or_else(|| {
                    ProtocolError::Parse("jmap Email/import missing created id".to_owned())
                })?
                .to_owned();
            Ok(new_id)
        })
    }

    fn send_message(
        &self,
        message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        let message = message.clone();
        Box::pin(async move {
            let session = self.cached_session().await?;
            let account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id);
            let sent_mailbox = match message.save_to_sent_mailbox.clone() {
                Some(id) if !id.is_empty() => id,
                _ => {
                    let mailboxes = self.list_mailboxes().await.unwrap_or_default();
                    mailboxes
                        .into_iter()
                        .find(|m| m.role == MailboxRole::Sent)
                        .map_or_else(|| "sent".to_owned(), |m| m.id)
                }
            };
            let email_id = self
                .append_message(&sent_mailbox, &message.raw_rfc5322, &FlagSet::new())
                .await?;
            let rcpts: Vec<String> = message
                .recipients
                .iter()
                .map(|r| r.address.clone())
                .collect();
            let mut batch = JmapBatchRequest::new_mail_batch();
            batch.push_email_submission_set(
                account_id,
                account_id,
                &email_id,
                &message.from.address,
                &rcpts,
                "s0",
            );
            let responses = self.execute_batch(&session.api_url, &batch).await?;
            let sub_id = responses
                .first()
                .and_then(|(_, args, _)| args["created"]["sub1"]["id"].as_str())
                .unwrap_or(&email_id)
                .to_owned();
            Ok(SendReceipt {
                provider_message_id: sub_id,
                accepted_at: Utc::now(),
                transport_used: "jmap".to_owned(),
            })
        })
    }

    fn idle_watch(
        &self,
        mailbox_id: &str,
        watch_timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        let mailbox_id = mailbox_id.to_owned();
        Box::pin(async move {
            let session = self.cached_session().await?;
            if session.event_source_url.trim().is_empty() {
                tokio::time::sleep(watch_timeout).await;
                return Ok(IdleEvent::Timeout);
            }

            let ping_secs = watch_timeout.as_secs().clamp(15, 60);
            let event_url = expand_jmap_event_source_url(
                &session.event_source_url,
                "Email,Mailbox",
                "state",
                ping_secs,
            );
            validate_same_origin_url(&event_url, &self.config.session_url)?;

            let target_account_id = self
                .config
                .account_id
                .as_deref()
                .unwrap_or(&session.primary_mail_account_id)
                .to_owned();
            let target_opt = (!target_account_id.is_empty()).then_some(target_account_id.as_str());

            let deadline = tokio::time::Instant::now() + watch_timeout;
            let remaining = || deadline.saturating_duration_since(tokio::time::Instant::now());

            let connect_wait = remaining();
            if connect_wait.is_zero() {
                return Ok(IdleEvent::Timeout);
            }
            let Ok(resp_res) = tokio::time::timeout(
                connect_wait,
                self.sse_http
                    .get(&event_url)
                    .header(reqwest::header::ACCEPT, "text/event-stream")
                    .header(reqwest::header::CACHE_CONTROL, "no-cache")
                    .bearer_auth(self.config.bearer_token.as_str())
                    .send(),
            )
            .await
            else {
                return Ok(IdleEvent::Timeout);
            };
            let mut resp = resp_res
                .map_err(|err| ProtocolError::Transport(format!("jmap event source GET: {err}")))?;
            if let Err(err) = check_jmap_status(resp.status().as_u16(), "jmap event source") {
                if matches!(err, ProtocolError::AuthenticationFailed(_)) {
                    self.invalidate_cached_session();
                }
                return Err(err);
            }

            let mut pending = String::new();
            let mut current_event = String::new();
            let mut current_data = String::new();

            loop {
                let wait = remaining();
                if wait.is_zero() {
                    return Ok(IdleEvent::Timeout);
                }
                let Ok(chunk_res) = tokio::time::timeout(wait, resp.chunk()).await else {
                    return Ok(IdleEvent::Timeout);
                };
                let chunk_opt = chunk_res.map_err(|err| {
                    ProtocolError::Transport(format!("jmap event source stream: {err}"))
                })?;
                let Some(chunk) = chunk_opt else {
                    // Stream ended cleanly; flush any trailing frame without a final blank line.
                    if !pending.is_empty() {
                        pending.push('\n');
                        if process_sse_lines(
                            &mut pending,
                            &mut current_event,
                            &mut current_data,
                            target_opt,
                        ) {
                            return Ok(IdleEvent::MailboxUpdated {
                                mailbox_id,
                                exists_count: None,
                                uid_next: None,
                            });
                        }
                    }
                    if parse_jmap_sse_state_change(&current_event, &current_data, target_opt) {
                        return Ok(IdleEvent::MailboxUpdated {
                            mailbox_id,
                            exists_count: None,
                            uid_next: None,
                        });
                    }
                    return Ok(IdleEvent::Timeout);
                };

                if pending.len().saturating_add(chunk.len()) > MAX_JMAP_SSE_FRAME_BYTES * 2 {
                    pending.clear();
                    current_event.clear();
                    current_data.clear();
                }
                pending.push_str(&String::from_utf8_lossy(&chunk));

                if process_sse_lines(
                    &mut pending,
                    &mut current_event,
                    &mut current_data,
                    target_opt,
                ) {
                    return Ok(IdleEvent::MailboxUpdated {
                        mailbox_id,
                        exists_count: None,
                        uid_next: None,
                    });
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmap_session_cache_key_fingerprints_credentials_without_leaking_token() {
        let k1 = jmap_session_cache_key("https://api.fastmail.com/jmap/session", "secret-token-a");
        let k2 = jmap_session_cache_key("https://api.fastmail.com/jmap/session", "secret-token-b");
        let k3 = jmap_session_cache_key("https://mail.example/jmap/session", "secret-token-a");

        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert!(!k1.contains("secret-token-a"));
        assert!(k1.starts_with("https://api.fastmail.com/jmap/session|"));
        assert_eq!(
            k1,
            jmap_session_cache_key("https://api.fastmail.com/jmap/session", "secret-token-a")
        );
    }

    #[test]
    fn jmap_session_cache_stores_and_invalidates_entries() {
        let adapter = JmapAdapter::new(JmapConfig {
            session_url: "https://cache-unit-test.invalid/jmap/session".to_owned(),
            bearer_token: Zeroizing::new("unit-test-token".to_owned()),
            account_id: None,
        })
        .expect("jmap adapter");
        let key = adapter.session_cache_key();
        let sample = JmapSession {
            username: "ada@example.org".to_owned(),
            api_url: "https://cache-unit-test.invalid/jmap/api".to_owned(),
            download_url: "https://cache-unit-test.invalid/jmap/dl/{accountId}/{blobId}".to_owned(),
            upload_url: "https://cache-unit-test.invalid/jmap/up/{accountId}".to_owned(),
            event_source_url: "https://cache-unit-test.invalid/jmap/es".to_owned(),
            primary_mail_account_id: "u1".to_owned(),
            accounts: BTreeMap::new(),
            capabilities: BTreeSet::new(),
        };

        jmap_session_cache()
            .lock()
            .expect("cache lock")
            .insert(key.clone(), sample);
        assert!(
            jmap_session_cache()
                .lock()
                .expect("cache lock")
                .contains_key(&key)
        );

        adapter.invalidate_cached_session();
        assert!(
            !jmap_session_cache()
                .lock()
                .expect("cache lock")
                .contains_key(&key)
        );
    }

    #[test]
    fn jmap_event_source_url_expands_rfc6570_templates_and_bare_urls() {
        let fastmail = expand_jmap_event_source_url(
            "https://api.fastmail.com/jmap/event/?types={types}&closeafter={closeafter}&ping={ping}",
            "Email,Mailbox",
            "state",
            60,
        );
        assert_eq!(
            fastmail,
            "https://api.fastmail.com/jmap/event/?types=Email,Mailbox&closeafter=state&ping=60"
        );

        let bare = expand_jmap_event_source_url(
            "https://mail.example.org/jmap/events",
            "Email,Mailbox",
            "state",
            45,
        );
        assert!(bare.starts_with("https://mail.example.org/jmap/events?"));
        assert!(bare.contains("closeafter=state"));
        assert!(bare.contains("ping=45"));
    }

    #[test]
    fn jmap_sse_state_change_parser_distinguishes_mail_state_from_pings_and_calendar() {
        assert!(!parse_jmap_sse_state_change(
            "ping",
            r#"{"interval":60}"#,
            Some("u1")
        ));
        assert!(!parse_jmap_sse_state_change("state", "", Some("u1")));
        assert!(!parse_jmap_sse_state_change(
            "state",
            r#"{"@type":"StateChange","changed":{"u1":{"CalendarEvent":"c9"}}}"#,
            Some("u1"),
        ));
        assert!(!parse_jmap_sse_state_change(
            "state",
            r#"{"@type":"StateChange","changed":{"other-acct":{"Email":"e9"}}}"#,
            Some("u1"),
        ));
        assert!(parse_jmap_sse_state_change(
            "state",
            r#"{"@type":"StateChange","changed":{"u1":{"Email":"e9"}}}"#,
            Some("u1"),
        ));
        assert!(parse_jmap_sse_state_change(
            "message",
            r#"{"@type":"StateChange","changed":{"u1":{"Mailbox":"m4"}}}"#,
            Some("u1"),
        ));
    }

    #[tokio::test]
    async fn jmap_idle_watch_receives_live_sse_state_push_immediately() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let session_url = format!("http://127.0.0.1:{port}/.well-known/jmap");

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("GET /.well-known/jmap ") {
                    let body = json!({
                        "username": "ada@example.org",
                        "apiUrl": format!("http://127.0.0.1:{port}/jmap/api"),
                        "downloadUrl": format!("http://127.0.0.1:{port}/jmap/dl/{{accountId}}/{{blobId}}"),
                        "uploadUrl": format!("http://127.0.0.1:{port}/jmap/up/{{accountId}}"),
                        "eventSourceUrl": format!("http://127.0.0.1:{port}/jmap/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
                        "primaryAccounts": { JMAP_CAP_MAIL: "u1" },
                        "accounts": { "u1": { "name": "ada@example.org", "isPersonal": true } },
                        "capabilities": { JMAP_CAP_CORE: {}, JMAP_CAP_MAIL: {} }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /jmap/events?") {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream
                        .write_all(b": keepalive\n\nevent: ping\ndata: {\"interval\":60}\n\n")
                        .await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let _ = stream
                        .write_all(b"event: state\ndata: {\"@type\":\"StateChange\",\"changed\":{\"u1\":{\"Email\":\"s-42\"}}}\n\n")
                        .await;
                    let _ = stream.flush().await;
                }
            }
        });

        let adapter = JmapAdapter::new(JmapConfig {
            session_url,
            bearer_token: Zeroizing::new("sse-test-token".to_owned()),
            account_id: Some("u1".to_owned()),
        })
        .expect("jmap adapter");

        let started = tokio::time::Instant::now();
        let event = adapter
            .idle_watch("INBOX", Duration::from_secs(5))
            .await
            .expect("jmap sse push");
        let elapsed = started.elapsed();

        assert!(
            matches!(event, IdleEvent::MailboxUpdated { ref mailbox_id, .. } if mailbox_id == "INBOX"),
            "expected immediate MailboxUpdated from JMAP SSE push, got {event:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "SSE push should wake immediately instead of sleeping watch_timeout (took {elapsed:?})"
        );
        srv.await.expect("loopback sse server");
    }
}
