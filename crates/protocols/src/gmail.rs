//! Gmail REST API v1 adapter with `users.history.list` delta sync (`historyId`),
//! multi-label deduplication, `messages.send`, and delegated mailbox support.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    BoxFuture, EmailProvider, FlagChange, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    parse_rfc5322_address_list, parse_single_rfc5322_address, percent_encode_path_segment,
    percent_encode_query_value,
};

/// Default Gmail REST API v1 base URL.
pub const DEFAULT_GMAIL_API_BASE: &str = "https://gmail.googleapis.com/gmail/v1";

/// Concurrent HTTP/2 metadata and minimal message fetches per wave.
const GMAIL_FETCH_CONCURRENCY: usize = 8;

/// Maximum message IDs accepted per Gmail `users.messages.batchModify` request.
const GMAIL_BATCH_MODIFY_CHUNK_SIZE: usize = 1_000;

/// Configuration for [`GmailRestAdapter`].
#[derive(Clone)]
pub struct GmailConfig {
    /// API base URL (defaults to [`DEFAULT_GMAIL_API_BASE`]).
    pub api_base_url: String,
    /// OAuth2 access token (zeroized on drop).
    pub access_token: Zeroizing<String>,
    /// Target user ID (`"me"` or a delegated mailbox email address).
    pub user_id: String,
}

impl std::fmt::Debug for GmailConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmailConfig")
            .field("api_base_url", &self.api_base_url)
            .field("access_token", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .finish()
    }
}

/// Delegated account record parsed from `users.settings.delegates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailDelegate {
    /// Delegated email address.
    pub delegate_email: String,
    /// Verification status (`accepted`, `pending`, `rejected`, `expired`).
    pub verification_status: String,
}

/// Deduplicated incremental history delta parsed from `users.history.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GmailHistoryDelta {
    /// New `historyId` watermark to persist.
    pub history_id: String,
    /// Next page token when paginated.
    pub next_page_token: Option<String>,
    /// Deduplicated newly added message IDs with their label sets.
    pub added_message_labels: BTreeMap<String, BTreeSet<String>>,
    /// Labels added to existing message IDs.
    pub labels_added: BTreeMap<String, BTreeSet<String>>,
    /// Labels removed from existing message IDs.
    pub labels_removed: BTreeMap<String, BTreeSet<String>>,
    /// Permanently deleted message IDs.
    pub deleted_message_ids: BTreeSet<String>,
}

/// Parses Gmail `users.labels.list` JSON into normalized [`Mailbox`] values.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the JSON is malformed.
pub fn parse_gmail_labels(
    json_str: &str,
    delegated_owner: Option<&str>,
) -> ProtocolResult<Vec<Mailbox>> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("gmail labels json: {err}")))?;
    let Some(labels) = root["labels"].as_array() else {
        return Ok(Vec::new());
    };
    let mut mailboxes = Vec::with_capacity(labels.len());
    for lbl in labels {
        let id = lbl["id"].as_str().unwrap_or_default().to_owned();
        let name = lbl["name"].as_str().unwrap_or(&id).to_owned();
        let role = match id.as_str() {
            "INBOX" => MailboxRole::Inbox,
            "SENT" => MailboxRole::Sent,
            "DRAFT" => MailboxRole::Drafts,
            "TRASH" => MailboxRole::Trash,
            "SPAM" => MailboxRole::Spam,
            "STARRED" => MailboxRole::Flagged,
            _ => MailboxRole::Custom,
        };
        mailboxes.push(Mailbox {
            id,
            name,
            delimiter: Some('/'),
            role,
            uid_validity: None,
            uid_next: None,
            highest_mod_seq: None,
            total_messages: lbl["messagesTotal"].as_u64().unwrap_or(0),
            unread_messages: lbl["messagesUnread"].as_u64().unwrap_or(0),
            selectable: true,
            delegated_owner: delegated_owner.map(str::to_owned),
        });
    }
    Ok(mailboxes)
}

/// Parses a `users.history.list` JSON response into a multi-label deduplicated [`GmailHistoryDelta`].
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the payload is invalid JSON or lacks `historyId`.
pub fn parse_gmail_history(json_str: &str) -> ProtocolResult<GmailHistoryDelta> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("gmail history json: {err}")))?;
    let history_id = root["historyId"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| root["historyId"].as_u64().map(|n| n.to_string()))
        .ok_or_else(|| ProtocolError::Parse("gmail history missing historyId".to_owned()))?;
    let next_page_token = root["nextPageToken"].as_str().map(str::to_owned);

    let mut delta = GmailHistoryDelta {
        history_id,
        next_page_token,
        ..Default::default()
    };

    if let Some(records) = root["history"].as_array() {
        for rec in records {
            if let Some(added) = rec["messagesAdded"].as_array() {
                for entry in added {
                    if let Some(id) = entry["message"]["id"].as_str() {
                        let set = delta.added_message_labels.entry(id.to_owned()).or_default();
                        if let Some(lids) = entry["message"]["labelIds"].as_array() {
                            for l in lids.iter().filter_map(Value::as_str) {
                                set.insert(l.to_owned());
                            }
                        }
                    }
                }
            }
            if let Some(deleted) = rec["messagesDeleted"].as_array() {
                for entry in deleted {
                    if let Some(id) = entry["message"]["id"].as_str() {
                        delta.deleted_message_ids.insert(id.to_owned());
                        delta.added_message_labels.remove(id);
                    }
                }
            }
            if let Some(l_added) = rec["labelsAdded"].as_array() {
                for entry in l_added {
                    if let Some(id) = entry["message"]["id"].as_str() {
                        let set = delta.labels_added.entry(id.to_owned()).or_default();
                        if let Some(lids) = entry["labelIds"].as_array() {
                            for l in lids.iter().filter_map(Value::as_str) {
                                set.insert(l.to_owned());
                            }
                        }
                    }
                }
            }
            if let Some(l_removed) = rec["labelsRemoved"].as_array() {
                for entry in l_removed {
                    if let Some(id) = entry["message"]["id"].as_str() {
                        let set = delta.labels_removed.entry(id.to_owned()).or_default();
                        if let Some(lids) = entry["labelIds"].as_array() {
                            for l in lids.iter().filter_map(Value::as_str) {
                                set.insert(l.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(delta)
}

/// Parses a Gmail `users.messages.get` JSON resource into a single multi-label deduplicated [`MessageEnvelope`].
///
/// A Gmail message carrying 4 labels (`INBOX`, `IMPORTANT`, `STARRED`, `Label_9`) produces exactly
/// one [`MessageEnvelope`] whose `mailbox_ids` contains all 4 labels.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the JSON is malformed or missing `id`.
pub fn parse_gmail_message_envelope(json_str: &str) -> ProtocolResult<MessageEnvelope> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("gmail message json: {err}")))?;
    let remote_id = root["id"]
        .as_str()
        .ok_or_else(|| ProtocolError::Parse("gmail message missing id".to_owned()))?
        .to_owned();
    let remote_thread_id = root["threadId"].as_str().map(str::to_owned);
    let snippet = root["snippet"].as_str().map(str::to_owned);
    let size_bytes = root["sizeEstimate"].as_u64().unwrap_or(0);

    let mut mailbox_ids = BTreeSet::new();
    let mut is_unread = false;
    let mut flags = FlagSet::new();

    if let Some(lids) = root["labelIds"].as_array() {
        for lbl in lids.iter().filter_map(Value::as_str) {
            mailbox_ids.insert(lbl.to_owned());
            match lbl {
                "UNREAD" => is_unread = true,
                "STARRED" => {
                    flags.standard.insert(MessageFlag::Flagged);
                }
                "DRAFT" => {
                    flags.standard.insert(MessageFlag::Draft);
                }
                "SPAM" => {
                    flags.standard.insert(MessageFlag::Junk);
                }
                "TRASH" => {
                    flags.standard.insert(MessageFlag::Deleted);
                }
                _ => {}
            }
        }
    }
    if !is_unread {
        flags.standard.insert(MessageFlag::Seen);
    }

    let mut headers = BTreeMap::new();
    if let Some(hdrs) = root["payload"]["headers"].as_array() {
        for h in hdrs {
            if let (Some(name), Some(val)) = (h["name"].as_str(), h["value"].as_str()) {
                headers.insert(name.to_ascii_lowercase(), val.to_owned());
            }
        }
    }

    let canonical_msg_id = headers
        .get("message-id")
        .cloned()
        .unwrap_or_else(|| format!("gmail:{remote_id}"));
    let from = headers
        .get("from")
        .and_then(|s| parse_single_rfc5322_address(s));
    let to = headers
        .get("to")
        .map(|s| parse_rfc5322_address_list(s))
        .unwrap_or_default();
    let cc = headers
        .get("cc")
        .map(|s| parse_rfc5322_address_list(s))
        .unwrap_or_default();
    let subject = headers.get("subject").cloned().unwrap_or_default();
    let in_reply_to = headers.get("in-reply-to").cloned();
    let references = headers
        .get("references")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();

    let date = root["internalDate"]
        .as_str()
        .and_then(|ms| ms.parse::<i64>().ok())
        .and_then(DateTime::from_timestamp_millis)
        .unwrap_or_else(Utc::now);

    let mod_seq = root["historyId"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok());

    let has_attachments = root["payload"]["parts"].as_array().is_some_and(|parts| {
        parts
            .iter()
            .any(|p| p["filename"].as_str().is_some_and(|name| !name.is_empty()))
    });

    Ok(MessageEnvelope {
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
        mod_seq,
        in_reply_to,
        references,
        has_attachments,
    })
}

/// Parses Gmail `users.settings.delegates.list` JSON response.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the JSON is malformed.
pub fn parse_gmail_delegates(json_str: &str) -> ProtocolResult<Vec<GmailDelegate>> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtocolError::Parse(format!("gmail delegates json: {err}")))?;
    let Some(arr) = root["delegates"].as_array() else {
        return Ok(Vec::new());
    };
    Ok(arr
        .iter()
        .filter_map(|item| {
            Some(GmailDelegate {
                delegate_email: item["delegateEmail"].as_str()?.to_owned(),
                verification_status: item["verificationStatus"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned(),
            })
        })
        .collect())
}

/// Builds the JSON body for `POST /users/{userId}/messages/send` with URL-safe base64 RFC 5322 bytes.
#[must_use]
pub fn build_gmail_send_payload(raw_rfc5322: &[u8], thread_id: Option<&str>) -> Value {
    let encoded = URL_SAFE_NO_PAD.encode(raw_rfc5322);
    match thread_id {
        Some(tid) => json!({ "raw": encoded, "threadId": tid }),
        None => json!({ "raw": encoded }),
    }
}

/// Translates a [`FlagMutation`] into Gmail `addLabelIds` / `removeLabelIds` JSON payload.
#[must_use]
pub fn build_gmail_modify_payload(mutation: &FlagMutation) -> Value {
    let mut add_labels = Vec::new();
    let mut remove_labels = Vec::new();

    for f in &mutation.add.standard {
        match f {
            MessageFlag::Seen => remove_labels.push("UNREAD"),
            MessageFlag::Flagged => add_labels.push("STARRED"),
            MessageFlag::Junk => add_labels.push("SPAM"),
            MessageFlag::Deleted => add_labels.push("TRASH"),
            _ => {}
        }
    }
    for f in &mutation.remove.standard {
        match f {
            MessageFlag::Seen => add_labels.push("UNREAD"),
            MessageFlag::Flagged => remove_labels.push("STARRED"),
            MessageFlag::Junk => remove_labels.push("SPAM"),
            MessageFlag::Deleted => remove_labels.push("TRASH"),
            _ => {}
        }
    }

    json!({
        "addLabelIds": add_labels,
        "removeLabelIds": remove_labels
    })
}

/// Builds a Gmail `users.messages.batchModify` JSON payload combining `ids` with
/// `addLabelIds` and `removeLabelIds` from a single-message modify payload.
fn build_gmail_batch_modify_payload(ids: &[String], modify_payload: &Value) -> Value {
    json!({
        "ids": ids,
        "addLabelIds": modify_payload["addLabelIds"],
        "removeLabelIds": modify_payload["removeLabelIds"]
    })
}

/// Decodes a Gmail `SyncCursor::state_token` into `(start_history_id, optional_page_token)`.
#[must_use]
pub fn decode_gmail_history_cursor(state_token: Option<&str>) -> (String, Option<String>) {
    let Some(token) = state_token else {
        return ("1".to_owned(), None);
    };
    if let Some((start_id, page_tok)) = token.split_once("|page:") {
        let base = if start_id.is_empty() { "1" } else { start_id };
        let page = if page_tok.is_empty() {
            None
        } else {
            Some(page_tok.to_owned())
        };
        (base.to_owned(), page)
    } else if token.is_empty() {
        ("1".to_owned(), None)
    } else {
        (token.to_owned(), None)
    }
}

/// Encodes the next Gmail `SyncCursor::state_token`, preserving `start_history_id` while
/// paginating through `next_page_token` and advancing to `new_history_id` on the final page.
#[must_use]
pub fn encode_gmail_history_cursor(
    start_history_id: &str,
    new_history_id: &str,
    next_page_token: Option<&str>,
) -> String {
    match next_page_token {
        Some(page_tok) if !page_tok.is_empty() => format!("{start_history_id}|page:{page_tok}"),
        _ => new_history_id.to_owned(),
    }
}

/// Computes normalized [`FlagChange`] records directly from a parsed [`GmailHistoryDelta`]'s
/// `labels_added` and `labels_removed` maps.
#[must_use]
pub fn gmail_history_flag_changes(delta: &GmailHistoryDelta) -> Vec<FlagChange> {
    let mut touched_ids = BTreeSet::new();
    for id in delta.labels_added.keys().chain(delta.labels_removed.keys()) {
        if !delta.added_message_labels.contains_key(id) && !delta.deleted_message_ids.contains(id) {
            touched_ids.insert(id.clone());
        }
    }
    let mod_seq = delta.history_id.parse::<u64>().ok();
    let mut out = Vec::with_capacity(touched_ids.len());
    for id in touched_ids {
        let mut flags = FlagSet::new();
        let added = delta.labels_added.get(&id);
        let removed = delta.labels_removed.get(&id);

        if removed.is_some_and(|s| s.contains("UNREAD")) {
            flags.standard.insert(MessageFlag::Seen);
        }
        if added.is_some_and(|s| s.contains("STARRED")) {
            flags.standard.insert(MessageFlag::Flagged);
        }
        if added.is_some_and(|s| s.contains("SPAM")) {
            flags.standard.insert(MessageFlag::Junk);
        }
        if added.is_some_and(|s| s.contains("TRASH")) {
            flags.standard.insert(MessageFlag::Deleted);
        }
        if added.is_some_and(|s| s.contains("DRAFT")) {
            flags.standard.insert(MessageFlag::Draft);
        }
        if let Some(a) = added {
            for lbl in a {
                if !matches!(
                    lbl.as_str(),
                    "UNREAD" | "STARRED" | "SPAM" | "TRASH" | "DRAFT" | "INBOX" | "SENT"
                ) {
                    flags.keywords.insert(lbl.clone());
                }
            }
        }
        out.push(FlagChange {
            remote_id: id,
            remote_uid: None,
            flags,
            mod_seq,
        });
    }
    out
}

/// Gmail REST API v1 [`EmailProvider`] implementation.
#[derive(Clone)]
pub struct GmailRestAdapter {
    config: GmailConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for GmailRestAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmailRestAdapter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GmailRestAdapter {
    /// Creates a new [`GmailRestAdapter`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the HTTP client fails to initialize.
    pub fn new(config: GmailConfig) -> ProtocolResult<Self> {
        let http = crate::discovery::shared_http_client()?;
        Ok(Self { config, http })
    }

    fn user_url(&self, path: &str) -> ProtocolResult<String> {
        let enc_user = percent_encode_path_segment(&self.config.user_id)?;
        Ok(format!(
            "{}/users/{enc_user}/{}",
            self.config.api_base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        ))
    }

    async fn fetch_profile_history_id(&self) -> ProtocolResult<String> {
        let url = self.user_url("profile")?;
        let resp = self
            .http
            .get(&url)
            .bearer_auth(self.config.access_token.as_str())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail profile GET: {err}")))?;
        check_gmail_status(resp.status().as_u16())?;
        let text = resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail profile body: {err}")))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|err| ProtocolError::Parse(format!("gmail profile json: {err}")))?;
        let hist = val["historyId"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| val["historyId"].as_u64().map(|n| n.to_string()))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ProtocolError::Parse("gmail profile missing historyId".to_owned()))?;
        Ok(hist)
    }

    /// Performs an initial or expired-history full mailbox listing via `users.getProfile` +
    /// `users.messages.list` (`maxResults=50`), returning real envelopes and a valid `historyId`
    /// cursor instead of failing with HTTP 404 on `startHistoryId=1`.
    async fn full_sync_mailbox(
        &self,
        mailbox_id: &str,
        saved_history_id: Option<&str>,
        page_token: Option<&str>,
    ) -> ProtocolResult<SyncDelta> {
        let history_id = match saved_history_id.filter(|s| !s.trim().is_empty()) {
            Some(existing) => existing.to_owned(),
            None => self.fetch_profile_history_id().await?,
        };

        let mut query = String::from("messages?maxResults=50");
        if !mailbox_id.trim().is_empty() {
            query.push_str(&format!(
                "&labelIds={}",
                percent_encode_query_value(mailbox_id.trim())
            ));
        }
        if let Some(pt) = page_token.filter(|s| !s.trim().is_empty()) {
            query.push_str(&format!("&pageToken={}", percent_encode_query_value(pt)));
        }

        let list_url = self.user_url(&query)?;
        let resp = self
            .http
            .get(&list_url)
            .bearer_auth(self.config.access_token.as_str())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail messages.list GET: {err}")))?;
        check_gmail_status(resp.status().as_u16())?;
        let text = resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail messages.list body: {err}")))?;
        let root: Value = serde_json::from_str(&text)
            .map_err(|err| ProtocolError::Parse(format!("gmail messages.list json: {err}")))?;

        let ids: Vec<String> = root["messages"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m["id"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let next_page = root["nextPageToken"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let upserted = self.fetch_messages_metadata_batch(&ids).await?;

        let next_token = match next_page.as_deref() {
            Some(pt) => format!("full:{history_id}|page:{pt}"),
            None => history_id.clone(),
        };

        Ok(SyncDelta {
            upserted,
            flag_changes: Vec::new(),
            vanished_ids: Vec::new(),
            next_cursor: SyncCursor {
                mailbox_id: mailbox_id.to_owned(),
                uid_validity: None,
                highest_uid: None,
                highest_mod_seq: history_id.parse::<u64>().ok(),
                state_token: Some(next_token),
            },
            has_more: next_page.is_some(),
        })
    }

    async fn fetch_message_metadata(&self, id: &str) -> ProtocolResult<Option<MessageEnvelope>> {
        let enc_id = percent_encode_path_segment(id)?;
        let msg_url = self.user_url(&format!("messages/{enc_id}?format=metadata"))?;
        let mresp = self
            .http
            .get(&msg_url)
            .bearer_auth(self.config.access_token.as_str())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail msg metadata: {err}")))?;
        if mresp.status().is_success() {
            let mtext = mresp.text().await.map_err(|err| {
                ProtocolError::Transport(format!("gmail msg metadata body: {err}"))
            })?;
            Ok(Some(parse_gmail_message_envelope(&mtext)?))
        } else {
            Ok(None)
        }
    }

    async fn fetch_messages_metadata_batch(
        &self,
        ids: &[String],
    ) -> ProtocolResult<Vec<MessageEnvelope>> {
        let mut upserted = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(GMAIL_FETCH_CONCURRENCY) {
            let futs: Vec<BoxFuture<'_, ProtocolResult<Option<MessageEnvelope>>>> = chunk
                .iter()
                .map(
                    |id| -> BoxFuture<'_, ProtocolResult<Option<MessageEnvelope>>> {
                        Box::pin(self.fetch_message_metadata(id))
                    },
                )
                .collect();
            for res in crate::join_all_futures(futs).await {
                if let Some(env) = res? {
                    upserted.push(env);
                }
            }
        }
        Ok(upserted)
    }

    async fn resolve_flag_change_minimal(
        &self,
        fallback: FlagChange,
    ) -> ProtocolResult<FlagChange> {
        let enc_id = percent_encode_path_segment(&fallback.remote_id)?;
        let msg_url = self.user_url(&format!("messages/{enc_id}?format=minimal"))?;
        let fetched = self
            .http
            .get(&msg_url)
            .bearer_auth(self.config.access_token.as_str())
            .send()
            .await;
        if let Ok(mresp) = fetched
            && mresp.status().is_success()
            && let Ok(mtext) = mresp.text().await
            && let Ok(env) = parse_gmail_message_envelope(&mtext)
        {
            Ok(FlagChange {
                remote_id: env.remote_id,
                remote_uid: None,
                flags: env.flags,
                mod_seq: env.mod_seq.or(fallback.mod_seq),
            })
        } else {
            Ok(fallback)
        }
    }

    /// Lists delegated mailbox grants via `users.settings.delegates.list`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`], [`ProtocolError::AuthenticationFailed`], or [`ProtocolError::Parse`].
    pub async fn list_delegates(&self) -> ProtocolResult<Vec<GmailDelegate>> {
        let url = self.user_url("settings/delegates")?;
        let resp = self
            .http
            .get(&url)
            .bearer_auth(self.config.access_token.as_str())
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail delegates GET: {err}")))?;
        check_gmail_status(resp.status().as_u16())?;
        let text = resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("gmail delegates body: {err}")))?;
        parse_gmail_delegates(&text)
    }
}

fn check_gmail_status(status: u16) -> ProtocolResult<()> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(ProtocolError::AuthenticationFailed(format!(
            "gmail api rejected credentials: HTTP {status}"
        ))),
        404 => Err(ProtocolError::NotFound(
            "gmail resource or historyId not found".to_owned(),
        )),
        429 => Err(ProtocolError::RateLimited {
            message: "gmail api quota exceeded (HTTP 429)".to_owned(),
            retry_after: Some(Duration::from_secs(15)),
        }),
        other => Err(ProtocolError::Transport(format!(
            "gmail api returned HTTP {other}"
        ))),
    }
}

impl EmailProvider for GmailRestAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "gmail-rest".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: true,
            supports_server_search: true,
            supports_delegation: true,
            supports_native_send: true,
            max_message_bytes: Some(35 * 1024 * 1024),
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async move {
            let url = self.user_url("labels")?;
            let resp = self
                .http
                .get(&url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail labels GET: {err}")))?;
            check_gmail_status(resp.status().as_u16())?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail labels body: {err}")))?;
            let delegated = if self.config.user_id == "me" {
                None
            } else {
                Some(self.config.user_id.as_str())
            };
            parse_gmail_labels(&text, delegated)
        })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let cursor = cursor.clone();
        Box::pin(async move {
            let raw_token = cursor
                .state_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            // Fresh account with no saved historyId: perform a real initial mailbox listing
            // via `users.getProfile` + `users.messages.list` instead of sending `startHistoryId=1`.
            let Some(token) = raw_token else {
                return self.full_sync_mailbox(&cursor.mailbox_id, None, None).await;
            };

            if let Some(rest) = token.strip_prefix("full:") {
                let (saved_hist, page_tok) = match rest.split_once("|page:") {
                    Some((h, p)) => (Some(h), (!p.is_empty()).then_some(p)),
                    None => (Some(rest), None),
                };
                return self
                    .full_sync_mailbox(&cursor.mailbox_id, saved_hist, page_tok)
                    .await;
            }

            let (start_history_id, page_token) = decode_gmail_history_cursor(Some(token));
            let mut query = format!(
                "history?startHistoryId={}",
                percent_encode_query_value(&start_history_id)
            );
            if !cursor.mailbox_id.trim().is_empty() {
                query.push_str(&format!(
                    "&labelId={}",
                    percent_encode_query_value(cursor.mailbox_id.trim())
                ));
            }
            if let Some(ref pt) = page_token {
                query.push_str(&format!("&pageToken={}", percent_encode_query_value(pt)));
            }
            let url = self.user_url(&query)?;
            let resp = self
                .http
                .get(&url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail history GET: {err}")))?;
            if resp.status().as_u16() == 404 {
                // Gmail expires old historyIds with HTTP 404: seamlessly fall back to a full sync
                // to recover a fresh historyId watermark.
                return self.full_sync_mailbox(&cursor.mailbox_id, None, None).await;
            }
            check_gmail_status(resp.status().as_u16())?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail history body: {err}")))?;
            let hdelta = parse_gmail_history(&text)?;

            let added_ids: Vec<String> = hdelta.added_message_labels.keys().cloned().collect();
            let upserted = self.fetch_messages_metadata_batch(&added_ids).await?;

            let fallback_changes = gmail_history_flag_changes(&hdelta);
            let mut flag_changes = Vec::with_capacity(fallback_changes.len());
            let mut iter = fallback_changes.into_iter();
            loop {
                let futs: Vec<BoxFuture<'_, ProtocolResult<FlagChange>>> = iter
                    .by_ref()
                    .take(GMAIL_FETCH_CONCURRENCY)
                    .map(|fallback| -> BoxFuture<'_, ProtocolResult<FlagChange>> {
                        Box::pin(self.resolve_flag_change_minimal(fallback))
                    })
                    .collect();
                if futs.is_empty() {
                    break;
                }
                for res in crate::join_all_futures(futs).await {
                    flag_changes.push(res?);
                }
            }

            let next_token = encode_gmail_history_cursor(
                &start_history_id,
                &hdelta.history_id,
                hdelta.next_page_token.as_deref(),
            );
            let has_more = hdelta.next_page_token.is_some();

            Ok(SyncDelta {
                upserted,
                flag_changes,
                vanished_ids: hdelta.deleted_message_ids.into_iter().collect(),
                next_cursor: SyncCursor {
                    mailbox_id: cursor.mailbox_id,
                    uid_validity: None,
                    highest_uid: None,
                    highest_mod_seq: hdelta.history_id.parse::<u64>().ok(),
                    state_token: Some(next_token),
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
            let enc_id = percent_encode_path_segment(&remote_id)?;
            let url = self.user_url(&format!("messages/{enc_id}?format=raw"))?;
            let resp = self
                .http
                .get(&url)
                .bearer_auth(self.config.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail raw GET: {err}")))?;
            check_gmail_status(resp.status().as_u16())?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail raw body: {err}")))?;
            let envelope = parse_gmail_message_envelope(&text)?;
            let root: Value = serde_json::from_str(&text)
                .map_err(|err| ProtocolError::Parse(format!("gmail raw json: {err}")))?;
            let raw_b64 = root["raw"].as_str().unwrap_or_default();
            let raw_rfc5322 = URL_SAFE_NO_PAD
                .decode(raw_b64.trim_end_matches('='))
                .map_err(|err| ProtocolError::Parse(format!("gmail raw base64url: {err}")))?;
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
        let body = build_gmail_modify_payload(mutation);
        Box::pin(async move {
            if ids.is_empty() {
                return Ok(());
            }
            if ids.len() > 1 {
                let url = self.user_url("messages/batchModify")?;
                for chunk in ids.chunks(GMAIL_BATCH_MODIFY_CHUNK_SIZE) {
                    for id in chunk {
                        crate::validate_no_control_chars(id, "gmail message id")?;
                    }
                    let batch_body = build_gmail_batch_modify_payload(chunk, &body);
                    let resp = self
                        .http
                        .post(&url)
                        .bearer_auth(self.config.access_token.as_str())
                        .json(&batch_body)
                        .send()
                        .await
                        .map_err(|err| {
                            ProtocolError::Transport(format!("gmail batchModify POST: {err}"))
                        })?;
                    check_gmail_status(resp.status().as_u16())?;
                }
                return Ok(());
            }

            let enc_id = percent_encode_path_segment(&ids[0])?;
            let url = self.user_url(&format!("messages/{enc_id}/modify"))?;
            let resp = self
                .http
                .post(&url)
                .bearer_auth(self.config.access_token.as_str())
                .json(&body)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail modify POST: {err}")))?;
            check_gmail_status(resp.status().as_u16())?;
            Ok(())
        })
    }

    fn move_message(
        &self,
        source_mailbox_id: &str,
        target_mailbox_id: &str,
        remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let src = source_mailbox_id.to_owned();
        let dst = target_mailbox_id.to_owned();
        let ids = remote_ids.to_vec();
        Box::pin(async move {
            if ids.is_empty() {
                return Ok(());
            }
            let body = json!({
                "addLabelIds": [dst],
                "removeLabelIds": [src]
            });
            if ids.len() > 1 {
                let url = self.user_url("messages/batchModify")?;
                for chunk in ids.chunks(GMAIL_BATCH_MODIFY_CHUNK_SIZE) {
                    for id in chunk {
                        crate::validate_no_control_chars(id, "gmail message id")?;
                    }
                    let batch_body = build_gmail_batch_modify_payload(chunk, &body);
                    let resp = self
                        .http
                        .post(&url)
                        .bearer_auth(self.config.access_token.as_str())
                        .json(&batch_body)
                        .send()
                        .await
                        .map_err(|err| {
                            ProtocolError::Transport(format!("gmail batchModify move POST: {err}"))
                        })?;
                    check_gmail_status(resp.status().as_u16())?;
                }
                return Ok(());
            }

            let enc_id = percent_encode_path_segment(&ids[0])?;
            let url = self.user_url(&format!("messages/{enc_id}/modify"))?;
            let resp = self
                .http
                .post(&url)
                .bearer_auth(self.config.access_token.as_str())
                .json(&body)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail move POST: {err}")))?;
            check_gmail_status(resp.status().as_u16())?;
            Ok(())
        })
    }

    fn append_message(
        &self,
        mailbox_id: &str,
        raw_rfc5322: &[u8],
        _flags: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        let mailbox_id = mailbox_id.to_owned();
        let raw_b64 = URL_SAFE_NO_PAD.encode(raw_rfc5322);
        Box::pin(async move {
            let url = self.user_url("messages")?;
            let resp = self
                .http
                .post(&url)
                .bearer_auth(self.config.access_token.as_str())
                .json(&json!({ "raw": raw_b64, "labelIds": [mailbox_id] }))
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail insert POST: {err}")))?;
            check_gmail_status(resp.status().as_u16())?;
            let val: Value = resp
                .json()
                .await
                .map_err(|err| ProtocolError::Parse(format!("gmail insert json: {err}")))?;
            val["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| ProtocolError::Parse("gmail insert missing id".to_owned()))
        })
    }

    fn send_message(
        &self,
        message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        let body = build_gmail_send_payload(&message.raw_rfc5322, None);
        Box::pin(async move {
            let url = self.user_url("messages/send")?;
            let resp = self
                .http
                .post(&url)
                .bearer_auth(self.config.access_token.as_str())
                .json(&body)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("gmail send POST: {err}")))?;
            check_gmail_status(resp.status().as_u16())?;
            let val: Value = resp
                .json()
                .await
                .map_err(|err| ProtocolError::Parse(format!("gmail send json: {err}")))?;
            let id = val["id"]
                .as_str()
                .ok_or_else(|| ProtocolError::Parse("gmail send missing id".to_owned()))?
                .to_owned();
            Ok(SendReceipt {
                provider_message_id: id,
                accepted_at: Utc::now(),
                transport_used: "gmail-rest".to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_gmail_batch_modify_payload_preserving_ids_and_labels() {
        let modify = build_gmail_modify_payload(&FlagMutation {
            add: FlagSet::new()
                .with_flag(MessageFlag::Seen)
                .with_flag(MessageFlag::Flagged),
            remove: FlagSet::new(),
            unchanged_since_mod_seq: None,
        });
        let ids = vec!["m1".to_owned(), "m2".to_owned(), "m3".to_owned()];
        let batch = build_gmail_batch_modify_payload(&ids, &modify);
        assert_eq!(batch["ids"], json!(["m1", "m2", "m3"]));
        assert_eq!(batch["addLabelIds"], json!(["STARRED"]));
        assert_eq!(batch["removeLabelIds"], json!(["UNREAD"]));
    }
}
