//! Proton `/mail/v4/messages` and `/core/v4/events/{id}` incremental poller implementing
//! [`EmailProvider`] with hybrid AEAD body decryption on fetch and encrypted `Packages` on send.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::auth::{ProtonSession, inspect_proton_response_code, validate_honest_app_version};
use super::keyring::{EncryptedProtonPackage, ProtonKeyring};
use super::openpgp_keyring::{
    ProtonApiAddress, ProtonApiKey, ProtonApiKeySalt, ProtonOpenPgpKeyring,
    ProtonRecipientKeyLookup, assemble_proton_rfc5322, parse_proton_addresses_response,
    parse_proton_key_salts_response, parse_proton_recipient_keys_response,
    parse_proton_user_keys_response,
};
use super::{DEFAULT_PROTON_API_BASE, PROTON_APP_VERSION, ProtonError, ProtonResult};
use crate::{
    BoxFuture, EmailAddress, EmailProvider, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    percent_encode_path_segment,
};

/// Configuration for [`ProtonDirectAdapter`].
#[derive(Debug, Clone)]
pub struct ProtonDirectConfig {
    /// Proton Mail API base URL (defaults to [`DEFAULT_PROTON_API_BASE`]).
    pub api_base_url: String,
    /// Honest `x-pm-appversion` header value (defaults to [`PROTON_APP_VERSION`]).
    pub app_version: String,
    /// Authenticated Proton session.
    pub session: ProtonSession,
}

impl ProtonDirectConfig {
    /// Creates a validated configuration with honest client headers.
    ///
    /// # Errors
    /// Returns [`ProtonError::AuthenticationFailed`] if `app_version` spoofs `web-mail`.
    pub fn new(
        session: ProtonSession,
        api_base_url: Option<&str>,
        app_version: Option<&str>,
    ) -> ProtonResult<Self> {
        let ver = app_version.unwrap_or(PROTON_APP_VERSION);
        validate_honest_app_version(ver)?;
        Ok(Self {
            api_base_url: api_base_url
                .unwrap_or(DEFAULT_PROTON_API_BASE)
                .trim_end_matches('/')
                .to_owned(),
            app_version: ver.to_owned(),
            session,
        })
    }
}

/// Incremental event batch parsed from `GET /core/v4/events/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtonEventBatch {
    /// New `EventID` cursor to persist.
    pub event_id: String,
    /// Whether the server indicates additional event pages are immediately available (`More == 1`).
    pub has_more: bool,
    /// Server `Refresh` bitmask (`!= 0` signals client must perform a full mailbox resync).
    pub refresh_mask: u32,
    /// Created or updated message envelopes.
    pub upserted_messages: Vec<MessageEnvelope>,
    /// Deleted message IDs (`Action == 0`).
    pub deleted_message_ids: Vec<String>,
}

/// Maps Proton's standard numeric system label IDs to [`MailboxRole`].
#[must_use]
pub fn proton_label_role(label_id: &str) -> MailboxRole {
    match label_id {
        "0" => MailboxRole::Inbox,
        "1" | "8" => MailboxRole::Drafts,
        "2" | "7" => MailboxRole::Sent,
        "3" => MailboxRole::Trash,
        "4" => MailboxRole::Spam,
        "5" => MailboxRole::AllMail,
        "6" => MailboxRole::Archive,
        "10" => MailboxRole::Flagged,
        _ => MailboxRole::Custom,
    }
}

/// Parses a Proton `/mail/v4/messages` metadata object into a [`MessageEnvelope`].
///
/// # Errors
/// Returns [`ProtonError::Parse`] if `ID` is missing.
pub fn parse_proton_message_metadata(item: &Value) -> ProtonResult<MessageEnvelope> {
    let remote_id = item["ID"]
        .as_str()
        .ok_or_else(|| ProtonError::Parse("proton message missing ID".to_owned()))?
        .to_owned();
    let canonical_msg_id = item["ExternalID"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("proton:{remote_id}"));
    let remote_thread_id = item["ConversationID"].as_str().map(str::to_owned);

    let mut mailbox_ids = BTreeSet::new();
    if let Some(lids) = item["LabelIDs"].as_array() {
        for lbl in lids.iter().filter_map(Value::as_str) {
            mailbox_ids.insert(lbl.to_owned());
        }
    }

    let mut flags = FlagSet::new();
    if item["Unread"].as_u64() == Some(0) {
        flags.standard.insert(MessageFlag::Seen);
    }
    if mailbox_ids.contains("10") || item["Starred"].as_u64() == Some(1) {
        flags.standard.insert(MessageFlag::Flagged);
    }
    if item["IsReplied"].as_u64() == Some(1) || item["IsRepliedAll"].as_u64() == Some(1) {
        flags.standard.insert(MessageFlag::Answered);
    }
    if item["IsForwarded"].as_u64() == Some(1) {
        flags.standard.insert(MessageFlag::Forwarded);
    }

    let from = parse_proton_addr(&item["Sender"]);
    let to = item["ToList"]
        .as_array()
        .map(|a| a.iter().filter_map(parse_proton_addr).collect())
        .unwrap_or_default();
    let cc = item["CCList"]
        .as_array()
        .map(|a| a.iter().filter_map(parse_proton_addr).collect())
        .unwrap_or_default();

    let subject = item["Subject"].as_str().unwrap_or_default().to_owned();
    let date = item["Time"]
        .as_i64()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .unwrap_or_else(Utc::now);
    let size_bytes = item["Size"].as_u64().unwrap_or(0);
    let has_attachments = item["NumAttachments"].as_u64().unwrap_or(0) > 0;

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
        snippet: None,
        flags,
        size_bytes,
        mod_seq: None,
        in_reply_to: None,
        references: Vec::new(),
        has_attachments,
    })
}

fn parse_proton_addr(val: &Value) -> Option<EmailAddress> {
    let address = val["Address"].as_str()?;
    let name = val["Name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(EmailAddress::new(address, name))
}

/// Parses a `GET /core/v4/events/{id}` JSON response into a [`ProtonEventBatch`].
///
/// # Errors
/// Returns [`ProtonError`] on non-1000 API codes or missing `EventID`.
pub fn parse_proton_events(json_str: &str) -> ProtonResult<ProtonEventBatch> {
    let root = inspect_proton_response_code(json_str)?;
    let event_id = root["EventID"]
        .as_str()
        .ok_or_else(|| ProtonError::Parse("core/v4/events missing EventID".to_owned()))?
        .to_owned();
    let has_more = root["More"].as_u64().unwrap_or(0) != 0;
    let raw_refresh = root["Refresh"].as_u64().unwrap_or(0);
    let refresh_mask = u32::try_from(raw_refresh).map_err(|_| {
        ProtonError::Parse(format!(
            "core/v4/events Refresh mask out of u32 range: {raw_refresh}"
        ))
    })?;

    let mut upserted_messages = Vec::new();
    let mut deleted_message_ids = Vec::new();

    if let Some(msg_events) = root["Messages"].as_array() {
        for ev in msg_events {
            let action = ev["Action"].as_u64().unwrap_or(0);
            if action == 0 {
                if let Some(id) = ev["ID"].as_str() {
                    deleted_message_ids.push(id.to_owned());
                }
            } else if !ev["Message"].is_null()
                && let Ok(env) = parse_proton_message_metadata(&ev["Message"])
            {
                upserted_messages.push(env);
            }
        }
    }

    Ok(ProtonEventBatch {
        event_id,
        has_more,
        refresh_mask,
        upserted_messages,
        deleted_message_ids,
    })
}

/// In-process bridgeless Proton Direct [`EmailProvider`] implementation with E2EE keyring integration.
#[derive(Clone)]
pub struct ProtonDirectAdapter {
    config: ProtonDirectConfig,
    http: reqwest::Client,
    account_email: Option<String>,
    keyring: Option<Arc<Mutex<ProtonKeyring>>>,
    openpgp_keyring: Option<Arc<ProtonOpenPgpKeyring>>,
    recipient_pubkeys: BTreeMap<String, [u8; 32]>,
}

impl std::fmt::Debug for ProtonDirectAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonDirectAdapter")
            .field("config", &self.config)
            .field("account_email", &self.account_email)
            .field("has_keyring", &self.keyring.is_some())
            .field("has_openpgp_keyring", &self.openpgp_keyring.is_some())
            .finish_non_exhaustive()
    }
}

impl ProtonDirectAdapter {
    /// Creates a new [`ProtonDirectAdapter`].
    ///
    /// # Errors
    /// Returns [`ProtonError::Transport`] if HTTP client initialization fails.
    pub fn new(config: ProtonDirectConfig) -> ProtonResult<Self> {
        let http = crate::discovery::shared_http_client()
            .map_err(|err| ProtonError::Transport(err.to_string()))?;
        Ok(Self {
            config,
            http,
            account_email: None,
            keyring: None,
            openpgp_keyring: None,
            recipient_pubkeys: BTreeMap::new(),
        })
    }

    /// Attaches an unlocked real OpenPGP [`ProtonOpenPgpKeyring`] for native bridgeless Proton
    /// message decryption and split-package encrypted sending.
    #[must_use]
    pub fn with_openpgp_keyring(mut self, keyring: Arc<ProtonOpenPgpKeyring>) -> Self {
        if self.account_email.is_none()
            && let Some(primary) = keyring.addresses().first()
        {
            self.account_email = Some(primary.email.clone());
        }
        self.openpgp_keyring = Some(keyring);
        self
    }

    /// Fetches the authenticated user's armored OpenPGP User Keys via `GET /core/v4/users`.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport, API error, or parse failure.
    pub async fn fetch_user_keys(&self) -> ProtonResult<(String, Vec<ProtonApiKey>)> {
        self.fetch_user_keys_with_hv(None).await
    }

    /// Fetches the authenticated user's armored OpenPGP User Keys via `GET /core/v4/users`,
    /// optionally forwarding Human Verification headers (matching `ProtonMail/proton-bridge`
    /// `GetUserWithHV`).
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport, API error (`9001`), or parse failure.
    pub async fn fetch_user_keys_with_hv(
        &self,
        human_verification: Option<(&str, &str)>,
    ) -> ProtonResult<(String, Vec<ProtonApiKey>)> {
        let mut req = self.attach_headers(self.http.get(self.endpoint("core/v4/users")));
        if let Some((token_type, token)) = human_verification {
            req = req
                .header("x-pm-human-verification-token-type", token_type)
                .header("x-pm-human-verification-token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton users GET: {err}")))?;
        let body = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton users body: {err}")))?;
        parse_proton_user_keys_response(&body)
    }

    /// Fetches the account's per-key bcrypt `KeySalt` values via `GET /core/v4/keys/salts`.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport, API error, or parse failure.
    pub async fn fetch_key_salts(&self) -> ProtonResult<Vec<ProtonApiKeySalt>> {
        let resp = self
            .attach_headers(self.http.get(self.endpoint("core/v4/keys/salts")))
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton key salts GET: {err}")))?;
        let body = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton key salts body: {err}")))?;
        parse_proton_key_salts_response(&body)
    }

    /// Fetches the account's addresses and encrypted Address Keys via `GET /core/v4/addresses`.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport, API error, or parse failure.
    pub async fn fetch_addresses(&self) -> ProtonResult<Vec<ProtonApiAddress>> {
        let resp = self
            .attach_headers(self.http.get(self.endpoint("core/v4/addresses")))
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton addresses GET: {err}")))?;
        let body = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton addresses body: {err}")))?;
        parse_proton_addresses_response(&body)
    }

    /// Queries Proton's public-key directory (`GET /core/v4/keys?Email=...`) to determine whether
    /// `email` is an internal Proton recipient and retrieve its active OpenPGP encryption key.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport or parse failure.
    pub async fn fetch_recipient_public_key(
        &self,
        email: &str,
    ) -> ProtonResult<ProtonRecipientKeyLookup> {
        let keys_url =
            url::Url::parse_with_params(&self.endpoint("core/v4/keys"), &[("Email", email.trim())])
                .map_err(|err| ProtonError::Parse(format!("proton recipient keys url: {err}")))?;
        let resp = self
            .attach_headers(self.http.get(keys_url.as_str()))
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton recipient keys GET: {err}")))?;
        let body = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton recipient keys body: {err}")))?;
        parse_proton_recipient_keys_response(&body)
    }

    /// Fetches `/core/v4/users`, `/core/v4/keys/salts`, and `/core/v4/addresses` concurrently,
    /// unlocks all User Keys and Address Keys locally with pure-Rust rPGP, and attaches the
    /// unlocked keyring to this adapter.
    ///
    /// # Errors
    /// Returns [`ProtonError`] if API calls fail or `mailbox_password` cannot unlock the keys.
    pub async fn unlock_openpgp_keyring_live(
        &mut self,
        mailbox_password: &[u8],
    ) -> ProtonResult<Arc<ProtonOpenPgpKeyring>> {
        self.unlock_openpgp_keyring_live_with_hv(mailbox_password, None)
            .await
    }

    /// Variant of [`Self::unlock_openpgp_keyring_live`] that forwards Human Verification headers
    /// on `GET /core/v4/users` when retrying after `9001` verification.
    ///
    /// # Errors
    /// Returns [`ProtonError`] if API calls fail (`9001`, auth) or `mailbox_password` cannot
    /// unlock the keys.
    pub async fn unlock_openpgp_keyring_live_with_hv(
        &mut self,
        mailbox_password: &[u8],
        human_verification: Option<(&str, &str)>,
    ) -> ProtonResult<Arc<ProtonOpenPgpKeyring>> {
        let ((user_email, user_keys), key_salts, addresses) = tokio::try_join!(
            self.fetch_user_keys_with_hv(human_verification),
            self.fetch_key_salts(),
            self.fetch_addresses(),
        )?;
        let keyring = Arc::new(ProtonOpenPgpKeyring::unlock_from_api_payloads(
            mailbox_password,
            &user_keys,
            &key_salts,
            &addresses,
        )?);
        if self.account_email.is_none() {
            if let Some(primary) = keyring.addresses().first() {
                self.account_email = Some(primary.email.clone());
            } else if !user_email.trim().is_empty() {
                self.account_email = Some(user_email.trim().to_ascii_lowercase());
            }
        }
        self.openpgp_keyring = Some(Arc::clone(&keyring));
        Ok(keyring)
    }

    /// Attaches an unlocked [`ProtonKeyring`] and account email for E2EE body decryption and
    /// encrypted outbound `Packages` construction.
    #[must_use]
    pub fn with_keyring(
        mut self,
        account_email: impl Into<String>,
        keyring: Arc<Mutex<ProtonKeyring>>,
    ) -> Self {
        self.account_email = Some(account_email.into().trim().to_ascii_lowercase());
        self.keyring = Some(keyring);
        self
    }

    /// Registers a verified recipient X25519 public key used to encrypt outbound `Packages`.
    #[must_use]
    pub fn with_recipient_public_key(
        mut self,
        email: impl Into<String>,
        x25519_public_key: [u8; 32],
    ) -> Self {
        self.recipient_pubkeys
            .insert(email.into().trim().to_ascii_lowercase(), x25519_public_key);
        self
    }

    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.config.api_base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    fn attach_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let builder = req
            .header("x-pm-appversion", &self.config.app_version)
            .header("accept", "application/vnd.protonmail.v1+json")
            .header(
                "user-agent",
                concat!("EcclesiaMail/", env!("CARGO_PKG_VERSION")),
            )
            .header("x-pm-uid", &self.config.session.uid)
            .bearer_auth(self.config.session.access_token.as_str());
        if let Some(cookies) = self.config.session.session_cookies.as_ref() {
            builder.header(reqwest::header::COOKIE, cookies.as_str())
        } else {
            builder
        }
    }

    /// Encrypts an outbound [`OutboundMessage`] into a draft body and non-empty Proton `Packages`.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if no unlocked keyring is attached or any recipient
    /// public key is missing.
    pub fn prepare_encrypted_send(
        &self,
        message: &OutboundMessage,
    ) -> ProtonResult<EncryptedProtonPackage> {
        let keyring_arc = self.keyring.as_ref().ok_or_else(|| {
            ProtonError::KeyringLocked(
                "ProtonDirectAdapter requires an unlocked ProtonKeyring before sending mail"
                    .to_owned(),
            )
        })?;
        let keyring = keyring_arc
            .lock()
            .map_err(|_| ProtonError::KeyringLocked("proton keyring lock poisoned".to_owned()))?;
        if !keyring.is_unlocked() {
            return Err(ProtonError::KeyringLocked(
                "Proton keyring must be unlocked before constructing encrypted Packages".to_owned(),
            ));
        }

        let sender_email = self
            .account_email
            .as_deref()
            .unwrap_or(&message.from.address);

        let mut recipient_keys: Vec<(String, [u8; 32])> =
            Vec::with_capacity(message.recipients.len());
        for rcpt in &message.recipients {
            let norm = rcpt.address.trim().to_ascii_lowercase();
            let pubkey = self
                .recipient_pubkeys
                .get(&norm)
                .copied()
                .or_else(|| keyring.primary_address_key(&norm).map(|k| k.x25519_public))
                .ok_or_else(|| {
                    ProtonError::KeyringLocked(format!(
                        "missing verified recipient public key for `{norm}` (refusing plaintext send)"
                    ))
                })?;
            recipient_keys.push((norm, pubkey));
        }
        let borrowed: Vec<(&str, [u8; 32])> = recipient_keys
            .iter()
            .map(|(email, pk)| (email.as_str(), *pk))
            .collect();

        keyring.encrypt_message_for_recipients(sender_email, &borrowed, &message.raw_rfc5322)
    }

    /// Lists existing message envelopes inside Proton label/folder `label_id` via
    /// `GET /mail/v4/messages?LabelID={label_id}&PageSize={page_size}` for initial mailbox
    /// hydration on bridgeless Proton Direct accounts.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport, auth, or JSON parse failures.
    pub async fn list_mailbox_messages(
        &self,
        label_id: &str,
        page_size: usize,
    ) -> ProtonResult<Vec<MessageEnvelope>> {
        let enc_label = percent_encode_path_segment(label_id)
            .map_err(|err| ProtonError::Parse(err.to_string()))?;
        let size = page_size.clamp(1, 150);
        let path = format!("mail/v4/messages?LabelID={enc_label}&PageSize={size}");
        let resp = self
            .attach_headers(self.http.get(self.endpoint(&path)))
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton messages list GET: {err}")))?;
        let body = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton messages list body: {err}")))?;
        let root = inspect_proton_response_code(&body)?;
        let mut out = Vec::new();
        if let Some(arr) = root["Messages"].as_array() {
            for item in arr {
                if let Ok(env) = parse_proton_message_metadata(item) {
                    out.push(env);
                }
            }
        }
        Ok(out)
    }

    /// Polls `GET /core/v4/events/{event_id}` (or `/core/v4/events/latest` when `event_id` is `None`).
    ///
    /// # Errors
    /// Returns [`ProtonError`] on transport, API error, or human verification challenges.
    pub async fn poll_events(&self, event_id: Option<&str>) -> ProtonResult<ProtonEventBatch> {
        let path = match event_id {
            Some(id) if !id.is_empty() => {
                let enc = percent_encode_path_segment(id)
                    .map_err(|err| ProtonError::Parse(err.to_string()))?;
                format!("core/v4/events/{enc}")
            }
            _ => "core/v4/events/latest".to_owned(),
        };
        let resp = self
            .attach_headers(self.http.get(self.endpoint(&path)))
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton events GET: {err}")))?;
        let body = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton events body: {err}")))?;
        parse_proton_events(&body)
    }
}

impl EmailProvider for ProtonDirectAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "proton-direct".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: true,
            supports_server_search: true,
            supports_delegation: false,
            supports_native_send: true,
            max_message_bytes: Some(25 * 1024 * 1024),
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async move {
            let mut mailboxes = vec![
                ("0", "Inbox"),
                ("7", "Sent"),
                ("8", "Drafts"),
                ("6", "Archive"),
                ("3", "Trash"),
                ("4", "Spam"),
                ("10", "Starred"),
                ("5", "All Mail"),
            ]
            .into_iter()
            .map(|(id, name)| Mailbox {
                id: id.to_owned(),
                name: name.to_owned(),
                delimiter: Some('/'),
                role: proton_label_role(id),
                uid_validity: None,
                uid_next: None,
                highest_mod_seq: None,
                total_messages: 0,
                unread_messages: 0,
                selectable: true,
                delegated_owner: None,
            })
            .collect::<Vec<_>>();

            let resp = self
                .attach_headers(self.http.get(self.endpoint("core/v4/labels?Type=1")))
                .send()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton labels GET: {err}")))?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton labels body: {err}")))?;
            let root = inspect_proton_response_code(&text)?;
            if let Some(labels) = root["Labels"].as_array() {
                for l in labels {
                    if let (Some(id), Some(name)) = (l["ID"].as_str(), l["Name"].as_str()) {
                        mailboxes.push(Mailbox {
                            id: id.to_owned(),
                            name: name.to_owned(),
                            delimiter: Some('/'),
                            role: MailboxRole::Custom,
                            uid_validity: None,
                            uid_next: None,
                            highest_mod_seq: None,
                            total_messages: 0,
                            unread_messages: 0,
                            selectable: true,
                            delegated_owner: None,
                        });
                    }
                }
            }
            Ok(mailboxes)
        })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let cursor = cursor.clone();
        Box::pin(async move {
            if cursor.state_token.as_deref().is_none_or(str::is_empty) {
                let mut upserted = self
                    .list_mailbox_messages(&cursor.mailbox_id, 50)
                    .await
                    .unwrap_or_default();
                let batch = self.poll_events(None).await?;
                if upserted.is_empty() {
                    upserted = batch.upserted_messages;
                }
                return Ok(SyncDelta {
                    upserted,
                    flag_changes: Vec::new(),
                    vanished_ids: batch.deleted_message_ids,
                    next_cursor: SyncCursor {
                        mailbox_id: cursor.mailbox_id,
                        uid_validity: None,
                        highest_uid: None,
                        highest_mod_seq: None,
                        state_token: Some(batch.event_id),
                    },
                    has_more: batch.has_more,
                });
            }
            let batch = self.poll_events(cursor.state_token.as_deref()).await?;
            Ok(SyncDelta {
                upserted: batch.upserted_messages,
                flag_changes: Vec::new(),
                vanished_ids: batch.deleted_message_ids,
                next_cursor: SyncCursor {
                    mailbox_id: cursor.mailbox_id,
                    uid_validity: None,
                    highest_uid: None,
                    highest_mod_seq: None,
                    state_token: Some(batch.event_id),
                },
                has_more: batch.has_more,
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
            let resp = self
                .attach_headers(
                    self.http
                        .get(self.endpoint(&format!("mail/v4/messages/{enc_id}"))),
                )
                .send()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton message GET: {err}")))?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton message body: {err}")))?;
            let root = inspect_proton_response_code(&text)?;
            let msg_obj = &root["Message"];
            let envelope = parse_proton_message_metadata(msg_obj)?;
            let body_str = msg_obj["Body"].as_str().unwrap_or_default();

            let raw_rfc5322 = if body_str.contains("-----BEGIN PGP MESSAGE-----") {
                if let Some(ref pgp_kr) = self.openpgp_keyring {
                    let dec =
                        pgp_kr.decrypt_message_body(msg_obj["AddressID"].as_str(), body_str)?;
                    assemble_proton_rfc5322(msg_obj, &dec.plaintext)
                } else {
                    let keyring_arc = self.keyring.as_ref().ok_or_else(|| {
                        ProtonError::KeyringLocked(
                            "cannot decrypt PGP message body without an unlocked Proton keyring"
                                .to_owned(),
                        )
                    })?;
                    let keyring = keyring_arc.lock().map_err(|_| {
                        ProtonError::KeyringLocked("proton keyring lock poisoned".to_owned())
                    })?;
                    keyring.decrypt_message_body(self.account_email.as_deref(), body_str)?
                }
            } else if !body_str.contains("\r\n\r\n") && !body_str.contains("\n\n") {
                assemble_proton_rfc5322(msg_obj, body_str.as_bytes())
            } else {
                body_str.as_bytes().to_vec()
            };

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
        let mutation = mutation.clone();
        Box::pin(async move {
            if mutation.add.contains(MessageFlag::Seen) {
                let resp = self
                    .attach_headers(self.http.put(self.endpoint("mail/v4/messages/read")))
                    .json(&json!({ "IDs": ids }))
                    .send()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton mark read: {err}")))?;
                let text = resp
                    .text()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton read body: {err}")))?;
                let _ = inspect_proton_response_code(&text)?;
            } else if mutation.remove.contains(MessageFlag::Seen) {
                let resp = self
                    .attach_headers(self.http.put(self.endpoint("mail/v4/messages/unread")))
                    .json(&json!({ "IDs": ids }))
                    .send()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton mark unread: {err}")))?;
                let text = resp
                    .text()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton unread body: {err}")))?;
                let _ = inspect_proton_response_code(&text)?;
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
            let resp = self
                .attach_headers(self.http.put(self.endpoint("mail/v4/messages/label")))
                .json(&json!({ "LabelID": target, "IDs": ids }))
                .send()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton label PUT: {err}")))?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton label body: {err}")))?;
            let _ = inspect_proton_response_code(&text)?;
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
        let raw = raw_rfc5322.to_vec();
        Box::pin(async move {
            // Encrypt appended draft/message to the sender's own unlocked address key when available.
            let body = if let (Some(keyring_arc), Some(acct_email)) =
                (&self.keyring, &self.account_email)
            {
                let keyring = keyring_arc.lock().map_err(|_| {
                    ProtonError::KeyringLocked("proton keyring lock poisoned".to_owned())
                })?;
                let own_pub = keyring
                    .primary_address_key(acct_email)
                    .ok_or_else(|| {
                        ProtonError::KeyringLocked(format!(
                            "no unlocked address key for `{acct_email}`"
                        ))
                    })?
                    .x25519_public;
                let pkg = keyring.encrypt_message_for_recipients(
                    acct_email,
                    &[(acct_email, own_pub)],
                    &raw,
                )?;
                pkg.armored_draft_body
            } else {
                return Err(ProtonError::KeyringLocked(
                    "refusing to upload plaintext Proton draft without an unlocked keyring"
                        .to_owned(),
                )
                .into());
            };

            let resp = self
                .attach_headers(self.http.post(self.endpoint("mail/v4/messages")))
                .json(&json!({
                    "Message": {
                        "Subject": "",
                        "Body": body,
                        "LabelIDs": [mailbox_id]
                    }
                }))
                .send()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton draft POST: {err}")))?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton draft body: {err}")))?;
            let root = inspect_proton_response_code(&text)?;
            root["Message"]["ID"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| ProtocolError::Parse("proton draft create missing ID".to_owned()))
        })
    }

    fn send_message(
        &self,
        message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        let message = message.clone();
        Box::pin(async move {
            if let Some(ref pgp_kr) = self.openpgp_keyring {
                let sender_hint = self
                    .account_email
                    .as_deref()
                    .or(Some(message.from.address.as_str()));
                let sender_addr = pgp_kr.find_address(sender_hint).ok_or_else(|| {
                    ProtonError::KeyringLocked(
                        "no unlocked Proton address available to send this message".to_owned(),
                    )
                })?;
                let (mime_type, body_bytes) = extract_proton_body_and_mime(&message.raw_rfc5322);
                let armored_draft_body =
                    pgp_kr.encrypt_draft_body(Some(&sender_addr.address_id), &body_bytes)?;

                let to_list: Vec<Value> = message
                    .recipients
                    .iter()
                    .map(|r| {
                        json!({
                            "Name": r.name.as_deref().unwrap_or(&r.address),
                            "Address": r.address,
                        })
                    })
                    .collect();

                let draft_resp = self
                    .attach_headers(self.http.post(self.endpoint("mail/v4/messages")))
                    .json(&json!({
                        "Message": {
                            "AddressID": sender_addr.address_id,
                            "Subject": message.subject,
                            "Sender": {
                                "Name": message
                                    .from
                                    .name
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(&sender_addr.display_name),
                                "Address": sender_addr.email,
                            },
                            "ToList": to_list,
                            "CCList": [],
                            "BCCList": [],
                            "Body": armored_draft_body,
                            "MIMEType": mime_type,
                            "Unread": 0,
                        }
                    }))
                    .send()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton draft POST: {err}")))?;
                let draft_text = draft_resp
                    .text()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton draft body: {err}")))?;
                let draft_root = inspect_proton_response_code(&draft_text)?;
                let draft_id = draft_root["Message"]["ID"]
                    .as_str()
                    .ok_or_else(|| {
                        ProtocolError::Parse("proton draft create missing ID".to_owned())
                    })?
                    .to_owned();

                let mut rcpt_keys = Vec::with_capacity(message.recipients.len());
                for rcpt in &message.recipients {
                    let norm = rcpt.address.trim().to_ascii_lowercase();
                    let pub_opt = match self.fetch_recipient_public_key(&norm).await {
                        Ok(lookup) if lookup.is_internal => lookup.encryption_key,
                        _ => None,
                    };
                    rcpt_keys.push((norm, pub_opt));
                }

                let packages = pgp_kr.build_send_packages(
                    Some(&sender_addr.address_id),
                    &body_bytes,
                    &mime_type,
                    &rcpt_keys,
                )?;

                let enc_draft_id = percent_encode_path_segment(&draft_id)?;
                let resp = self
                    .attach_headers(
                        self.http
                            .post(self.endpoint(&format!("mail/v4/messages/{enc_draft_id}"))),
                    )
                    .json(&json!({
                        "Packages": packages
                    }))
                    .send()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton send POST: {err}")))?;
                let text = resp
                    .text()
                    .await
                    .map_err(|err| ProtonError::Transport(format!("proton send body: {err}")))?;
                let sent_root = inspect_proton_response_code(&text)?;
                let sent_id = sent_root["Sent"]["ID"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or(draft_id);
                return Ok(SendReceipt {
                    provider_message_id: sent_id,
                    accepted_at: Utc::now(),
                    transport_used: "proton-direct".to_owned(),
                });
            }

            let encrypted = self.prepare_encrypted_send(&message)?;
            let draft_resp = self
                .attach_headers(self.http.post(self.endpoint("mail/v4/messages")))
                .json(&json!({
                    "Message": {
                        "Subject": message.subject,
                        "Body": encrypted.armored_draft_body,
                        "LabelIDs": ["8"]
                    }
                }))
                .send()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton draft POST: {err}")))?;
            let draft_text = draft_resp
                .text()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton draft body: {err}")))?;
            let draft_root = inspect_proton_response_code(&draft_text)?;
            let draft_id = draft_root["Message"]["ID"]
                .as_str()
                .ok_or_else(|| ProtocolError::Parse("proton draft create missing ID".to_owned()))?
                .to_owned();

            let enc_draft_id = percent_encode_path_segment(&draft_id)?;
            let resp = self
                .attach_headers(
                    self.http
                        .post(self.endpoint(&format!("mail/v4/messages/{enc_draft_id}"))),
                )
                .json(&json!({
                    "Packages": encrypted.packages_json
                }))
                .send()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton send POST: {err}")))?;
            let text = resp
                .text()
                .await
                .map_err(|err| ProtonError::Transport(format!("proton send body: {err}")))?;
            let _ = inspect_proton_response_code(&text)?;
            Ok(SendReceipt {
                provider_message_id: draft_id,
                accepted_at: Utc::now(),
                transport_used: "proton-direct".to_owned(),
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
            let batch = self.poll_events(None).await?;
            if !batch.upserted_messages.is_empty() {
                Ok(IdleEvent::MailboxUpdated {
                    mailbox_id,
                    exists_count: u64::try_from(batch.upserted_messages.len()).ok(),
                    uid_next: None,
                })
            } else if !batch.deleted_message_ids.is_empty() {
                Ok(IdleEvent::Expunged {
                    mailbox_id,
                    ids: batch.deleted_message_ids,
                })
            } else {
                tokio::time::sleep(watch_timeout).await;
                Ok(IdleEvent::Timeout)
            }
        })
    }
}

/// Extracts `(mime_type, body_bytes)` from an outbound RFC 5322 message for Proton's
/// `CreateDraft` / `SendDraft` endpoints (preserving `text/html` or `text/plain` bodies cleanly).
fn extract_proton_body_and_mime(raw_rfc5322: &[u8]) -> (String, Vec<u8>) {
    let raw_str = String::from_utf8_lossy(raw_rfc5322);
    let Some((headers, body)) = raw_str
        .split_once("\r\n\r\n")
        .or_else(|| raw_str.split_once("\n\n"))
    else {
        return ("text/plain".to_owned(), raw_rfc5322.to_vec());
    };

    let headers_lower = headers.to_ascii_lowercase();
    if headers_lower.contains("multipart/alternative") {
        // Prefer HTML alternative part if present inside multipart/alternative.
        if let Some(html_pos) = body.to_ascii_lowercase().find("content-type: text/html")
            && let Some((_, after_ct)) = body[html_pos..]
                .split_once("\r\n\r\n")
                .or_else(|| body[html_pos..].split_once("\n\n"))
        {
            let trimmed_part = after_ct
                .split("\r\n--")
                .next()
                .or_else(|| after_ct.split("\n--").next())
                .unwrap_or(after_ct)
                .trim_end();
            return ("text/html".to_owned(), trimmed_part.as_bytes().to_vec());
        }
    }

    let mime_type = if headers_lower.contains("content-type: text/html") {
        "text/html"
    } else {
        "text/plain"
    };
    (mime_type.to_owned(), body.as_bytes().to_vec())
}
