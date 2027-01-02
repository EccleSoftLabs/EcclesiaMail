//! Universal bridgeless email protocol adapters and 5-tier auto-discovery for EcclesiaMail.
//!
//! This crate defines the unified asynchronous [`EmailProvider`] abstraction, typed
//! [`ProtocolError`] hierarchy, 5-tier zero-configuration auto-discovery engine,
//! protocol-native outbound [`dispatch::DispatchRouter`], and concrete adapters for
//! IMAP4rev2, JMAP, Gmail REST, Microsoft Graph / Exchange EWS / ActiveSync, POP3,
//! and in-process bridgeless Proton Direct.

pub mod aster_direct;
pub mod discovery;
pub mod dispatch;
pub mod gmail;
pub mod graph_ews_eas;
pub mod imap;
pub mod jmap;
pub mod pop3;
pub mod proton;

pub use imap::ImapSyncSession;

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Object-safe boxed future used by [`EmailProvider`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Unified error type returned by all protocol adapters and discovery routines.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Input parameter, email address, header, or configuration failed validation.
    #[error("invalid protocol input: {0}")]
    InvalidInput(String),

    /// Authentication or authorization failed (expired token, bad credentials, or revoked grant).
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Provider rejected a conditional write due to concurrent remote state change (e.g. RFC 7162 CONDSTORE).
    #[error("conditional update conflict on {mailbox} (modified UIDs: {modified_uids:?})")]
    ConditionConflict {
        /// Mailbox identifier where the conflict occurred.
        mailbox: String,
        /// Remote UIDs modified on the server since the client's known mod-sequence.
        modified_uids: Vec<u64>,
    },

    /// Remote mailbox UIDVALIDITY changed, invalidating cached numeric UID mappings.
    #[error(
        "UIDVALIDITY rollover on mailbox {mailbox}: expected {previous}, server reported {current}"
    )]
    UidValidityRollover {
        /// Mailbox identifier experiencing rollover.
        mailbox: String,
        /// Previously stored UIDVALIDITY value.
        previous: u64,
        /// New UIDVALIDITY reported by the server.
        current: u64,
    },

    /// Provider rate limit or quota exceeded; retry after the suggested backoff when available.
    #[error("rate limited by provider: {message}")]
    RateLimited {
        /// Human-readable server diagnostic.
        message: String,
        /// Optional server-supplied retry delay.
        retry_after: Option<Duration>,
    },

    /// Requested mailbox, message, or resource does not exist on the remote server.
    #[error("remote resource not found: {0}")]
    NotFound(String),

    /// Operation is unsupported by the active provider or server capability set.
    #[error("unsupported protocol operation: {0}")]
    Unsupported(String),

    /// Wire-format framing, XML, JSON, WBXML, or MIME parsing failed.
    #[error("protocol parse error: {0}")]
    Parse(String),

    /// Transport, DNS, TLS, or HTTP network I/O failed.
    #[error("network transport error: {0}")]
    Transport(String),

    /// Outbound pre-flight RFC 5322 deliverability lint rejected the message.
    #[error("outbound deliverability lint failed: {0}")]
    LintFailed(String),

    /// Provider-specific Proton Direct error (entitlement gate, human verification, SRP, or keyring).
    #[error("proton protocol error: {0}")]
    Proton(#[from] proton::ProtonError),
}

/// Convenience result alias for protocol operations.
pub type ProtocolResult<T> = Result<T, ProtocolError>;

/// Standardized role of a remote mailbox or label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MailboxRole {
    /// Primary incoming mailbox.
    Inbox,
    /// Sent messages folder or label.
    Sent,
    /// Draft messages folder or label.
    Drafts,
    /// Archived messages container.
    Archive,
    /// Trash / deleted items container.
    Trash,
    /// Spam / junk container.
    Spam,
    /// Starred / flagged virtual view.
    Flagged,
    /// Unified all-mail view.
    AllMail,
    /// User-defined folder or label.
    Custom,
}

/// Capabilities advertised by a connected [`EmailProvider`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    /// Protocol family identifier (e.g., `"imap4rev2"`, `"jmap"`, `"gmail-rest"`, `"ms-graph"`).
    pub protocol_name: String,
    /// Whether the provider natively supports server-side push / IDLE notifications.
    pub supports_idle_push: bool,
    /// Whether conditional flag mutations (`CONDSTORE` / `QRESYNC` / ETag / State) are supported.
    pub supports_condstore: bool,
    /// Whether a single message can simultaneously reside in multiple labels/mailboxes without duplication.
    pub supports_multi_label: bool,
    /// Whether server-side message search is available.
    pub supports_server_search: bool,
    /// Whether shared or delegated mailboxes are supported by this protocol.
    pub supports_delegation: bool,
    /// Whether native protocol outbound send is supported (bypassing SMTP).
    pub supports_native_send: bool,
    /// Maximum outbound message size in bytes advertised by the server, if known.
    pub max_message_bytes: Option<u64>,
}

/// Metadata describing a remote mailbox, folder, or label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mailbox {
    /// Provider-specific stable identifier (folder ID, label ID, or IMAP mailbox name).
    pub id: String,
    /// Display name shown to the user.
    pub name: String,
    /// Hierarchy delimiter if applicable (e.g., `'/'` or `'.'`).
    pub delimiter: Option<char>,
    /// Standardized semantic role.
    pub role: MailboxRole,
    /// Remote UIDVALIDITY for IMAP-like stores.
    pub uid_validity: Option<u64>,
    /// Next expected UID (`UIDNEXT`) for blind push monitoring.
    pub uid_next: Option<u64>,
    /// Highest known modification sequence (`HIGHESTMODSEQ`).
    pub highest_mod_seq: Option<u64>,
    /// Total message count if reported.
    pub total_messages: u64,
    /// Unread message count if reported.
    pub unread_messages: u64,
    /// Whether the mailbox can be selected and hold messages.
    pub selectable: bool,
    /// Optional delegated owner email address for shared/ACL mailboxes.
    pub delegated_owner: Option<String>,
}

/// Standard message flags normalized across all email protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MessageFlag {
    /// Message has been read (`\Seen`).
    Seen,
    /// Message is starred or flagged (`\Flagged`).
    Flagged,
    /// Message has been replied to (`\Answered`).
    Answered,
    /// Message is an unsent draft (`\Draft`).
    Draft,
    /// Message is marked deleted (`\Deleted`).
    Deleted,
    /// Message was forwarded (`$Forwarded`).
    Forwarded,
    /// Message is marked as junk (`$Junk`).
    Junk,
}

/// Deterministic ordered set of [`MessageFlag`] values plus custom keyword tags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSet {
    /// Standard normalized flags.
    pub standard: BTreeSet<MessageFlag>,
    /// Provider or custom IMAP/JMAP keywords.
    pub keywords: BTreeSet<String>,
}

impl FlagSet {
    /// Creates an empty flag set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a standard flag and returns `self` for chaining.
    #[must_use]
    pub fn with_flag(mut self, flag: MessageFlag) -> Self {
        self.standard.insert(flag);
        self
    }

    /// Inserts a custom keyword and returns `self` for chaining.
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keywords.insert(keyword.into());
        self
    }

    /// Returns `true` when the flag set contains `flag`.
    #[must_use]
    pub fn contains(&self, flag: MessageFlag) -> bool {
        self.standard.contains(&flag)
    }
}

/// Atomic flag mutation request applied to one or more remote messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagMutation {
    /// Flags to add.
    pub add: FlagSet,
    /// Flags to remove.
    pub remove: FlagSet,
    /// Optional RFC 7162 `UNCHANGEDSINCE` modification sequence precondition.
    pub unchanged_since_mod_seq: Option<u64>,
}

/// Email address with an optional human display name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EmailAddress {
    /// Optional display name (e.g., `"Ada Lovelace"`).
    pub name: Option<String>,
    /// Canonical lowercase RFC 5322 addr-spec (e.g., `"ada@example.org"`).
    pub address: String,
}

impl EmailAddress {
    /// Constructs a normalized [`EmailAddress`].
    #[must_use]
    pub fn new(address: impl Into<String>, name: Option<String>) -> Self {
        Self {
            name,
            address: address.into().trim().to_ascii_lowercase(),
        }
    }
}

/// Lightweight message envelope retrieved during sparse header sync (Stage 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageEnvelope {
    /// Provider-local message identifier (stringified UID, JMAP Email ID, Gmail ID, Graph ID, Proton ID).
    pub remote_id: String,
    /// Optional numeric IMAP/POP3 UID.
    pub remote_uid: Option<u64>,
    /// Canonical RFC 5322 `Message-ID` header (or deterministic synthetic ID when absent).
    pub canonical_msg_id: String,
    /// Provider-supplied thread identifier when native (e.g., Gmail `X-GM-THRID` / JMAP `threadId`).
    pub remote_thread_id: Option<String>,
    /// All mailbox or label identifiers currently attached to this message (multi-label deduplicated).
    pub mailbox_ids: BTreeSet<String>,
    /// Primary sender address.
    pub from: Option<EmailAddress>,
    /// Primary recipient list.
    pub to: Vec<EmailAddress>,
    /// Carbon-copy recipient list.
    pub cc: Vec<EmailAddress>,
    /// Decoded message subject line.
    pub subject: String,
    /// Message timestamp in UTC.
    pub date: DateTime<Utc>,
    /// Optional short plain-text preview snippet.
    pub snippet: Option<String>,
    /// Normalized flags and keywords.
    pub flags: FlagSet,
    /// Approximate RFC 5322 size in bytes.
    pub size_bytes: u64,
    /// Modification sequence (`MODSEQ`) if provided by the server.
    pub mod_seq: Option<u64>,
    /// `In-Reply-To` header value when present.
    pub in_reply_to: Option<String>,
    /// Ordered `References` message-ID tokens.
    pub references: Vec<String>,
    /// Whether the message reports non-inline attachments.
    pub has_attachments: bool,
}

/// Complete fetched message containing both normalized envelope metadata and raw RFC 5322 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawMessage {
    /// Normalized envelope metadata.
    pub envelope: MessageEnvelope,
    /// Raw RFC 5322 / MIME wire bytes.
    pub raw_rfc5322: Vec<u8>,
}

/// Opaque synchronization checkpoint persisted across delta sync iterations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursor {
    /// Mailbox identifier scoped to this cursor.
    pub mailbox_id: String,
    /// Last seen IMAP `UIDVALIDITY`.
    pub uid_validity: Option<u64>,
    /// Highest synced IMAP `UID`.
    pub highest_uid: Option<u64>,
    /// Highest synced `MODSEQ`.
    pub highest_mod_seq: Option<u64>,
    /// Provider opaque state token (JMAP state, Gmail `historyId`, Graph `deltaLink`, Proton `EventID`).
    pub state_token: Option<String>,
}

/// Incremental flag update reported for an existing remote message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagChange {
    /// Provider-local message identifier.
    pub remote_id: String,
    /// Optional numeric UID.
    pub remote_uid: Option<u64>,
    /// Updated authoritative flags.
    pub flags: FlagSet,
    /// Updated `MODSEQ` when available.
    pub mod_seq: Option<u64>,
}

/// Incremental synchronization delta returned by [`EmailProvider::sync_delta`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDelta {
    /// Newly created or updated message envelopes.
    pub upserted: Vec<MessageEnvelope>,
    /// Flag-only updates for existing messages.
    pub flag_changes: Vec<FlagChange>,
    /// Remote IDs removed/expunged/vanished from this mailbox.
    pub vanished_ids: Vec<String>,
    /// Updated cursor to persist once the delta is durably committed.
    pub next_cursor: SyncCursor,
    /// Indicates whether additional pages remain to be fetched immediately.
    pub has_more: bool,
}

/// Outbound message ready for protocol-native dispatch or TLS ESMTP submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessage {
    /// Envelope sender (`MAIL FROM`).
    pub from: EmailAddress,
    /// All envelope recipients (`RCPT TO`: To + Cc + Bcc).
    pub recipients: Vec<EmailAddress>,
    /// RFC 5322 `Message-ID` header value.
    pub message_id: String,
    /// Optional subject summary (used by REST APIs requiring structured fields).
    pub subject: String,
    /// Pre-flight linted RFC 5322 MIME payload bytes.
    pub raw_rfc5322: Vec<u8>,
    /// Optional account/mailbox ID where the sent copy should be stored if not automatic.
    pub save_to_sent_mailbox: Option<String>,
}

/// Receipt returned after successfully dispatching an [`OutboundMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendReceipt {
    /// Provider-assigned queue or message identifier.
    pub provider_message_id: String,
    /// UTC timestamp when the server accepted the submission.
    pub accepted_at: DateTime<Utc>,
    /// Transport mechanism actually used (e.g., `"gmail-rest"`, `"ms-graph"`, `"jmap"`, `"esmtp-tls13"`).
    pub transport_used: String,
}

/// Server-initiated push notification observed during [`EmailProvider::idle_watch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum IdleEvent {
    /// New messages arrived in the watched mailbox.
    MailboxUpdated {
        /// Affected mailbox identifier.
        mailbox_id: String,
        /// Optional new total message count (`EXISTS`).
        exists_count: Option<u64>,
        /// Optional new `UIDNEXT` value.
        uid_next: Option<u64>,
    },
    /// One or more messages were expunged or vanished.
    Expunged {
        /// Affected mailbox identifier.
        mailbox_id: String,
        /// Sequence numbers or UIDs reported expunged.
        ids: Vec<String>,
    },
    /// Watch window expired cleanly without changes (caller may re-enter IDLE).
    Timeout,
}

/// Unified asynchronous email provider abstraction implemented by every protocol adapter.
///
/// All methods return object-safe `Send` futures so heterogeneous providers can be stored
/// behind `Box<dyn EmailProvider>` or `Arc<dyn EmailProvider>`.
pub trait EmailProvider: Send + Sync {
    /// Returns the static and negotiated capabilities of this provider.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Lists all accessible mailboxes, folders, or labels for the account.
    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>>;

    /// Performs an incremental delta sync from `cursor`, returning upserts, flag changes, and expunges.
    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>>;

    /// Fetches the complete RFC 5322 message payload for `remote_id` within `mailbox_id`.
    fn fetch_message(
        &self,
        mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>>;

    /// Fetches a batch of complete RFC 5322 messages for `remote_ids` within `mailbox_id`.
    ///
    /// Adapters with pipelined session batching (such as IMAP `UID FETCH u1,u2,...`) override
    /// this to download entire chunks over a single authenticated connection; REST/JMAP adapters
    /// inherit bounded concurrent fetching (up to 8 parallel requests per wave).
    fn fetch_messages_batch<'a>(
        &'a self,
        mailbox_id: &'a str,
        remote_ids: &'a [String],
    ) -> BoxFuture<'a, ProtocolResult<Vec<(String, ProtocolResult<RawMessage>)>>> {
        Box::pin(async move {
            let mut results = Vec::with_capacity(remote_ids.len());
            for chunk in remote_ids.chunks(8) {
                let futs: Vec<BoxFuture<'_, ProtocolResult<RawMessage>>> = chunk
                    .iter()
                    .map(|id| self.fetch_message(mailbox_id, id))
                    .collect();
                let batch = join_all_futures(futs).await;
                for (id, res) in chunk.iter().zip(batch) {
                    results.push((id.clone(), res));
                }
            }
            Ok(results)
        })
    }

    /// Applies an atomic [`FlagMutation`] to `remote_ids` in `mailbox_id`.
    fn apply_flags(
        &self,
        mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>>;

    /// Moves `remote_ids` from `source_mailbox_id` into `target_mailbox_id`.
    fn move_message(
        &self,
        source_mailbox_id: &str,
        target_mailbox_id: &str,
        remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>>;

    /// Appends a raw RFC 5322 message into `mailbox_id` with initial `flags`, returning its new remote ID.
    fn append_message(
        &self,
        mailbox_id: &str,
        raw_rfc5322: &[u8],
        flags: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>>;

    /// Dispatches an outbound message using the provider's native submission mechanism.
    fn send_message(&self, message: &OutboundMessage)
    -> BoxFuture<'_, ProtocolResult<SendReceipt>>;

    /// Watches `mailbox_id` for live server push updates up to `timeout`.
    fn idle_watch(
        &self,
        mailbox_id: &str,
        timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>>;
}

pub(crate) async fn join_all_futures<T>(mut futs: Vec<BoxFuture<'_, T>>) -> Vec<T> {
    let mut slots: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    let mut remaining = futs.len();
    std::future::poll_fn(|cx| {
        for (idx, fut) in futs.iter_mut().enumerate() {
            if slots[idx].is_none()
                && let std::task::Poll::Ready(val) = fut.as_mut().poll(cx)
            {
                slots[idx] = Some(val);
                remaining -= 1;
            }
        }
        if remaining == 0 {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    slots.into_iter().flatten().collect()
}

/// Rejects ASCII control characters (`< 0x20` or `0x7F`, including CR, LF, and NUL) to prevent
/// protocol command and header injection.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `value` contains any ASCII control byte.
pub fn validate_no_control_chars(value: &str, field: &str) -> ProtocolResult<()> {
    if let Some(byte) = value.bytes().find(|&b| b < 0x20 || b == 0x7F) {
        return Err(ProtocolError::InvalidInput(format!(
            "{field} contains forbidden control character 0x{byte:02X}"
        )));
    }
    Ok(())
}

/// Percent-encodes a single REST URL path segment while rejecting control characters and
/// neutralizing `.` / `..` path traversal segments.
///
/// Preserves RFC 3986 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) and `@`
/// (standard in Graph UPNs and Gmail user IDs), while encoding `/`, `?`, `#`, `%`, spaces,
/// and all non-ASCII bytes.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `segment` is empty or contains control characters.
pub fn percent_encode_path_segment(segment: &str) -> ProtocolResult<String> {
    if segment.is_empty() {
        return Err(ProtocolError::InvalidInput(
            "URL path segment must not be empty".to_owned(),
        ));
    }
    validate_no_control_chars(segment, "url path segment")?;
    if segment == "." {
        return Ok("%2E".to_owned());
    }
    if segment == ".." {
        return Ok("%2E%2E".to_owned());
    }
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@');
        if safe {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    Ok(out)
}

/// Percent-encodes a URL query parameter value per RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if safe {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Validates that `candidate` has the same origin (`scheme`, `host`, and `port`) as `base_url`
/// and uses HTTPS (unless `base_url` itself targets a loopback `http://` test origin).
///
/// Prevents OAuth Bearer token exfiltration via server-supplied continuation links such as
/// `@odata.nextLink` / `@odata.deltaLink`.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if either URL is invalid, contains embedded
/// credentials, uses insecure `http` on a non-loopback host, or targets a different origin.
pub fn validate_same_origin_url(candidate: &str, base_url: &str) -> ProtocolResult<url::Url> {
    validate_no_control_chars(candidate, "continuation url")?;
    let base = url::Url::parse(base_url)
        .map_err(|err| ProtocolError::InvalidInput(format!("invalid base url: {err}")))?;
    let cand = url::Url::parse(candidate)
        .map_err(|err| ProtocolError::InvalidInput(format!("invalid continuation url: {err}")))?;

    if !cand.username().is_empty() || cand.password().is_some() {
        return Err(ProtocolError::InvalidInput(
            "continuation url must not contain embedded userinfo credentials".to_owned(),
        ));
    }

    let base_host = base
        .host_str()
        .ok_or_else(|| ProtocolError::InvalidInput("base url missing host".to_owned()))?;
    let cand_host = cand
        .host_str()
        .ok_or_else(|| ProtocolError::InvalidInput("continuation url missing host".to_owned()))?;

    let is_loopback_base = matches!(
        base_host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    );

    if cand.scheme() != base.scheme() {
        return Err(ProtocolError::InvalidInput(format!(
            "continuation url scheme `{}` does not match base scheme `{}`",
            cand.scheme(),
            base.scheme()
        )));
    }
    if cand.scheme() != "https" && !(cand.scheme() == "http" && is_loopback_base) {
        return Err(ProtocolError::InvalidInput(format!(
            "continuation url must use https scheme, got `{}`",
            cand.scheme()
        )));
    }
    if !cand_host.eq_ignore_ascii_case(base_host) {
        return Err(ProtocolError::InvalidInput(format!(
            "continuation url host `{cand_host}` does not match configured host `{base_host}`"
        )));
    }
    if cand.port_or_known_default() != base.port_or_known_default() {
        return Err(ProtocolError::InvalidInput(
            "continuation url port does not match configured origin port".to_owned(),
        ));
    }

    Ok(cand)
}

/// Parses an RFC 5322 comma-separated address list, preserving commas inside quoted display names
/// (e.g., `"Last, First" <first.last@example.com>, bob@example.com`).
#[must_use]
pub fn parse_rfc5322_address_list(header: &str) -> Vec<EmailAddress> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth: u32 = 0;

    for ch in header.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            '<' if !in_quotes => {
                angle_depth = angle_depth.saturating_add(1);
                current.push(ch);
            }
            '>' if !in_quotes => {
                angle_depth = angle_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if !in_quotes && angle_depth == 0 => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_owned());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let tail = current.trim();
    if !tail.is_empty() {
        parts.push(tail.to_owned());
    }

    parts
        .into_iter()
        .filter_map(|item| parse_single_rfc5322_address(&item))
        .collect()
}

/// Parses a single RFC 5322 mailbox specification (`"Display, Name" <user@domain>` or `user@domain`).
#[must_use]
pub fn parse_single_rfc5322_address(raw: &str) -> Option<EmailAddress> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Locate the final unquoted `<addr-spec>` pair.
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_open = None;
    let mut angle_close = None;
    for (idx, ch) in trimmed.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '<' if !in_quotes => angle_open = Some(idx),
            '>' if !in_quotes && angle_open.is_some() => angle_close = Some(idx),
            _ => {}
        }
    }

    if let (Some(open), Some(close)) = (angle_open, angle_close)
        && open < close
    {
        let raw_name = trimmed[..open].trim();
        let addr = trimmed[open + 1..close].trim();
        if addr.is_empty() {
            return None;
        }
        let name = unquote_rfc5322_display_name(raw_name);
        return Some(EmailAddress::new(addr, name));
    }

    Some(EmailAddress::new(trimmed, None))
}

fn unquote_rfc5322_display_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    let cleaned = out.trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

/// Parses RFC 5322 message headers (or a full message) into a [`MessageEnvelope`].
pub(crate) fn parse_rfc5322_headers_to_envelope(
    raw: &[u8],
    remote_id: String,
    remote_uid: Option<u64>,
    mailbox_id: &str,
    flags: FlagSet,
    mod_seq: Option<u64>,
    size_bytes: u64,
) -> MessageEnvelope {
    let text = String::from_utf8_lossy(raw);
    let header_block = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map_or(text.as_ref(), |(h, _)| h);

    // Unfold RFC 5322 header continuation lines.
    let mut unfolded: Vec<String> = Vec::new();
    for line in header_block.lines() {
        let stripped = line.trim_end_matches('\r');
        if stripped.starts_with(' ') || stripped.starts_with('\t') {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(stripped.trim());
            }
        } else if !stripped.is_empty() {
            unfolded.push(stripped.to_owned());
        }
    }

    let mut headers = std::collections::BTreeMap::new();
    for line in unfolded {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_insert_with(|| v.trim().to_owned());
        }
    }

    let canonical_msg_id = headers
        .get("message-id")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("msg:{mailbox_id}:{remote_id}"));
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
    let date = headers
        .get("date")
        .and_then(|d| DateTime::parse_from_rfc2822(d).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let in_reply_to = headers.get("in-reply-to").cloned();
    let references = headers
        .get("references")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();

    let mut mailbox_ids = BTreeSet::new();
    mailbox_ids.insert(mailbox_id.to_owned());

    MessageEnvelope {
        remote_id,
        remote_uid,
        canonical_msg_id,
        remote_thread_id: None,
        mailbox_ids,
        from,
        to,
        cc,
        subject,
        date,
        snippet: None,
        flags,
        size_bytes,
        mod_seq,
        in_reply_to,
        references,
        has_attachments: headers
            .get("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("multipart/mixed")),
    }
}

/// Reads a single `\n`-terminated line with both a hard byte cap and an I/O timeout.
pub(crate) async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    io_timeout: Duration,
    context: &str,
) -> ProtocolResult<Option<String>> {
    use tokio::io::AsyncBufReadExt as _;
    tokio::time::timeout(io_timeout, async {
        let mut buf = Vec::new();
        loop {
            let available = reader
                .fill_buf()
                .await
                .map_err(|err| ProtocolError::Transport(format!("{context}: {err}")))?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if buf.len().saturating_add(take) > max_bytes {
                    return Err(ProtocolError::Parse(format!(
                        "{context}: line exceeded {max_bytes}-byte limit"
                    )));
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let take = available.len();
            if buf.len().saturating_add(take) > max_bytes {
                return Err(ProtocolError::Parse(format!(
                    "{context}: line exceeded {max_bytes}-byte limit"
                )));
            }
            buf.extend_from_slice(available);
            reader.consume(take);
        }
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    })
    .await
    .map_err(|_| ProtocolError::Transport(format!("{context}: timed out after {io_timeout:?}")))?
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    assert_send_sync::<dyn EmailProvider>();
    assert_send_sync::<ProtocolError>();
};
