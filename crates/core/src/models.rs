//! Strongly typed identifiers and domain models for EcclesiaMail.

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when parsing a domain enum from a string representation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid {kind} value: {value}")]
pub struct ParseEnumError {
    /// Name of the domain enum being parsed.
    pub kind: &'static str,
    /// The unrecognized input string.
    pub value: String,
}

macro_rules! define_string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Creates a new identifier from any string-like value.
            #[must_use]
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// Borrows the underlying identifier string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the identifier and returns the inner `String`.
            #[must_use]
            pub fn into_inner(self) -> String {
                self.0
            }

            /// Returns `true` if the underlying identifier string is empty.
            #[must_use]
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }
    };
}

define_string_id!(
    /// Unique identifier for a configured mail account.
    AccountId
);

define_string_id!(
    /// Unique identifier for a mailbox or label within an account.
    MailboxId
);

define_string_id!(
    /// Deterministic identifier for a conversation thread cluster.
    ThreadId
);

define_string_id!(
    /// Local primary-key identifier for a stored message record.
    MessageId
);

define_string_id!(
    /// Canonical RFC 5322 `Message-ID` (angle brackets stripped) or deterministic `synth:<sha256>` fallback.
    CanonicalMessageId
);

define_string_id!(
    /// Unique identifier for a message attachment record.
    AttachmentId
);

define_string_id!(
    /// Unique identifier for a local automation rule.
    RuleId
);

define_string_id!(
    /// Unique identifier for a contact record.
    ContactId
);

define_string_id!(
    /// Unique identifier for a calendar event record.
    EventId
);

define_string_id!(
    /// Unique identifier for a queued offline mutation.
    MutationId
);

define_string_id!(
    /// Lowercase hexadecimal SHA-256 content hash identifying an encrypted blob.
    BlobHash
);

/// Well-known semantic role of a mailbox or label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxRole {
    /// Primary incoming mail folder.
    Inbox,
    /// Outgoing sent mail folder.
    Sent,
    /// Unsent draft messages.
    Drafts,
    /// Long-term archived mail.
    Archive,
    /// Deleted messages pending purge.
    Trash,
    /// Junk and spam messages.
    Spam,
    /// Unified all-mail virtual or server folder.
    AllMail,
    /// Starred or flagged virtual folder.
    Starred,
    /// Important or priority label.
    Important,
    /// Local outbox awaiting dispatch or undo expiry.
    Outbox,
    /// Temporarily snoozed messages.
    Snoozed,
    /// User-defined folder or label.
    Custom,
}

impl MailboxRole {
    /// Returns the canonical lowercase snake_case storage string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Sent => "sent",
            Self::Drafts => "drafts",
            Self::Archive => "archive",
            Self::Trash => "trash",
            Self::Spam => "spam",
            Self::AllMail => "all_mail",
            Self::Starred => "starred",
            Self::Important => "important",
            Self::Outbox => "outbox",
            Self::Snoozed => "snoozed",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for MailboxRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MailboxRole {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "inbox" => Ok(Self::Inbox),
            "sent" => Ok(Self::Sent),
            "drafts" => Ok(Self::Drafts),
            "archive" => Ok(Self::Archive),
            "trash" => Ok(Self::Trash),
            "spam" => Ok(Self::Spam),
            "all_mail" => Ok(Self::AllMail),
            "starred" => Ok(Self::Starred),
            "important" => Ok(Self::Important),
            "outbox" => Ok(Self::Outbox),
            "snoozed" => Ok(Self::Snoozed),
            "custom" => Ok(Self::Custom),
            _ => Err(ParseEnumError {
                kind: "MailboxRole",
                value: s.to_owned(),
            }),
        }
    }
}

/// Bitflag set representing message status and capability flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
#[serde(transparent)]
pub struct MessageFlags(u32);

impl MessageFlags {
    /// Message has been read (`\Seen`).
    pub const SEEN: Self = Self(1 << 0);
    /// Message has been replied to (`\Answered`).
    pub const ANSWERED: Self = Self(1 << 1);
    /// Message is starred or flagged (`\Flagged`).
    pub const FLAGGED: Self = Self(1 << 2);
    /// Message is marked for deletion (`\Deleted`).
    pub const DELETED: Self = Self(1 << 3);
    /// Message is an unsent draft (`\Draft`).
    pub const DRAFT: Self = Self(1 << 4);
    /// Message has been forwarded (`$Forwarded`).
    pub const FORWARDED: Self = Self(1 << 5);
    /// Conversation thread is muted locally.
    pub const MUTED: Self = Self(1 << 6);
    /// Message is currently snoozed.
    pub const SNOOZED: Self = Self(1 << 7);
    /// Message is pinned to the top of its view.
    pub const PINNED: Self = Self(1 << 8);
    /// Message carries one or more non-inline attachments.
    pub const HAS_ATTACHMENTS: Self = Self(1 << 9);
    /// Message payload was end-to-end encrypted.
    pub const ENCRYPTED: Self = Self(1 << 10);
    /// Message carries a cryptographic signature.
    pub const SIGNED: Self = Self(1 << 11);

    /// Mask of all defined flag bits.
    const ALL_MASK: u32 = (1 << 12) - 1;

    /// Returns an empty flag set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns the raw bit representation.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs flags from raw bits, truncating any undefined bits.
    #[must_use]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_MASK)
    }

    /// Returns `true` if no flags are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `self` with all bits from `other` cleared.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Inserts all flags in `other` into `self`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Removes all flags in `other` from `self`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Returns `true` if `SEEN` is set.
    #[must_use]
    pub const fn is_seen(self) -> bool {
        self.contains(Self::SEEN)
    }

    /// Returns `true` if `FLAGGED` is set.
    #[must_use]
    pub const fn is_flagged(self) -> bool {
        self.contains(Self::FLAGGED)
    }

    /// Returns `true` if `DELETED` is set.
    #[must_use]
    pub const fn is_deleted(self) -> bool {
        self.contains(Self::DELETED)
    }

    /// Returns `true` if `DRAFT` is set.
    #[must_use]
    pub const fn is_draft(self) -> bool {
        self.contains(Self::DRAFT)
    }

    /// Returns `true` if `ANSWERED` is set.
    #[must_use]
    pub const fn is_answered(self) -> bool {
        self.contains(Self::ANSWERED)
    }
}

impl BitOr for MessageFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for MessageFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.insert(rhs);
    }
}

impl BitAnd for MessageFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// High-level triage stream classification for Stream Tabs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StreamCategory {
    /// Unified inbox stream containing all allowed mail.
    #[default]
    All,
    /// Priority messages from starred or VIP contacts.
    Vip,
    /// Messages awaiting a user reply.
    NeedsReply,
    /// Bulk newsletters and subscriptions.
    Newsletters,
    /// Order confirmations, invoices, tickets, and receipts.
    Receipts,
    /// Shared mailbox and team collaboration threads.
    Team,
    /// Long-form reading stream for curated digests.
    ReadingStream,
    /// First-contact messages waiting at the Sender Gate.
    Screener,
}

impl StreamCategory {
    /// Returns the canonical lowercase snake_case storage string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Vip => "vip",
            Self::NeedsReply => "needs_reply",
            Self::Newsletters => "newsletters",
            Self::Receipts => "receipts",
            Self::Team => "team",
            Self::ReadingStream => "reading_stream",
            Self::Screener => "screener",
        }
    }
}

impl fmt::Display for StreamCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StreamCategory {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all" => Ok(Self::All),
            "vip" => Ok(Self::Vip),
            "needs_reply" => Ok(Self::NeedsReply),
            "newsletters" => Ok(Self::Newsletters),
            "receipts" => Ok(Self::Receipts),
            "team" => Ok(Self::Team),
            "reading_stream" => Ok(Self::ReadingStream),
            "screener" => Ok(Self::Screener),
            _ => Err(ParseEnumError {
                kind: "StreamCategory",
                value: s.to_owned(),
            }),
        }
    }
}

/// Mail transport protocol family for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Standard IMAP4rev1 / IMAP4rev2 with SMTP submission.
    Imap,
    /// JMAP (RFC 8620 / 8621).
    Jmap,
    /// Gmail REST API v1.
    Gmail,
    /// Microsoft Graph Mail API.
    MicrosoftGraph,
    /// Microsoft Exchange Web Services (SOAP).
    ExchangeEws,
    /// Microsoft Exchange ActiveSync (WBXML).
    ExchangeEas,
    /// POP3 (RFC 1939) with SMTP submission.
    Pop3,
    /// In-process bridgeless Proton Mail REST transport.
    ProtonDirect,
    /// Sandboxed signed Aster transport pack.
    AsterPack,
    /// Partner-gated sandboxed Tuta transport pack.
    TutaPack,
    /// Local archive-only account without remote sync.
    LocalOnly,
}

impl ProviderKind {
    /// Returns the canonical lowercase snake_case storage string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Jmap => "jmap",
            Self::Gmail => "gmail",
            Self::MicrosoftGraph => "microsoft_graph",
            Self::ExchangeEws => "exchange_ews",
            Self::ExchangeEas => "exchange_eas",
            Self::Pop3 => "pop3",
            Self::ProtonDirect => "proton_direct",
            Self::AsterPack => "aster_pack",
            Self::TutaPack => "tuta_pack",
            Self::LocalOnly => "local_only",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderKind {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "imap" => Ok(Self::Imap),
            "jmap" => Ok(Self::Jmap),
            "gmail" => Ok(Self::Gmail),
            "microsoft_graph" => Ok(Self::MicrosoftGraph),
            "exchange_ews" => Ok(Self::ExchangeEws),
            "exchange_eas" => Ok(Self::ExchangeEas),
            "pop3" => Ok(Self::Pop3),
            "proton_direct" => Ok(Self::ProtonDirect),
            "aster_pack" => Ok(Self::AsterPack),
            "tuta_pack" => Ok(Self::TutaPack),
            "local_only" => Ok(Self::LocalOnly),
            _ => Err(ParseEnumError {
                kind: "ProviderKind",
                value: s.to_owned(),
            }),
        }
    }
}

/// First-contact Sender Gate routing decision for a sender address.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SenderDecision {
    /// Sender has not yet been screened by the user.
    #[default]
    Pending,
    /// Sender is approved for the primary inbox.
    Allowed,
    /// Sender is blocked and kept out of the inbox.
    Blocked,
    /// Sender is routed into the reading stream feed.
    Feed,
}

impl SenderDecision {
    /// Returns the canonical lowercase snake_case storage string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::Feed => "feed",
        }
    }
}

impl fmt::Display for SenderDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SenderDecision {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "allowed" => Ok(Self::Allowed),
            "blocked" => Ok(Self::Blocked),
            "feed" => Ok(Self::Feed),
            _ => Err(ParseEnumError {
                kind: "SenderDecision",
                value: s.to_owned(),
            }),
        }
    }
}

/// Structured RFC 5322 email mailbox address with optional display name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EmailAddress {
    /// Optional human-readable display name.
    pub display_name: Option<String>,
    /// Bare `local@domain` email address.
    pub address: String,
}

impl EmailAddress {
    /// Creates an [`EmailAddress`] with an optional display name.
    #[must_use]
    pub fn new(display_name: Option<impl Into<String>>, address: impl Into<String>) -> Self {
        Self {
            display_name: display_name.map(Into::into),
            address: address.into(),
        }
    }

    /// Creates an [`EmailAddress`] with no display name.
    #[must_use]
    pub fn bare(address: impl Into<String>) -> Self {
        Self {
            display_name: None,
            address: address.into(),
        }
    }

    /// Returns the trimmed lowercase bare email address for deduplication and matching.
    #[must_use]
    pub fn normalized_address(&self) -> String {
        self.address.trim().to_ascii_lowercase()
    }

    /// Extracts the local-part before the `@` separator, if present and non-empty.
    #[must_use]
    pub fn local_part(&self) -> Option<&str> {
        let trimmed = self.address.trim();
        let (local, domain) = trimmed.split_once('@')?;
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return None;
        }
        Some(local)
    }

    /// Extracts the domain part after the `@` separator, if present and non-empty.
    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        let trimmed = self.address.trim();
        let (local, domain) = trimmed.split_once('@')?;
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return None;
        }
        Some(domain)
    }

    /// Formats the address for RFC 5322 headers (`"Name" <addr>` or `<addr>`).
    #[must_use]
    pub fn format_rfc5322(&self) -> String {
        let addr = self.address.trim();
        match &self.display_name {
            Some(name) if !name.trim().is_empty() => {
                let escaped = name.trim().replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\" <{addr}>")
            }
            _ => format!("<{addr}>"),
        }
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_rfc5322())
    }
}

/// Configured mail account metadata stored in the local vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Primary account identifier.
    pub id: AccountId,
    /// User-visible account label.
    pub display_name: String,
    /// Primary email address of the account.
    pub email: String,
    /// Mail protocol family.
    pub provider: ProviderKind,
    /// Whether this account is the default sending account.
    pub is_default: bool,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: i64,
}

/// Mailbox or server label metadata belonging to an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxRecord {
    /// Primary mailbox identifier.
    pub id: MailboxId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Display name of the folder or label.
    pub name: String,
    /// Remote server path or label identifier.
    pub remote_name: String,
    /// Semantic role of the mailbox.
    pub role: MailboxRole,
    /// Last observed IMAP `UIDVALIDITY`, if applicable.
    pub uid_validity: Option<u32>,
    /// Last observed highest `MODSEQ` or sync watermark, if applicable.
    pub highest_mod_seq: Option<u64>,
    /// Total message count in this mailbox.
    pub total_count: u32,
    /// Unread message count in this mailbox.
    pub unread_count: u32,
}

/// Association between a message and one mailbox/label with per-folder server metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxLink {
    /// Local message identifier.
    pub message_id: MessageId,
    /// Local mailbox or label identifier.
    pub mailbox_id: MailboxId,
    /// Remote per-mailbox UID (such as IMAP UID), if known.
    pub remote_uid: Option<u32>,
    /// Remote modification sequence number (RFC 7162 `MODSEQ`), if known.
    pub mod_seq: Option<u64>,
}

/// Metadata describing an email attachment or inline MIME part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    /// Unique attachment identifier.
    pub id: AttachmentId,
    /// Owning message identifier.
    pub message_id: MessageId,
    /// Sanitized attachment filename.
    pub filename: String,
    /// MIME media type (for example `application/pdf`).
    pub content_type: String,
    /// Optional MIME `Content-ID` for `cid:` inline parts.
    pub content_id: Option<String>,
    /// Uncompressed size in bytes.
    pub size_bytes: u64,
    /// Whether the part is rendered inline inside HTML rather than as a file attachment.
    pub is_inline: bool,
    /// Content hash in `BlobStore` once hydrated, if available.
    pub blob_hash: Option<BlobHash>,
}

/// Full local record of a single email message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    /// Unique local message identifier.
    pub id: MessageId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Assigned conversation thread identifier.
    pub thread_id: ThreadId,
    /// Canonical RFC 5322 `Message-ID` or deterministic `synth:<sha256>`.
    pub canonical_msg_id: CanonicalMessageId,
    /// Decoded message subject line.
    pub subject: String,
    /// Sender mailbox address.
    pub from: EmailAddress,
    /// Primary recipients.
    pub to: Vec<EmailAddress>,
    /// Carbon-copy recipients.
    pub cc: Vec<EmailAddress>,
    /// Blind carbon-copy recipients (populated for drafts and sent mail only).
    pub bcc: Vec<EmailAddress>,
    /// Optional `Reply-To` addresses.
    pub reply_to: Vec<EmailAddress>,
    /// Optional `In-Reply-To` header value.
    pub in_reply_to: Option<String>,
    /// Ordered `References` header identifiers.
    pub references: Vec<String>,
    /// Message `Date` header in Unix milliseconds.
    pub date_ms: i64,
    /// Local reception timestamp in Unix milliseconds.
    pub received_ms: i64,
    /// Short preview snippet for thread list rows.
    pub snippet: String,
    /// Optional hydrated plain-text body.
    pub body_plain: Option<String>,
    /// Optional hydrated HTML body.
    pub body_html: Option<String>,
    /// Optional `BlobHash` of the raw RFC 5322 source.
    pub raw_blob_hash: Option<BlobHash>,
    /// Approximate RFC 822 message size in bytes.
    pub size_bytes: u64,
    /// Current status and capability flags.
    pub flags: MessageFlags,
    /// Assigned triage stream category.
    pub stream_category: StreamCategory,
    /// Current Sender Gate decision for the message sender.
    pub sender_decision: SenderDecision,
    /// Attachment metadata list.
    pub attachments: Vec<AttachmentMeta>,
}

/// Compact summary row representing one thread in a virtualized thread list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSummary {
    /// Stable conversation thread identifier.
    pub thread_id: ThreadId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Display subject of the thread.
    pub subject: String,
    /// Preview snippet from the newest non-deleted message.
    pub snippet: String,
    /// Distinct participants ordered by recency.
    pub participants: Vec<EmailAddress>,
    /// Total message count in the thread.
    pub message_count: u32,
    /// Count of unread messages in the thread.
    pub unread_count: u32,
    /// Whether any message in the thread has non-inline attachments.
    pub has_attachments: bool,
    /// Whether any message in the thread is flagged.
    pub is_flagged: bool,
    /// Whether the thread is muted.
    pub is_muted: bool,
    /// Triage stream classification of the thread.
    pub stream_category: StreamCategory,
    /// Timestamp of the newest message in Unix milliseconds.
    pub latest_timestamp_ms: i64,
    /// Identifier of the newest message in the thread.
    pub latest_message_id: MessageId,
    /// All mailbox/label IDs linked to messages in this thread.
    pub mailbox_ids: Vec<MailboxId>,
}

/// Total number of selectable v4 bird application icons.
pub const ICON_VARIANT_COUNT: usize = 5;

/// Selectable v4 application icon variants embedded as Windows PE `RT_GROUP_ICON` resources.
///
/// Resource IDs preserve the existing filetype icons (`2` = `.eml`, `3` = `.mbox`, `4` = `.ics`)
/// without collision:
/// - `RT_GROUP_ICON 1`: [`Self::CarrierDove`] (default brand icon)
/// - `RT_GROUP_ICON 11`: [`Self::BarnSwallow`]
/// - `RT_GROUP_ICON 12`: [`Self::PeaceDove`]
/// - `RT_GROUP_ICON 13`: [`Self::EasternBluebird`]
/// - `RT_GROUP_ICON 14`: [`Self::GoldenOriole`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppIconStyle {
    /// Default icon (`RT_GROUP_ICON 1`): Carrier Dove on obsidian with gold bevel.
    #[default]
    CarrierDove,
    /// `RT_GROUP_ICON 11`: Barn Swallow carrying a sealed envelope on cobalt glass.
    BarnSwallow,
    /// `RT_GROUP_ICON 12`: Peace Dove with olive sprig on emerald & antique brass.
    PeaceDove,
    /// `RT_GROUP_ICON 13`: Eastern Bluebird on warm porcelain chamfer.
    EasternBluebird,
    /// `RT_GROUP_ICON 14`: Golden Oriole on deep slate bezel.
    GoldenOriole,
}

impl AppIconStyle {
    /// All 5 selectable v4 application icons in Settings display order.
    pub const ALL: [Self; ICON_VARIANT_COUNT] = [
        Self::CarrierDove,
        Self::BarnSwallow,
        Self::PeaceDove,
        Self::EasternBluebird,
        Self::GoldenOriole,
    ];

    /// Zero-based index into [`Self::ALL`] (`0..5`).
    #[must_use]
    pub const fn slot_index(self) -> usize {
        match self {
            Self::CarrierDove => 0,
            Self::BarnSwallow => 1,
            Self::PeaceDove => 2,
            Self::EasternBluebird => 3,
            Self::GoldenOriole => 4,
        }
    }

    /// Stable two-digit slot identifier (`"01"` through `"05"`).
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::CarrierDove => "01",
            Self::BarnSwallow => "02",
            Self::PeaceDove => "03",
            Self::EasternBluebird => "04",
            Self::GoldenOriole => "05",
        }
    }

    /// Canonical kebab-case storage string matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CarrierDove => "carrier-dove",
            Self::BarnSwallow => "barn-swallow",
            Self::PeaceDove => "peace-dove",
            Self::EasternBluebird => "eastern-bluebird",
            Self::GoldenOriole => "golden-oriole",
        }
    }

    /// Parses a slot id (`"01"`..`"05"`) or kebab/snake slug into an [`AppIconStyle`].
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "01" | "1" | "carrier-dove" | "carrier_dove" => Some(Self::CarrierDove),
            "02" | "2" | "barn-swallow" | "barn_swallow" => Some(Self::BarnSwallow),
            "03" | "3" | "peace-dove" | "peace_dove" => Some(Self::PeaceDove),
            "04" | "4" | "eastern-bluebird" | "eastern_bluebird" | "bluebird" => {
                Some(Self::EasternBluebird)
            }
            "05" | "5" | "golden-oriole" | "golden_oriole" => Some(Self::GoldenOriole),
            _ => None,
        }
    }

    /// Stable asset file stem matching `platforms/windows/app_icons/<stem>.ico` and preview PNGs.
    #[must_use]
    pub const fn file_stem(self) -> &'static str {
        match self {
            Self::CarrierDove => "app-icon-01-carrier-dove",
            Self::BarnSwallow => "app-icon-02-barn-swallow",
            Self::PeaceDove => "app-icon-03-peace-dove",
            Self::EasternBluebird => "app-icon-04-eastern-bluebird",
            Self::GoldenOriole => "app-icon-05-golden-oriole",
        }
    }

    /// Full human-readable display name (used for accessibility labels and diagnostics).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::CarrierDove => "Carrier Dove (Default)",
            Self::BarnSwallow => "Barn Swallow",
            Self::PeaceDove => "Peace Dove",
            Self::EasternBluebird => "Eastern Bluebird",
            Self::GoldenOriole => "Golden Oriole",
        }
    }

    /// Concise picker tile label.
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::CarrierDove => "Carrier Dove",
            Self::BarnSwallow => "Barn Swallow",
            Self::PeaceDove => "Peace Dove",
            Self::EasternBluebird => "Bluebird",
            Self::GoldenOriole => "Golden Oriole",
        }
    }

    /// Localization key for the full accessible name in `app/locales/*.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::CarrierDove => "icon.carrier_dove",
            Self::BarnSwallow => "icon.barn_swallow",
            Self::PeaceDove => "icon.peace_dove",
            Self::EasternBluebird => "icon.eastern_bluebird",
            Self::GoldenOriole => "icon.golden_oriole",
        }
    }

    /// Localization key for the compact Settings picker tile label in `app/locales/*.json`.
    #[must_use]
    pub const fn short_label_key(self) -> &'static str {
        match self {
            Self::CarrierDove => "icon.short_carrier_dove",
            Self::BarnSwallow => "icon.short_barn_swallow",
            Self::PeaceDove => "icon.short_peace_dove",
            Self::EasternBluebird => "icon.short_eastern_bluebird",
            Self::GoldenOriole => "icon.short_golden_oriole",
        }
    }

    /// Embedded Windows PE `RT_GROUP_ICON` ordinal synchronized with `crates/app/build.rs`.
    ///
    /// Uses `1` for the default Carrier Dove icon and `11..=14` for optional variants so
    /// filetype icon ordinals `2` (`.eml`), `3` (`.mbox`), and `4` (`.ics`) stay untouched.
    #[must_use]
    pub const fn resource_id(self) -> u16 {
        match self {
            Self::CarrierDove => 1,
            Self::BarnSwallow => 11,
            Self::PeaceDove => 12,
            Self::EasternBluebird => 13,
            Self::GoldenOriole => 14,
        }
    }

    /// Decodes an embedded Windows PE `RT_GROUP_ICON` ordinal back to an [`AppIconStyle`].
    #[must_use]
    pub const fn from_resource_id(res_id: u16) -> Option<Self> {
        match res_id {
            1 => Some(Self::CarrierDove),
            11 => Some(Self::BarnSwallow),
            12 => Some(Self::PeaceDove),
            13 => Some(Self::EasternBluebird),
            14 => Some(Self::GoldenOriole),
            _ => None,
        }
    }

    /// Windows shell shortcut icon index (`0` for default resource 1, negative ordinal otherwise).
    #[must_use]
    pub const fn shortcut_icon_index(self) -> i32 {
        let id = self.resource_id();
        if id == 1 { 0 } else { -(id as i32) }
    }
}

impl fmt::Display for AppIconStyle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AppIconStyle {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_id(s).ok_or_else(|| ParseEnumError {
            kind: "AppIconStyle",
            value: s.to_owned(),
        })
    }
}

/// Selectable interface icon style rendered across toolbars, navigation, composer, and dialogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiIconPack {
    /// Animated Kubai Line vector icons with 1.5px strokes and hover motion (default).
    #[default]
    KubaiLine,
    /// Animated Kubai Duotone two-tone vector icons with hover motion.
    KubaiDuotone,
    /// Animated Kubai Layered vector icons with hover motion.
    KubaiLayered,
    /// Built-in EcclesiaMail 1.5px static geometric vector icons.
    Classic,
}

impl UiIconPack {
    /// All selectable interface icon packs in Settings display order.
    pub const ALL: [Self; 4] = [
        Self::KubaiLine,
        Self::KubaiDuotone,
        Self::KubaiLayered,
        Self::Classic,
    ];

    /// Stable persisted identifier stored in `settings.toml`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::KubaiLine => "kubai_line",
            Self::KubaiDuotone => "kubai_duotone",
            Self::KubaiLayered => "kubai_layered",
        }
    }

    /// Canonical snake_case name matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.id()
    }

    /// Parses a persisted id or friendly slug into a [`UiIconPack`].
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classic" | "default" | "ecclesia" => Some(Self::Classic),
            "kubai_line" | "kubai-line" | "kubai" | "line" => Some(Self::KubaiLine),
            "kubai_duotone" | "kubai-duotone" | "duotone" => Some(Self::KubaiDuotone),
            "kubai_layered" | "kubai-layered" | "layered" => Some(Self::KubaiLayered),
            _ => None,
        }
    }

    /// Localization key for the icon pack name in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Classic => "settings.ui_icon_pack_classic",
            Self::KubaiLine => "settings.ui_icon_pack_kubai_line",
            Self::KubaiDuotone => "settings.ui_icon_pack_kubai_duotone",
            Self::KubaiLayered => "settings.ui_icon_pack_kubai_layered",
        }
    }

    /// Localization key for the concise subtitle in Settings.
    #[must_use]
    pub const fn desc_key(self) -> &'static str {
        match self {
            Self::Classic => "settings.ui_icon_pack_classic_desc",
            Self::KubaiLine => "settings.ui_icon_pack_kubai_line_desc",
            Self::KubaiDuotone => "settings.ui_icon_pack_kubai_duotone_desc",
            Self::KubaiLayered => "settings.ui_icon_pack_kubai_layered_desc",
        }
    }
}

impl fmt::Display for UiIconPack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UiIconPack {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_id(s).ok_or_else(|| ParseEnumError {
            kind: "UiIconPack",
            value: s.to_owned(),
        })
    }
}

/// Official `nsh-ui` visual style presets matching Theme Studio (`https://ui.nsh.dev/customize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiStyle {
    /// Floating cards, generous padding, refined shadows, link-tinted outlines (default).
    #[default]
    Showcase,
    /// Native Shell UI's balanced baseline proportions.
    Classic,
    /// Large gray panels, pill controls, crisp outlines, zero card shadows.
    Nsh,
    /// Thin edges, framed ranges, crisp ink tabs and badges.
    Market,
    /// Filled inputs, soft rounded cards, tactile controls.
    Soft,
    /// Elevated floating cards with primary-tinted secondary controls.
    Crisp,
    /// Square corners (`0px`), crisp hairlines, high-contrast active surfaces.
    Sharp,
    /// Generous margins, calm hairlines, refined editorial strokes.
    Editorial,
    /// Compact Nova-inspired proportions with delicate hairline borders.
    Shadcn,
    /// Crisp panels, pill status badges, color reserved for key signals.
    Console,
}

impl UiStyle {
    /// All 10 selectable `nsh-ui` visual styles in Settings display order.
    pub const ALL: [Self; 10] = [
        Self::Showcase,
        Self::Classic,
        Self::Nsh,
        Self::Market,
        Self::Soft,
        Self::Crisp,
        Self::Sharp,
        Self::Editorial,
        Self::Shadcn,
        Self::Console,
    ];

    /// Stable persisted identifier stored in `settings.toml`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Showcase => "showcase",
            Self::Classic => "classic",
            Self::Nsh => "nsh",
            Self::Market => "market",
            Self::Soft => "soft",
            Self::Crisp => "crisp",
            Self::Sharp => "sharp",
            Self::Editorial => "editorial",
            Self::Shadcn => "shadcn",
            Self::Console => "console",
        }
    }

    /// Parses a persisted style identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "showcase" => Some(Self::Showcase),
            "classic" => Some(Self::Classic),
            "nsh" => Some(Self::Nsh),
            "market" => Some(Self::Market),
            "soft" => Some(Self::Soft),
            "crisp" => Some(Self::Crisp),
            "sharp" => Some(Self::Sharp),
            "editorial" => Some(Self::Editorial),
            "shadcn" => Some(Self::Shadcn),
            "console" => Some(Self::Console),
            _ => None,
        }
    }

    /// Localization key for the style display name in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Showcase => "style.showcase",
            Self::Classic => "style.classic",
            Self::Nsh => "style.nsh",
            Self::Market => "style.market",
            Self::Soft => "style.soft",
            Self::Crisp => "style.crisp",
            Self::Sharp => "style.sharp",
            Self::Editorial => "style.editorial",
            Self::Shadcn => "style.shadcn",
            Self::Console => "style.console",
        }
    }

    /// Localization key for the concise style description in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn desc_key(self) -> &'static str {
        match self {
            Self::Showcase => "style.showcase_desc",
            Self::Classic => "style.classic_desc",
            Self::Nsh => "style.nsh_desc",
            Self::Market => "style.market_desc",
            Self::Soft => "style.soft_desc",
            Self::Crisp => "style.crisp_desc",
            Self::Sharp => "style.sharp_desc",
            Self::Editorial => "style.editorial_desc",
            Self::Shadcn => "style.shadcn_desc",
            Self::Console => "style.console_desc",
        }
    }
}

impl fmt::Display for UiStyle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for UiStyle {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_id(s).ok_or_else(|| ParseEnumError {
            kind: "UiStyle",
            value: s.to_owned(),
        })
    }
}

/// Corner radius override matching `nsh-ui` Theme Studio (`As the style` or explicit seed radius).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiRadius {
    /// Keep every corner radius defined by the selected [`UiStyle`].
    StyleDefault,
    /// Square `0px` corners across every surface and control.
    None,
    /// Tight `6px` seed radius.
    Small,
    /// Balanced `10px` seed radius.
    Medium,
    /// Expressive `16px` seed radius (default, matching the customized Showcase theme).
    #[default]
    Large,
}

impl UiRadius {
    /// All selectable radius options in Settings display order.
    pub const ALL: [Self; 5] = [
        Self::StyleDefault,
        Self::None,
        Self::Small,
        Self::Medium,
        Self::Large,
    ];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::StyleDefault => "style_default",
            Self::None => "none",
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }

    /// Explicit pixel seed radius (`None` means inherit the active [`UiStyle`]'s own radii).
    #[must_use]
    pub const fn seed_px(self) -> Option<u16> {
        match self {
            Self::StyleDefault => None,
            Self::None => Some(0),
            Self::Small => Some(6),
            Self::Medium => Some(10),
            Self::Large => Some(16),
        }
    }

    /// Parses a persisted radius identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "style_default" | "style-default" | "default" | "auto" => Some(Self::StyleDefault),
            "none" | "0" => Some(Self::None),
            "small" | "sm" | "6" => Some(Self::Small),
            "medium" | "md" | "10" => Some(Self::Medium),
            "large" | "lg" | "16" => Some(Self::Large),
            _ => None,
        }
    }

    /// Localization key in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::StyleDefault => "look.radius_style",
            Self::None => "look.radius_none",
            Self::Small => "look.radius_small",
            Self::Medium => "look.radius_medium",
            Self::Large => "look.radius_large",
        }
    }
}

/// Control density preset matching `nsh-ui` Theme Studio (`Default` vs `Compact`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiDensity {
    /// Standard spacing and control heights defined by the active style.
    #[default]
    Default,
    /// Compact desktop control heights (`28px`) and tightened spacing (`3px`).
    Compact,
}

impl UiDensity {
    /// All selectable control densities.
    pub const ALL: [Self; 2] = [Self::Default, Self::Compact];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Compact => "compact",
        }
    }

    /// Parses a persisted density identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" | "comfortable" | "normal" => Some(Self::Default),
            "compact" | "dense" => Some(Self::Compact),
            _ => None,
        }
    }

    /// Localization key in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Default => "look.density_default",
            Self::Compact => "look.density_compact",
        }
    }
}

/// Optional explicit base height (`control-height` token) for buttons, inputs, and dropdowns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiControlHeight {
    /// Inherit the active [`UiStyle`] and [`UiDensity`] control height (`32px` for Showcase).
    #[default]
    StyleDefault,
    /// Tight `26px` base control height.
    Px26,
    /// Compact `28px` base control height.
    Px28,
    /// Crisp `30px` base control height.
    Px30,
    /// Balanced `32px` base control height.
    Px32,
    /// Roomy `34px` base control height.
    Px34,
    /// Generous `36px` base control height.
    Px36,
    /// Large `40px` base control height.
    Px40,
}

impl UiControlHeight {
    /// All selectable control height options in Settings display order.
    pub const ALL: [Self; 8] = [
        Self::StyleDefault,
        Self::Px26,
        Self::Px28,
        Self::Px30,
        Self::Px32,
        Self::Px34,
        Self::Px36,
        Self::Px40,
    ];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::StyleDefault => "style_default",
            Self::Px26 => "px_26",
            Self::Px28 => "px_28",
            Self::Px30 => "px_30",
            Self::Px32 => "px_32",
            Self::Px34 => "px_34",
            Self::Px36 => "px_36",
            Self::Px40 => "px_40",
        }
    }

    /// Explicit pixel height (`None` inherits the active [`UiStyle`] and [`UiDensity`]).
    #[must_use]
    pub const fn height_px(self) -> Option<u16> {
        match self {
            Self::StyleDefault => None,
            Self::Px26 => Some(26),
            Self::Px28 => Some(28),
            Self::Px30 => Some(30),
            Self::Px32 => Some(32),
            Self::Px34 => Some(34),
            Self::Px36 => Some(36),
            Self::Px40 => Some(40),
        }
    }

    /// Parses a persisted control height identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "style_default" | "style-default" | "default" | "auto" => Some(Self::StyleDefault),
            "px_26" | "26" | "26px" => Some(Self::Px26),
            "px_28" | "28" | "28px" => Some(Self::Px28),
            "px_30" | "30" | "30px" => Some(Self::Px30),
            "px_32" | "32" | "32px" => Some(Self::Px32),
            "px_34" | "34" | "34px" => Some(Self::Px34),
            "px_36" | "36" | "36px" => Some(Self::Px36),
            "px_40" | "40" | "40px" => Some(Self::Px40),
            _ => None,
        }
    }

    /// Localization key in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::StyleDefault => "look.control_height_style",
            Self::Px26 => "look.control_height_26",
            Self::Px28 => "look.control_height_28",
            Self::Px30 => "look.control_height_30",
            Self::Px32 => "look.control_height_32",
            Self::Px34 => "look.control_height_34",
            Self::Px36 => "look.control_height_36",
            Self::Px40 => "look.control_height_40",
        }
    }
}

/// Floating menu and popover surface treatment matching `nsh-ui` Theme Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiMenuStyle {
    /// Opaque theme popover fill (default).
    #[default]
    Solid,
    /// High-contrast inverted floating menu surface.
    Inverted,
    /// Soft translucent menu surface letting background tint breathe through.
    Translucent,
    /// High-contrast inverted translucent menu surface.
    InvertedTranslucent,
}

impl UiMenuStyle {
    /// All selectable menu surfaces.
    pub const ALL: [Self; 4] = [
        Self::Solid,
        Self::Inverted,
        Self::Translucent,
        Self::InvertedTranslucent,
    ];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Solid => "solid",
            Self::Inverted => "inverted",
            Self::Translucent => "translucent",
            Self::InvertedTranslucent => "inverted_translucent",
        }
    }

    /// Parses a persisted menu surface identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "solid" => Some(Self::Solid),
            "inverted" => Some(Self::Inverted),
            "translucent" => Some(Self::Translucent),
            "inverted_translucent" | "inverted-translucent" => Some(Self::InvertedTranslucent),
            _ => None,
        }
    }

    /// Localization key in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Solid => "look.menu_solid",
            Self::Inverted => "look.menu_inverted",
            Self::Translucent => "look.menu_translucent",
            Self::InvertedTranslucent => "look.menu_inverted_translucent",
        }
    }
}

/// Menu row highlight emphasis matching `nsh-ui` Theme Studio (`Subtle` vs `Bold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiMenuAccent {
    /// Subtle neutral accent highlight on hovered/focused menu items (default).
    #[default]
    Subtle,
    /// Vivid primary color highlight with contrasting foreground text.
    Bold,
}

impl UiMenuAccent {
    /// All selectable menu accent strengths.
    pub const ALL: [Self; 2] = [Self::Subtle, Self::Bold];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Subtle => "subtle",
            Self::Bold => "bold",
        }
    }

    /// Parses a persisted menu accent identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "subtle" => Some(Self::Subtle),
            "bold" => Some(Self::Bold),
            _ => None,
        }
    }

    /// Localization key in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Subtle => "look.menu_accent_subtle",
            Self::Bold => "look.menu_accent_bold",
        }
    }
}

/// Fixed-scale decimal number stored in hundredths (`100` = `1.00`, `2610` = `26.1`) so theme and
/// geometry overrides accept arbitrary decimal user input (such as `26.1` or `256.5`) while
/// remaining `Copy + Eq + Hash` and backwards-compatible with existing integer TOML settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DecimalNumber(i32);

impl DecimalNumber {
    /// Creates a decimal value rounded to the nearest hundredth.
    #[must_use]
    pub fn from_f64(value: f64) -> Self {
        if !value.is_finite() {
            return Self(0);
        }
        let scaled = (value * 100.0).round();
        let clamped = scaled.clamp(f64::from(i32::MIN), f64::from(i32::MAX));
        Self(clamped as i32)
    }

    /// Creates a decimal value from an `f32`, rounded to the nearest hundredth.
    #[must_use]
    pub fn from_f32(value: f32) -> Self {
        Self::from_f64(f64::from(value))
    }

    /// Returns the numeric value as `f32`.
    #[must_use]
    pub fn as_f32(self) -> f32 {
        (f64::from(self.0) / 100.0) as f32
    }

    /// Returns the numeric value as `f64`.
    #[must_use]
    pub fn as_f64(self) -> f64 {
        f64::from(self.0) / 100.0
    }

    /// Clamps the value within `[min, max]`.
    #[must_use]
    pub fn clamp_range(self, min: f64, max: f64) -> Self {
        Self::from_f64(self.as_f64().clamp(min, max))
    }
}

impl From<u16> for DecimalNumber {
    fn from(value: u16) -> Self {
        Self(i32::from(value) * 100)
    }
}

impl From<u8> for DecimalNumber {
    fn from(value: u8) -> Self {
        Self(i32::from(value) * 100)
    }
}

impl From<f32> for DecimalNumber {
    fn from(value: f32) -> Self {
        Self::from_f32(value)
    }
}

impl From<f64> for DecimalNumber {
    fn from(value: f64) -> Self {
        Self::from_f64(value)
    }
}

impl fmt::Display for DecimalNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let abs = self.0.unsigned_abs();
        let whole = abs / 100;
        let frac = abs % 100;
        if frac == 0 {
            write!(f, "{sign}{whole}")
        } else if frac % 10 == 0 {
            write!(f, "{sign}{whole}.{}", frac / 10)
        } else {
            write!(f, "{sign}{whole}.{frac:02}")
        }
    }
}

impl Serialize for DecimalNumber {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.0 % 100 == 0 {
            serializer.serialize_i64(i64::from(self.0 / 100))
        } else {
            serializer.serialize_f64(self.as_f64())
        }
    }
}

impl<'de> Deserialize<'de> for DecimalNumber {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DecimalVisitor;

        impl serde::de::Visitor<'_> for DecimalVisitor {
            type Value = DecimalNumber;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer or floating-point number")
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(DecimalNumber::from_f64(v as f64))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(DecimalNumber::from_f64(v as f64))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(DecimalNumber::from_f64(v))
            }
        }

        deserializer.deserialize_any(DecimalVisitor)
    }
}

/// Unread count badge formatting mode for compact account tiles in the sidebar grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountsBadgeFormat {
    /// Compact `k` shorthand (`1-999` exact, `1k`/`1.2k`/`12k`, `99k+` at `100,000+`).
    #[default]
    CompactK,
    /// Classic two-digit cap (`1-99` exact, `99+` at `100+`).
    Cap99Plus,
}

impl AccountsBadgeFormat {
    /// All selectable unread badge formats in Settings display order.
    pub const ALL: [Self; 2] = [Self::CompactK, Self::Cap99Plus];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::CompactK => "compact_k",
            Self::Cap99Plus => "cap_99_plus",
        }
    }

    /// Parses a persisted badge format identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "cap_99_plus" => Self::Cap99Plus,
            _ => Self::CompactK,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::CompactK => "settings.accounts_badge_compact_k",
            Self::Cap99Plus => "settings.accounts_badge_cap_99",
        }
    }
}

/// Hover detail card presentation style for logo-only account tiles in the sidebar grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountsHoverCardStyle {
    /// Option B: Compact callout card anchored cleanly above the hovered logo tile (default).
    #[default]
    TopCallout,
    /// Option A: Translucent floating glass card anchored beside the hovered logo tile.
    FloatingGlass,
    /// Option C: Two-zone tinted identity header + action deck anchored beside the hovered tile.
    RichSplit,
}

impl AccountsHoverCardStyle {
    /// All selectable hover card styles in Settings display order.
    pub const ALL: [Self; 3] = [Self::TopCallout, Self::FloatingGlass, Self::RichSplit];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::TopCallout => "top_callout",
            Self::FloatingGlass => "floating_glass",
            Self::RichSplit => "rich_split",
        }
    }

    /// Parses a persisted hover card style identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "floating_glass" => Self::FloatingGlass,
            "rich_split" => Self::RichSplit,
            _ => Self::TopCallout,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::TopCallout => "settings.accounts_hover_top_callout",
            Self::FloatingGlass => "settings.accounts_hover_floating_glass",
            Self::RichSplit => "settings.accounts_hover_rich_split",
        }
    }
}

/// Vertical placement of the logo-only Accounts grid inside the left navigation sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountsSidebarPosition {
    /// Default: placed near the bottom of the left sidebar above Settings and About.
    #[default]
    Bottom,
    /// Placed at the top of the left sidebar, directly above Inbox.
    Top,
}

impl AccountsSidebarPosition {
    /// All selectable sidebar placements in Settings display order.
    pub const ALL: [Self; 2] = [Self::Bottom, Self::Top];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Bottom => "bottom",
            Self::Top => "top",
        }
    }

    /// Parses a persisted sidebar placement identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "top" => Self::Top,
            _ => Self::Bottom,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Bottom => "settings.accounts_position_bottom",
            Self::Top => "settings.accounts_position_top",
        }
    }
}

/// Reading-pane content width policy controlling whether narrow sender newsletter wrappers
/// stay at their authored width or expand cleanly across wider desktop viewports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadingWidthMode {
    /// Honor sender template width and standard 680pt editorial reading measure (default).
    #[default]
    Standard,
    /// Expand narrow newsletter columns and editorial measure comfortably up to 880pt.
    Wide,
    /// Let email content and editorial reading measure fill the available reading pane width.
    Full,
    /// User-specified custom maximum content width in logical points (`520..=1600`).
    Custom,
}

impl ReadingWidthMode {
    /// All selectable reading-width modes in Settings display order.
    pub const ALL: [Self; 4] = [Self::Standard, Self::Wide, Self::Full, Self::Custom];

    /// Minimum permitted custom reading width in logical points.
    pub const MIN_CUSTOM_PX: f32 = 520.0;

    /// Maximum permitted custom reading width in logical points.
    pub const MAX_CUSTOM_PX: f32 = 1600.0;

    /// Default custom reading width in logical points.
    pub const DEFAULT_CUSTOM_PX: f32 = 880.0;

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Wide => "wide",
            Self::Full => "full",
            Self::Custom => "custom",
        }
    }

    /// Parses a persisted reading-width mode identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "wide" => Self::Wide,
            "full" => Self::Full,
            "custom" => Self::Custom,
            _ => Self::Standard,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Standard => "settings.reading_width_standard",
            Self::Wide => "settings.reading_width_wide",
            Self::Full => "settings.reading_width_full",
            Self::Custom => "settings.reading_width_custom",
        }
    }

    /// Resolves the effective maximum content width in logical points (`None` = preserve sender
    /// template width & standard `680pt` editorial measure).
    #[must_use]
    pub fn effective_max_width_px(self, custom_px: f32) -> Option<f32> {
        match self {
            Self::Standard => None,
            Self::Wide => Some(880.0),
            Self::Full => Some(1600.0),
            Self::Custom => Some(custom_px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX)),
        }
    }
}

/// Visual glyph family used for rich-text formatting buttons (`B`, `I`, `U`, `S`, code, color,
/// highlight) in the Composer and Signature Builder toolbars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RichFormatGlyphStyle {
    /// Clean modern humanist sans letterforms and balanced icons (default).
    #[default]
    ModernSans,
    /// Precision-crafted filled geometric vector letterforms identical across OSes.
    PrecisionVector,
    /// Refined light-contrast editorial serif letterforms.
    EditorialSerif,
}

impl RichFormatGlyphStyle {
    /// All selectable format glyph styles in Settings display order.
    pub const ALL: [Self; 3] = [
        Self::ModernSans,
        Self::PrecisionVector,
        Self::EditorialSerif,
    ];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::ModernSans => "modern_sans",
            Self::PrecisionVector => "precision_vector",
            Self::EditorialSerif => "editorial_serif",
        }
    }

    /// Parses a persisted format glyph style identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "precision_vector" => Self::PrecisionVector,
            "editorial_serif" => Self::EditorialSerif,
            _ => Self::ModernSans,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::ModernSans => "settings.rich_glyph_modern_sans",
            Self::PrecisionVector => "settings.rich_glyph_precision_vector",
            Self::EditorialSerif => "settings.rich_glyph_editorial_serif",
        }
    }
}

/// Layout presentation style for the `nsh-ui` rich-text formatting toolbar in Composer and
/// Signature Builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RichToolbarStyle {
    /// Option 1: Compact unified segmented bar with 3px inset and tight spacing (default).
    #[default]
    UnifiedBar,
    /// Option 2: Distinct joined outline pill clusters separated cleanly above the editor.
    OutlinePills,
    /// Option 3: Attached editor card joining toolbar and writing surface in one unified frame.
    AttachedCard,
}

impl RichToolbarStyle {
    /// All selectable rich toolbar styles in Settings display order.
    pub const ALL: [Self; 3] = [Self::UnifiedBar, Self::OutlinePills, Self::AttachedCard];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::UnifiedBar => "unified_bar",
            Self::OutlinePills => "outline_pills",
            Self::AttachedCard => "attached_card",
        }
    }

    /// Parses a persisted rich toolbar style identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "outline_pills" => Self::OutlinePills,
            "attached_card" => Self::AttachedCard,
            _ => Self::UnifiedBar,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::UnifiedBar => "settings.rich_toolbar_unified",
            Self::OutlinePills => "settings.rich_toolbar_outline_pills",
            Self::AttachedCard => "settings.rich_toolbar_attached_card",
        }
    }
}

/// Visual card presentation style for the reading-pane Link Inspector popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkInspectorStyle {
    /// Ultra-compact 26pt minimal glass micro chip with right-aligned micro icons (default).
    #[default]
    MinimalMicroChip,
    /// Slim 31pt single-line capsule with right-aligned icon-only actions (optional).
    CompactCapsule,
}

impl LinkInspectorStyle {
    /// All selectable link inspector styles in Settings display order.
    pub const ALL: [Self; 2] = [Self::MinimalMicroChip, Self::CompactCapsule];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::MinimalMicroChip => "minimal_micro_chip",
            Self::CompactCapsule => "compact_capsule",
        }
    }

    /// Parses a persisted link inspector style identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "compact_capsule" => Self::CompactCapsule,
            _ => Self::MinimalMicroChip,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::MinimalMicroChip => "settings.link_inspector_micro",
            Self::CompactCapsule => "settings.link_inspector_capsule",
        }
    }
}

/// Placement policy for the reading-pane Link Inspector popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkInspectorPosition {
    /// Anchored directly next to the hovered link inside the reading pane (default).
    #[default]
    NearLink,
    /// Docked cleanly along the bottom edge of the reading pane.
    Bottom,
}

impl LinkInspectorPosition {
    /// All selectable link inspector placements in Settings display order.
    pub const ALL: [Self; 2] = [Self::NearLink, Self::Bottom];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::NearLink => "near_link",
            Self::Bottom => "bottom",
        }
    }

    /// Parses a persisted link inspector placement identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "bottom" => Self::Bottom,
            _ => Self::NearLink,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::NearLink => "settings.link_inspector_pos_near",
            Self::Bottom => "settings.link_inspector_pos_bottom",
        }
    }
}

/// Email synchronization schedule mode controlling automatic background sync vs manual sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Automatically sync on launch, listen for instant push (IMAP IDLE / JMAP EventSource),
    /// and run quiet periodic background fallback checks (default).
    #[default]
    Auto,
    /// Only sync when the user explicitly triggers Check mail, Sync this account, or Load older messages.
    Manual,
}

impl SyncMode {
    /// All selectable sync modes in Settings display order.
    pub const ALL: [Self; 2] = [Self::Auto, Self::Manual];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }

    /// Parses a persisted sync mode identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "manual" => Self::Manual,
            _ => Self::Auto,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Auto => "settings.sync_mode_auto",
            Self::Manual => "settings.sync_mode_manual",
        }
    }
}

/// Local disk storage retention window for synchronized external-account mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalMailRetention {
    /// Save all synchronized emails on disk with no age cutoff (default).
    #[default]
    All,
    /// Keep emails from the last 30 days on disk.
    Days30,
    /// Keep emails from the last 90 days (3 months) on disk.
    Days90,
    /// Keep emails from the last 180 days (6 months) on disk.
    Days180,
    /// Keep emails from the last 365 days (1 year) on disk.
    Days365,
    /// Keep emails from a custom user-defined number of days on disk.
    CustomDays,
}

impl LocalMailRetention {
    /// All selectable local disk retention modes in Settings display order.
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::Days30,
        Self::Days90,
        Self::Days180,
        Self::Days365,
        Self::CustomDays,
    ];

    /// Minimum allowed custom retention window in days.
    pub const MIN_CUSTOM_DAYS: u32 = 1;
    /// Maximum allowed custom retention window in days (100 years).
    pub const MAX_CUSTOM_DAYS: u32 = 36_500;
    /// Default custom retention window in days when switching to [`Self::CustomDays`].
    pub const DEFAULT_CUSTOM_DAYS: u32 = 90;

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Days30 => "days_30",
            Self::Days90 => "days_90",
            Self::Days180 => "days_180",
            Self::Days365 => "days_365",
            Self::CustomDays => "custom_days",
        }
    }

    /// Parses a persisted local retention mode identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "days_30" => Self::Days30,
            "days_90" => Self::Days90,
            "days_180" => Self::Days180,
            "days_365" => Self::Days365,
            "custom_days" => Self::CustomDays,
            _ => Self::All,
        }
    }

    /// Localization key for Settings labels.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::All => "settings.retention_all",
            Self::Days30 => "settings.retention_30d",
            Self::Days90 => "settings.retention_90d",
            Self::Days180 => "settings.retention_180d",
            Self::Days365 => "settings.retention_365d",
            Self::CustomDays => "settings.retention_custom",
        }
    }

    /// Returns the active retention window in days, or `None` when saving all emails on disk.
    #[must_use]
    pub const fn effective_days(self, custom_days: u32) -> Option<u32> {
        match self {
            Self::All => None,
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::Days180 => Some(180),
            Self::Days365 => Some(365),
            Self::CustomDays => Some(if custom_days < Self::MIN_CUSTOM_DAYS {
                Self::MIN_CUSTOM_DAYS
            } else if custom_days > Self::MAX_CUSTOM_DAYS {
                Self::MAX_CUSTOM_DAYS
            } else {
                custom_days
            }),
        }
    }

    /// Computes the inclusive Unix-millisecond cutoff timestamp for `now_ms`, or `None` when
    /// saving all emails on disk.
    #[must_use]
    pub const fn cutoff_timestamp_ms(self, custom_days: u32, now_ms: i64) -> Option<i64> {
        const MS_PER_DAY: i64 = 86_400_000;
        match self.effective_days(custom_days) {
            Some(days) => Some(now_ms.saturating_sub((days as i64).saturating_mul(MS_PER_DAY))),
            None => None,
        }
    }
}

/// Power-user overrides for `nsh-ui` `theme.json` tokens and main navigation sidebar geometry.
///
/// Every `Option<T>` field defaults to `None`, inheriting the active [`UiStyle`] and color theme
/// until explicitly overridden in Settings -> Advanced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedThemeOverrides {
    /// Expanded left navigation sidebar width in logical pixels (`180..=320`, default `256`).
    pub sidebar_width_px: Option<DecimalNumber>,
    /// Vertical gap between rows inside the navigation sidebar in logical pixels (`0..=16`, default `4`).
    pub sidebar_item_gap_px: Option<DecimalNumber>,
    /// Vertical gap between sidebar groups in logical pixels (`4..=28`, default `12`).
    pub sidebar_section_gap_px: Option<DecimalNumber>,
    /// Vertical inner padding of each sidebar navigation row in logical pixels (`2..=14`, default `6`).
    pub sidebar_row_pad_y_px: Option<DecimalNumber>,
    /// Horizontal gap between a sidebar row's icon and its text label in logical pixels (`4..=20`, default `10`).
    pub sidebar_icon_gap_px: Option<DecimalNumber>,
    /// Base `nsh-ui` spacing seed (`spacing`, `2..=8` px).
    pub spacing_px: Option<DecimalNumber>,
    /// Card inner padding (`card-padding`, `6..=32` px).
    pub card_padding_px: Option<DecimalNumber>,
    /// Vertical gap between elements inside a card (`card-gap`, `2..=24` px).
    pub card_gap_px: Option<DecimalNumber>,
    /// Dialog inner padding (`dialog-padding`, `12..=40` px).
    pub dialog_padding_px: Option<DecimalNumber>,
    /// Floating menu padding (`menu-padding`, `2..=14` px).
    pub menu_padding_px: Option<DecimalNumber>,
    /// Medium button horizontal padding (`button-padding-x-md`, `8..=28` px).
    pub button_padding_x_px: Option<DecimalNumber>,
    /// Tabs list track padding (`tabs-list-padding`, `0..=8` px).
    pub tabs_list_padding_px: Option<DecimalNumber>,
    /// Hairline border width stored in tenths of a pixel (`border-width`, e.g. `10` = `1px`, `15` = `1.5px`).
    pub border_width_tenths: Option<u8>,
    /// Card elevation shadow level (`card-shadow`, `0..=4`).
    pub card_shadow: Option<u8>,
    /// Floating menu and popover shadow level (`popover-shadow`, `0..=4`).
    pub popover_shadow: Option<u8>,
    /// Input and outline control shadow level (`input-shadow` and `button-outline-shadow`, `0..=1`).
    pub input_shadow: Option<u8>,
    /// Optional card border override (`false` = borderless `transparent`, `true` = `var(--border)`).
    pub card_border_visible: Option<bool>,
    /// Keyboard focus ring width (`ring-width`, `1..=4` px).
    pub ring_width_px: Option<DecimalNumber>,
    /// Vector icon stroke width in hundredths (`icon-stroke-width`, e.g. `150` = `1.5`).
    pub icon_stroke_hundredths: Option<u16>,
    /// Base control text size (`text-control`, `11..=18` px).
    pub text_control_px: Option<DecimalNumber>,
    /// Card title font size (`card-title-font-size`, `13..=28` px).
    pub card_title_font_size_px: Option<DecimalNumber>,
    /// Dialog title font size (`dialog-title-font-size`, `14..=30` px).
    pub dialog_title_font_size_px: Option<DecimalNumber>,
    /// Button label font weight (`button-font-weight`, `300..=700`).
    pub button_font_weight: Option<u16>,
    /// Base transition duration in milliseconds (`duration`, `0..=500`).
    pub duration_ms: Option<DecimalNumber>,
    /// Active press scale in hundredths (`scale-active`, e.g. `100` = `1`, `97` = `0.97`).
    pub scale_active_hundredths: Option<u16>,
    /// Tooltip hover delay in milliseconds (`tooltip-delay`, `0..=1000`).
    pub tooltip_delay_ms: Option<DecimalNumber>,
    /// Whether menu items show leading icons (`menu-item-icon-visible`).
    pub menu_item_icon_visible: Option<bool>,
    /// Whether menus draw separators between groups (`menu-group-separator-visible`).
    pub menu_group_separator_visible: Option<bool>,
    /// Whether menu items show keyboard shortcut hints (`menu-shortcut-visible`).
    pub menu_shortcut_visible: Option<bool>,
    /// Whether text inputs show an inline clear button (`input-clear-button-visible`).
    pub input_clear_button_visible: Option<bool>,
    /// Whether link buttons underline on hover (`link-hover-underline`).
    pub link_hover_underline: Option<bool>,
    /// Whether data tables show alternating row stripes (`table-row-stripe-visible`).
    pub table_row_stripe_visible: Option<bool>,
    /// Toast notification anchor position (`toast-placement`, `0..=5`).
    pub toast_placement: Option<u8>,
}

impl AdvancedThemeOverrides {
    /// Returns `true` when no custom overrides are set.
    #[must_use]
    pub const fn is_default(&self) -> bool {
        self.sidebar_width_px.is_none()
            && self.sidebar_item_gap_px.is_none()
            && self.sidebar_section_gap_px.is_none()
            && self.sidebar_row_pad_y_px.is_none()
            && self.sidebar_icon_gap_px.is_none()
            && self.spacing_px.is_none()
            && self.card_padding_px.is_none()
            && self.card_gap_px.is_none()
            && self.dialog_padding_px.is_none()
            && self.menu_padding_px.is_none()
            && self.button_padding_x_px.is_none()
            && self.tabs_list_padding_px.is_none()
            && self.border_width_tenths.is_none()
            && self.card_shadow.is_none()
            && self.popover_shadow.is_none()
            && self.input_shadow.is_none()
            && self.card_border_visible.is_none()
            && self.ring_width_px.is_none()
            && self.icon_stroke_hundredths.is_none()
            && self.text_control_px.is_none()
            && self.card_title_font_size_px.is_none()
            && self.dialog_title_font_size_px.is_none()
            && self.button_font_weight.is_none()
            && self.duration_ms.is_none()
            && self.scale_active_hundredths.is_none()
            && self.tooltip_delay_ms.is_none()
            && self.menu_item_icon_visible.is_none()
            && self.menu_group_separator_visible.is_none()
            && self.menu_shortcut_visible.is_none()
            && self.input_clear_button_visible.is_none()
            && self.link_hover_underline.is_none()
            && self.table_row_stripe_visible.is_none()
            && self.toast_placement.is_none()
    }

    /// Effective expanded sidebar width in logical points (`160.0..=380.0`, default `256.0`).
    #[must_use]
    pub fn effective_sidebar_width(&self) -> f32 {
        self.sidebar_width_px
            .map_or(256.0, DecimalNumber::as_f32)
            .clamp(160.0, 380.0)
    }

    /// Effective vertical gap between sidebar navigation rows (`0.0..=16.0`, default `4.0`).
    #[must_use]
    pub fn effective_sidebar_item_gap(&self) -> f32 {
        self.sidebar_item_gap_px
            .map_or(4.0, DecimalNumber::as_f32)
            .clamp(0.0, 16.0)
    }

    /// Effective vertical gap between sidebar groups (`4.0..=28.0`, default `12.0`).
    #[must_use]
    pub fn effective_sidebar_section_gap(&self) -> f32 {
        self.sidebar_section_gap_px
            .map_or(12.0, DecimalNumber::as_f32)
            .clamp(4.0, 28.0)
    }

    /// Effective vertical padding inside each sidebar row (`2.0..=14.0`, default `6.0`).
    #[must_use]
    pub fn effective_sidebar_row_pad_y(&self) -> f32 {
        self.sidebar_row_pad_y_px
            .map_or(6.0, DecimalNumber::as_f32)
            .clamp(2.0, 14.0)
    }

    /// Effective horizontal gap between sidebar icon and text label (`4.0..=20.0`, default `10.0`).
    #[must_use]
    pub fn effective_sidebar_icon_gap(&self) -> f32 {
        self.sidebar_icon_gap_px
            .map_or(10.0, DecimalNumber::as_f32)
            .clamp(4.0, 20.0)
    }
}

/// Calibrated semantic swatch palette for custom sidebar folders and labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarColor {
    /// Crisp Azure Blue (default).
    #[default]
    Blue,
    /// Vivid Emerald Green.
    Emerald,
    /// Warm Amber Gold.
    Amber,
    /// Crimson Red.
    Crimson,
    /// Royal Violet.
    Violet,
    /// Rich Teal Cyan.
    Cyan,
    /// Soft Rose Magenta.
    Rose,
    /// Neutral Slate.
    Slate,
}

impl SidebarColor {
    /// All selectable swatch colors in palette order.
    pub const ALL: [Self; 8] = [
        Self::Blue,
        Self::Emerald,
        Self::Amber,
        Self::Crimson,
        Self::Violet,
        Self::Cyan,
        Self::Rose,
        Self::Slate,
    ];

    /// Stable serialized identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Emerald => "emerald",
            Self::Amber => "amber",
            Self::Crimson => "crimson",
            Self::Violet => "violet",
            Self::Cyan => "cyan",
            Self::Rose => "rose",
            Self::Slate => "slate",
        }
    }

    /// Localization key for accessible swatch descriptions.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Blue => "nav.color_blue",
            Self::Emerald => "nav.color_emerald",
            Self::Amber => "nav.color_amber",
            Self::Crimson => "nav.color_crimson",
            Self::Violet => "nav.color_violet",
            Self::Cyan => "nav.color_cyan",
            Self::Rose => "nav.color_rose",
            Self::Slate => "nav.color_slate",
        }
    }

    /// Parses a persisted color identifier, defaulting to [`Self::Blue`].
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "emerald" | "green" => Self::Emerald,
            "amber" | "gold" | "orange" => Self::Amber,
            "crimson" | "red" => Self::Crimson,
            "violet" | "purple" => Self::Violet,
            "cyan" | "teal" => Self::Cyan,
            "rose" | "pink" => Self::Rose,
            "slate" | "gray" => Self::Slate,
            _ => Self::Blue,
        }
    }
}

impl fmt::Display for SidebarColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for SidebarColor {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blue" => Ok(Self::Blue),
            "emerald" => Ok(Self::Emerald),
            "amber" => Ok(Self::Amber),
            "crimson" => Ok(Self::Crimson),
            "violet" => Ok(Self::Violet),
            "cyan" => Ok(Self::Cyan),
            "rose" => Ok(Self::Rose),
            "slate" => Ok(Self::Slate),
            other => Err(ParseEnumError {
                kind: "SidebarColor",
                value: other.to_owned(),
            }),
        }
    }
}

/// Sort order for custom user folders in the sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderSortOrder {
    /// Preserve user creation / manual order.
    #[default]
    Manual,
    /// Sort alphabetically ascending (`A` to `Z`).
    NameAsc,
    /// Sort alphabetically descending (`Z` to `A`).
    NameDesc,
}

impl FolderSortOrder {
    /// All sort modes in click cycle order.
    pub const ALL: [Self; 3] = [Self::Manual, Self::NameAsc, Self::NameDesc];

    /// Stable serialized identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::NameAsc => "asc",
            Self::NameDesc => "desc",
        }
    }

    /// Localization key describing the active sort mode.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Manual => "nav.sort_manual",
            Self::NameAsc => "nav.sort_asc",
            Self::NameDesc => "nav.sort_desc",
        }
    }

    /// Advances to the next folder sort mode (`Manual -> NameAsc -> NameDesc -> Manual`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Manual => Self::NameAsc,
            Self::NameAsc => Self::NameDesc,
            Self::NameDesc => Self::Manual,
        }
    }

    /// Parses a persisted folder sort identifier, defaulting to [`Self::Manual`].
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "asc" | "name_asc" => Self::NameAsc,
            "desc" | "name_desc" => Self::NameDesc,
            _ => Self::Manual,
        }
    }
}

/// User-defined sidebar label with semantic color swatch and hide state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidebarLabel {
    /// Display name of the label.
    pub name: String,
    /// Swatch color rendered beside the label and on tagged conversations.
    #[serde(default)]
    pub color: SidebarColor,
    /// Whether this label is currently hidden from the sidebar list.
    #[serde(default)]
    pub hidden: bool,
}

/// User-defined email alias shown in the sidebar and available as a composer sender identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidebarAlias {
    /// Email alias address (for example `billing+news@example.org`).
    pub address: String,
    /// Whether this alias is currently hidden from the sidebar list.
    #[serde(default)]
    pub hidden: bool,
}

/// Active inbox tab organization mode (adaptable per email provider or chosen globally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxViewMode {
    /// EcclesiaMail smart triage streams (`All`, `VIP`, `Needs Reply`, `Newsletters`, `Receipts`, `Team`).
    #[default]
    Streams,
    /// Outlook-style two-tab `Focused` and `Other` inbox filtering.
    OutlookFocused,
    /// Gmail-style `Primary`, `Social`, `Promotions`, `Updates`, and `Forums` category tabs.
    GmailCategories,
}

impl InboxViewMode {
    /// All selectable inbox view modes.
    pub const ALL: [Self; 3] = [Self::Streams, Self::OutlookFocused, Self::GmailCategories];

    /// Stable serialized identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Streams => "streams",
            Self::OutlookFocused => "outlook_focused",
            Self::GmailCategories => "gmail_categories",
        }
    }

    /// Localization key describing this inbox view mode.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Streams => "triage.mode_streams",
            Self::OutlookFocused => "triage.mode_outlook_focused",
            Self::GmailCategories => "triage.mode_gmail_categories",
        }
    }

    /// Parses a persisted inbox view mode identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "outlook_focused" | "focused" | "outlook" => Self::OutlookFocused,
            "gmail_categories" | "categories" | "gmail" => Self::GmailCategories,
            _ => Self::Streams,
        }
    }
}

/// Active tab inside [`InboxViewMode::OutlookFocused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusedTab {
    /// High-signal personal and work conversations.
    #[default]
    Focused,
    /// Newsletters, automated alerts, receipts, and bulk mail.
    Other,
}

impl FocusedTab {
    /// All Outlook Focused Inbox tabs in display order.
    pub const ALL: [Self; 2] = [Self::Focused, Self::Other];

    /// Localization key for this tab.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Focused => "triage.focused_tab",
            Self::Other => "triage.other_tab",
        }
    }
}

/// Category tab inside [`InboxViewMode::GmailCategories`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GmailCategory {
    /// Primary personal and direct work correspondence.
    #[default]
    Primary,
    /// Social networks, messaging notifications, and media sharing.
    Social,
    /// Marketing, deals, newsletters, and promotional offers.
    Promotions,
    /// Transactional confirmations, receipts, statements, and security alerts.
    Updates,
    /// Mailing lists, developer discussions, and online forums.
    Forums,
}

impl GmailCategory {
    /// All Gmail category tabs in standard display order.
    pub const ALL: [Self; 5] = [
        Self::Primary,
        Self::Social,
        Self::Promotions,
        Self::Updates,
        Self::Forums,
    ];

    /// Stable serialized identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Social => "social",
            Self::Promotions => "promotions",
            Self::Updates => "updates",
            Self::Forums => "forums",
        }
    }

    /// Localization key for this category tab.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Primary => "triage.cat_primary",
            Self::Social => "triage.cat_social",
            Self::Promotions => "triage.cat_promotions",
            Self::Updates => "triage.cat_updates",
            Self::Forums => "triage.cat_forums",
        }
    }

    /// Parses a persisted Gmail category identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "social" => Self::Social,
            "promotions" | "promo" => Self::Promotions,
            "updates" => Self::Updates,
            "forums" => Self::Forums,
            _ => Self::Primary,
        }
    }
}

/// Transport mode for encrypted providers that support both bridgeless direct connections and
/// official localhost desktop bridges (`127.0.0.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeTransportMode {
    /// Direct in-process connection to the provider's remote API without any local bridge.
    #[default]
    Direct,
    /// Official Aster Bridge local JMAP endpoint (`127.0.0.1:1080`) + CalDAV/CardDAV (`1081`).
    AsterBridgeJmap,
    /// Official Aster Bridge local IMAP (`127.0.0.1:1143`/`1993`) + SMTP (`127.0.0.1:1025`).
    AsterBridgeImap,
    /// Official Proton Mail Bridge local IMAP (`127.0.0.1:1143`) + SMTP (`127.0.0.1:1025`).
    ProtonBridge,
}

impl BridgeTransportMode {
    /// Stable serialized identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::AsterBridgeJmap => "aster_bridge_jmap",
            Self::AsterBridgeImap => "aster_bridge_imap",
            Self::ProtonBridge => "proton_bridge",
        }
    }

    /// Returns `true` when this mode connects through a localhost bridge on `127.0.0.1`.
    #[must_use]
    pub const fn is_bridge(self) -> bool {
        !matches!(self, Self::Direct)
    }

    /// Parses a persisted bridge transport mode identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aster_bridge_jmap" => Self::AsterBridgeJmap,
            "aster_bridge_imap" => Self::AsterBridgeImap,
            "proton_bridge" => Self::ProtonBridge,
            _ => Self::Direct,
        }
    }
}

/// Authentic brand identity for every supported email provider so accounts, unified inbox rows,
/// onboarding tiles, composer sender pickers, and settings cards display recognizable logos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderBrand {
    /// Google Gmail / Google Workspace.
    Gmail,
    /// Microsoft Outlook / Microsoft 365 / Exchange.
    Outlook,
    /// Microsoft Hotmail / Live / MSN.
    Hotmail,
    /// Yahoo Mail / YMail / Rocketmail.
    Yahoo,
    /// Apple iCloud Mail (`@icloud.com`, `@me.com`, `@mac.com`).
    ICloud,
    /// Fastmail (JMAP).
    Fastmail,
    /// Proton Mail (Bridgeless Direct & Proton Mail Bridge).
    Proton,
    /// Aster Mail (Bridgeless Direct & Aster Bridge).
    Aster,
    /// EtherMail Web3 email (`@ethermail.io`, IMAP/SMTP via `mail.ethermail.io`).
    EtherMail,
    /// Tuta (formerly Tutanota).
    Tuta,
    /// Zoho Mail.
    Zoho,
    /// AOL Mail / AIM / Verizon.
    Aol,
    /// GMX Mail.
    Gmx,
    /// WEB.DE Mail.
    WebDe,
    /// Mail.com.
    MailCom,
    /// Yandex Mail.
    Yandex,
    /// Mail.ru.
    MailRu,
    /// Posteo.
    Posteo,
    /// Mailbox.org.
    MailboxOrg,
    /// StartMail.
    StartMail,
    /// Mailfence.
    Mailfence,
    /// Hushmail.
    Hushmail,
    /// Migadu.
    Migadu,
    /// Runbox.
    Runbox,
    /// Purelymail.
    Purelymail,
    /// Disroot.
    Disroot,
    /// Riseup.
    Riseup,
    /// QQ Mail / Foxmail.
    QqMail,
    /// NetEase 163 / 126 Mail.
    NetEase,
    /// Naver Mail.
    Naver,
    /// Orange Mail.
    Orange,
    /// Generic IMAP / POP3 server.
    CustomImap,
    /// Generic JMAP server.
    CustomJmap,
    /// Local-only EcclesiaMail encrypted vault.
    #[default]
    LocalVault,
}

impl ProviderBrand {
    /// Featured providers shown in the Onboarding one-click provider strip.
    pub const QUICK_PICK: [Self; 12] = [
        Self::Gmail,
        Self::Outlook,
        Self::Hotmail,
        Self::Yahoo,
        Self::ICloud,
        Self::Fastmail,
        Self::Proton,
        Self::Aster,
        Self::Tuta,
        Self::Zoho,
        Self::Aol,
        Self::CustomImap,
    ];

    /// All recognized provider brands.
    pub const ALL: [Self; 34] = [
        Self::Gmail,
        Self::Outlook,
        Self::Hotmail,
        Self::Yahoo,
        Self::ICloud,
        Self::Fastmail,
        Self::Proton,
        Self::Aster,
        Self::EtherMail,
        Self::Tuta,
        Self::Zoho,
        Self::Aol,
        Self::Gmx,
        Self::WebDe,
        Self::MailCom,
        Self::Yandex,
        Self::MailRu,
        Self::Posteo,
        Self::MailboxOrg,
        Self::StartMail,
        Self::Mailfence,
        Self::Hushmail,
        Self::Migadu,
        Self::Runbox,
        Self::Purelymail,
        Self::Disroot,
        Self::Riseup,
        Self::QqMail,
        Self::NetEase,
        Self::Naver,
        Self::Orange,
        Self::CustomImap,
        Self::CustomJmap,
        Self::LocalVault,
    ];

    /// Stable serialized identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Gmail => "gmail",
            Self::Outlook => "outlook",
            Self::Hotmail => "hotmail",
            Self::Yahoo => "yahoo",
            Self::ICloud => "icloud",
            Self::Fastmail => "fastmail",
            Self::Proton => "proton",
            Self::Aster => "aster",
            Self::EtherMail => "ethermail",
            Self::Tuta => "tuta",
            Self::Zoho => "zoho",
            Self::Aol => "aol",
            Self::Gmx => "gmx",
            Self::WebDe => "web_de",
            Self::MailCom => "mail_com",
            Self::Yandex => "yandex",
            Self::MailRu => "mail_ru",
            Self::Posteo => "posteo",
            Self::MailboxOrg => "mailbox_org",
            Self::StartMail => "startmail",
            Self::Mailfence => "mailfence",
            Self::Hushmail => "hushmail",
            Self::Migadu => "migadu",
            Self::Runbox => "runbox",
            Self::Purelymail => "purelymail",
            Self::Disroot => "disroot",
            Self::Riseup => "riseup",
            Self::QqMail => "qq_mail",
            Self::NetEase => "netease",
            Self::Naver => "naver",
            Self::Orange => "orange",
            Self::CustomImap => "custom_imap",
            Self::CustomJmap => "custom_jmap",
            Self::LocalVault => "local_vault",
        }
    }

    /// Short canonical brand name for tooltips and provider pickers.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Gmail => "Gmail",
            Self::Outlook => "Outlook",
            Self::Hotmail => "Hotmail",
            Self::Yahoo => "Yahoo Mail",
            Self::ICloud => "iCloud Mail",
            Self::Fastmail => "Fastmail",
            Self::Proton => "Proton Mail",
            Self::Aster => "Aster Mail",
            Self::EtherMail => "EtherMail",
            Self::Tuta => "Tuta",
            Self::Zoho => "Zoho Mail",
            Self::Aol => "AOL Mail",
            Self::Gmx => "GMX",
            Self::WebDe => "WEB.DE",
            Self::MailCom => "Mail.com",
            Self::Yandex => "Yandex Mail",
            Self::MailRu => "Mail.ru",
            Self::Posteo => "Posteo",
            Self::MailboxOrg => "Mailbox.org",
            Self::StartMail => "StartMail",
            Self::Mailfence => "Mailfence",
            Self::Hushmail => "Hushmail",
            Self::Migadu => "Migadu",
            Self::Runbox => "Runbox",
            Self::Purelymail => "Purelymail",
            Self::Disroot => "Disroot",
            Self::Riseup => "Riseup",
            Self::QqMail => "QQ Mail",
            Self::NetEase => "NetEase",
            Self::Naver => "Naver Mail",
            Self::Orange => "Orange",
            Self::CustomImap => "IMAP / SMTP",
            Self::CustomJmap => "JMAP",
            Self::LocalVault => "EcclesiaMail",
        }
    }

    /// Returns the natural default [`InboxViewMode`] for this provider brand.
    #[must_use]
    pub const fn default_inbox_mode(self) -> InboxViewMode {
        match self {
            Self::Gmail => InboxViewMode::GmailCategories,
            Self::Outlook | Self::Hotmail => InboxViewMode::OutlookFocused,
            _ => InboxViewMode::Streams,
        }
    }

    /// Detects the authentic [`ProviderBrand`] from an account email address and [`ProviderKind`].
    #[must_use]
    pub fn detect(email: &str, provider: ProviderKind) -> Self {
        let domain = email
            .trim()
            .rsplit_once('@')
            .map_or("", |(_, d)| d)
            .to_ascii_lowercase();
        match domain.as_str() {
            "gmail.com" | "googlemail.com" => return Self::Gmail,
            "hotmail.com" | "hotmail.co.uk" | "hotmail.fr" | "hotmail.de" | "live.com"
            | "live.co.uk" | "msn.com" => return Self::Hotmail,
            d if d == "outlook.com"
                || d.starts_with("outlook.")
                || d == "office365.com"
                || d == "microsoft.com" =>
            {
                return Self::Outlook;
            }
            d if d == "yahoo.com"
                || d.starts_with("yahoo.")
                || d == "ymail.com"
                || d == "rocketmail.com" =>
            {
                return Self::Yahoo;
            }
            "icloud.com" | "me.com" | "mac.com" => return Self::ICloud,
            d if d == "fastmail.com"
                || d.starts_with("fastmail.")
                || d == "messagingengine.com"
                || d == "pobox.com" =>
            {
                return Self::Fastmail;
            }
            "proton.me" | "protonmail.com" | "protonmail.ch" | "pm.me" => return Self::Proton,
            "astermail.org" | "aster.me" => return Self::Aster,
            "ethermail.io" => return Self::EtherMail,
            "tuta.com" | "tuta.io" | "tutanota.com" | "tutanota.de" | "keemail.me" => {
                return Self::Tuta;
            }
            "zoho.com" | "zohomail.com" | "zoho.eu" | "zoho.in" => return Self::Zoho,
            "aol.com" | "aim.com" | "verizon.net" => return Self::Aol,
            "gmx.com" | "gmx.net" | "gmx.de" | "gmx.at" | "gmx.ch" => return Self::Gmx,
            "web.de" => return Self::WebDe,
            "mail.com" | "email.com" | "usa.com" => return Self::MailCom,
            "yandex.com" | "yandex.ru" | "ya.ru" => return Self::Yandex,
            "mail.ru" | "bk.ru" | "inbox.ru" | "list.ru" => return Self::MailRu,
            "posteo.de" | "posteo.net" | "posteo.org" => return Self::Posteo,
            "mailbox.org" => return Self::MailboxOrg,
            "startmail.com" | "use.startmail.com" => return Self::StartMail,
            "mailfence.com" => return Self::Mailfence,
            "hushmail.com" => return Self::Hushmail,
            "migadu.com" => return Self::Migadu,
            "runbox.com" | "runbox.no" | "runbox.email" => return Self::Runbox,
            "purelymail.com" => return Self::Purelymail,
            "disroot.org" => return Self::Disroot,
            "riseup.net" => return Self::Riseup,
            "qq.com" | "foxmail.com" => return Self::QqMail,
            "163.com" | "126.com" | "yeah.net" => return Self::NetEase,
            "naver.com" => return Self::Naver,
            "orange.fr" | "wanadoo.fr" => return Self::Orange,
            _ => {}
        }
        match provider {
            ProviderKind::Gmail => Self::Gmail,
            ProviderKind::MicrosoftGraph
            | ProviderKind::ExchangeEws
            | ProviderKind::ExchangeEas => Self::Outlook,
            ProviderKind::ProtonDirect => Self::Proton,
            ProviderKind::AsterPack => Self::Aster,
            ProviderKind::TutaPack => Self::Tuta,
            ProviderKind::Jmap => Self::CustomJmap,
            ProviderKind::LocalOnly => Self::LocalVault,
            ProviderKind::Imap | ProviderKind::Pop3 => Self::CustomImap,
        }
    }

    /// Stable slot index for cached vector rendering.
    #[must_use]
    pub const fn slot_index(self) -> usize {
        match self {
            Self::Gmail => 0,
            Self::Outlook => 1,
            Self::Hotmail => 2,
            Self::Yahoo => 3,
            Self::ICloud => 4,
            Self::Fastmail => 5,
            Self::Proton => 6,
            Self::Aster => 7,
            Self::EtherMail => 8,
            Self::Tuta => 9,
            Self::Zoho => 10,
            Self::Aol => 11,
            Self::Gmx => 12,
            Self::WebDe => 13,
            Self::MailCom => 14,
            Self::Yandex => 15,
            Self::MailRu => 16,
            Self::Posteo => 17,
            Self::MailboxOrg => 18,
            Self::StartMail => 19,
            Self::Mailfence => 20,
            Self::Hushmail => 21,
            Self::Migadu => 22,
            Self::Runbox => 23,
            Self::Purelymail => 24,
            Self::Disroot => 25,
            Self::Riseup => 26,
            Self::QqMail => 27,
            Self::NetEase => 28,
            Self::Naver => 29,
            Self::Orange => 30,
            Self::CustomImap => 31,
            Self::CustomJmap => 32,
            Self::LocalVault => 33,
        }
    }
}

#[cfg(test)]
mod app_icon_style_tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn sidebar_color_and_folder_sort_roundtrip() {
        assert_eq!(SidebarColor::default(), SidebarColor::Blue);
        assert_eq!(SidebarColor::ALL.len(), 8);
        for c in SidebarColor::ALL {
            assert_eq!(SidebarColor::from_id(c.id()), c);
            assert_eq!(c.to_string().parse::<SidebarColor>().ok(), Some(c));
        }
        assert_eq!(FolderSortOrder::default(), FolderSortOrder::Manual);
        assert_eq!(FolderSortOrder::Manual.next(), FolderSortOrder::NameAsc);
        assert_eq!(FolderSortOrder::NameAsc.next(), FolderSortOrder::NameDesc);
        assert_eq!(FolderSortOrder::NameDesc.next(), FolderSortOrder::Manual);
        for order in FolderSortOrder::ALL {
            assert_eq!(FolderSortOrder::from_id(order.id()), order);
        }
    }

    #[test]
    fn ui_icon_pack_invariants_and_roundtrips() {
        assert_eq!(UiIconPack::default(), UiIconPack::KubaiLine);
        assert_eq!(UiIconPack::ALL.len(), 4);
        assert_eq!(UiIconPack::ALL[0], UiIconPack::KubaiLine);
        assert!(UiIconPack::ALL.contains(&UiIconPack::Classic));
        let mut seen = HashSet::new();
        for pack in UiIconPack::ALL {
            assert!(seen.insert(pack.id()));
            assert_eq!(UiIconPack::from_id(pack.id()), Some(pack));
            assert_eq!(pack.to_string().parse::<UiIconPack>().ok(), Some(pack));
        }
        assert_eq!(UiIconPack::from_id("kubai"), Some(UiIconPack::KubaiLine));
        assert_eq!(UiIconPack::from_id("classic"), Some(UiIconPack::Classic));
        assert_eq!(UiIconPack::from_id("unknown-pack"), None);
    }

    #[test]
    fn app_icon_style_invariants_and_roundtrips() {
        assert_eq!(AppIconStyle::default(), AppIconStyle::CarrierDove);
        assert_eq!(AppIconStyle::ALL.len(), ICON_VARIANT_COUNT);

        let mut seen_ids = HashSet::new();
        let mut seen_res = HashSet::new();
        let mut seen_stems = HashSet::new();

        for (expected_slot, style) in AppIconStyle::ALL.into_iter().enumerate() {
            assert_eq!(style.slot_index(), expected_slot);
            assert!(seen_ids.insert(style.id()));
            assert!(seen_res.insert(style.resource_id()));
            assert!(seen_stems.insert(style.file_stem()));
            assert!(!matches!(style.resource_id(), 2..=4));
            assert_eq!(
                AppIconStyle::from_resource_id(style.resource_id()),
                Some(style)
            );
            assert_eq!(AppIconStyle::from_id(style.id()), Some(style));
            assert_eq!(style.as_str().parse::<AppIconStyle>().ok(), Some(style));
            if style == AppIconStyle::CarrierDove {
                assert_eq!(style.resource_id(), 1);
                assert_eq!(style.shortcut_icon_index(), 0);
            } else {
                assert_eq!(style.shortcut_icon_index(), -i32::from(style.resource_id()));
            }
        }
        assert_eq!(AppIconStyle::from_resource_id(2), None);
        assert_eq!(AppIconStyle::from_resource_id(99), None);
    }
}
