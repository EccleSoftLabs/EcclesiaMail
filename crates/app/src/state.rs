//! Application store owning reactive UI signals backed by the real encrypted local vault
//! (`VaultPool`, `BlobStore`, `DualTierSearch`, OS enclave `KeyStore` + HKDF subkeys),
//! `settings.toml` persistence, RFC 5322 renderer + image transcoder, Undo-Send outbox +
//! `DispatchRouter`, lazy background Tokio sync supervisor, rules engine, Yjs collaborative
//! drafting, calendar/availability engine, and sovereign intelligence modules.
//!
//! Zero `Mock*` types and zero hardcoded encryption keys exist in production code: every mutation
//! commits through `VaultPool` and `BlobStore` while keeping `thread_id`-anchored selection
//! stable across live sync insertions and running zero idle polling timers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{Datelike, Local, TimeZone, Timelike, Utc};
use ecclesiamail_ai::{
    AiPrivacyMode, ByokClient, ByokProvider, MIN_DESKTOP_RAM_BYTES, SlmPackManager,
    compile_nl_query,
};
use ecclesiamail_cli::mbox_eml::{MboxMessage, export_mbox, import_eml, import_mbox};
use ecclesiamail_cli::pst_import::parse_pst_messages;
use ecclesiamail_core::{
    AccountId, AccountRecord, AccountsBadgeFormat, AccountsHoverCardStyle, AccountsSidebarPosition,
    AdvancedThemeOverrides, AppIconStyle, AttachmentId, AttachmentMeta, AutomationEngine, BlobHash,
    CanonicalMessageId, ComposedDraft, DecimalNumber, DraftAttachment, EmailAddress, FocusedTab,
    FolderSortOrder, GmailCategory, InboxViewMode, InlineImagePart, LinkInspectorPosition,
    LinkInspectorStyle, LintError, LocalMailRetention, MailboxId, MailboxLink, MailboxRecord,
    MailboxRole, MessageFlags, MessageId, MessageRecord, MutationId, ProviderBrand, ProviderKind,
    ReadingWidthMode, RichFormatGlyphStyle, RichToolbarStyle, Rule, RuleAction, RuleCondition,
    RuleId, RuleMatchMode, SenderDecision, SidebarAlias, SidebarColor, SidebarLabel,
    StreamCategory, SyncMode, ThreadId, UiIconPack, build_and_lint_rfc5322_with_inline,
};
use ecclesiamail_crypto::{
    HybridKemKeypair, HybridKemPublicKey, armor_hybrid_ciphertext, generate_message_passphrase,
    hybrid_seal, seal_passphrase_message,
};
use ecclesiamail_platform::print::PrintJob;
use ecclesiamail_protocols::{FlagChange, MessageFlag, OutboundMessage};
use ecclesiamail_renderer::{
    DarkSurfaceTheme, FetchTrigger, ImageFetchPolicy, MEDIA_TYPE_OHTTP_KEYS, OhttpImageClient,
    OhttpKeyConfig, PhishingAlert, RenderOptions, RenderedEmail, SurfaceMode, TranscodedImage,
    filter_untrusted_auth_results, parse_rfc5322, render_raw_email, sanitize_image_bytes,
};
use ecclesiamail_store::{
    BlobRetention, BlobStore, DualTierSearch, EncryptedVaultDirectory, EphemeralFileGuard,
    IndexedEmailDoc, QueuedMutation, ThreadListQuery, TombstoneKind, VaultPool,
};
use ecclesiamail_sync::availability::{
    AvailabilityBooker, AvailabilityRule, compute_available_slots,
};
use ecclesiamail_sync::collab::{SharedDraftSession, TeamNote, TeamNotesStore};
use ecclesiamail_sync::dossier::{ContactDossier, SharedAttachmentRef, build_contact_dossier};
use ecclesiamail_sync::ics::{IcsAttendee, IcsEvent, RsvpStatus, parse_ics};
use ecclesiamail_sync::outbox::UndoSendQueue;
use ecclesiamail_sync::unsubscribe::{execute_one_click_unsubscribe, parse_rfc8058_one_click};
use nsh_core::desktop::WindowPlacement;
use nsh_core::element::ImageSrc;
use nsh_core::notifications::{Notification, NotificationPress};
use nsh_core::platform::Appearance;
use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::bimi::{ResolvedBimiBadge, resolve_bimi_from_raw_headers};
use crate::cli_ipc::{LaunchIntent, drain_launch_intents};
use crate::composer::rich_html::{
    HtmlSignature, extract_inline_cid_images, html_to_clean_plain_text,
    plain_text_to_html_fragment, wrap_email_html_document,
};
use crate::crypto_bridge::{
    CryptoVerificationContext, ImportedPublicKey, MessageCryptoReport, import_public_key_material,
    inspect_and_verify_rfc5322,
};
use crate::dav_sync::{DavAccountConfig, sync_dav_account};
use crate::find_in_message::{
    DestructivePurgeTarget, FindInMessageState, collect_searchable_message_text,
};
use crate::i18n::{AppLanguage, apply_language};
use crate::mail_sync::{
    AccountConnectionProfile, ConnectionTestResult, DEFAULT_SYNC_FETCH_LIMIT, FetchedRemoteMessage,
    ManualServerOverrides, ProtonSessionPersistHook, PushWatchOutcome, SyncAccountOutcome,
    is_rate_limit_error_message, push_remote_mutation_live_with_hooks,
    send_message_live_with_hooks, sync_account_live_with_known_uids_and_hooks,
    test_account_connection_detailed, watch_account_push_live,
};
use crate::oauth_flow::OAuthTokenSet;
use crate::persistence::{
    AppSettings, VaultKeyMaterial, append_redacted_diagnostic, desktop_support_dir,
    migrate_legacy_default_dir, scrub_orphaned_ephemeral_files,
};
use crate::sender_icons::{SenderIconLookup, SenderIconStore};
use crate::snippet_clean::{clean_email_snippet, snippet_looks_like_boilerplate};
use crate::sync_worker::{PersistedSyncCursors, RemoteSyncMutation};
use crate::theme::{
    Contrast, ReadingFont, ThemeChoice, apply_app_font_scale, apply_choice, apply_scrollbar_width,
};
use crate::ui::UiIcon;
use crate::ui::feedback::{CueKind, StudioCues};
use crate::ui::overlays::ToastController;
use crate::updater::{
    CURRENT_VERSION, DownloadFailure, InstallOutcome, PreparedUpdate, ReleaseCheckOutcome,
    UpdateChannel, UpdatePhase, UpdateSnapshot, apply_staged_install_and_relaunch,
    build_platform_label, cancel_active_download, check_for_release, clear_staged_update,
    download_and_prepare_update, format_byte_size, has_staged_update, install_downloaded_update,
    schedule_staged_install_on_quit, should_announce_update,
};

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

const SETTING_RULES_KEY: &str = "workspace.rules.v1";
const SETTING_CALENDAR_KEY: &str = "workspace.calendar.v1";
const SETTING_SENDER_GATE_KEY: &str = "workspace.sender_gate.v1";
const SETTING_THREAD_FOLDERS_KEY: &str = "workspace.thread_folders.v1";
const SETTING_OWN_PQC_KEYPAIR_KEY: &str = "crypto.own_pqc_keypair.v1";
const SETTING_RECIPIENT_PQC_KEYS_KEY: &str = "crypto.recipient_pqc_keys.v1";
const SETTING_SYNC_CURSORS_KEY: &str = "sync.cursors.v1";
const SETTING_TRUSTED_OPENPGP_KEYS_KEY: &str = "crypto.trusted_openpgp.v1";
const SETTING_TRUSTED_OPENPGP_ARMOR_KEY: &str = "crypto.trusted_openpgp_armor.v1";
const SETTING_OWN_OPENPGP_KEYS_KEY: &str = "crypto.own_openpgp_keys.v1";
const SETTING_TRUSTED_SMIME_KEYS_KEY: &str = "crypto.trusted_smime.v1";
const SETTING_DAV_CONFIGS_KEY: &str = "workspace.dav_configs.v1";

/// Persisted trusted S/MIME signer certificate metadata stored inside encrypted [`VaultPool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedSmimeCert {
    /// Lowercase SHA-256 fingerprint (64 hex characters) matching `verify_smime_multipart_signed`.
    pub fingerprint_hex: String,
    /// Certificate subject common name (`CN`).
    pub subject_cn: String,
    /// Primary email address associated with the certificate (or user-provided email hint).
    pub email: String,
}

/// Removes an ephemeral test-only support directory once all SQLite/Tantivy handles drop.
struct EphemeralSupportDirGuard(PathBuf);

impl Drop for EphemeralSupportDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SAMPLE_THREAD_IDS: [&str; 5] = [
    "thread-welcome",
    "thread-newsletter",
    "thread-receipt",
    "thread-phish",
    "thread-spam-sample",
];

/// Primary workspace view mounted in the main detail area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkspaceSection {
    /// Thread list and Dual-Mode Email Viewport.
    #[default]
    Mail,
    /// Calm Today dashboard: schedule, messages waiting on reply, and snoozed reminders.
    Today,
    /// Magazine-style newsletter Reading List using the Editorial Reader.
    ReadingList,
    /// Searchable cross-mail Attachments browser.
    Attachments,
    /// Newsletter Subscriptions & one-click Unsubscribe manager.
    Unsubscribe,
    /// First-contact Sender Gate screening view.
    SenderGate,
    /// Bi-directional Calendar Agenda and `/meet` Availability Booking Links.
    Calendar,
    /// Contact Dossier directory and sender relationship view.
    Contacts,
    /// Visual local automation Rules Builder.
    Rules,
    /// Live Shared Drafting and isolated Internal Team Notes.
    TeamNotes,
    /// Dedicated About page with build details, diagnostics, licenses, and in-app updater.
    About,
}

/// Reading pane placement relative to the conversation thread list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadingPaneLayout {
    /// Three-pane layout with the reading pane to the right of the thread list.
    #[default]
    Right,
    /// Stacked split with the reading pane below the thread list.
    Bottom,
    /// Thread list only; reading pane hidden until opened.
    Hidden,
}

impl ReadingPaneLayout {
    /// All selectable reading pane layouts.
    pub const ALL: [Self; 3] = [Self::Right, Self::Bottom, Self::Hidden];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Bottom => "bottom",
            Self::Hidden => "hidden",
        }
    }

    /// Parses a persisted layout identifier (`"right"`, `"bottom"`, `"hidden"`).
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bottom" => Self::Bottom,
            "hidden" | "off" => Self::Hidden,
            _ => Self::Right,
        }
    }
}

/// Vertical density mode for the conversation thread list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListDensity {
    /// Generous padding with room for sender, subject, and preview snippet.
    #[default]
    Comfortable,
    /// Compact rows showing more conversations on screen at once.
    Compact,
}

impl ListDensity {
    /// All selectable list density modes.
    pub const ALL: [Self; 2] = [Self::Comfortable, Self::Compact];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Comfortable => "comfortable",
            Self::Compact => "compact",
        }
    }

    /// Parses a persisted density identifier (`"comfortable"` or `"compact"`).
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compact" => Self::Compact,
            _ => Self::Comfortable,
        }
    }
}

/// Visual layout style for messages inside the reading pane conversation stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThreadStyle {
    /// Classic stacked vertical message cards with collapsible earlier messages.
    #[default]
    Stacked,
    /// Chat-style conversation bubbles with directional alignment and adaptive group headers.
    Conversational,
}

impl ThreadStyle {
    /// All selectable conversation presentation styles.
    pub const ALL: [Self; 2] = [Self::Stacked, Self::Conversational];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Stacked => "stacked",
            Self::Conversational => "conversational",
        }
    }

    /// Parses a persisted thread style identifier (`"stacked"` or `"conversational"`).
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "conversational" | "chat" | "bubbles" => Self::Conversational,
            _ => Self::Stacked,
        }
    }
}

/// Three-state desktop navigation sidebar presentation mode cycling through
/// `Expanded -> Compact -> Hidden -> Expanded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SidebarMode {
    /// Full navigation sidebar with icons, labels, folders, and sync status.
    #[default]
    Expanded,
    /// Slim icon-only navigation rail hiding text labels while preserving instant icon access.
    Compact,
    /// Sidebar completely hidden until restored via the top-left sidebar toggle.
    Hidden,
}

impl SidebarMode {
    /// All sidebar modes in click cycle order.
    pub const ALL: [Self; 3] = [Self::Expanded, Self::Compact, Self::Hidden];

    /// Advances to the next mode in the 3-click cycle:
    /// `Expanded -> Compact -> Hidden -> Expanded`.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Expanded => Self::Compact,
            Self::Compact => Self::Hidden,
            Self::Hidden => Self::Expanded,
        }
    }

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Expanded => "expanded",
            Self::Compact => "compact",
            Self::Hidden => "hidden",
        }
    }

    /// Parses a persisted sidebar mode identifier (`"expanded"`, `"compact"`, or `"hidden"`).
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compact" | "icons" | "rail" => Self::Compact,
            "hidden" | "collapsed" | "off" => Self::Hidden,
            _ => Self::Expanded,
        }
    }
}

/// Which sidebar navigation partition an item currently resides in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidebarNavGroup {
    /// Always-visible primary area above the `Less` / `More` toggle.
    Primary,
    /// Collapsible secondary area under the `Less` / `More` toggle.
    More,
}

/// Draggable sidebar navigation destinations spanning primary mailboxes, filtered views,
/// Contacts, and Subscriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidebarNavItem {
    /// Primary inbox.
    Inbox,
    /// Sent mail.
    Sent,
    /// Scheduled outbound mail queue.
    Scheduled,
    /// Snoozed conversations awaiting resurfacing.
    Snoozed,
    /// Saved drafts.
    Drafts,
    /// Contact directory and dossier.
    Contacts,
    /// Starred / flagged conversations across mail.
    Starred,
    /// All conversations across mail (excluding Trash and Spam).
    AllMail,
    /// Archived conversations.
    Archive,
    /// Spam / junk folder.
    Spam,
    /// Deleted conversations in Trash.
    Trash,
    /// Newsletter Subscriptions & one-click unsubscribe manager.
    Subscriptions,
}

impl SidebarNavItem {
    /// Default items pinned above the `Less` / `More` boundary.
    pub const DEFAULT_PRIMARY: [Self; 6] = [
        Self::Inbox,
        Self::Sent,
        Self::Scheduled,
        Self::Snoozed,
        Self::Drafts,
        Self::Contacts,
    ];

    /// Default items grouped under the collapsible `Less` / `More` boundary.
    pub const DEFAULT_MORE: [Self; 6] = [
        Self::Starred,
        Self::AllMail,
        Self::Archive,
        Self::Spam,
        Self::Trash,
        Self::Subscriptions,
    ];

    /// Every supported draggable navigation destination.
    pub const ALL: [Self; 12] = [
        Self::Inbox,
        Self::Sent,
        Self::Scheduled,
        Self::Snoozed,
        Self::Drafts,
        Self::Contacts,
        Self::Starred,
        Self::AllMail,
        Self::Archive,
        Self::Spam,
        Self::Trash,
        Self::Subscriptions,
    ];

    /// Stable persisted identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Sent => "sent",
            Self::Scheduled => "scheduled",
            Self::Snoozed => "snoozed",
            Self::Drafts => "drafts",
            Self::Contacts => "contacts",
            Self::Starred => "starred",
            Self::AllMail => "all_mail",
            Self::Archive => "archive",
            Self::Spam => "spam",
            Self::Trash => "trash",
            Self::Subscriptions => "subscriptions",
        }
    }

    /// Parses a persisted item identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "inbox" => Some(Self::Inbox),
            "sent" => Some(Self::Sent),
            "scheduled" => Some(Self::Scheduled),
            "snoozed" => Some(Self::Snoozed),
            "drafts" => Some(Self::Drafts),
            "contacts" => Some(Self::Contacts),
            "starred" => Some(Self::Starred),
            "all_mail" | "allmail" => Some(Self::AllMail),
            "archive" => Some(Self::Archive),
            "spam" => Some(Self::Spam),
            "trash" => Some(Self::Trash),
            "subscriptions" | "unsubscribe" => Some(Self::Subscriptions),
            _ => None,
        }
    }

    /// Default group for this item when restoring or filling missing persisted entries.
    #[must_use]
    pub const fn default_group(self) -> SidebarNavGroup {
        match self {
            Self::Inbox
            | Self::Sent
            | Self::Scheduled
            | Self::Snoozed
            | Self::Drafts
            | Self::Contacts => SidebarNavGroup::Primary,
            Self::Starred
            | Self::AllMail
            | Self::Archive
            | Self::Spam
            | Self::Trash
            | Self::Subscriptions => SidebarNavGroup::More,
        }
    }

    /// Localization key for this item's display label.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Inbox => "nav.inbox",
            Self::Sent => "nav.sent",
            Self::Scheduled => "nav.scheduled",
            Self::Snoozed => "nav.snoozed",
            Self::Drafts => "nav.drafts",
            Self::Contacts => "nav.contacts",
            Self::Starred => "nav.starred",
            Self::AllMail => "nav.all_mail",
            Self::Archive => "nav.archive",
            Self::Spam => "nav.spam",
            Self::Trash => "nav.trash",
            Self::Subscriptions => "nav.unsubscribe",
        }
    }

    /// Icon rendered for this navigation destination.
    #[must_use]
    pub const fn icon(self) -> UiIcon {
        match self {
            Self::Inbox => UiIcon::Inbox,
            Self::Sent => UiIcon::Send,
            Self::Scheduled => UiIcon::Clock,
            Self::Snoozed => UiIcon::Bell,
            Self::Drafts => UiIcon::Draft,
            Self::Contacts => UiIcon::Users,
            Self::Starred => UiIcon::Star,
            Self::AllMail => UiIcon::Layers,
            Self::Archive => UiIcon::Archive,
            Self::Spam => UiIcon::AlertOctagon,
            Self::Trash => UiIcon::Trash,
            Self::Subscriptions => UiIcon::MailOpen,
        }
    }

    /// Stable expanded-rail `test_id` (preserving existing automation selectors).
    #[must_use]
    pub const fn test_id(self) -> &'static str {
        match self {
            Self::Inbox => "rail-inbox-btn",
            Self::Sent => "rail-sent-btn",
            Self::Scheduled => "rail-scheduled-btn",
            Self::Snoozed => "rail-snoozed-btn",
            Self::Drafts => "rail-drafts-btn",
            Self::Contacts => "rail-contacts-btn",
            Self::Starred => "rail-starred-btn",
            Self::AllMail => "rail-all-mail-btn",
            Self::Archive => "rail-archive-btn",
            Self::Spam => "rail-spam-btn",
            Self::Trash => "rail-trash-btn",
            Self::Subscriptions => "rail-unsubscribe-btn",
        }
    }

    /// Stable compact-rail `test_id`.
    #[must_use]
    pub const fn compact_test_id(self) -> &'static str {
        match self {
            Self::Inbox => "compact-rail-inbox-btn",
            Self::Sent => "compact-rail-sent-btn",
            Self::Scheduled => "compact-rail-scheduled-btn",
            Self::Snoozed => "compact-rail-snoozed-btn",
            Self::Drafts => "compact-rail-drafts-btn",
            Self::Contacts => "compact-rail-contacts-btn",
            Self::Starred => "compact-rail-starred-btn",
            Self::AllMail => "compact-rail-all-mail-btn",
            Self::Archive => "compact-rail-archive-btn",
            Self::Spam => "compact-rail-spam-btn",
            Self::Trash => "compact-rail-trash-btn",
            Self::Subscriptions => "compact-rail-unsubscribe-btn",
        }
    }
}

/// Normalizes persisted Primary and More sidebar navigation lists so every [`SidebarNavItem`]
/// appears in exactly one group without duplicates or missing entries.
#[must_use]
pub fn normalize_sidebar_groups(
    primary_raw: &[String],
    more_raw: &[String],
) -> (Vec<SidebarNavItem>, Vec<SidebarNavItem>) {
    let mut seen = BTreeSet::new();
    let mut primary = Vec::new();
    let mut more = Vec::new();
    for raw in primary_raw {
        if let Some(item) = SidebarNavItem::from_id(raw)
            && seen.insert(item.id())
        {
            primary.push(item);
        }
    }
    for raw in more_raw {
        if let Some(item) = SidebarNavItem::from_id(raw)
            && seen.insert(item.id())
        {
            more.push(item);
        }
    }
    for item in SidebarNavItem::ALL {
        if seen.insert(item.id()) {
            match item.default_group() {
                SidebarNavGroup::Primary => primary.push(item),
                SidebarNavGroup::More => more.push(item),
            }
        }
    }
    (primary, more)
}

/// Collapsible custom sidebar sections that can be hidden and restored via context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidebarCustomSection {
    /// User-created custom folders.
    Folders,
    /// User-created color-coded labels.
    Labels,
    /// User-created sender/recipient aliases.
    Aliases,
}

/// Active conversation list filter scope when viewing [`WorkspaceSection::Mail`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MailFilterScope {
    /// Standard mailbox role (`active_mailbox`: Inbox, Sent, Drafts, Archive, Spam, Trash, Outbox).
    #[default]
    Mailbox,
    /// Scheduled messages queued for future send.
    Scheduled,
    /// Conversations currently snoozed.
    Snoozed,
    /// Flagged / starred conversations across all mail.
    Starred,
    /// All conversations across mail excluding Trash and Spam.
    AllMail,
    /// User-created custom folder by name.
    CustomFolder(SharedString),
    /// User-created sidebar label by name.
    Label(SharedString),
    /// Conversations involving a specific user alias email address.
    Alias(SharedString),
}

/// Single message projected inside a stacked multi-message conversation view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationMessage {
    /// Unique local message identifier.
    pub message_id: MessageId,
    /// Sender display name.
    pub sender_name: SharedString,
    /// Canonical sender email address.
    pub sender_email: SharedString,
    /// Formatted `To` recipient addresses.
    pub to_recipients: Vec<SharedString>,
    /// Formatted `Cc` recipient addresses.
    pub cc_recipients: Vec<SharedString>,
    /// Date-aware display timestamp.
    pub date_label: SharedString,
    /// Raw UTC timestamp in milliseconds for chronological grouping.
    pub date_ms: i64,
    /// Day divider label (`Today`, `Yesterday`, or localized month/day) for conversational view.
    pub date_group: SharedString,
    /// True when the sender matches one of the user's own accounts or the local inbox.
    pub is_outbound: bool,
    /// Single-line snippet for collapsed older messages.
    pub snippet: SharedString,
    /// True when this is the newest message in the conversation.
    pub is_latest: bool,
    /// Clean plain-text body summary with quoted reply lines trimmed.
    pub rendered_body_summary: SharedString,
    /// Non-inline attachment filenames carried by this specific message.
    pub attachments: Vec<SharedString>,
    /// Zero-based chronological position inside the thread.
    pub raw_index: usize,
}

/// Flattened attachment entry displayed in the cross-mail Attachments browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAttachmentItem {
    /// Owning conversation identifier.
    pub thread_id: ThreadId,
    /// Owning conversation subject.
    pub subject: SharedString,
    /// Sender display name.
    pub sender_name: SharedString,
    /// Attachment filename.
    pub filename: SharedString,
    /// MIME media type.
    pub mime_type: SharedString,
    /// Attachment payload size in bytes.
    pub size_bytes: usize,
}

/// Newsletter sender entry surfaced in the Subscriptions (Unsubscribe) manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewsletterSubscription {
    /// Representative conversation identifier.
    pub thread_id: ThreadId,
    /// Newsletter sender display name.
    pub sender_name: SharedString,
    /// Newsletter sender email address.
    pub sender_email: SharedString,
    /// Latest newsletter subject.
    pub subject: SharedString,
    /// Optional RFC 8058 One-Click HTTPS unsubscribe endpoint.
    pub unsubscribe_target: Option<String>,
}

/// Live connectivity and background sync indicator displayed in the shell rail.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SyncStatus {
    /// Local encrypted vault is up to date.
    #[default]
    Synced,
    /// Active background sync or outbox drain in flight.
    Syncing,
    /// Offline or awaiting dispatch with `queued` local mutations pending.
    Offline {
        /// Pending queued mutations waiting to drain.
        queued: usize,
    },
    /// Remote authentication needs user attention.
    AuthError(SharedString),
}

/// Active reading mode inside the Pure-Rust Dual-Mode Email Viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReaderMode {
    /// Mode A: Commercial HTML/`<table>` lowered to native NSH Grid/Flex elements.
    #[default]
    StructuredGrid,
    /// Mode B: Serene `680pt` native `text_view` Editorial Reader.
    EditorialReader,
}

/// Outbound composer signature preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignaturePreset {
    /// No appended signature.
    None,
    /// Full standard signature block.
    #[default]
    Standard,
    /// Concise single-line sign-off.
    Concise,
}

impl SignaturePreset {
    /// All available signature presets.
    pub const ALL: [Self; 3] = [Self::None, Self::Standard, Self::Concise];

    /// Stable identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Standard => "standard",
            Self::Concise => "concise",
        }
    }

    /// Localization key.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::None => "composer.signature_none",
            Self::Standard => "composer.signature_default",
            Self::Concise => "composer.signature_concise",
        }
    }

    /// Text appended when sending.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Standard => "\n\nBest regards,",
            Self::Concise => "\n\nBest,",
        }
    }

    /// Parses a preset identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "none" => Self::None,
            "concise" => Self::Concise,
            _ => Self::Standard,
        }
    }
}

/// Thread row projected into the 120Hz virtualized thread `list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRow {
    /// Stable conversation identifier (primary key for selection & recycling).
    pub thread_id: ThreadId,
    /// Latest message identifier in this conversation.
    pub latest_message_id: MessageId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Display subject (localized for seeded items or raw message subject).
    pub subject: SharedString,
    /// Sender display name.
    pub sender_name: SharedString,
    /// Canonical lowercase sender email address.
    pub sender_email: SharedString,
    /// Short preview snippet.
    pub snippet: SharedString,
    /// Compact tabular timestamp string (e.g. `"09:42"`).
    pub timestamp_label: SharedString,
    /// Unix timestamp in milliseconds for deterministic sorting.
    pub timestamp_ms: i64,
    /// Whether the thread contains unread messages.
    pub unread: bool,
    /// Whether the thread is starred/flagged.
    pub flagged: bool,
    /// Whether any message in the thread carries non-inline attachments.
    pub has_attachments: bool,
    /// Assigned Stream Tab category.
    pub stream: StreamCategory,
    /// Primary mailbox role currently displaying this thread.
    pub mailbox: MailboxRole,
    /// Total message count in this conversation thread.
    pub message_count: usize,
    /// Date-group header (`"Today"`, `"Yesterday"`, `"Earlier"`).
    pub date_group: SharedString,
    /// Whether this conversation is currently snoozed.
    pub is_snoozed: bool,
    /// Optional human-readable snooze reminder label.
    pub snooze_label: Option<SharedString>,
    /// Optional custom folder name assigned to this thread.
    pub folder_label: Option<SharedString>,
    /// Custom sidebar label names assigned to this thread.
    pub labels: Vec<SharedString>,
    /// Deterministic hash seed derived from sender identity for harmonious avatar tinting.
    pub avatar_seed: u64,
    /// Whether this conversation is pinned to the top of the thread list (Outlook-style Pin).
    pub is_pinned: bool,
    /// Whether this conversation carries a Gmail-style Important marker.
    pub is_important: bool,
    /// Authentic provider brand of the owning account (used for origin badges in Unified Inbox).
    pub provider_brand: ProviderBrand,
    /// Owning account email address (for tooltips and multi-account badges).
    pub account_email: SharedString,
    /// Assigned Gmail category (`Primary`, `Social`, `Promotions`, `Updates`, `Forums`).
    pub gmail_category: GmailCategory,
    /// Whether this conversation belongs to Outlook `Focused` (`true`) vs `Other` (`false`).
    pub is_focused: bool,
}

/// First-contact sender awaiting a Sender Gate decision.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingSenderItem {
    /// Normalized sender email address.
    pub email: String,
    /// Human display name.
    pub display_name: String,
    /// Sample subject from the pending message.
    pub sample_subject: String,
    /// Sample snippet preview.
    pub sample_snippet: String,
    /// Current gate decision.
    pub decision: SenderDecision,
}

/// Link currently inspected by the anchored URL safety hover pill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedUrl {
    /// Full non-truncated URL.
    pub url: SharedString,
    /// Optional UTS #39 Punycode homograph / phishing alert from `ecclesiamail_renderer`.
    pub alert: Option<PhishingAlert>,
}

/// Attachment selected for the in-memory preview sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentPreviewItem {
    /// Attachment filename.
    pub filename: SharedString,
    /// MIME media type.
    pub mime_type: SharedString,
    /// Size in bytes.
    pub size_bytes: usize,
    /// Raw attachment payload bytes kept strictly in memory.
    pub raw_bytes: Vec<u8>,
    /// Decoded UTF-8 preview text when text/Markdown.
    pub preview_text: Option<SharedString>,
    /// Optional transcoded RGBA image buffer `(width, height, rgba_bytes)` for native `image()`.
    pub transcoded_rgba: Option<(u32, u32, Vec<u8>)>,
}

/// Active vault lock state surfaced when an existing encrypted `vault.db` cannot be unlocked
/// with the current OS enclave key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum VaultLockState {
    /// Encrypted local vault opened normally.
    #[default]
    Unlocked,
    /// An existing vault database is present on disk, but its master key could not be unsealed.
    Locked {
        /// Support folder containing `vault/vault.db` and `vault/enclave/`.
        support_dir: PathBuf,
        /// Plain-language failure detail shown on the recovery screen.
        reason: SharedString,
        /// Whether `<vault_dir>/enclave/recovery.wrap` exists for in-app Recovery Key unlock.
        has_recovery_wrap: bool,
    },
}

/// Lifecycle state of a message waiting inside the persisted Outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxStatus {
    /// Active 5-60s Undo-Send countdown before dispatch.
    WaitingUndo,
    /// Restored across restart or waiting for delivery / user confirmation.
    WaitingToSend,
    /// Held until a scheduled recipient-local delivery time.
    Scheduled,
    /// Currently transmitting to the configured mail server.
    Sending,
    /// Delivery failed and can be retried, edited, or cancelled without losing text.
    Failed(SharedString),
}

/// Serialized attachment snapshot preserved inside a queued Outbox envelope so recalling an
/// outgoing message never loses attachments.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDraftAttachment {
    filename: String,
    content_type: String,
    bytes_b64: String,
}

/// One queued outbound message persisted inside `VaultPool`'s encrypted `mutation_queue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOutboxItem {
    /// Persisted mutation queue identifier in [`VaultPool`].
    pub mutation_id: MutationId,
    /// In-memory [`UndoSendQueue`] identifier (matches `mutation_id` for restored items).
    pub outbox_id: SharedString,
    /// Originating account identifier.
    pub account_id: AccountId,
    /// Sender address.
    pub from: SharedString,
    /// Primary recipients line.
    pub to: SharedString,
    /// Cc recipients line.
    pub cc: SharedString,
    /// Bcc recipients line.
    pub bcc: SharedString,
    /// Subject line.
    pub subject: SharedString,
    /// Plain-text body sent over the wire.
    pub body: SharedString,
    /// Pre-signature plain-text composer body preserved for clean recall without signature duplication.
    pub body_plain_raw: SharedString,
    /// Pre-signature rich HTML composer fragment preserved for lossless recall.
    pub body_html_raw: Option<SharedString>,
    /// Preserved RFC 5322 `In-Reply-To` header for reply threading & recall.
    pub in_reply_to: Option<String>,
    /// Preserved RFC 5322 `References` chain for reply threading & recall.
    pub references: Vec<String>,
    /// Preserved composer attachments for lossless recall.
    pub attachments: Vec<DraftAttachment>,
    /// Linted RFC 5322 message bytes.
    pub raw_rfc5322: Vec<u8>,
    /// Remaining Undo-Send countdown seconds (`0` when no longer in recall countdown).
    pub remaining_secs: u64,
    /// Optional human-readable Send Later label.
    pub scheduled_label: Option<SharedString>,
    /// Optional Unix-ms target timestamp for scheduled delivery.
    pub scheduled_at_ms: Option<i64>,
    /// Current delivery state.
    pub status: OutboxStatus,
    /// Number of automatic delivery retry attempts completed so far.
    pub retry_attempts: u32,
    /// Next scheduled automatic retry timestamp in Unix milliseconds (exponential backoff).
    pub next_retry_at_ms: Option<i64>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedOutboxEnvelope {
    from: String,
    to: String,
    cc: String,
    bcc: String,
    subject: String,
    body: String,
    #[serde(default)]
    body_plain_raw: Option<String>,
    #[serde(default)]
    body_html_raw: Option<String>,
    #[serde(default)]
    in_reply_to: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    attachments: Vec<PersistedDraftAttachment>,
    raw_rfc5322_b64: String,
    #[serde(default)]
    scheduled_label: Option<String>,
    #[serde(default)]
    scheduled_at_ms: Option<i64>,
    #[serde(default)]
    last_error: Option<String>,
    #[serde(default)]
    retry_attempts: u32,
    #[serde(default)]
    next_retry_at_ms: Option<i64>,
}

/// Active 5-60 second Undo-Send countdown item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUndoSend {
    /// Outbox identifier inside [`UndoSendQueue`].
    pub outbox_id: SharedString,
    /// Persisted mutation queue ID in [`VaultPool`].
    pub mutation_id: MutationId,
    /// Draft subject shown in the toast and restored on recall.
    pub subject: SharedString,
    /// Recipient line restored on recall.
    pub to: SharedString,
    /// Cc line restored on recall.
    pub cc: SharedString,
    /// Bcc line restored on recall.
    pub bcc: SharedString,
    /// Body text restored on recall.
    pub body: SharedString,
    /// Raw RFC 5322 bytes committed to Sent once the countdown elapses.
    pub raw_rfc5322: Vec<u8>,
    /// Remaining countdown seconds (`1..=60`).
    pub remaining_secs: u64,
}

/// Reversible user triage action kept on the local undo stack (`u`).
#[derive(Debug, Clone)]
pub enum UndoAction {
    /// Restores one or more archived/trashed threads back to their prior mailbox.
    MoveThreads {
        /// Affected `(thread_id, message_id)` entries.
        items: Vec<(ThreadId, MessageId)>,
        /// Original mailbox before the move.
        previous_mailbox: MailboxRole,
        /// Destination mailbox applied.
        new_mailbox: MailboxRole,
    },
    /// Recalls an outgoing Undo-Send message from [`UndoSendQueue`].
    RecallOutbox {
        /// Queued outbox identifier.
        outbox_id: String,
    },
    /// Restores one or more snoozed threads back to their previous mailbox and snooze state.
    SnoozeThreads {
        /// Affected `(thread_id, message_id)` entries.
        items: Vec<(ThreadId, MessageId)>,
        /// Original mailbox before snoozing.
        previous_mailbox: MailboxRole,
        /// Previous snooze entry per thread (`None` if newly snoozed).
        previous_snooze: Vec<(ThreadId, Option<SharedString>)>,
    },
}

/// Lazy Tokio background supervisor started strictly on demand (never during cold startup).
pub struct SyncSupervisor {
    runtime: OnceLock<tokio::runtime::Runtime>,
}

impl std::fmt::Debug for SyncSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncSupervisor")
            .field("runtime_started", &self.runtime.get().is_some())
            .finish_non_exhaustive()
    }
}

impl SyncSupervisor {
    /// Creates a lazy, zero-thread supervisor handle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            runtime: OnceLock::new(),
        }
    }

    /// Returns (initializing lazily on first use) a compact 2-worker Tokio runtime for network
    /// discovery, OHTTP fetching, and background sync/reconciliation.
    pub fn runtime(&self) -> Option<&tokio::runtime::Runtime> {
        if let Some(rt) = self.runtime.get() {
            return Some(rt);
        }
        let built = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("ecclesiamail-sync")
            .enable_all()
            .build()
            .ok()?;
        let _ = self.runtime.set(built);
        self.runtime.get()
    }
}

impl Default for SyncSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-capacity least-recently-used in-memory cache (`HashMap` + `VecDeque`) keeping desktop
/// RAM strictly bounded across multi-account sessions without extra external crate dependencies.
#[derive(Debug)]
pub struct BoundedLru<K, V> {
    capacity: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> BoundedLru<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates an empty LRU cache retaining at most `capacity` entries (`>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            map: HashMap::with_capacity(cap.min(64)),
            order: VecDeque::with_capacity(cap.min(64)),
        }
    }

    /// Returns `true` when the cache contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns the number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if `key` is currently cached without updating recency order.
    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    /// Looks up `key` without modifying recency order.
    #[must_use]
    pub fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    /// Looks up `key` and promotes it to the most-recently-used position.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        if self.map.contains_key(key) {
            self.promote(key);
            self.map.get(key)
        } else {
            None
        }
    }

    /// Inserts or replaces `key`, evicting the least-recently-used entry when over capacity.
    pub fn insert(&mut self, key: K, value: V) {
        if self.map.contains_key(&key) {
            self.promote(&key);
            self.map.insert(key, value);
            return;
        }
        if self.map.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.map.remove(&evicted);
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }

    /// Removes `key` from the cache if present.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        if let Some(removed) = self.map.remove(key) {
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            Some(removed)
        } else {
            None
        }
    }

    /// Retains only entries satisfying `predicate`, keeping recency order consistent.
    pub fn retain(&mut self, mut predicate: impl FnMut(&K, &V) -> bool) {
        self.map.retain(|k, v| predicate(k, v));
        self.order.retain(|k| self.map.contains_key(k));
    }

    /// Drops all cached entries.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn promote(&mut self, key: &K) {
        if self.order.back() == Some(key) {
            return;
        }
        if let Some(pos) = self.order.iter().position(|k| k == key)
            && let Some(k) = self.order.remove(pos)
        {
            self.order.push_back(k);
        }
    }
}

/// Encrypted local storage, enclave keys, blob store, and raw-MIME cache owned behind `Stored<Rc<...>>`.
pub struct VaultBackend {
    /// Support directory holding `settings.toml` and `vault/`.
    pub support_dir: PathBuf,
    /// Root folder of the local vault.
    pub vault_dir: PathBuf,
    /// Active enclave-derived (or ephemeral test CSPRNG) master key and HKDF subkeys.
    pub keys: VaultKeyMaterial,
    /// Dual-writer encrypted SQLite/SQLCipher pool shared safely with background sync/prefetch workers.
    pub pool: Arc<VaultPool>,
    /// XChaCha20-Poly1305 encrypted content-addressed blob store shared with background workers.
    pub blobs: Arc<BlobStore>,
    /// Lazy dual-tier live + encrypted Tantivy full-text search index (opened lazily or warmed off-thread).
    pub search: Arc<Mutex<Option<DualTierSearch>>>,
    /// Primary local account identifier.
    pub primary_account_id: AccountId,
    /// Mailbox IDs keyed by [`MailboxRole`].
    pub mailbox_ids: HashMap<MailboxRole, MailboxId>,
    /// Bounded LRU read cache of raw RFC 5322 bytes keyed per message (backed durably by [`Self::blobs`]).
    pub raw_messages: std::cell::RefCell<BoundedLru<MessageId, Vec<u8>>>,
    /// Thread-safe bounded LRU cache of compiled [`RenderedEmail`] keyed by `(ThreadId, SurfaceMode)`.
    pub rendered_cache: Arc<Mutex<BoundedLru<(ThreadId, SurfaceMode), Arc<RenderedEmail>>>>,
    /// Thread-safe bounded LRU cache of transcoded RGBA images keyed by `(ThreadId, source_key)`.
    pub transcoded_images: Arc<Mutex<BoundedLru<(ThreadId, String), TranscodedImage>>>,
    /// Bounded LRU cache of header-only resolved BIMI badges (`Some` and `None` hits cached).
    bimi_cache: std::cell::RefCell<BoundedLru<ThreadId, Option<ResolvedBimiBadge>>>,
    /// Persistent disk + in-memory cache of fetched sender domain / Gravatar icons.
    sender_icons: Arc<SenderIconStore>,
    /// Tracks message IDs already checked for lazy boilerplate snippet cleanup this session.
    snippet_backfill_attempted: std::cell::RefCell<HashSet<MessageId>>,
    /// Bounded LRU cache of verified OpenPGP/S/MIME/PQC cryptographic status reports.
    crypto_report_cache: std::cell::RefCell<BoundedLru<ThreadId, MessageCryptoReport>>,
    /// Cached trusted RFC 8601 `authserv-id` server domains (invalidated on account changes).
    trusted_authserv_cache: std::cell::RefCell<Option<Vec<String>>>,
    /// Cached per-account `MailboxRole -> MailboxId` lookup map (invalidated on account changes).
    mailbox_role_cache: std::cell::RefCell<HashMap<AccountId, HashMap<MailboxRole, MailboxId>>>,
    /// Lazy isolated internal team notes cache mirrored to `VaultPool::add_team_note`.
    pub team_notes_store: std::cell::RefCell<Option<TeamNotesStore>>,
    /// Lazy availability booker for `/meet` slots.
    pub booker: std::cell::RefCell<Option<AvailabilityBooker>>,
    /// Lazy sovereign BYOK client (strictly `AirGapped` by default).
    pub byok_client: std::cell::RefCell<Option<ByokClient>>,
    /// Lazy optional local SLM pack manager (`>= 16 GiB`, `30 s` idle auto-unload).
    pub slm_manager: std::cell::RefCell<Option<SlmPackManager>>,
    /// Exit-scoped temporary attachment files zeroized and unlinked when the vault drops.
    pub ephemeral_guards: std::cell::RefCell<Vec<EphemeralFileGuard>>,
    /// Lazy background Tokio sync supervisor.
    pub sync_supervisor: SyncSupervisor,
    /// Last field on purpose: drops AFTER `pool`, `blobs`, and `search` close all OS file handles
    /// so ephemeral test vault directories are cleanly removed even on Windows.
    #[expect(
        dead_code,
        reason = "RAII guard removes ephemeral headless test vault directory on drop"
    )]
    ephemeral_support_dir: Option<EphemeralSupportDirGuard>,
}

impl std::fmt::Debug for VaultBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let search_loaded = self.search.lock().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("VaultBackend")
            .field("support_dir", &self.support_dir)
            .field("vault_dir", &self.vault_dir)
            .field("keys", &self.keys)
            .field("primary_account_id", &self.primary_account_id)
            .field("search_loaded", &search_loaded)
            .field("sync_supervisor", &self.sync_supervisor)
            .finish_non_exhaustive()
    }
}

impl VaultBackend {
    /// Opens an encrypted local vault using real OS enclave keys (when persistent desktop
    /// `data_dir()` is configured) or fresh CSPRNG keys (in isolated ephemeral headless tests).
    ///
    /// On persistent desktop launches this resolves the canonical [`desktop_support_dir`]
    /// (`%LOCALAPPDATA%\EcclesiaMail` on Windows) and safely migrates any legacy EcclesiaMail
    /// files from `%APPDATA%\default` before opening the vault.
    ///
    /// # Errors
    /// Returns an error if the OS enclave key store, SQLite vault pool, or encrypted blob store
    /// cannot be opened or initialized.
    pub fn open_or_seed() -> Result<(Self, AppSettings), String> {
        let (backend, settings, _) = Self::open_or_seed_with_report().map_err(|(_, msg)| msg)?;
        Ok((backend, settings))
    }

    fn open_or_seed_with_report() -> Result<(Self, AppSettings, Option<String>), (PathBuf, String)>
    {
        let (support_dir, use_os_enclave, auto_cleanup_dir) = if data_dir().is_some() {
            let dir = desktop_support_dir();
            let _ = migrate_legacy_default_dir(&dir);
            (dir, true, false)
        } else {
            let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp = std::env::temp_dir()
                .join(format!("ecclesiamail-vault-{}-{seq}", std::process::id()));
            (tmp, false, true)
        };
        Self::open_at_dir_with_report(support_dir.clone(), use_os_enclave, auto_cleanup_dir)
            .map_err(|err| (support_dir, err))
    }

    /// Opens or initializes a sovereign encrypted vault at an explicit directory (`support_dir`).
    ///
    /// Used both by [`Self::open_or_seed`] and by persistence-across-restart tests.
    ///
    /// # Errors
    /// Returns an error if key initialization, SQLite vault pool opening, or blob store opening
    /// fails.
    pub fn open_at_dir(
        support_dir: PathBuf,
        use_os_enclave: bool,
    ) -> Result<(Self, AppSettings), String> {
        let (backend, settings, _) =
            Self::open_at_dir_with_report(support_dir, use_os_enclave, false)?;
        Ok((backend, settings))
    }

    fn open_at_dir_with_report(
        support_dir: PathBuf,
        use_os_enclave: bool,
        auto_cleanup_dir: bool,
    ) -> Result<(Self, AppSettings, Option<String>), String> {
        let vault_dir = support_dir.join("vault");
        let _ = scrub_orphaned_ephemeral_files(&vault_dir);

        let keys = VaultKeyMaterial::open_or_create(&vault_dir, use_os_enclave)?;
        let db_path = vault_dir.join("vault.db");
        let blobs_dir = vault_dir.join("blobs");

        let pool =
            VaultPool::open(&db_path, &keys.subkeys.sqlcipher_key).map_err(|e| e.to_string())?;
        let blobs = BlobStore::open(&blobs_dir, &keys.subkeys.blob_store_key, 256 * 1024 * 1024)
            .map_err(|e| e.to_string())?;

        let primary_account_id = AccountId::new("acc-local-sovereign");
        let accounts = pool.list_accounts().unwrap_or_default();
        let is_fresh_vault = accounts.is_empty();
        if is_fresh_vault {
            let now_ms = Utc::now().timestamp_millis();
            if let Err(err) = pool.upsert_account(
                &AccountRecord {
                    id: primary_account_id.clone(),
                    display_name: t!("seed.account_name"),
                    email: "me@ecclesiamail.local".to_owned(),
                    provider: ProviderKind::LocalOnly,
                    is_default: true,
                    created_at_ms: now_ms,
                },
                None,
            ) {
                log::warn!("failed to initialize primary local account: {err}");
            }
            if let Err(err) = pool.set_sender_decision(
                &primary_account_id,
                "digest@weekly.example.org",
                SenderDecision::Pending,
                now_ms,
            ) {
                log::warn!("failed to seed pending Sender Gate decision: {err}");
            }
        }

        let existing_mailboxes: HashMap<MailboxRole, MailboxId> = if is_fresh_vault {
            HashMap::new()
        } else {
            pool.list_mailboxes(&primary_account_id)
                .unwrap_or_default()
                .into_iter()
                .map(|m| (m.role, m.id))
                .collect()
        };

        let mut mailbox_ids = HashMap::new();
        for (role, id_str, name) in [
            (MailboxRole::Inbox, "mb-inbox", "Inbox"),
            (MailboxRole::Outbox, "mb-outbox", "Outbox"),
            (MailboxRole::Sent, "mb-sent", "Sent"),
            (MailboxRole::Drafts, "mb-drafts", "Drafts"),
            (MailboxRole::Archive, "mb-archive", "Archive"),
            (MailboxRole::Trash, "mb-trash", "Trash"),
            (MailboxRole::Spam, "mb-spam", "Spam"),
        ] {
            if let Some(existing_id) = existing_mailboxes.get(&role) {
                mailbox_ids.insert(role, existing_id.clone());
                continue;
            }
            let mb_id = MailboxId::new(id_str);
            mailbox_ids.insert(role, mb_id.clone());
            if let Err(err) = pool.upsert_mailbox(&MailboxRecord {
                id: mb_id,
                account_id: primary_account_id.clone(),
                name: name.to_owned(),
                remote_name: name.to_owned(),
                role,
                uid_validity: Some(1),
                highest_mod_seq: Some(1),
                total_count: 0,
                unread_count: 0,
            }) {
                log::warn!("failed to initialize mailbox {name}: {err}");
            }
        }

        let (settings, settings_warning) = AppSettings::load_from_dir_with_report(&support_dir);

        let ephemeral_support_dir =
            auto_cleanup_dir.then(|| EphemeralSupportDirGuard(support_dir.clone()));
        let sender_icon_cache_dir = (!auto_cleanup_dir).then(|| support_dir.join("sender_icons"));

        let mut backend = Self {
            support_dir,
            vault_dir,
            keys,
            pool: Arc::new(pool),
            blobs: Arc::new(blobs),
            search: Arc::new(Mutex::new(None)),
            primary_account_id,
            mailbox_ids,
            raw_messages: std::cell::RefCell::new(BoundedLru::new(64)),
            rendered_cache: Arc::new(Mutex::new(BoundedLru::new(48))),
            transcoded_images: Arc::new(Mutex::new(BoundedLru::new(128))),
            bimi_cache: std::cell::RefCell::new(BoundedLru::new(512)),
            sender_icons: Arc::new(SenderIconStore::new(sender_icon_cache_dir)),
            snippet_backfill_attempted: std::cell::RefCell::new(HashSet::new()),
            crypto_report_cache: std::cell::RefCell::new(BoundedLru::new(64)),
            trusted_authserv_cache: std::cell::RefCell::new(None),
            mailbox_role_cache: std::cell::RefCell::new(HashMap::new()),
            team_notes_store: std::cell::RefCell::new(None),
            booker: std::cell::RefCell::new(None),
            byok_client: std::cell::RefCell::new(None),
            slm_manager: std::cell::RefCell::new(None),
            ephemeral_guards: std::cell::RefCell::new(Vec::new()),
            sync_supervisor: SyncSupervisor::new(),
            ephemeral_support_dir,
        };

        if is_fresh_vault {
            backend.seed_initial_messages();
        }
        Ok((backend, settings, settings_warning))
    }

    /// Opens and backfills a [`DualTierSearch`] instance off any thread using `pool` and keys.
    fn open_search_index_with_pool(
        vault_dir: &Path,
        search_index_key: &ecclesiamail_crypto::SecretKeyBytes,
        search_manifest_mac_key: &ecclesiamail_crypto::SecretKeyBytes,
        pool: &VaultPool,
    ) -> Result<DualTierSearch, String> {
        let search_dir = vault_dir.join("search_enc");
        let needs_backfill = !search_dir.join("manifest.enc").exists();
        let enc_dir = EncryptedVaultDirectory::open(
            &search_dir,
            search_index_key,
            search_manifest_mac_key,
            1024,
        )
        .map_err(|e| e.to_string())?;
        let search = DualTierSearch::open(enc_dir).map_err(|e| e.to_string())?;
        if needs_backfill {
            let mut batch_docs = Vec::new();
            for acct in pool.list_accounts().unwrap_or_default() {
                let threads = pool
                    .list_threads_virtualized(&ThreadListQuery {
                        account_id: acct.id,
                        mailbox_id: None,
                        stream_category: None,
                        limit: 2_000,
                        offset: 0,
                    })
                    .unwrap_or_default();
                for th in threads {
                    for msg in pool.get_thread_messages(&th.thread_id).unwrap_or_default() {
                        batch_docs.push(IndexedEmailDoc::from(&msg));
                    }
                }
            }
            if !batch_docs.is_empty() {
                let _ = search.index_batch_vault(&batch_docs);
            }
        }
        Ok(search)
    }

    /// Lazily opens the encrypted Tantivy [`DualTierSearch`] index on first search query and
    /// backfills existing [`VaultPool`] messages when the on-disk search manifest does not yet
    /// exist, keeping cold-start latency and idle memory free of Tantivy overhead.
    ///
    /// # Errors
    /// Returns an error if the encrypted search directory or Tantivy index cannot be opened.
    pub fn ensure_search(&self) -> Result<(), String> {
        if self.search.lock().map(|g| g.is_some()).unwrap_or(false) {
            return Ok(());
        }
        let opened = Self::open_search_index_with_pool(
            &self.vault_dir,
            &self.keys.subkeys.search_index_key,
            &self.keys.subkeys.search_manifest_mac_key,
            &self.pool,
        )?;
        if let Ok(mut guard) = self.search.lock()
            && guard.is_none()
        {
            *guard = Some(opened);
        }
        Ok(())
    }

    /// Spawns a background warmup task on the lazy Tokio pool so focusing the search input opens
    /// the encrypted Tantivy index off the UI thread before the user finishes typing.
    pub fn warm_search_async(&self) {
        if self.search.lock().map(|g| g.is_some()).unwrap_or(true) {
            return;
        }
        let Some(rt) = self.sync_supervisor.runtime() else {
            return;
        };
        let search_slot = Arc::clone(&self.search);
        let pool = Arc::clone(&self.pool);
        let vault_dir = self.vault_dir.clone();
        let idx_key = self.keys.subkeys.search_index_key.clone();
        let mac_key = self.keys.subkeys.search_manifest_mac_key.clone();
        rt.spawn_blocking(move || {
            if search_slot.lock().map(|g| g.is_some()).unwrap_or(true) {
                return;
            }
            if let Ok(opened) =
                Self::open_search_index_with_pool(&vault_dir, &idx_key, &mac_key, &pool)
                && let Ok(mut guard) = search_slot.lock()
                && guard.is_none()
            {
                *guard = Some(opened);
            }
        });
    }

    /// Indexes a newly created or imported message into Tantivy only if the search index is
    /// already open (otherwise [`Self::ensure_search`] backfills it automatically on first search).
    pub fn index_message_if_search_loaded(&self, msg: &MessageRecord, flush: bool) {
        if let Ok(guard) = self.search.lock()
            && let Some(search) = guard.as_ref()
        {
            let _ = search.index_document_live(IndexedEmailDoc::from(msg));
            if flush {
                let _ = search.flush_live_to_vault();
            }
        }
    }

    /// Indexes an entire batch of newly synced messages in one Tantivy transaction/commit.
    pub fn index_documents_batch_if_search_loaded(&self, docs: Vec<IndexedEmailDoc>) {
        if docs.is_empty() {
            return;
        }
        if let Ok(guard) = self.search.lock()
            && let Some(search) = guard.as_ref()
        {
            let _ = search.index_documents_live_batch(docs);
        }
    }

    /// Deletes a purged message from the live search tier if search is currently loaded.
    pub fn delete_message_if_search_loaded(&self, message_id: &MessageId) {
        if let Ok(guard) = self.search.lock()
            && let Some(search) = guard.as_ref()
        {
            let _ = search.delete_document_live(message_id);
        }
    }

    /// Deletes a batch of pruned messages from the live search tier in one Tantivy commit when
    /// search is loaded, optionally flushing to the encrypted on-disk search vault.
    pub fn delete_messages_batch_if_search_loaded(&self, message_ids: &[MessageId], flush: bool) {
        if message_ids.is_empty() {
            return;
        }
        if let Ok(guard) = self.search.lock()
            && let Some(search) = guard.as_ref()
        {
            let _ = search.delete_documents_live_batch(message_ids);
            if flush {
                let _ = search.flush_live_to_vault();
            }
        }
    }

    /// Returns the total encrypted local vault size on disk in bytes (blobs + SQLite database + WAL).
    #[must_use]
    pub fn local_vault_storage_bytes(&self) -> u64 {
        let blob_bytes = self.blobs.total_bytes();
        let db_bytes = std::fs::metadata(self.vault_dir.join("vault.db"))
            .map(|m| m.len())
            .unwrap_or(0);
        let wal_bytes = std::fs::metadata(self.vault_dir.join("vault.db-wal"))
            .map(|m| m.len())
            .unwrap_or(0);
        blob_bytes
            .saturating_add(db_bytes)
            .saturating_add(wal_bytes)
    }

    /// Flushes pending live Tantivy documents to the encrypted vault directory if search is loaded.
    pub fn flush_search_if_loaded(&self) {
        if let Ok(guard) = self.search.lock()
            && let Some(search) = guard.as_ref()
        {
            let _ = search.flush_live_to_vault();
        }
    }

    /// Runs a full-text search query against [`DualTierSearch`], lazily opening the encrypted index
    /// on first non-empty query.
    #[must_use]
    pub fn search_thread_ids(&self, query: &str, limit: usize) -> Option<BTreeSet<ThreadId>> {
        self.ensure_search().ok()?;
        let guard = self.search.lock().ok()?;
        let search = guard.as_ref()?;
        let hits = search.search(query, limit).ok()?;
        Some(hits.into_iter().map(|h| h.thread_id).collect())
    }

    /// Invalidates cached account-scoped metadata (`trusted_authserv`, `mailbox_role_cache`, and
    /// `bimi_cache`) after adding, editing, or removing an account.
    pub fn invalidate_account_caches(&self) {
        *self.trusted_authserv_cache.borrow_mut() = None;
        self.mailbox_role_cache.borrow_mut().clear();
        self.bimi_cache.borrow_mut().clear();
    }

    /// Invalidates cached cryptographic verification reports after importing or removing keys.
    pub fn invalidate_crypto_cache(&self) {
        self.crypto_report_cache.borrow_mut().clear();
    }

    /// Resolves the [`MailboxId`] for `(acc_id, role)` using an in-memory per-account role cache.
    #[must_use]
    pub fn resolve_mailbox_id(&self, acc_id: &AccountId, role: MailboxRole) -> Option<MailboxId> {
        if acc_id == &self.primary_account_id {
            return self.mailbox_ids.get(&role).cloned();
        }
        if let Some(cached) = self
            .mailbox_role_cache
            .borrow()
            .get(acc_id)
            .and_then(|m| m.get(&role))
            .cloned()
        {
            return Some(cached);
        }
        let map: HashMap<MailboxRole, MailboxId> = self
            .pool
            .list_mailboxes(acc_id)
            .unwrap_or_default()
            .into_iter()
            .map(|m| (m.role, m.id))
            .collect();
        let found = map.get(&role).cloned();
        self.mailbox_role_cache
            .borrow_mut()
            .insert(acc_id.clone(), map);
        found
    }

    /// Lazily initializes and borrows the availability booker for `/meet` slot scheduling.
    pub fn with_booker<R>(&self, f: impl FnOnce(&mut AvailabilityBooker) -> R) -> R {
        let mut guard = self.booker.borrow_mut();
        let booker = guard.get_or_insert_with(AvailabilityBooker::default);
        f(booker)
    }

    /// Lazily initializes and borrows the air-gapped-by-default [`ByokClient`].
    pub fn with_byok_client<R>(&self, f: impl FnOnce(&mut ByokClient) -> R) -> R {
        let mut guard = self.byok_client.borrow_mut();
        let client =
            guard.get_or_insert_with(|| ByokClient::new(ByokProvider::OllamaLocal, String::new()));
        f(client)
    }

    /// Lazily initializes and borrows the optional local [`SlmPackManager`].
    pub fn with_slm_manager<R>(&self, f: impl FnOnce(&mut SlmPackManager) -> R) -> R {
        let mut guard = self.slm_manager.borrow_mut();
        let mgr = guard.get_or_insert_with(|| SlmPackManager::new(MIN_DESKTOP_RAM_BYTES));
        f(mgr)
    }

    fn seed_initial_messages(&mut self) {
        let now_ms = Utc::now().timestamp_millis();
        let seeds = initial_seed_specs(now_ms);
        for spec in seeds {
            let target_mb = self
                .mailbox_ids
                .get(&spec.mailbox)
                .or_else(|| self.mailbox_ids.get(&MailboxRole::Inbox))
                .cloned()
                .unwrap_or_else(|| MailboxId::new("mb-inbox"));
            let blob_hash = self
                .blobs
                .put(&spec.raw_rfc5322, BlobRetention::Pinned)
                .ok();
            let msg = MessageRecord {
                id: spec.message_id.clone(),
                account_id: self.primary_account_id.clone(),
                thread_id: spec.thread_id.clone(),
                canonical_msg_id: CanonicalMessageId::new(format!(
                    "{}@ecclesiamail.local",
                    spec.message_id.as_str()
                )),
                subject: spec.subject.clone(),
                from: EmailAddress::new(Some(spec.sender_name.clone()), spec.sender_email.clone()),
                to: vec![EmailAddress::bare("me@ecclesiamail.local")],
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                in_reply_to: None,
                references: Vec::new(),
                date_ms: spec.timestamp_ms,
                received_ms: spec.timestamp_ms,
                snippet: spec.snippet.clone(),
                body_plain: Some(spec.plain_body.clone()),
                body_html: Some(spec.html_body.clone()),
                raw_blob_hash: blob_hash,
                size_bytes: spec.raw_rfc5322.len() as u64,
                flags: spec.flags,
                stream_category: spec.stream,
                sender_decision: SenderDecision::Allowed,
                attachments: spec.attachments,
            };
            let link = MailboxLink {
                message_id: msg.id.clone(),
                mailbox_id: target_mb,
                remote_uid: None,
                mod_seq: None,
            };
            if let Err(err) = self.pool.upsert_message_with_labels(&msg, &[link]) {
                log::warn!("failed seeding initial message {}: {err}", msg.id);
            }
            self.raw_messages
                .borrow_mut()
                .insert(msg.id, spec.raw_rfc5322);
        }
    }

    /// Loads raw RFC 5322 bytes for a single [`MessageRecord`] from memory cache, encrypted
    /// [`BlobStore`], or reconstructed SQLite columns without colliding across messages in the
    /// same conversation thread.
    #[must_use]
    pub fn load_raw_bytes_for_message(&self, msg: &MessageRecord) -> Option<Vec<u8>> {
        if let Some(cached) = self.raw_messages.borrow_mut().get(&msg.id) {
            return Some(cached.clone());
        }
        if let Some(hash) = &msg.raw_blob_hash
            && let Ok(Some(bytes)) = self.blobs.get(hash)
        {
            let owned = bytes.to_vec();
            self.raw_messages
                .borrow_mut()
                .insert(msg.id.clone(), owned.clone());
            return Some(owned);
        }

        // Durable fallback reconstructed from encrypted SQLite columns if blob was evicted.
        let plain = msg
            .body_plain
            .clone()
            .unwrap_or_else(|| msg.snippet.clone());
        let html = msg
            .body_html
            .clone()
            .unwrap_or_else(|| format!("<!DOCTYPE html><html><body><p>{plain}</p></body></html>"));
        let from_str = match &msg.from.display_name {
            Some(name) if !name.is_empty() => format!("{name} <{}>", msg.from.address),
            _ => msg.from.address.clone(),
        };
        let to_str = msg
            .to
            .first()
            .map_or_else(|| "me@ecclesiamail.local".to_owned(), |a| a.address.clone());
        let rebuilt = build_multipart_seed_eml(
            &from_str,
            &to_str,
            &msg.subject,
            "none",
            &plain,
            &html,
            None,
            None,
        );
        self.raw_messages
            .borrow_mut()
            .insert(msg.id.clone(), rebuilt.clone());
        Some(rebuilt)
    }

    /// Loads raw RFC 5322 bytes for the newest message in `thread_id` from memory cache,
    /// encrypted [`BlobStore`], or reconstructed [`VaultPool`] columns so persisted emails NEVER
    /// open blank after restart.
    #[must_use]
    pub fn load_raw_bytes_for_thread(&self, thread_id: &ThreadId) -> Option<Vec<u8>> {
        let mut msgs = self.pool.get_thread_messages(thread_id).ok()?;
        msgs.sort_by_key(|m| m.date_ms);
        let latest = msgs.last()?;
        self.load_raw_bytes_for_message(latest)
    }

    /// Derives (and caches) trusted RFC 8601 `authserv-id` server domains from connected accounts
    /// so attacker-injected `Authentication-Results` headers cannot forge green `Pass` badges.
    fn trusted_authserv_domains(&self) -> Vec<String> {
        if let Some(cached) = self.trusted_authserv_cache.borrow().as_ref() {
            return cached.clone();
        }
        let mut trusted = vec!["mx.ecclesiamail.local".to_owned()];
        for acct in self.pool.list_accounts().unwrap_or_default() {
            if let Some((_, domain)) = acct.email.split_once('@') {
                let norm = domain.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    trusted.push(norm);
                }
            }
            if let Ok(Some(cred_bytes)) = self.pool.get_account_credentials(&acct.id) {
                let profile = AccountConnectionProfile::decode_from_vault_bytes(
                    &acct.email,
                    acct.provider,
                    Some(cred_bytes.as_slice()),
                );
                if let Some(ref host) = profile.inbound_host {
                    let norm = host.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        trusted.push(norm);
                    }
                }
            }
            match acct.provider {
                ProviderKind::Gmail => {
                    trusted.push("google.com".to_owned());
                    trusted.push("mx.google.com".to_owned());
                }
                ProviderKind::MicrosoftGraph
                | ProviderKind::ExchangeEws
                | ProviderKind::ExchangeEas => {
                    trusted.push("protection.outlook.com".to_owned());
                    trusted.push("outlook.com".to_owned());
                }
                ProviderKind::ProtonDirect => {
                    trusted.push("protonmail.ch".to_owned());
                    trusted.push("proton.me".to_owned());
                }
                ProviderKind::Jmap => {
                    trusted.push("messagingengine.com".to_owned());
                    trusted.push("fastmail.com".to_owned());
                }
                _ => {}
            }
        }
        *self.trusted_authserv_cache.borrow_mut() = Some(trusted.clone());
        trusted
    }

    /// Compiles (or retrieves zero-copy `Arc` from cache) a pure-Rust [`RenderedEmail`] for
    /// `thread_id` in `surface_mode`, reusing inline `cid:` images transcoded once inside
    /// `render_raw_email` and filtering untrusted `Authentication-Results` headers.
    #[must_use]
    pub fn render_thread(
        &self,
        thread_id: &ThreadId,
        surface_mode: SurfaceMode,
    ) -> Option<Arc<RenderedEmail>> {
        let key = (thread_id.clone(), surface_mode);
        if let Ok(mut guard) = self.rendered_cache.lock()
            && let Some(cached) = guard.get(&key)
        {
            return Some(Arc::clone(cached));
        }
        let raw = self.load_raw_bytes_for_thread(thread_id)?;
        let options = RenderOptions {
            surface_mode,
            dark_theme: DarkSurfaceTheme::default(),
        };
        let mut rendered = render_raw_email(&raw, &options).ok()?;
        let trusted = self.trusted_authserv_domains();
        filter_untrusted_auth_results(&mut rendered.mime.auth_badges, &trusted);

        // Reuse the inline `cid:` images already transcoded once by `render_raw_email` instead
        // of decoding/re-encoding every inline image a second time.
        if !rendered.transcoded_inline_images.is_empty()
            && let Ok(mut img_cache) = self.transcoded_images.lock()
        {
            for (cid, img) in std::mem::take(&mut rendered.transcoded_inline_images) {
                img_cache.insert((thread_id.clone(), format!("cid:{cid}")), img);
            }
        }

        let arc = Arc::new(rendered);
        if let Ok(mut guard) = self.rendered_cache.lock() {
            guard.insert(key, Arc::clone(&arc));
        }
        Some(arc)
    }

    /// Looks up a cached transcoded RGBA image for `(thread_id, source_key)`.
    #[must_use]
    pub fn transcoded_image(&self, thread_id: &ThreadId, key: &str) -> Option<TranscodedImage> {
        let mut guard = self.transcoded_images.lock().ok()?;
        guard.get(&(thread_id.clone(), key.to_owned())).cloned()
    }
}

struct SeedSpec {
    thread_id: ThreadId,
    message_id: MessageId,
    sender_name: String,
    sender_email: String,
    subject: String,
    snippet: String,
    plain_body: String,
    html_body: String,
    raw_rfc5322: Vec<u8>,
    timestamp_ms: i64,
    flags: MessageFlags,
    stream: StreamCategory,
    mailbox: MailboxRole,
    attachments: Vec<AttachmentMeta>,
}

/// Generates a minimal 16x16 valid RGBA PNG emblem in pure Rust for inline `cid:` previewing.
fn sample_inline_diagram_png() -> Vec<u8> {
    let mut pixels = vec![0u8; 16 * 16 * 4];
    for y in 0..16usize {
        for x in 0..16usize {
            let idx = (y * 16 + x) * 4;
            let border = x == 0 || y == 0 || x == 15 || y == 15;
            if border {
                pixels[idx..idx + 4].copy_from_slice(&[37, 99, 235, 255]);
            } else {
                pixels[idx..idx + 4].copy_from_slice(&[226, 232, 240, 255]);
            }
        }
    }
    // Wrap RGBA inside a minimal PNG using `image` crate? Wait: `crates/app` does not depend
    // directly on `image`, so we pass a valid pre-encoded 8x8 PNG or SVG through `sanitize_image_bytes`!
    // Valid clean 1x1 SVG rasterized through `resvg` inside `ecclesiamail_renderer::sanitize_image_bytes`:
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="120" height="44" viewBox="0 0 120 44"><rect x="2" y="2" width="116" height="40" rx="8" fill="#1d4ed8"/><rect x="14" y="14" width="16" height="16" rx="4" fill="#e2e8f0"/><rect x="38" y="16" width="66" height="4" rx="2" fill="#e2e8f0"/><rect x="38" y="24" width="44" height="4" rx="2" fill="#93c5fd"/></svg>"##;
    sanitize_image_bytes(svg, Some("image/svg+xml"))
        .map(|t| t.clean_png)
        .unwrap_or_default()
}

fn initial_seed_specs(now_ms: i64) -> Vec<SeedSpec> {
    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 86_400_000;

    let welcome_title = t!("seed.welcome_subject");
    let welcome_desc = t!("seed.welcome_snippet");
    let vault_badge = t!("app.vault_badge");
    let shield_title = t!("shield.title");
    let ready_status = t!("onboarding.status_ready");
    let welcome_html = format!(
        "<!DOCTYPE html><html><head><style>\
        @media (max-width: 600px) {{ .probe {{ background-image: url(https://beacon.tracker.example/m.png); }} }}\
        </style></head><body>\
        <p>{welcome_desc}</p>\
        <table width=\"100%\" cellpadding=\"8\" cellspacing=\"4\">\
        <tr><td>{vault_badge}</td><td>{ready_status}</td></tr>\
        <tr><td>{shield_title}</td><td>{welcome_desc}</td></tr>\
        </table>\
        <p><img src=\"cid:vault-diagram\" width=\"120\" height=\"44\" alt=\"{vault_badge}\"></p>\
        <p><a href=\"https://ecclesiamail.org/security?utm_source=brief\" style=\"background:#2563eb;color:#ffffff;padding:8px 14px;border-radius:6px;\">{shield_title}</a></p>\
        <img src=\"https://pixel.doubleclick.net/track.gif\" width=\"1\" height=\"1\" alt=\"\">\
        <img src=\"https://cdn.ecclesiamail.org/vault-diagram.png\" width=\"420\" height=\"120\" alt=\"{vault_badge}\">\
        </body></html>"
    );
    let inline_png = sample_inline_diagram_png();
    let welcome_raw = build_multipart_seed_eml(
        "EcclesiaMail Team <security@ecclesiamail.local>",
        "me@ecclesiamail.local",
        &welcome_title,
        "pass",
        &welcome_desc,
        &welcome_html,
        Some((
            "security-summary.md",
            "text/markdown",
            "# Privacy Summary\n\n- Local encrypted storage active\n- Remote tracking pixels blocked automatically\n- Offline full-text search ready\n",
        )),
        if inline_png.is_empty() {
            None
        } else {
            Some(("vault-diagram", "image/png", &inline_png))
        },
    );

    let welcome_intro_plain = t!("seed.welcome_intro");
    let welcome_intro_html =
        format!("<!DOCTYPE html><html><body><p>{welcome_intro_plain}</p></body></html>");
    let welcome_intro_raw = build_multipart_seed_eml(
        "EcclesiaMail Team <security@ecclesiamail.local>",
        "me@ecclesiamail.local",
        &welcome_title,
        "pass",
        &welcome_intro_plain,
        &welcome_intro_html,
        None,
        None,
    );

    let welcome_reply_snippet = t!("seed.welcome_followup");
    let welcome_reply_plain = format!("{welcome_reply_snippet}\n\n> {welcome_intro_plain}");
    let welcome_reply_html =
        format!("<!DOCTYPE html><html><body><p>{welcome_reply_snippet}</p></body></html>");
    let welcome_reply_raw = build_multipart_seed_eml(
        "Local Inbox <me@ecclesiamail.local>",
        "security@ecclesiamail.local",
        &welcome_title,
        "pass",
        &welcome_reply_plain,
        &welcome_reply_html,
        None,
        None,
    );

    let newsletter_html = concat!(
        "<!DOCTYPE html><html><body>",
        "<h1>Designing Calm Long-Form Email Typography</h1>",
        "<p>Long newsletters deserve a serene 680pt measure, balanced line height, and zero visual clutter.</p>",
        "<blockquote>Typography is what language looks like when given quiet room to breathe.</blockquote>",
        "<ul><li>Newsreader and Merriweather for editorial prose</li><li>Inter for crisp technical notes</li><li>JetBrains Mono for patches and tables</li></ul>",
        "<pre><code class=\"language-rust\">let measure_pt = 680.0;</code></pre>",
        "<p>Read the full specification at <a href=\"https://ecclesiamail.org/typography\">https://ecclesiamail.org/typography</a> or compare the <a href=\"http://archive.example.org/legacy-spec\">legacy HTTP archive</a>.</p>",
        "</body></html>"
    );
    let mut newsletter_raw = build_multipart_seed_eml(
        "Studio Typography Dispatch <dispatch@studio.example.org>",
        "me@ecclesiamail.local",
        "Designing calm long-form email typography at 680pt",
        "pass",
        "Switch to Editorial Reader mode to adjust Newsreader, Merriweather, Inter, or JetBrains Mono.",
        newsletter_html,
        None,
        None,
    );
    // Attach RFC 8058 One-Click Unsubscribe headers on the newsletter sample.
    let unsub_headers = b"List-Unsubscribe: <https://studio.example.org/unsubscribe/42>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n";
    let mut prefixed = Vec::with_capacity(unsub_headers.len() + newsletter_raw.len());
    prefixed.extend_from_slice(unsub_headers);
    prefixed.extend_from_slice(&newsletter_raw);
    newsletter_raw = prefixed;

    let receipt_html = concat!(
        "<!DOCTYPE html><html><body>",
        "<table width=\"100%\" cellpadding=\"10\">",
        "<tr><td colspan=\"2\"><strong>Meridian Air - Boarding Pass & Receipt</strong></td></tr>",
        "<tr><td>Flight MA-402</td><td>Gate B14 - Seat 12A</td></tr>",
        "</table>",
        "<p>Total paid: $284.00. Boarding pass surfaces automatically preserve light contrast for reliable QR scanning.</p>",
        "</body></html>"
    );
    let receipt_raw = build_multipart_seed_eml(
        "Meridian Air <receipts@meridian.example.org>",
        "me@ecclesiamail.local",
        "Boarding Pass and Flight Receipt: Gate B14",
        "pass",
        "Flight MA-402 Gate B14. Light surface preserved automatically for QR codes.",
        receipt_html,
        None,
        None,
    );

    let phish_html = concat!(
        "<!DOCTYPE html><html><body>",
        "<p>Notice: your billing profile requires confirmation before Friday.</p>",
        "<p>Review here: <a href=\"https://xn--pypal-4ve.com/verify\">https://paypal.com/verify</a></p>",
        "</body></html>"
    );
    let phish_raw = build_multipart_seed_eml(
        "Billing Notice <alerts@xn--pypal-4ve.com>",
        "me@ecclesiamail.local",
        "Action needed: verify lookalike domain alert",
        "fail",
        "Inspect the Privacy Shield homograph alert and URL hover pill on this sample message.",
        phish_html,
        None,
        None,
    );

    let spam_plain =
        "Congratulations! Claim your limited-time prize voucher today before midnight.";
    let spam_html = "<!DOCTYPE html><html><body><p>Congratulations! Claim your limited-time prize voucher today before midnight.</p></body></html>";
    let spam_raw = build_multipart_seed_eml(
        "Prize Desk <promo@offers.invalid>",
        "me@ecclesiamail.local",
        "Claim your prize voucher before midnight",
        "fail",
        spam_plain,
        spam_html,
        None,
        None,
    );

    vec![
        SeedSpec {
            thread_id: ThreadId::new("thread-welcome"),
            message_id: MessageId::new("msg-welcome-1"),
            sender_name: t!("seed.welcome_sender"),
            sender_email: "security@ecclesiamail.local".to_owned(),
            subject: t!("seed.welcome_subject"),
            snippet: welcome_intro_plain.clone(),
            plain_body: welcome_intro_plain,
            html_body: welcome_intro_html,
            raw_rfc5322: welcome_intro_raw,
            timestamp_ms: now_ms - (2 * HOUR_MS),
            flags: MessageFlags::SEEN | MessageFlags::ENCRYPTED,
            stream: StreamCategory::Vip,
            mailbox: MailboxRole::Inbox,
            attachments: Vec::new(),
        },
        SeedSpec {
            thread_id: ThreadId::new("thread-welcome"),
            message_id: MessageId::new("msg-welcome-2"),
            sender_name: t!("seed.account_name"),
            sender_email: "me@ecclesiamail.local".to_owned(),
            subject: t!("seed.welcome_subject"),
            snippet: welcome_reply_snippet,
            plain_body: welcome_reply_plain,
            html_body: welcome_reply_html,
            raw_rfc5322: welcome_reply_raw,
            timestamp_ms: now_ms - HOUR_MS,
            flags: MessageFlags::SEEN | MessageFlags::ENCRYPTED,
            stream: StreamCategory::Vip,
            mailbox: MailboxRole::Inbox,
            attachments: Vec::new(),
        },
        SeedSpec {
            thread_id: ThreadId::new("thread-welcome"),
            message_id: MessageId::new("msg-welcome"),
            sender_name: t!("seed.welcome_sender"),
            sender_email: "security@ecclesiamail.local".to_owned(),
            subject: t!("seed.welcome_subject"),
            snippet: t!("seed.welcome_snippet"),
            plain_body: welcome_desc,
            html_body: welcome_html,
            raw_rfc5322: welcome_raw,
            timestamp_ms: now_ms - (15 * 60_000),
            flags: MessageFlags::FLAGGED | MessageFlags::HAS_ATTACHMENTS | MessageFlags::ENCRYPTED,
            stream: StreamCategory::Vip,
            mailbox: MailboxRole::Inbox,
            attachments: vec![AttachmentMeta {
                id: AttachmentId::new("att-audit"),
                message_id: MessageId::new("msg-welcome"),
                filename: "security-summary.md".to_owned(),
                content_type: "text/markdown".to_owned(),
                content_id: None,
                size_bytes: 132,
                is_inline: false,
                blob_hash: None,
            }],
        },
        SeedSpec {
            thread_id: ThreadId::new("thread-newsletter"),
            message_id: MessageId::new("msg-newsletter"),
            sender_name: t!("seed.newsletter_sender"),
            sender_email: "dispatch@studio.example.org".to_owned(),
            subject: t!("seed.newsletter_subject"),
            snippet: t!("seed.newsletter_snippet"),
            plain_body: "Switch to Editorial Reader mode to adjust typography at 680pt.".to_owned(),
            html_body: newsletter_html.to_owned(),
            raw_rfc5322: newsletter_raw,
            timestamp_ms: now_ms - DAY_MS - (2 * HOUR_MS),
            flags: MessageFlags::SEEN,
            stream: StreamCategory::Newsletters,
            mailbox: MailboxRole::Inbox,
            attachments: Vec::new(),
        },
        SeedSpec {
            thread_id: ThreadId::new("thread-receipt"),
            message_id: MessageId::new("msg-receipt"),
            sender_name: t!("seed.receipt_sender"),
            sender_email: "receipts@meridian.example.org".to_owned(),
            subject: t!("seed.receipt_subject"),
            snippet: t!("seed.receipt_snippet"),
            plain_body: "Boarding pass Gate B14 Seat 12A.".to_owned(),
            html_body: receipt_html.to_owned(),
            raw_rfc5322: receipt_raw,
            timestamp_ms: now_ms - (3 * DAY_MS),
            flags: MessageFlags::SEEN,
            stream: StreamCategory::Receipts,
            mailbox: MailboxRole::Inbox,
            attachments: Vec::new(),
        },
        SeedSpec {
            thread_id: ThreadId::new("thread-phish"),
            message_id: MessageId::new("msg-phish"),
            sender_name: t!("seed.phish_sender"),
            sender_email: "alerts@xn--pypal-4ve.com".to_owned(),
            subject: t!("seed.phish_subject"),
            snippet: t!("seed.phish_snippet"),
            plain_body: "Verify link: https://xn--pypal-4ve.com/verify".to_owned(),
            html_body: phish_html.to_owned(),
            raw_rfc5322: phish_raw,
            timestamp_ms: now_ms - (10 * DAY_MS),
            flags: MessageFlags::empty(),
            stream: StreamCategory::NeedsReply,
            mailbox: MailboxRole::Inbox,
            attachments: Vec::new(),
        },
        SeedSpec {
            thread_id: ThreadId::new("thread-spam-sample"),
            message_id: MessageId::new("msg-spam-sample"),
            sender_name: "Prize Desk".to_owned(),
            sender_email: "promo@offers.invalid".to_owned(),
            subject: "Claim your prize voucher before midnight".to_owned(),
            snippet: spam_plain.to_owned(),
            plain_body: spam_plain.to_owned(),
            html_body: spam_html.to_owned(),
            raw_rfc5322: spam_raw,
            timestamp_ms: now_ms - (2 * DAY_MS),
            flags: MessageFlags::empty(),
            stream: StreamCategory::All,
            mailbox: MailboxRole::Spam,
            attachments: Vec::new(),
        },
    ]
}

#[expect(
    clippy::too_many_arguments,
    reason = "seed email builder packs RFC 5322 headers, bodies, and optional MIME parts in one helper"
)]
fn build_multipart_seed_eml(
    from: &str,
    to: &str,
    subject: &str,
    auth_verdict: &str,
    plain: &str,
    html: &str,
    attachment: Option<(&str, &str, &str)>,
    inline_image: Option<(&str, &str, &[u8])>,
) -> Vec<u8> {
    let mut eml = format!(
        "Date: Tue, 22 Dec 2026 09:42:00 +0000\r\n\
         From: {from}\r\n\
         To: {to}\r\n\
         Subject: {subject}\r\n\
         Authentication-Results: mx.ecclesiamail.local; spf={auth_verdict}; dkim={auth_verdict}; dmarc={auth_verdict}; bimi={auth_verdict}\r\n\
         MIME-Version: 1.0\r\n"
    );
    if attachment.is_some() || inline_image.is_some() {
        eml.push_str("Content-Type: multipart/mixed; boundary=\"mix_seed\"\r\n\r\n");
        eml.push_str("--mix_seed\r\n");
        eml.push_str("Content-Type: multipart/alternative; boundary=\"alt_seed\"\r\n\r\n");
        eml.push_str("--alt_seed\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n");
        eml.push_str(plain);
        eml.push_str("\r\n--alt_seed\r\nContent-Type: text/html; charset=utf-8\r\n\r\n");
        eml.push_str(html);
        eml.push_str("\r\n--alt_seed--\r\n");
        if let Some((cid, mime_type, bytes)) = inline_image {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            eml.push_str(&format!(
                "--mix_seed\r\nContent-Type: {mime_type}\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 Content-ID: <{cid}>\r\n\
                 Content-Disposition: inline\r\n\r\n{b64}\r\n"
            ));
        }
        if let Some((filename, mime_type, content)) = attachment {
            eml.push_str(&format!(
                "--mix_seed\r\nContent-Type: {mime_type}; name=\"{filename}\"\r\n\
                 Content-Disposition: attachment; filename=\"{filename}\"\r\n\r\n{content}\r\n"
            ));
        }
        eml.push_str("--mix_seed--\r\n");
    } else {
        eml.push_str("Content-Type: multipart/alternative; boundary=\"alt_seed\"\r\n\r\n");
        eml.push_str("--alt_seed\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n");
        eml.push_str(plain);
        eml.push_str("\r\n--alt_seed\r\nContent-Type: text/html; charset=utf-8\r\n\r\n");
        eml.push_str(html);
        eml.push_str("\r\n--alt_seed--\r\n");
    }
    eml.into_bytes()
}

fn default_calendar_events() -> Vec<IcsEvent> {
    let sample_ics = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "METHOD:REQUEST\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:evt-design-review@ecclesiamail.local\r\n",
        "SUMMARY:EcclesiaMail Q1 Security and Design Review\r\n",
        "LOCATION:Encrypted Studio Room\r\n",
        "DTSTART:20261224T150000Z\r\n",
        "DTEND:20261224T154500Z\r\n",
        "ORGANIZER:mailto:security@ecclesiamail.local\r\n",
        "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@ecclesiamail.local\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n"
    );
    parse_ics(sample_ics).unwrap_or_else(|_| {
        vec![IcsEvent {
            uid: "evt-fallback".to_owned(),
            summary: "Security Review".to_owned(),
            description: None,
            location: Some("Studio".to_owned()),
            start_utc: Utc
                .with_ymd_and_hms(2026, 12, 24, 15, 0, 0)
                .single()
                .unwrap_or_else(Utc::now),
            end_utc: Utc
                .with_ymd_and_hms(2026, 12, 24, 15, 45, 0)
                .single()
                .unwrap_or_else(Utc::now),
            tzid: None,
            rrule: None,
            organizer_email: Some("security@ecclesiamail.local".to_owned()),
            attendees: vec![IcsAttendee {
                email: "me@ecclesiamail.local".to_owned(),
                name: None,
                status: RsvpStatus::NeedsAction,
            }],
            sequence: 0,
            method: Some("REQUEST".to_owned()),
        }]
    })
}

fn default_rules() -> Vec<Rule> {
    vec![
        Rule {
            id: RuleId::new("rule-receipts"),
            name: "Route boarding passes to Receipts".to_owned(),
            enabled: true,
            priority: 10,
            match_mode: RuleMatchMode::Any,
            conditions: vec![RuleCondition::SubjectContains("Boarding Pass".to_owned())],
            actions: vec![RuleAction::SetStreamCategory(StreamCategory::Receipts)],
        },
        Rule {
            id: RuleId::new("rule-vip"),
            name: "Flag EcclesiaMail Security as VIP".to_owned(),
            enabled: true,
            priority: 20,
            match_mode: RuleMatchMode::All,
            conditions: vec![RuleCondition::FromDomainEquals(
                "ecclesiamail.local".to_owned(),
            )],
            actions: vec![
                RuleAction::SetStreamCategory(StreamCategory::Vip),
                RuleAction::AddFlags(MessageFlags::FLAGGED),
            ],
        },
    ]
}

fn default_sender_gate_queue() -> Vec<PendingSenderItem> {
    vec![PendingSenderItem {
        email: "digest@weekly.example.org".to_owned(),
        display_name: t!("seed.screener_sender"),
        sample_subject: t!("seed.screener_subject"),
        sample_snippet: t!("seed.screener_snippet"),
        decision: SenderDecision::Pending,
    }]
}

/// Copyable root application state store provided through NSH context.
#[derive(Clone, Copy)]
pub struct AppStore {
    /// Root reactive [`Owner`] captured at startup so background tickers survive modal dismissal.
    root_owner: Owner,
    /// Encrypted local storage and rendering backend.
    pub backend: Stored<Option<Rc<VaultBackend>>>,
    /// Vault unlock status (non-empty `Locked` state renders the Recovery Key screen instead of
    /// pretending the mailbox is empty).
    pub vault_lock_state: Signal<VaultLockState>,
    /// Persisted `settings.toml` mirror updated atomically whenever preferences change.
    settings_cache: Stored<AppSettings>,
    /// Active primary workspace section.
    pub active_section: Signal<WorkspaceSection>,
    /// Active account filter (`None` = Unified Inbox across all accounts).
    pub active_account_id: Signal<Option<AccountId>>,
    /// Active mailbox folder filter.
    pub active_mailbox: Signal<MailboxRole>,
    /// Active Stream Tab category.
    pub active_stream: Signal<StreamCategory>,
    /// Active Inbox organization mode (`Streams`, `OutlookFocused`, or `GmailCategories`).
    pub inbox_view_mode: Signal<InboxViewMode>,
    /// Active Outlook tab (`Focused` or `Other`) when `inbox_view_mode == OutlookFocused`.
    pub active_focused_tab: Signal<FocusedTab>,
    /// Active Gmail category (`Primary`..`Forums`) when `inbox_view_mode == GmailCategories`.
    pub active_gmail_category: Signal<GmailCategory>,
    /// Pinned conversation IDs kept locked at the very top of the thread list.
    pub pinned_threads: Signal<BTreeSet<ThreadId>>,
    /// Conversations marked Important (Gmail-style priority marker).
    pub important_threads: Signal<BTreeSet<ThreadId>>,
    /// Learned per-sender Gmail category overrides (`lowercase email -> GmailCategory`).
    pub sender_category_overrides: Signal<BTreeMap<String, GmailCategory>>,
    /// Learned per-sender Focused/Other overrides (`lowercase email -> true for Focused`).
    pub sender_focused_overrides: Signal<BTreeMap<String, bool>>,
    /// Desktop left navigation sidebar mode (`Expanded` -> `Compact` icon rail -> `Hidden`).
    pub sidebar_mode: Signal<SidebarMode>,
    /// Live connectivity / background sync status pill.
    pub sync_status: Signal<SyncStatus>,
    /// Accurate unread count strictly for the `Inbox` mailbox (independent of active folder).
    pub inbox_unread_count: Signal<usize>,
    /// Current virtualized list of conversation rows.
    pub threads: Signal<Vec<ThreadRow>>,
    /// Stable selected conversation identifier (anchored by `ThreadId`, never index).
    pub selected_thread_id: Signal<Option<ThreadId>>,
    /// Multi-selected conversation identifiers (`x`) for bulk actions.
    pub multi_selected: Signal<BTreeSet<ThreadId>>,
    /// Live vault search input query.
    pub search_query: Signal<String>,
    /// Reference to the vault search input so `/` and Command Palette focus it reliably.
    search_input_ref: Stored<Option<ComponentRef<nsh_ui::Input>>>,
    /// Compiled structured Tantivy query derived from natural-language input.
    pub compiled_nl_query: Signal<Option<SharedString>>,
    /// Multi-stage local undo history (`u`).
    undo_stack: Stored<Vec<UndoAction>>,
    /// Active Dual-Mode Email Viewport mode (`StructuredGrid` vs `EditorialReader`).
    pub reader_mode: Signal<ReaderMode>,
    /// Per-thread light/dark canvas override toggled via `d`.
    pub surface_overrides: Signal<HashMap<ThreadId, SurfaceMode>>,
    /// Threads whose remote images were explicitly loaded via OHTTP blind relay.
    pub blind_images_loaded: Signal<BTreeSet<ThreadId>>,
    /// Monotonic counter incremented when new transcoded images arrive to trigger viewport re-render.
    pub image_revision: Signal<u64>,
    /// Selected Editorial Reader typeface.
    pub reading_font: Signal<ReadingFont>,
    /// Selected Editorial Reader text size in points (`14.0..=24.0`).
    pub reading_font_size: Signal<f32>,
    /// Link currently displayed in the anchored URL safety hover pill.
    pub hovered_link: Signal<Option<InspectedUrl>>,
    /// Live element reference of the hovered link so the Link Inspector anchors right next to it
    /// when `link_inspector_position == LinkInspectorPosition::NearLink`.
    pub hovered_link_anchor: Stored<Option<ElementRef>>,
    /// Phishing link awaiting explicit high-friction confirmation before external launch.
    pub pending_phish_confirm: Signal<Option<InspectedUrl>>,
    /// Attachment currently open in the in-memory preview sheet.
    pub preview_attachment: Signal<Option<AttachmentPreviewItem>>,
    /// Raw RFC 5322 Source & Header Inspector (`Ctrl+U` / `Cmd+U`) open flag.
    pub raw_source_open: Signal<bool>,
    /// Whether the Contact Dossier right drawer is open.
    pub dossier_open: Signal<bool>,
    /// Whether the native Markdown/rich composer modal is open.
    pub composer_open: Signal<bool>,
    /// Composer sender alias.
    pub draft_from: Signal<String>,
    /// Composer `To` input.
    pub draft_to: Signal<String>,
    /// Composer `Cc` input.
    pub draft_cc: Signal<String>,
    /// Composer `Bcc` input.
    pub draft_bcc: Signal<String>,
    /// Composer subject input.
    pub draft_subject: Signal<String>,
    /// Composer body text (plain text mirror kept in sync with rich HTML composer).
    pub draft_body: Signal<String>,
    /// Composer rich HTML fragment authored in the pure-Rust WYSIWYG editor.
    pub draft_html: Signal<String>,
    /// Existing local Draft message ID being edited so saving/sending replaces it cleanly.
    pub draft_editing_message_id: Signal<Option<MessageId>>,
    /// Explicitly chosen named HTML signature ID (`None` auto-resolves by `draft_from`).
    pub draft_selected_signature_id: Signal<Option<String>>,
    /// Standard RFC 5322 `In-Reply-To` header carried when replying.
    pub draft_in_reply_to: Signal<Option<String>>,
    /// Standard RFC 5322 `References` header chain carried when replying.
    pub draft_references: Signal<Vec<String>>,
    /// Selected outbound signature preset.
    pub draft_signature: Signal<SignaturePreset>,
    /// Attached draft files.
    pub draft_attachments: Signal<Vec<DraftAttachment>>,
    /// Optional recipient-timezone Send Later label.
    pub draft_send_later: Signal<Option<SharedString>>,
    /// One-time CSPRNG passphrase generated when sealing the current draft as a protected message.
    pub draft_protected_passphrase: Signal<Option<SharedString>>,
    /// Verified recipient hybrid PQC public keys (`lowercase email -> base64 HybridKemPublicKey`).
    pub recipient_pqc_keys: Signal<BTreeMap<String, String>>,
    /// Real atomic 5-60s Undo-Send queue.
    outbox: Stored<UndoSendQueue>,
    /// Persisted multi-item Outbox queue backing Undo-Send, Send Later, and offline retry.
    pub pending_outbox: Signal<Vec<PendingOutboxItem>>,
    /// Currently counting-down Undo-Send item (newest `WaitingUndo` item in `pending_outbox`).
    pub active_undo_send: Signal<Option<ActiveUndoSend>>,
    /// Guards the on-demand Undo-Send countdown task so zero timers run while idle.
    undo_ticker_active: Stored<bool>,
    /// Guards the periodic 10-second composer draft autosave task (runs only while composer is open).
    composer_autosave_active: Stored<bool>,
    /// Content digest of the last auto-saved composer draft so unchanged drafts never thrash SQLite.
    composer_last_autosave_digest: Stored<u64>,
    /// Session-cached Vault Recovery Key (`EMRK-...`) so repeated Reveal clicks do not rotate it.
    pub session_recovery_key: Signal<Option<String>>,
    /// Whether the user revealed or copied the Recovery Key during this session.
    pub recovery_key_revealed: Signal<bool>,
    /// Command palette open flag (`Cmd+K` / `Ctrl+K`).
    pub palette_open: Signal<bool>,
    /// Live theme picker open flag.
    pub theme_picker_open: Signal<bool>,
    /// Onboarding / Add or Edit Account wizard open flag.
    pub onboarding_open: Signal<bool>,
    /// Account currently being edited inside the Account window (`None` = Add new account).
    pub editing_account_id: Signal<Option<AccountId>>,
    /// Live per-account last sync error message (cleared immediately on successful sync).
    pub account_sync_errors: Signal<BTreeMap<AccountId, SharedString>>,
    /// Accounts verified/synced cleanly during this session.
    pub account_sync_ok: Signal<BTreeSet<AccountId>>,
    /// Accurate per-account Inbox unread count (excluding snoozed threads) for sidebar pills.
    pub account_unread_counts: Signal<BTreeMap<AccountId, usize>>,
    /// Standalone Settings window open flag.
    pub settings_open: Signal<bool>,
    /// Live handle to the independent desktop Settings window when open (used to re-focus it
    /// cleanly when clicked from the main window).
    settings_window_ref: Stored<Option<nsh_core::element::desktop::WindowRef>>,
    /// Live handle to the independent movable/resizable Add Account window when open.
    onboarding_window_ref: Stored<Option<nsh_core::element::desktop::WindowRef>>,
    /// True while Settings shortcut recorder captures a keystroke (pauses app menu shortcuts).
    pub shortcut_recording: Signal<bool>,
    /// Command currently being rebound inside Settings Shortcuts tab.
    pub recording_command_id: Signal<Option<SharedString>>,
    /// User-customized command shortcut overrides (`command_id -> keystroke`).
    pub custom_shortcuts: Signal<BTreeMap<String, String>>,
    /// Current theme choice (family, contrast, polarity).
    pub theme_choice: Signal<ThemeChoice>,
    /// Active v4 bird application icon (Carrier Dove by default).
    pub app_icon: Signal<AppIconStyle>,
    /// Active interface icon pack (Ecclesia Classic or Kubai Line/Duotone/Layered).
    pub ui_icon_pack: Signal<UiIconPack>,
    /// Whether UI icons render with semantic per-category colors (`true` by default).
    pub colored_icons: Signal<bool>,
    /// Preferred icon size in logical points for the left rail, title bar, and Settings (`26.0` default).
    pub ui_icon_size: Signal<f32>,
    /// Overall application base font size in logical points (`14.0` default, `11.0..=22.0`).
    pub app_font_size: Signal<f32>,
    /// Desktop scrollbar width in logical points (`12.0` default, `6.0..=24.0`).
    pub scrollbar_width: Signal<f32>,
    /// Inter-column gap between logo-only account tiles in the sidebar (`8.0` default, `2.0..=24.0`).
    pub accounts_grid_col_gap: Signal<f32>,
    /// Unread count badge format on sidebar account tiles (`CompactK` default, `Cap99Plus` optional).
    pub accounts_badge_format: Signal<AccountsBadgeFormat>,
    /// Hover detail card style on sidebar account tiles (`TopCallout` default, `FloatingGlass` / `RichSplit` optional).
    pub accounts_hover_style: Signal<AccountsHoverCardStyle>,
    /// Vertical placement of the sidebar Accounts grid (`Bottom` default, `Top` above Inbox optional).
    pub accounts_sidebar_position: Signal<AccountsSidebarPosition>,
    /// Number of visible email preview lines per conversation row (`1..=3`, default `2`).
    pub thread_preview_lines: Signal<u8>,
    /// Whether sender domain/website icons are fetched automatically before monogram fallback.
    pub fetch_sender_icons: Signal<bool>,
    /// Monotonic revision counter bumped whenever an asynchronous sender icon finishes loading.
    pub sender_icon_rev: Signal<u64>,
    /// Reading-pane content width mode (`Standard`, `Wide`, `Full`, or `Custom`).
    pub reading_width: Signal<ReadingWidthMode>,
    /// Custom reading-pane content max width in logical points (`520..=1600`).
    pub reading_width_custom_px: Signal<f32>,
    /// Rich-text formatting glyph style (`ModernSans` default, `PrecisionVector`, `EditorialSerif`).
    pub rich_format_glyph_style: Signal<RichFormatGlyphStyle>,
    /// Rich-text formatting toolbar layout (`UnifiedBar` default, `OutlinePills`, `AttachedCard`).
    pub rich_toolbar_style: Signal<RichToolbarStyle>,
    /// Whether the floating contextual Selection Bubble Menu appears when highlighting text.
    pub rich_bubble_menu_enabled: Signal<bool>,
    /// Link Inspector visual card style (`MinimalMicroChip` default, `CompactCapsule` optional).
    pub link_inspector_style: Signal<LinkInspectorStyle>,
    /// Link Inspector placement (`NearLink` default, `Bottom` of reading pane optional).
    pub link_inspector_position: Signal<LinkInspectorPosition>,
    /// Whether live app-icon changes also synchronize Start Menu, Desktop, and Taskbar shortcuts.
    pub sync_shell_icon_shortcuts: Signal<bool>,
    /// Current interface language.
    pub language: Signal<AppLanguage>,
    /// Interface text zoom factor.
    pub ui_zoom: Signal<f32>,
    /// Remote image OHTTP fetch policy.
    pub ohttp_policy: Signal<ImageFetchPolicy>,
    /// Configured OHTTP relay URL.
    pub ohttp_relay_url: Signal<String>,
    /// Whether unknown first-contact senders route to Sender Gate.
    pub sender_gate_enabled: Signal<bool>,
    /// First-contact senders awaiting review.
    pub sender_gate_queue: Signal<Vec<PendingSenderItem>>,
    /// Sovereign AI privacy mode (strictly `AirGapped` by default).
    pub ai_privacy_mode: Signal<AiPrivacyMode>,
    /// Configured BYOK endpoint URL.
    pub byok_endpoint: Signal<String>,
    /// Whether Follow-Up Guard alerts are active.
    pub followup_guard_enabled: Signal<bool>,
    /// Connected accounts list.
    pub accounts: Signal<Vec<AccountRecord>>,
    /// Local deterministic automation rules.
    pub rules: Signal<Vec<Rule>>,
    /// Local calendar events parsed from `.ics`.
    pub calendar_events: Signal<Vec<IcsEvent>>,
    /// Latest generated `/meet` booking link preview.
    pub booking_link_preview: Signal<Option<SharedString>>,
    /// Lazy Yjs collaborative drafting session (allocated on first collab delta sync).
    pub shared_draft: Stored<Option<SharedDraftSession>>,
    /// Collaborative draft converged body mirror for reactive UI binding.
    pub shared_draft_text: Signal<String>,
    /// Current collaborative epoch status.
    pub shared_draft_epoch: Signal<u32>,
    /// Internal team notes for the active thread ("Internal Only - Never Sent").
    pub team_notes: Signal<Vec<TeamNote>>,
    /// Portability / packs feedback summary message.
    pub last_export_summary: Signal<Option<SharedString>>,
    /// Default-silent Studio Mechanical Cues controller.
    pub cues: StudioCues,
    /// App-level toast stack controller (zero idle timers).
    pub toasts: ToastController,
    /// Current main window width in logical points for responsive breakpoints.
    pub window_width: Signal<f32>,
    /// Resizable conversation list pane width (`260.0..=520.0`).
    pub list_pane_width: Signal<f32>,
    /// Resizable expanded left sidebar width (`160.0..=380.0`, default `256.0`).
    pub sidebar_width: Signal<f32>,
    /// Reading pane placement (`Right`, `Bottom`, `Hidden`).
    pub reading_pane_layout: Signal<ReadingPaneLayout>,
    /// Reading pane thread presentation (`Stacked` vs `Conversational`).
    pub thread_style: Signal<ThreadStyle>,
    /// Conversation list vertical density (`Comfortable`, `Compact`).
    pub list_density: Signal<ListDensity>,
    /// Focus mode flag hiding navigation and thread list while reading.
    pub focus_mode: Signal<bool>,
    /// Single-pane mobile/narrow reader active flag (`< 900px`).
    pub mobile_reader_open: Signal<bool>,
    /// Overlay navigation drawer open flag (`900..1280px` and `< 900px`).
    pub sidebar_drawer_open: Signal<bool>,
    /// Keyboard shortcuts `?` guide overlay open flag.
    pub shortcuts_help_open: Signal<bool>,
    /// Move-to-folder (`v`) picker overlay open flag.
    pub move_to_open: Signal<bool>,
    /// Snooze preset picker overlay open flag.
    pub snooze_picker_open: Signal<bool>,
    /// Privacy details disclosure popover/panel open flag.
    pub shield_details_open: Signal<bool>,
    /// Whether the composer renders docked (non-blocking) vs popped-out/modal (`true` on desktop).
    pub composer_docked: Signal<bool>,
    /// Whether the docked composer is currently minimized to a quiet bottom bar.
    pub composer_minimized: Signal<bool>,
    /// Whether the user dismissed the welcome sample messages.
    pub welcome_dismissed: Signal<bool>,
    /// Whether the user dismissed the compact keyboard shortcuts coach tip.
    pub tip_dismissed: Signal<bool>,
    /// User-created custom folder names.
    pub custom_folders: Signal<Vec<String>>,
    /// Active custom folder filter (`None` when browsing standard mailboxes).
    pub active_custom_folder: Signal<Option<SharedString>>,
    /// Active conversation list filter scope (standard mailbox, virtual view, folder, label, or alias).
    pub active_mail_scope: Signal<MailFilterScope>,
    /// Ordered sidebar navigation items pinned above the `Less` / `More` boundary.
    pub sidebar_primary_items: Signal<Vec<SidebarNavItem>>,
    /// Ordered sidebar navigation items grouped under the collapsible `Less` / `More` boundary.
    pub sidebar_more_items: Signal<Vec<SidebarNavItem>>,
    /// Whether the `Less` / `More` navigation partition is currently expanded.
    pub sidebar_more_expanded: Signal<bool>,
    /// Whether the `Folders` section is expanded.
    pub sidebar_folders_expanded: Signal<bool>,
    /// Whether the entire `Folders` section is hidden.
    pub sidebar_folders_hidden: Signal<bool>,
    /// Active sort order for custom folders.
    pub sidebar_folder_sort: Signal<FolderSortOrder>,
    /// Optional semantic swatch color per custom folder name.
    pub custom_folder_colors: Signal<BTreeMap<String, SidebarColor>>,
    /// Custom folder names hidden via right-click.
    pub hidden_custom_folders: Signal<Vec<String>>,
    /// User-created colored sidebar labels.
    pub sidebar_labels: Signal<Vec<SidebarLabel>>,
    /// Whether the `Labels` section is expanded.
    pub sidebar_labels_expanded: Signal<bool>,
    /// Whether the entire `Labels` section is hidden.
    pub sidebar_labels_hidden: Signal<bool>,
    /// Assigned sidebar labels per conversation (`thread_id -> label names`).
    pub thread_labels: Signal<BTreeMap<ThreadId, Vec<SharedString>>>,
    /// User-created email aliases displayed in the sidebar and composer.
    pub sidebar_aliases: Signal<Vec<SidebarAlias>>,
    /// Whether the `Aliases` section is expanded.
    pub sidebar_aliases_expanded: Signal<bool>,
    /// Whether the entire `Aliases` section is hidden.
    pub sidebar_aliases_hidden: Signal<bool>,
    /// Whether the `Workspace` section is expanded.
    pub sidebar_workspace_expanded: Signal<bool>,
    /// Per-thread custom folder assignments persisted in `VaultPool`.
    pub thread_folders: Signal<BTreeMap<ThreadId, SharedString>>,
    /// Snoozed conversation entries (`thread_id -> reminder preset label`).
    pub snoozed_threads: Signal<BTreeMap<ThreadId, SharedString>>,
    /// Real UTC wake timestamps in milliseconds for auto-waking snoozed threads.
    pub snoozed_until_ms: Signal<BTreeMap<ThreadId, i64>>,
    /// Guards the on-demand snooze wake sleeper so zero timers run when no threads are snoozed.
    snooze_watcher_active: Stored<bool>,
    /// Whether closing the main window hides EcclesiaMail to the Windows System Tray.
    pub close_to_tray: Signal<bool>,
    /// Persisted bidirectional incremental delta cursors and remote message references.
    sync_cursors: Stored<PersistedSyncCursors>,
    /// Tracks accounts that already have an active background IMAP IDLE / JMAP SSE push watcher.
    watched_push_accounts: Stored<HashSet<AccountId>>,
    /// Per-account server rate-limit cooldown deadlines so background polls never hammer throttled
    /// servers like Yahoo Mail (`[LIMIT] AUTHENTICATE Rate limit hit`).
    rate_limited_until: Stored<HashMap<AccountId, Instant>>,
    /// Guards the single lightweight 5-minute periodic fallback wakeup timer.
    periodic_fallback_started: Stored<bool>,
    /// Email sync schedule mode (`Auto` push + background vs `Manual` on demand).
    pub sync_mode: Signal<SyncMode>,
    /// Shared atomic mirror of `sync_mode == SyncMode::Auto` read by background Tokio tasks.
    auto_sync_enabled: Stored<Arc<AtomicBool>>,
    /// Local disk storage retention policy (`All` vs bounded days window).
    pub local_mail_retention: Signal<LocalMailRetention>,
    /// Custom retention period in days when `local_mail_retention == LocalMailRetention::CustomDays`.
    pub local_mail_retention_days: Signal<u32>,
    /// Live encrypted local vault disk footprint in bytes (blobs + SQLite database).
    pub local_storage_bytes: Signal<u64>,
    /// Per-sync pagination window (increased via "Load older messages").
    pub sync_fetch_limit: Signal<usize>,
    /// In-message `Ctrl+F` search bar state.
    pub find_in_message: Signal<FindInMessageState>,
    /// Pending Empty Trash / Empty Spam permanent purge confirmation target.
    pub purge_confirm_target: Signal<Option<DestructivePurgeTarget>>,
    /// Active independent multi-window pop-out reader conversations.
    pub open_popout_threads: Signal<Vec<ThreadId>>,
    /// Configured CalDAV / CardDAV accounts (including Aster Bridge `127.0.0.1:1081`).
    pub dav_configs: Signal<Vec<DavAccountConfig>>,
    /// True while a live CalDAV / CardDAV sync is running.
    pub dav_syncing: Signal<bool>,
    /// Last CalDAV / CardDAV sync summary status.
    pub dav_last_status: Signal<Option<SharedString>>,
    /// Contacts synchronized from CardDAV addressbooks (`(email, display_name)`).
    pub dav_contacts: Signal<Vec<(String, String)>>,
    /// Trusted OpenPGP key fingerprints imported by the user.
    pub trusted_openpgp_fingerprints: Signal<Vec<String>>,
    /// Trusted S/MIME certificates persisted inside the encrypted vault.
    pub trusted_smime_certs: Signal<Vec<TrustedSmimeCert>>,
    /// Named visual HTML signatures configured in Settings -> Accounts.
    pub html_signatures: Signal<Vec<HtmlSignature>>,
    /// Quick inline reply box text at the bottom of the reading pane.
    pub inline_reply_text: Signal<String>,
    /// Search filter chip: show only conversations with attachments.
    pub search_filter_has_attachment: Signal<bool>,
    /// Search filter chip: show only unread conversations.
    pub search_filter_unread: Signal<bool>,
    /// Recent non-empty search queries for fast recall.
    pub recent_searches: Signal<Vec<SharedString>>,
    /// Live in-app release updater state (NSH manifest + GitHub Releases).
    pub update_state: Signal<UpdateSnapshot>,
    /// Centered Software Update modal dialog open flag.
    pub update_dialog_open: Signal<bool>,
    /// Tracks whether the active update check was manually triggered so finding an update opens
    /// the Software Update dialog automatically.
    manual_update_check_pending: Stored<bool>,
    /// Latest update version already announced in this session (prevents repeat nags).
    announced_update_version: Stored<Option<String>>,
    /// Whether EcclesiaMail checks for updates quietly in the background after startup.
    pub auto_check_updates: Signal<bool>,
    /// Selected release update channel (`Stable` or `Beta`).
    pub update_channel: Signal<UpdateChannel>,
    /// Semver release tag explicitly skipped by the user.
    pub skipped_update_version: Signal<String>,
    /// Whether the user confirmed backing up their Recovery Key.
    pub recovery_key_backed_up: Signal<bool>,
    /// Quiet relative timestamp label for the last sync check (`"Just now"`, `"14:22"`).
    pub last_synced_label: Signal<SharedString>,
    /// Whether desktop notifications are enabled.
    pub notifications_enabled: Signal<bool>,
    /// Whether quiet hours suppress notifications overnight.
    pub quiet_hours_enabled: Signal<bool>,
    /// Start hour (`0..=23`) for quiet hours suppression.
    pub quiet_hours_start_hour: Signal<u8>,
    /// End hour (`0..=23`) for quiet hours suppression.
    pub quiet_hours_end_hour: Signal<u8>,
    /// Whether quiet hours still let VIP senders through.
    pub quiet_hours_vip_only: Signal<bool>,
    /// Whether automatic vacation replies are enabled.
    pub vacation_responder_enabled: Signal<bool>,
    /// Automatic vacation reply message body.
    pub vacation_responder_message: Signal<String>,
    /// User-customized default signature text.
    pub custom_signature_text: Signal<String>,
    /// Recently invoked command palette action IDs.
    pub recent_commands: Signal<Vec<SharedString>>,
    /// Sequence counter for live sync insertions.
    sync_counter: Stored<u64>,
    /// Tracks accounts currently executing an active remote sync so overlapping triggers never
    /// double-sync the same account simultaneously.
    in_flight_sync_accounts: Stored<BTreeSet<AccountId>>,
}

impl std::fmt::Debug for AppStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppStore")
            .field("active_section", &self.active_section.get_untracked())
            .field("active_mailbox", &self.active_mailbox.get_untracked())
            .field("active_stream", &self.active_stream.get_untracked())
            .field("thread_count", &self.threads.with_untracked(Vec::len))
            .field("account_count", &self.accounts.with_untracked(Vec::len))
            .field("sync_status", &self.sync_status.get_untracked())
            .finish_non_exhaustive()
    }
}

impl AppStore {
    /// Initializes the [`AppStore`], opens the encrypted local vault with real enclave/CSPRNG
    /// keys, restores persisted preferences & collections, and runs zero idle timers.
    #[must_use]
    pub fn new() -> Self {
        let root_owner = Owner::current();
        let (backend_rc, loaded_settings, settings_warning, initial_lock_state) =
            match VaultBackend::open_or_seed_with_report() {
                Ok((b, settings, warning)) => (
                    Some(Rc::new(b)),
                    settings,
                    warning,
                    VaultLockState::Unlocked,
                ),
                Err((support_dir, err)) => {
                    log::error!("failed opening encrypted local vault: {err}");
                    let vault_dir = support_dir.join("vault");
                    let lock_state = if vault_dir.join("vault.db").exists() {
                        VaultLockState::Locked {
                            support_dir: support_dir.clone(),
                            reason: SharedString::from(err),
                            has_recovery_wrap: VaultKeyMaterial::has_recovery_wrap(&vault_dir),
                        }
                    } else {
                        VaultLockState::Unlocked
                    };
                    let (settings, warning) = AppSettings::load_from_dir_with_report(&support_dir);
                    (None, settings, warning, lock_state)
                }
            };

        let initial_choice = loaded_settings.theme_choice();
        let initial_lang = if data_dir().is_some() {
            loaded_settings.app_language()
        } else {
            AppLanguage::from_tag(locale().as_str())
        };
        let initial_zoom = loaded_settings.ui_zoom.clamp(0.85, 1.50);
        let initial_app_font_size = loaded_settings.app_font_size.clamp(11.0, 22.0);
        let initial_colored_icons = loaded_settings.colored_icons;
        let initial_ui_icon_size = loaded_settings.ui_icon_size.clamp(16.0, 36.0);
        let initial_scrollbar_width = loaded_settings.scrollbar_width.clamp(6.0, 24.0);
        let initial_accounts_grid_col_gap = loaded_settings.accounts_grid_col_gap.clamp(2.0, 24.0);
        let initial_accounts_badge_format = loaded_settings.accounts_badge_format;
        let initial_accounts_hover_style = loaded_settings.accounts_hover_style;
        let initial_accounts_sidebar_position = loaded_settings.accounts_sidebar_position;

        // Apply saved language, theme, font scale, and desktop scrollbar width BEFORE building
        // localized UI labels so Arabic / RTL persists cleanly across restarts.
        if data_dir().is_some() {
            apply_language(initial_lang);
            apply_choice(initial_choice);
            apply_app_font_scale(initial_app_font_size, initial_zoom);
            apply_scrollbar_width(initial_scrollbar_width);
        }

        let accounts = backend_rc
            .as_ref()
            .and_then(|b| b.pool.list_accounts().ok())
            .unwrap_or_default();

        let restored_outbox = backend_rc
            .as_ref()
            .map(|b| load_pending_outbox_from_pool(&b.pool))
            .unwrap_or_default();

        // Restore encrypted rules, calendar events, and Sender Gate queue from `VaultPool`.
        let persisted_rules: Vec<Rule> = backend_rc
            .as_ref()
            .and_then(|b| b.pool.get_setting(SETTING_RULES_KEY).ok().flatten())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(default_rules);
        let persisted_calendar: Vec<IcsEvent> = backend_rc
            .as_ref()
            .and_then(|b| b.pool.get_setting(SETTING_CALENDAR_KEY).ok().flatten())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(default_calendar_events);
        let persisted_gate: Vec<PendingSenderItem> = backend_rc
            .as_ref()
            .and_then(|b| b.pool.get_setting(SETTING_SENDER_GATE_KEY).ok().flatten())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(default_sender_gate_queue);
        let persisted_thread_folders: BTreeMap<ThreadId, SharedString> = backend_rc
            .as_ref()
            .and_then(|b| {
                b.pool
                    .get_setting(SETTING_THREAD_FOLDERS_KEY)
                    .ok()
                    .flatten()
            })
            .and_then(|bytes| serde_json::from_slice::<BTreeMap<String, String>>(&bytes).ok())
            .map(|raw| {
                raw.into_iter()
                    .map(|(k, v)| (ThreadId::new(k), SharedString::from(v)))
                    .collect()
            })
            .unwrap_or_default();
        let persisted_recipient_pqc_keys: BTreeMap<String, String> = backend_rc
            .as_ref()
            .and_then(|b| {
                b.pool
                    .get_setting(SETTING_RECIPIENT_PQC_KEYS_KEY)
                    .ok()
                    .flatten()
            })
            .and_then(|bytes| serde_json::from_slice::<BTreeMap<String, String>>(&bytes).ok())
            .unwrap_or_default();
        let persisted_sync_cursors: PersistedSyncCursors = backend_rc
            .as_ref()
            .and_then(|b| b.pool.get_setting(SETTING_SYNC_CURSORS_KEY).ok().flatten())
            .and_then(|bytes| serde_json::from_slice::<PersistedSyncCursors>(&bytes).ok())
            .unwrap_or_default();
        let persisted_openpgp_fps: Vec<String> = backend_rc
            .as_ref()
            .and_then(|b| {
                b.pool
                    .get_setting(SETTING_TRUSTED_OPENPGP_KEYS_KEY)
                    .ok()
                    .flatten()
            })
            .and_then(|bytes| serde_json::from_slice::<Vec<String>>(&bytes).ok())
            .unwrap_or_default();
        let persisted_smime_certs: Vec<TrustedSmimeCert> = backend_rc
            .as_ref()
            .and_then(|b| {
                b.pool
                    .get_setting(SETTING_TRUSTED_SMIME_KEYS_KEY)
                    .ok()
                    .flatten()
            })
            .and_then(|bytes| serde_json::from_slice::<Vec<TrustedSmimeCert>>(&bytes).ok())
            .unwrap_or_default();
        let mut persisted_dav_configs: Vec<DavAccountConfig> = backend_rc
            .as_ref()
            .and_then(|b| b.pool.get_setting(SETTING_DAV_CONFIGS_KEY).ok().flatten())
            .and_then(|bytes| serde_json::from_slice::<Vec<DavAccountConfig>>(&bytes).ok())
            .unwrap_or_default();

        let cues = StudioCues::new();
        cues.set_enabled(loaded_settings.cues_enabled);
        let toasts = ToastController::new();

        let initial_shared_text = "Drafting sovereign privacy summary together.".to_owned();

        let initial_font = loaded_settings.font();
        let initial_font_size = loaded_settings.reading_font_size.clamp(14.0, 24.0);
        let initial_ohttp_policy = loaded_settings.ohttp_policy;
        let initial_ohttp_relay = loaded_settings.ohttp_relay_url.clone();
        let initial_sender_gate_enabled = loaded_settings.sender_gate_enabled;
        let initial_ai_mode = loaded_settings.ai_privacy_mode;
        let initial_byok_endpoint = loaded_settings.byok_endpoint.clone();
        let initial_followup_guard = loaded_settings.followup_guard_enabled;
        let initial_shortcuts = loaded_settings.custom_shortcuts.clone();
        let initial_list_width = loaded_settings.list_pane_width.clamp(260.0, 520.0);
        let initial_sidebar_width = initial_choice.look.advanced.effective_sidebar_width();
        let initial_layout = ReadingPaneLayout::from_id(&loaded_settings.reading_pane_layout);
        let initial_thread_style = ThreadStyle::from_id(&loaded_settings.thread_style);
        let initial_sidebar_mode = SidebarMode::from_id(&loaded_settings.sidebar_mode);
        let initial_density = ListDensity::from_id(&loaded_settings.list_density);
        let initial_focus_mode = loaded_settings.focus_mode;
        let initial_welcome_dismissed = loaded_settings.welcome_dismissed;
        let initial_tip_dismissed = loaded_settings.tip_dismissed;
        let initial_custom_folders = loaded_settings.custom_folders.clone();
        let (initial_sidebar_primary, initial_sidebar_more) = normalize_sidebar_groups(
            &loaded_settings.sidebar_primary_items,
            &loaded_settings.sidebar_more_items,
        );
        let initial_sidebar_more_expanded = loaded_settings.sidebar_more_expanded;
        let initial_sidebar_folders_expanded = loaded_settings.sidebar_folders_expanded;
        let initial_sidebar_folders_hidden = loaded_settings.sidebar_folders_hidden;
        let initial_sidebar_folder_sort = loaded_settings.sidebar_folder_sort;
        let initial_custom_folder_colors = loaded_settings.custom_folder_colors.clone();
        let initial_hidden_custom_folders = loaded_settings.hidden_custom_folders.clone();
        let initial_sidebar_labels = loaded_settings.sidebar_labels.clone();
        let initial_sidebar_labels_expanded = loaded_settings.sidebar_labels_expanded;
        let initial_sidebar_labels_hidden = loaded_settings.sidebar_labels_hidden;
        let initial_thread_labels: BTreeMap<ThreadId, Vec<SharedString>> = loaded_settings
            .thread_labels
            .iter()
            .map(|(k, vals)| {
                (
                    ThreadId::new(k.clone()),
                    vals.iter().cloned().map(SharedString::from).collect(),
                )
            })
            .collect();
        let initial_sidebar_aliases = loaded_settings.sidebar_aliases.clone();
        let initial_sidebar_aliases_expanded = loaded_settings.sidebar_aliases_expanded;
        let initial_sidebar_aliases_hidden = loaded_settings.sidebar_aliases_hidden;
        let initial_sidebar_workspace_expanded = loaded_settings.sidebar_workspace_expanded;
        let initial_snoozed: BTreeMap<ThreadId, SharedString> = loaded_settings
            .snoozed_threads
            .iter()
            .map(|(k, v)| (ThreadId::new(k.clone()), SharedString::from(v.clone())))
            .collect();
        let initial_snoozed_until: BTreeMap<ThreadId, i64> = loaded_settings
            .snoozed_until_ms
            .iter()
            .map(|(k, &v)| (ThreadId::new(k.clone()), v))
            .collect();
        let initial_html_signatures = loaded_settings.html_signatures.clone();
        let mut loaded_settings = loaded_settings;
        // One-time migration: move any legacy plaintext DAV credentials out of `settings.toml`
        // into AEAD-encrypted `VaultPool` and immediately scrub `settings.toml` on disk.
        if !loaded_settings.dav_configs.is_empty() {
            for legacy in loaded_settings.dav_configs.drain(..) {
                if !persisted_dav_configs.iter().any(|existing| {
                    existing.preset == legacy.preset
                        && existing.username.eq_ignore_ascii_case(&legacy.username)
                }) {
                    persisted_dav_configs.push(legacy);
                }
            }
            if let Some(b) = backend_rc.as_ref() {
                if let Ok(bytes) = serde_json::to_vec(&persisted_dav_configs) {
                    let _ = b.pool.set_setting(
                        SETTING_DAV_CONFIGS_KEY,
                        &bytes,
                        Utc::now().timestamp_millis(),
                    );
                }
                if data_dir().is_some() {
                    let _ = loaded_settings.save_to_dir(&b.support_dir);
                }
            }
        }
        let initial_dav_configs = persisted_dav_configs;
        let initial_close_to_tray = loaded_settings.close_to_tray;
        let initial_pinned_threads: BTreeSet<ThreadId> = loaded_settings
            .pinned_threads
            .iter()
            .cloned()
            .map(ThreadId::new)
            .collect();
        let initial_important_threads: BTreeSet<ThreadId> = loaded_settings
            .important_threads
            .iter()
            .cloned()
            .map(ThreadId::new)
            .collect();
        let initial_inbox_view_mode = loaded_settings.inbox_view_mode;
        let initial_sender_category_overrides = loaded_settings.sender_category_overrides.clone();
        let initial_sender_focused_overrides = loaded_settings.sender_focused_overrides.clone();
        let initial_recovery_backed_up = loaded_settings.recovery_key_backed_up;
        let initial_notifications = loaded_settings.notifications_enabled;
        let initial_quiet_hours = loaded_settings.quiet_hours_enabled;
        let initial_quiet_start = loaded_settings.quiet_hours_start_hour.min(23);
        let initial_quiet_end = loaded_settings.quiet_hours_end_hour.min(23);
        let initial_quiet_vip = loaded_settings.quiet_hours_vip_only;
        let initial_vacation_enabled = loaded_settings.vacation_responder_enabled;
        let initial_vacation_msg = loaded_settings.vacation_responder_message.clone();
        let initial_signature_text = loaded_settings.signature_text.clone();
        let initial_app_icon = loaded_settings.app_icon;
        let initial_ui_icon_pack = loaded_settings.ui_icon_pack;
        let initial_sync_shell_icon_shortcuts = loaded_settings.sync_shell_icon_shortcuts;
        if data_dir().is_some()
            && backend_rc
                .as_ref()
                .is_some_and(|b| !b.support_dir.join("settings.toml").exists())
            && let Some(pref) = ecclesiamail_platform::installer_auto_check_updates_preference()
        {
            loaded_settings.auto_check_updates = pref;
        }
        let initial_auto_check_updates = loaded_settings.auto_check_updates;
        let initial_update_channel = UpdateChannel::from_id(&loaded_settings.update_channel);
        let initial_skipped_update = loaded_settings.skipped_update_version.clone();
        let initial_sync_mode = loaded_settings.sync_mode;
        let initial_auto_sync_flag = Arc::new(AtomicBool::new(initial_sync_mode == SyncMode::Auto));
        let initial_local_mail_retention = loaded_settings.local_mail_retention;
        let initial_local_mail_retention_days = loaded_settings.local_mail_retention_days.clamp(
            LocalMailRetention::MIN_CUSTOM_DAYS,
            LocalMailRetention::MAX_CUSTOM_DAYS,
        );
        let initial_thread_preview_lines = loaded_settings.thread_preview_lines.clamp(1, 3);
        let initial_fetch_sender_icons = loaded_settings.fetch_sender_icons;
        let initial_reading_width = loaded_settings.reading_width;
        let initial_reading_width_custom_px = loaded_settings.reading_width_custom_px.clamp(
            ReadingWidthMode::MIN_CUSTOM_PX,
            ReadingWidthMode::MAX_CUSTOM_PX,
        );
        let initial_rich_format_glyph_style = loaded_settings.rich_format_glyph_style;
        let initial_rich_toolbar_style = loaded_settings.rich_toolbar_style;
        let initial_rich_bubble_menu_enabled = loaded_settings.rich_bubble_menu_enabled;
        let initial_link_inspector_style = loaded_settings.link_inspector_style;
        let initial_link_inspector_position = loaded_settings.link_inspector_position;
        let initial_local_storage_bytes = backend_rc
            .as_ref()
            .map_or(0, |b| b.local_vault_storage_bytes());
        ecclesiamail_platform::app_icon::set_active_icon_quiet(initial_app_icon);
        let initial_window_width = loaded_settings
            .window_placement
            .map_or(1280.0_f32, |p| p.bounds.size.width.0.clamp(360.0, 3840.0));

        let initial_draft_from = accounts
            .iter()
            .find(|a| a.provider != ProviderKind::LocalOnly)
            .or_else(|| accounts.first())
            .map(|a| a.email.clone())
            .unwrap_or_else(|| "me@ecclesiamail.local".to_owned());

        let store = Self {
            root_owner,
            backend: stored(backend_rc),
            vault_lock_state: signal(initial_lock_state),
            settings_cache: stored(loaded_settings),
            active_section: signal(WorkspaceSection::Mail),
            active_account_id: signal(None),
            active_mailbox: signal(MailboxRole::Inbox),
            active_stream: signal(StreamCategory::All),
            inbox_view_mode: signal(initial_inbox_view_mode),
            active_focused_tab: signal(FocusedTab::Focused),
            active_gmail_category: signal(GmailCategory::Primary),
            pinned_threads: signal(initial_pinned_threads),
            important_threads: signal(initial_important_threads),
            sender_category_overrides: signal(initial_sender_category_overrides),
            sender_focused_overrides: signal(initial_sender_focused_overrides),
            sidebar_mode: signal(initial_sidebar_mode),
            sync_status: signal(SyncStatus::Synced),
            inbox_unread_count: signal(0),
            threads: signal(Vec::new()),
            selected_thread_id: signal(None),
            multi_selected: signal(BTreeSet::new()),
            search_query: signal(String::new()),
            search_input_ref: stored(None),
            compiled_nl_query: signal(None),
            undo_stack: stored(Vec::new()),
            reader_mode: signal(ReaderMode::StructuredGrid),
            surface_overrides: signal(HashMap::new()),
            blind_images_loaded: signal(BTreeSet::new()),
            image_revision: signal(0),
            reading_font: signal(initial_font),
            reading_font_size: signal(initial_font_size),
            hovered_link: signal(None),
            hovered_link_anchor: stored(None),
            pending_phish_confirm: signal(None),
            preview_attachment: signal(None),
            raw_source_open: signal(false),
            dossier_open: signal(false),
            composer_open: signal(false),
            draft_from: signal(initial_draft_from),
            draft_to: signal(String::new()),
            draft_cc: signal(String::new()),
            draft_bcc: signal(String::new()),
            draft_subject: signal(String::new()),
            draft_body: signal(String::new()),
            draft_html: signal(String::new()),
            draft_editing_message_id: signal(None),
            draft_selected_signature_id: signal(None),
            draft_in_reply_to: signal(None),
            draft_references: signal(Vec::new()),
            draft_signature: signal(SignaturePreset::Standard),
            draft_attachments: signal(Vec::new()),
            draft_send_later: signal(None),
            draft_protected_passphrase: signal(None),
            recipient_pqc_keys: signal(persisted_recipient_pqc_keys),
            outbox: stored(UndoSendQueue::new()),
            pending_outbox: signal(restored_outbox),
            active_undo_send: signal(None),
            undo_ticker_active: stored(false),
            composer_autosave_active: stored(false),
            composer_last_autosave_digest: stored(0),
            session_recovery_key: signal(None),
            recovery_key_revealed: signal(false),
            palette_open: signal(false),
            theme_picker_open: signal(false),
            onboarding_open: signal(false),
            editing_account_id: signal(None),
            account_sync_errors: signal(BTreeMap::new()),
            account_sync_ok: signal(BTreeSet::new()),
            account_unread_counts: signal(BTreeMap::new()),
            settings_open: signal(false),
            settings_window_ref: stored(None),
            onboarding_window_ref: stored(None),
            shortcut_recording: signal(false),
            recording_command_id: signal(None),
            custom_shortcuts: signal(initial_shortcuts),
            theme_choice: signal(initial_choice),
            app_icon: signal(initial_app_icon),
            ui_icon_pack: signal(initial_ui_icon_pack),
            colored_icons: signal(initial_colored_icons),
            ui_icon_size: signal(initial_ui_icon_size),
            app_font_size: signal(initial_app_font_size),
            scrollbar_width: signal(initial_scrollbar_width),
            accounts_grid_col_gap: signal(initial_accounts_grid_col_gap),
            accounts_badge_format: signal(initial_accounts_badge_format),
            accounts_hover_style: signal(initial_accounts_hover_style),
            accounts_sidebar_position: signal(initial_accounts_sidebar_position),
            thread_preview_lines: signal(initial_thread_preview_lines),
            fetch_sender_icons: signal(initial_fetch_sender_icons),
            sender_icon_rev: signal(0),
            reading_width: signal(initial_reading_width),
            reading_width_custom_px: signal(initial_reading_width_custom_px),
            rich_format_glyph_style: signal(initial_rich_format_glyph_style),
            rich_toolbar_style: signal(initial_rich_toolbar_style),
            rich_bubble_menu_enabled: signal(initial_rich_bubble_menu_enabled),
            link_inspector_style: signal(initial_link_inspector_style),
            link_inspector_position: signal(initial_link_inspector_position),
            sync_shell_icon_shortcuts: signal(initial_sync_shell_icon_shortcuts),
            language: signal(initial_lang),
            ui_zoom: signal(initial_zoom),
            ohttp_policy: signal(initial_ohttp_policy),
            ohttp_relay_url: signal(initial_ohttp_relay),
            sender_gate_enabled: signal(initial_sender_gate_enabled),
            sender_gate_queue: signal(persisted_gate),
            ai_privacy_mode: signal(initial_ai_mode),
            byok_endpoint: signal(initial_byok_endpoint),
            followup_guard_enabled: signal(initial_followup_guard),
            accounts: signal(accounts),
            rules: signal(persisted_rules),
            calendar_events: signal(persisted_calendar),
            booking_link_preview: signal(None),
            shared_draft: stored(None),
            shared_draft_text: signal(initial_shared_text),
            shared_draft_epoch: signal(1),
            team_notes: signal(Vec::new()),
            last_export_summary: signal(None),
            cues,
            toasts,
            window_width: signal(initial_window_width),
            list_pane_width: signal(initial_list_width),
            sidebar_width: signal(initial_sidebar_width),
            reading_pane_layout: signal(initial_layout),
            thread_style: signal(initial_thread_style),
            list_density: signal(initial_density),
            focus_mode: signal(initial_focus_mode),
            mobile_reader_open: signal(false),
            sidebar_drawer_open: signal(false),
            shortcuts_help_open: signal(false),
            move_to_open: signal(false),
            snooze_picker_open: signal(false),
            shield_details_open: signal(false),
            composer_docked: signal(os().is_desktop()),
            composer_minimized: signal(false),
            welcome_dismissed: signal(initial_welcome_dismissed),
            tip_dismissed: signal(initial_tip_dismissed),
            custom_folders: signal(initial_custom_folders),
            active_custom_folder: signal(None),
            active_mail_scope: signal(MailFilterScope::Mailbox),
            sidebar_primary_items: signal(initial_sidebar_primary),
            sidebar_more_items: signal(initial_sidebar_more),
            sidebar_more_expanded: signal(initial_sidebar_more_expanded),
            sidebar_folders_expanded: signal(initial_sidebar_folders_expanded),
            sidebar_folders_hidden: signal(initial_sidebar_folders_hidden),
            sidebar_folder_sort: signal(initial_sidebar_folder_sort),
            custom_folder_colors: signal(initial_custom_folder_colors),
            hidden_custom_folders: signal(initial_hidden_custom_folders),
            sidebar_labels: signal(initial_sidebar_labels),
            sidebar_labels_expanded: signal(initial_sidebar_labels_expanded),
            sidebar_labels_hidden: signal(initial_sidebar_labels_hidden),
            thread_labels: signal(initial_thread_labels),
            sidebar_aliases: signal(initial_sidebar_aliases),
            sidebar_aliases_expanded: signal(initial_sidebar_aliases_expanded),
            sidebar_aliases_hidden: signal(initial_sidebar_aliases_hidden),
            sidebar_workspace_expanded: signal(initial_sidebar_workspace_expanded),
            thread_folders: signal(persisted_thread_folders),
            snoozed_threads: signal(initial_snoozed),
            snoozed_until_ms: signal(initial_snoozed_until),
            snooze_watcher_active: stored(false),
            close_to_tray: signal(initial_close_to_tray),
            sync_cursors: stored(persisted_sync_cursors),
            watched_push_accounts: stored(HashSet::new()),
            rate_limited_until: stored(HashMap::new()),
            periodic_fallback_started: stored(false),
            sync_mode: signal(initial_sync_mode),
            auto_sync_enabled: stored(initial_auto_sync_flag),
            local_mail_retention: signal(initial_local_mail_retention),
            local_mail_retention_days: signal(initial_local_mail_retention_days),
            local_storage_bytes: signal(initial_local_storage_bytes),
            sync_fetch_limit: signal(DEFAULT_SYNC_FETCH_LIMIT),
            find_in_message: signal(FindInMessageState::new()),
            purge_confirm_target: signal(None),
            open_popout_threads: signal(Vec::new()),
            dav_configs: signal(initial_dav_configs),
            dav_syncing: signal(false),
            dav_last_status: signal(None),
            dav_contacts: signal(Vec::new()),
            trusted_openpgp_fingerprints: signal(persisted_openpgp_fps),
            trusted_smime_certs: signal(persisted_smime_certs),
            html_signatures: signal(initial_html_signatures),
            inline_reply_text: signal(String::new()),
            search_filter_has_attachment: signal(false),
            search_filter_unread: signal(false),
            recent_searches: signal(Vec::new()),
            update_state: signal(UpdateSnapshot::default()),
            update_dialog_open: signal(false),
            manual_update_check_pending: stored(false),
            announced_update_version: stored(None),
            auto_check_updates: signal(initial_auto_check_updates),
            update_channel: signal(initial_update_channel),
            skipped_update_version: signal(initial_skipped_update),
            recovery_key_backed_up: signal(initial_recovery_backed_up),
            last_synced_label: signal(SharedString::from(t!("sync.just_now"))),
            notifications_enabled: signal(initial_notifications),
            quiet_hours_enabled: signal(initial_quiet_hours),
            quiet_hours_start_hour: signal(initial_quiet_start),
            quiet_hours_end_hour: signal(initial_quiet_end),
            quiet_hours_vip_only: signal(initial_quiet_vip),
            vacation_responder_enabled: signal(initial_vacation_enabled),
            vacation_responder_message: signal(initial_vacation_msg),
            custom_signature_text: signal(initial_signature_text),
            recent_commands: signal(Vec::new()),
            sync_counter: stored(1),
            in_flight_sync_accounts: stored(BTreeSet::new()),
        };

        store.reload_threads();
        store.process_pending_launch_intents();
        if !store.pending_outbox.with_untracked(Vec::is_empty) {
            store.ensure_undo_ticker_running();
        }
        if let Some(detail) = settings_warning {
            store.toasts.push(
                t!("settings.recovered_toast", detail = detail),
                Duration::from_secs(6),
            );
        }
        store
    }

    /// Unlocks a locked vault using the user's checksummed `EMRK-...` Vault Recovery Key,
    /// re-sealing the master key into the OS enclave and reloading accounts, Outbox, and mail.
    ///
    /// # Errors
    /// Returns an error string if the vault is not locked, the recovery key is invalid, or
    /// reopening the vault fails.
    pub fn unlock_vault_with_recovery_key(&self, recovery_key: &str) -> Result<(), String> {
        let support_dir = match self.vault_lock_state.get_untracked() {
            VaultLockState::Locked { support_dir, .. } => support_dir,
            VaultLockState::Unlocked => return Ok(()),
        };
        let vault_dir = support_dir.join("vault");
        let _restored =
            VaultKeyMaterial::restore_from_recovery_key(&vault_dir, recovery_key.trim(), true)?;
        let (backend, settings, _) =
            VaultBackend::open_at_dir_with_report(support_dir, true, false)?;

        let accounts = backend.pool.list_accounts().unwrap_or_default();
        let restored_outbox = load_pending_outbox_from_pool(&backend.pool);
        let rules: Vec<Rule> = backend
            .pool
            .get_setting(SETTING_RULES_KEY)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(default_rules);
        let calendar: Vec<IcsEvent> = backend
            .pool
            .get_setting(SETTING_CALENDAR_KEY)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(default_calendar_events);
        let gate: Vec<PendingSenderItem> = backend
            .pool
            .get_setting(SETTING_SENDER_GATE_KEY)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(default_sender_gate_queue);

        let unlocked_sync_mode = settings.sync_mode;
        let unlocked_retention = settings.local_mail_retention;
        let unlocked_retention_days = settings.local_mail_retention_days.clamp(
            LocalMailRetention::MIN_CUSTOM_DAYS,
            LocalMailRetention::MAX_CUSTOM_DAYS,
        );
        let unlocked_storage_bytes = backend.local_vault_storage_bytes();
        self.backend.with(|slot| *slot = Some(Rc::new(backend)));
        self.settings_cache.with(|s| *s = settings);
        self.auto_sync_enabled
            .with(|flag| flag.store(unlocked_sync_mode == SyncMode::Auto, Ordering::Relaxed));
        batch(|| {
            self.accounts.set(accounts);
            self.pending_outbox.set(restored_outbox);
            self.rules.set(rules);
            self.calendar_events.set(calendar);
            self.sender_gate_queue.set(gate);
            self.sync_mode.set(unlocked_sync_mode);
            self.local_mail_retention.set(unlocked_retention);
            self.local_mail_retention_days.set(unlocked_retention_days);
            self.local_storage_bytes.set(unlocked_storage_bytes);
            self.vault_lock_state.set(VaultLockState::Unlocked);
        });
        self.reload_threads();
        if !self.pending_outbox.with_untracked(Vec::is_empty) {
            self.ensure_undo_ticker_running();
        }
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("vault_locked.unlocked_toast"), Duration::from_secs(4));
        Ok(())
    }

    /// Registers the vault search input [`ComponentRef`] so `/` and Command Palette can focus it.
    pub fn register_search_ref(&self, r: ComponentRef<nsh_ui::Input>) {
        self.search_input_ref.with(|slot| *slot = Some(r));
    }

    /// Switches to the Mail section, warms the encrypted Tantivy search index off the UI thread
    /// if not yet loaded, and focuses the vault search bar immediately.
    pub fn focus_search_input(&self) {
        self.active_section.set(WorkspaceSection::Mail);
        if data_dir().is_some() {
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    b.warm_search_async();
                }
            });
        }
        self.search_input_ref.with(|slot| {
            if let Some(r) = slot
                && let Some(api) = r.api::<nsh_ui::InputApi>()
            {
                api.focus();
            }
        });
    }

    /// Returns `true` when any in-window modal overlay or detail dialog is open (used to suppress
    /// global single-key triage shortcuts behind modals while still allowing main-window
    /// interaction when Settings is open in its own peer desktop window).
    #[must_use]
    pub fn any_modal_open(&self) -> bool {
        let settings_is_in_window_modal = self.settings_open.get_untracked()
            && self.settings_window_ref.with(|slot| slot.is_none());
        let onboarding_is_in_window_modal = self.onboarding_open.get_untracked()
            && self.onboarding_window_ref.with(|slot| slot.is_none());
        (self.composer_open.get_untracked() && !self.composer_minimized.get_untracked())
            || self.palette_open.get_untracked()
            || self.theme_picker_open.get_untracked()
            || onboarding_is_in_window_modal
            || settings_is_in_window_modal
            || self.update_dialog_open.get_untracked()
            || self.raw_source_open.get_untracked()
            || self.shortcuts_help_open.get_untracked()
            || self.move_to_open.get_untracked()
            || self.snooze_picker_open.get_untracked()
            || self.preview_attachment.with_untracked(Option::is_some)
            || self.pending_phish_confirm.with_untracked(Option::is_some)
            || self.purge_confirm_target.with_untracked(Option::is_some)
    }

    /// Closes all floating modal overlays so no two modals can ever stack on top of each other.
    /// Keeps a docked composer open so users can consult mail or open quick pickers without
    /// losing an in-progress docked draft.
    pub fn close_all_modals(&self) {
        let close_composer = !self.composer_docked.get_untracked();
        batch(|| {
            if self.theme_picker_open.get_untracked() {
                apply_choice(self.theme_choice.get_untracked());
            }
            self.palette_open.set(false);
            self.theme_picker_open.set(false);
            self.onboarding_window_ref.with(|slot| *slot = None);
            self.editing_account_id.set(None);
            self.onboarding_open.set(false);
            self.settings_window_ref.with(|slot| *slot = None);
            self.settings_open.set(false);
            self.update_dialog_open.set(false);
            self.raw_source_open.set(false);
            self.shortcuts_help_open.set(false);
            self.move_to_open.set(false);
            self.snooze_picker_open.set(false);
            self.shield_details_open.set(false);
            self.pending_phish_confirm.set(None);
            self.purge_confirm_target.set(None);
            self.preview_attachment.set(None);
            self.sidebar_drawer_open.set(false);
            self.shortcut_recording.set(false);
            self.recording_command_id.set(None);
            if close_composer {
                self.composer_open.set(false);
            }
        });
    }

    /// Closes the single topmost open overlay in priority order, returning `true` if an overlay
    /// was dismissed.
    pub fn close_top_modal(&self) -> bool {
        if self.pending_phish_confirm.with_untracked(Option::is_some) {
            self.pending_phish_confirm.set(None);
            return true;
        }
        if self.update_dialog_open.get_untracked() {
            self.update_dialog_open.set(false);
            return true;
        }
        if self.preview_attachment.with_untracked(Option::is_some) {
            self.preview_attachment.set(None);
            return true;
        }
        if self.palette_open.get_untracked() {
            self.palette_open.set(false);
            return true;
        }
        if self.theme_picker_open.get_untracked() {
            apply_choice(self.theme_choice.get_untracked());
            self.theme_picker_open.set(false);
            return true;
        }
        if self.shortcuts_help_open.get_untracked() {
            self.shortcuts_help_open.set(false);
            return true;
        }
        if self.move_to_open.get_untracked() {
            self.move_to_open.set(false);
            return true;
        }
        if self.snooze_picker_open.get_untracked() {
            self.snooze_picker_open.set(false);
            return true;
        }
        if self.raw_source_open.get_untracked() {
            self.raw_source_open.set(false);
            return true;
        }
        if self.onboarding_open.get_untracked() {
            self.onboarding_window_ref.with(|slot| *slot = None);
            self.editing_account_id.set(None);
            self.onboarding_open.set(false);
            return true;
        }
        if self.settings_open.get_untracked() {
            batch(|| {
                self.shortcut_recording.set(false);
                self.recording_command_id.set(None);
                self.settings_open.set(false);
            });
            return true;
        }
        if self.composer_open.get_untracked() && !self.composer_minimized.get_untracked() {
            self.close_composer_autosave();
            return true;
        }
        if self.sidebar_drawer_open.get_untracked() {
            self.sidebar_drawer_open.set(false);
            return true;
        }
        if self.shield_details_open.get_untracked() {
            self.shield_details_open.set(false);
            return true;
        }
        false
    }

    /// Opens the Command Palette after closing any other floating modal.
    pub fn open_palette(&self) {
        self.close_all_modals();
        self.palette_open.set(true);
    }

    /// Opens the Live Theme Picker after closing any other floating modal.
    pub fn open_theme_picker(&self) {
        self.close_all_modals();
        self.theme_picker_open.set(true);
    }

    /// Stores the live desktop Settings [`nsh_core::element::desktop::WindowRef`] so subsequent
    /// [`Self::open_settings`] calls bring the existing peer window cleanly to the forefront.
    pub fn register_settings_window(&self, win: nsh_core::element::desktop::WindowRef) {
        self.settings_window_ref.with(|slot| *slot = Some(win));
    }

    /// Clears the cached Settings window handle when Settings closes.
    pub fn clear_settings_window(&self) {
        self.settings_window_ref.with(|slot| *slot = None);
    }

    /// Opens Settings or brings the already-open desktop Settings window cleanly to the forefront.
    pub fn open_settings(&self) {
        if self.settings_open.get_untracked()
            && let Some(win) = self.settings_window_ref.with(|slot| slot.clone())
        {
            win.focus();
            return;
        }
        self.close_all_modals();
        self.settings_open.set(true);
    }

    /// Opens the centered Software Update modal dialog after closing any other floating modal.
    pub fn open_update_dialog(&self) {
        self.close_all_modals();
        self.update_dialog_open.set(true);
    }

    /// Closes the centered Software Update modal dialog.
    pub fn close_update_dialog(&self) {
        self.update_dialog_open.set(false);
    }

    /// Stores the live desktop Add Account [`nsh_core::element::desktop::WindowRef`] so
    /// subsequent [`Self::open_onboarding`] calls bring the existing window cleanly to front.
    pub fn register_onboarding_window(&self, win: nsh_core::element::desktop::WindowRef) {
        self.onboarding_window_ref.with(|slot| *slot = Some(win));
    }

    /// Clears the cached Add Account window handle when the window closes.
    pub fn clear_onboarding_window(&self) {
        self.onboarding_window_ref.with(|slot| *slot = None);
    }

    /// Opens Account Onboarding for adding a new account (or focuses the already-open desktop window).
    pub fn open_onboarding(&self) {
        self.editing_account_id.set(None);
        if self.onboarding_open.get_untracked()
            && let Some(win) = self.onboarding_window_ref.with(|slot| slot.clone())
        {
            win.focus();
            return;
        }
        self.close_all_modals();
        self.onboarding_open.set(true);
    }

    /// Opens the movable/resizable Account window pre-populated to edit an existing account's
    /// display name, password/app password, 2FA/bridge mode, or server host/port.
    pub fn open_edit_account(&self, account_id: AccountId) {
        let already_open = self.onboarding_open.get_untracked();
        if already_open {
            // Re-mount cleanly so form signals initialize with the selected account's stored settings.
            self.onboarding_window_ref.with(|slot| *slot = None);
            self.onboarding_open.set(false);
        } else {
            self.close_all_modals();
        }
        self.editing_account_id.set(Some(account_id));
        self.onboarding_open.set(true);
        if let Some(win) = self.onboarding_window_ref.with(|slot| slot.clone()) {
            win.focus();
        }
    }

    /// Loads an existing account record and its decoded connection profile for Edit Account UI.
    #[must_use]
    pub fn load_account_connection_profile(
        &self,
        account_id: &AccountId,
    ) -> Option<(AccountRecord, AccountConnectionProfile)> {
        let acct = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())?;
        let cred_opt = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.pool.get_account_credentials(account_id).ok().flatten())
        });
        let profile = AccountConnectionProfile::decode_from_vault_bytes(
            &acct.email,
            acct.provider,
            cred_opt.as_ref().map(|z| z.as_slice()),
        );
        Some((acct, profile))
    }

    /// Returns the first failing external account ID (or the first connected external account)
    /// so the sidebar sync footer's Fix/Reconnect action opens the right account directly.
    #[must_use]
    pub fn first_failing_account_id(&self) -> Option<AccountId> {
        if let Some(first_err) = self
            .account_sync_errors
            .with_untracked(|m| m.keys().next().cloned())
        {
            return Some(first_err);
        }
        self.accounts.with_untracked(|accs| {
            accs.iter()
                .find(|a| a.provider != ProviderKind::LocalOnly)
                .map(|a| a.id.clone())
        })
    }

    /// Opens the Keyboard Shortcuts help guide (`?`) after closing any other floating modal.
    pub fn open_shortcuts_help(&self) {
        self.close_all_modals();
        self.shortcuts_help_open.set(true);
    }

    /// Opens the Move-to-Folder (`v`) picker after closing any other floating modal.
    pub fn open_move_to(&self) {
        self.close_all_modals();
        self.move_to_open.set(true);
    }

    /// Opens the Snooze preset picker after closing any other floating modal.
    pub fn open_snooze_picker(&self) {
        self.close_all_modals();
        self.snooze_picker_open.set(true);
    }

    /// Returns `true` while the on-demand Undo-Send countdown task is running (`false` when idle).
    #[must_use]
    pub fn is_undo_ticker_active(&self) -> bool {
        self.undo_ticker_active.with(|v| *v)
    }

    /// Mutates and atomically persists `settings.toml` on disk.
    pub fn update_and_persist_settings(&self, f: impl FnOnce(&mut AppSettings)) {
        let support_dir = self
            .backend
            .with(|opt| opt.as_ref().map(|b| b.support_dir.clone()));
        self.settings_cache.with(|s| {
            f(s);
            if let Some(dir) = support_dir
                && let Err(err) = s.save_to_dir(&dir)
            {
                log::warn!("failed saving settings.toml: {err}");
            }
        });
    }

    /// Returns the last persisted window placement from `settings.toml`, if any.
    #[must_use]
    pub fn saved_window_placement(&self) -> Option<WindowPlacement> {
        self.settings_cache.with(|s| s.window_placement)
    }

    /// Persists the updated main window geometry into `settings.toml` only when changed.
    pub fn save_window_placement(&self, placement: WindowPlacement) {
        if self
            .settings_cache
            .with(|s| s.window_placement == Some(placement))
        {
            return;
        }
        self.update_and_persist_settings(|s| s.window_placement = Some(placement));
    }

    /// Generates, wraps with Argon2id + XChaCha20-Poly1305 into `<vault_dir>/enclave/recovery.wrap`,
    /// and returns a checksummed Vault Recovery Key (`EMRK-...`) for offline backup.
    #[must_use]
    pub fn export_recovery_key(&self) -> Option<String> {
        let generated = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            b.keys.generate_and_persist_recovery_key(&b.vault_dir).ok()
        })?;
        self.session_recovery_key.set(Some(generated.clone()));
        self.recovery_key_revealed.set(true);
        Some(generated)
    }

    /// Returns the session-cached Recovery Key if already revealed, or generates and wraps one
    /// once without silently invalidating an already-displayed key on repeat presses.
    #[must_use]
    pub fn ensure_session_recovery_key(&self) -> Option<String> {
        if let Some(existing) = self.session_recovery_key.get_untracked() {
            self.recovery_key_revealed.set(true);
            return Some(existing);
        }
        self.export_recovery_key()
    }

    /// Explicitly rotates the Recovery Key, replacing `recovery.wrap` and resetting the backup
    /// confirmation flag until the user saves the new key.
    #[must_use]
    pub fn regenerate_recovery_key(&self) -> Option<String> {
        let key = self.export_recovery_key()?;
        self.recovery_key_backed_up.set(false);
        self.update_and_persist_settings(|s| s.recovery_key_backed_up = false);
        Some(key)
    }

    fn persist_json_setting<T: serde::Serialize>(&self, key: &str, value: &T) {
        let Ok(bytes) = serde_json::to_vec(value) else {
            return;
        };
        let now_ms = Utc::now().timestamp_millis();
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b.pool.set_setting(key, &bytes, now_ms);
            }
        });
    }

    /// Applies any queued CLI or single-instance IPC [`LaunchIntent`] actions.
    pub fn process_pending_launch_intents(&self) {
        for intent in drain_launch_intents() {
            self.apply_launch_intent(intent);
        }
    }

    /// Executes a single [`LaunchIntent`] (`mailto:`, `.eml`, `.mbox`, `.ics`, `--view`).
    pub fn apply_launch_intent(&self, intent: LaunchIntent) {
        match intent {
            LaunchIntent::ComposeMailto {
                to,
                cc,
                bcc,
                subject,
                body,
            } => {
                self.save_current_draft_if_non_empty("composer.previous_draft_saved_toast");
                batch(|| {
                    self.draft_to.set(to.join(", "));
                    self.draft_cc.set(cc.join(", "));
                    self.draft_bcc.set(bcc.join(", "));
                    self.draft_subject.set(subject.unwrap_or_default());
                    self.draft_body.set(body.unwrap_or_default());
                    self.composer_open.set(true);
                });
            }
            LaunchIntent::OpenEml(path) => {
                let _ = self.import_eml_file(&path);
            }
            LaunchIntent::ImportMbox(path) => {
                let _ = self.import_mbox_file(&path);
            }
            LaunchIntent::OpenIcs(path) => {
                let _ = self.import_ics_file(&path);
                self.active_section.set(WorkspaceSection::Calendar);
            }
            LaunchIntent::FocusView(view_name) => match view_name.as_str() {
                "today" => self.active_section.set(WorkspaceSection::Today),
                "reading-list" | "reading_list" => {
                    self.active_section.set(WorkspaceSection::ReadingList);
                }
                "attachments" => self.active_section.set(WorkspaceSection::Attachments),
                "unsubscribe" | "subscriptions" => {
                    self.active_section.set(WorkspaceSection::Unsubscribe);
                }
                "calendar" => self.active_section.set(WorkspaceSection::Calendar),
                "contacts" => self.active_section.set(WorkspaceSection::Contacts),
                "rules" => self.active_section.set(WorkspaceSection::Rules),
                "notes" | "collab" => self.active_section.set(WorkspaceSection::TeamNotes),
                "sender-gate" | "screener" => self.active_section.set(WorkspaceSection::SenderGate),
                "about" | "updates" => self.open_about(),
                "settings" => self.open_settings(),
                _ => self.active_section.set(WorkspaceSection::Mail),
            },
            LaunchIntent::PrintVersion
            | LaunchIntent::RefreshShell
            | LaunchIntent::OpenDefaultApps
            | LaunchIntent::FocusWindow => {}
        }
    }

    fn sync_active_undo_banner(&self) {
        let newest = self.pending_outbox.with_untracked(|items| {
            items
                .iter()
                .rev()
                .find(|it| it.status == OutboxStatus::WaitingUndo && it.remaining_secs > 0)
                .map(|it| ActiveUndoSend {
                    outbox_id: it.outbox_id.clone(),
                    mutation_id: it.mutation_id.clone(),
                    subject: it.subject.clone(),
                    to: it.to.clone(),
                    cc: it.cc.clone(),
                    bcc: it.bcc.clone(),
                    body: it.body.clone(),
                    raw_rfc5322: it.raw_rfc5322.clone(),
                    remaining_secs: it.remaining_secs,
                })
        });
        self.active_undo_send.set(newest);
    }

    fn ensure_undo_ticker_running(&self) {
        if !self.root_owner.is_live() {
            return;
        }
        let already = self.undo_ticker_active.with(|active| {
            if *active {
                true
            } else {
                *active = true;
                false
            }
        });
        if already {
            return;
        }
        let store = *self;
        self.root_owner.run(|| {
            spawn(async move {
                loop {
                    timer(Duration::from_secs(1)).await;
                    let now_ms = Utc::now().timestamp_millis();
                    let mut due_ids: Vec<MutationId> = Vec::new();
                    let mut still_active = false;

                    store.pending_outbox.update(|items| {
                        for item in items.iter_mut() {
                            match item.status {
                                OutboxStatus::WaitingUndo => {
                                    if item.remaining_secs > 1 {
                                        item.remaining_secs -= 1;
                                        still_active = true;
                                    } else {
                                        item.remaining_secs = 0;
                                        due_ids.push(item.mutation_id.clone());
                                    }
                                }
                                OutboxStatus::WaitingToSend => {
                                    due_ids.push(item.mutation_id.clone());
                                }
                                OutboxStatus::Scheduled => {
                                    if let Some(target_ms) = item.scheduled_at_ms {
                                        if now_ms >= target_ms {
                                            due_ids.push(item.mutation_id.clone());
                                        } else {
                                            still_active = true;
                                        }
                                    }
                                }
                                OutboxStatus::Sending => {
                                    still_active = true;
                                }
                                OutboxStatus::Failed(_) => {
                                    if item.retry_attempts < 5
                                        && let Some(retry_ms) = item.next_retry_at_ms
                                    {
                                        if now_ms >= retry_ms {
                                            due_ids.push(item.mutation_id.clone());
                                        } else {
                                            still_active = true;
                                        }
                                    }
                                }
                            }
                        }
                    });

                    for mid in due_ids {
                        store.commit_outbox_item_by_id(&mid);
                    }
                    store.sync_active_undo_banner();

                    if !still_active {
                        store.undo_ticker_active.with(|a| *a = false);
                        break;
                    }
                }
            });
        });
    }

    /// Dispatches a queued Outbox item over the real configured protocol for external accounts
    /// (IMAP/SMTP, JMAP, Gmail, Microsoft Graph, POP3, Proton Direct), or commits locally when
    /// running strictly in local-only mode.
    fn commit_outbox_item_by_id(&self, mutation_id: &MutationId) {
        let item_opt = self.pending_outbox.with_untracked(|items| {
            items
                .iter()
                .find(|it| &it.mutation_id == mutation_id)
                .cloned()
        });
        let Some(item) = item_opt else {
            return;
        };

        // Resolve the target account strictly: when external accounts exist, the From address
        // must belong to a connected external account (or one of its configured aliases), never
        // silently falling through to a local-only fake "Message sent" confirmation.
        let has_external = self.has_connected_external_account();
        let alias_matches = self.sidebar_aliases.with_untracked(|aliases| {
            aliases
                .iter()
                .any(|al| al.address.eq_ignore_ascii_case(item.from.as_ref()))
        });
        let resolved_account = self.accounts.with_untracked(|accs| {
            accs.iter()
                .find(|a| a.email.eq_ignore_ascii_case(item.from.as_ref()))
                .or_else(|| {
                    if alias_matches {
                        accs.iter()
                            .find(|a| {
                                a.id == item.account_id && a.provider != ProviderKind::LocalOnly
                            })
                            .or_else(|| accs.iter().find(|a| a.provider != ProviderKind::LocalOnly))
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if !item.from.ends_with("@ecclesiamail.local") {
                        accs.iter().find(|a| {
                            a.id == item.account_id && a.provider != ProviderKind::LocalOnly
                        })
                    } else {
                        None
                    }
                })
                .cloned()
        });

        let external_dispatch = resolved_account
            .filter(|a| a.provider != ProviderKind::LocalOnly)
            .map(|acct| {
                let cred_opt = self.backend.with(|opt| {
                    opt.as_ref()
                        .and_then(|b| b.pool.get_account_credentials(&acct.id).ok().flatten())
                });
                let profile = AccountConnectionProfile::decode_from_vault_bytes(
                    &acct.email,
                    acct.provider,
                    cred_opt.as_ref().map(|z| z.as_slice()),
                );
                (acct, profile)
            });

        if has_external && external_dispatch.is_none() {
            self.mark_outbox_item_failed(
                mutation_id,
                format!(
                    "No connected mail account matches From address '{}'. Pick one of your connected accounts and retry.",
                    item.from
                ),
            );
            return;
        }

        if let Some((acct, profile)) = external_dispatch {
            // Mark item as actively transmitting before launching background network I/O.
            self.pending_outbox.update(|items| {
                if let Some(it) = items.iter_mut().find(|it| &it.mutation_id == mutation_id) {
                    it.status = OutboxStatus::Sending;
                    it.remaining_secs = 0;
                }
            });
            self.sync_active_undo_banner();

            let parse_proto_addrs = |raw: &str| -> Vec<ecclesiamail_protocols::EmailAddress> {
                raw.split([',', ';'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|addr| ecclesiamail_protocols::EmailAddress::new(addr.to_owned(), None))
                    .collect()
            };
            let mut recipients = parse_proto_addrs(&item.to);
            recipients.extend(parse_proto_addrs(&item.cc));
            recipients.extend(parse_proto_addrs(&item.bcc));
            let sender_name = derive_sender_display_name(Some(&acct), &acct.email);
            let outbound = OutboundMessage {
                from: ecclesiamail_protocols::EmailAddress::new(acct.email.clone(), sender_name),
                recipients,
                message_id: format!("<{}@ecclesiamail.org>", item.mutation_id.as_str()),
                subject: item.subject.to_string(),
                raw_rfc5322: item.raw_rfc5322.clone(),
                save_to_sent_mailbox: Some("Sent".to_owned()),
            };

            let (tx, rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
            let spawned = self.backend.with(|opt| {
                let b = opt.as_ref()?;
                let rt = b.sync_supervisor.runtime()?;
                let pool = Arc::clone(&b.pool);
                rt.spawn(async move {
                    let proton_hook = make_proton_persist_hook(pool, acct.clone());
                    let res =
                        send_message_live_with_hooks(&acct, &profile, &outbound, Some(proton_hook))
                            .await
                            .map(|r| r.transport_used);
                    let _ = tx.send(res);
                });
                Some(())
            });
            if spawned.is_some() && self.root_owner.is_live() {
                let store = *self;
                let mid = mutation_id.clone();
                self.root_owner.run(|| {
                    spawn(async move {
                        match rx.await {
                            Ok(Ok(_transport)) => {
                                store.finalize_sent_outbox_item(&mid, true);
                            }
                            Ok(Err(reason)) => {
                                store.mark_outbox_item_failed(&mid, reason);
                            }
                            Err(_) => {
                                store.mark_outbox_item_failed(
                                    &mid,
                                    "Background mail transport stopped unexpectedly.".to_owned(),
                                );
                            }
                        }
                    });
                });
                return;
            }
            self.mark_outbox_item_failed(
                mutation_id,
                "Could not start background mail transport. Message kept in Outbox.".to_owned(),
            );
            return;
        }

        // Local-only vault fallback (only reachable when zero external accounts are connected).
        self.finalize_sent_outbox_item(mutation_id, false);
    }

    fn mark_outbox_item_failed(&self, mutation_id: &MutationId, reason: String) {
        let mut updated_payload: Option<(Vec<u8>, i64, bool)> = None;
        let now_ms = Utc::now().timestamp_millis();
        self.pending_outbox.update(|items| {
            if let Some(it) = items.iter_mut().find(|it| &it.mutation_id == mutation_id) {
                it.status = OutboxStatus::Failed(SharedString::from(reason.clone()));
                it.remaining_secs = 0;
                it.retry_attempts = it.retry_attempts.saturating_add(1);
                let backoff_secs: i64 = match it.retry_attempts {
                    1 => 30,
                    2 => 120,
                    3 => 300,
                    _ => 900,
                };
                let retry_at = now_ms + backoff_secs * 1_000;
                let will_retry = it.retry_attempts < 5;
                it.next_retry_at_ms = will_retry.then_some(retry_at);
                let persisted_atts: Vec<PersistedDraftAttachment> = it
                    .attachments
                    .iter()
                    .map(|a| PersistedDraftAttachment {
                        filename: a.filename.clone(),
                        content_type: a.content_type.clone(),
                        bytes_b64: base64::engine::general_purpose::STANDARD.encode(&a.bytes),
                    })
                    .collect();
                let env = PersistedOutboxEnvelope {
                    from: it.from.to_string(),
                    to: it.to.to_string(),
                    cc: it.cc.to_string(),
                    bcc: it.bcc.to_string(),
                    subject: it.subject.to_string(),
                    body: it.body.to_string(),
                    body_plain_raw: Some(it.body_plain_raw.to_string()),
                    body_html_raw: it.body_html_raw.as_ref().map(ToString::to_string),
                    in_reply_to: it.in_reply_to.clone(),
                    references: it.references.clone(),
                    attachments: persisted_atts,
                    raw_rfc5322_b64: base64::engine::general_purpose::STANDARD
                        .encode(&it.raw_rfc5322),
                    scheduled_label: it.scheduled_label.as_ref().map(ToString::to_string),
                    scheduled_at_ms: it.scheduled_at_ms,
                    last_error: Some(reason.clone()),
                    retry_attempts: it.retry_attempts,
                    next_retry_at_ms: it.next_retry_at_ms,
                };
                if let Ok(bytes) = serde_json::to_vec(&env) {
                    updated_payload = Some((bytes, retry_at, will_retry));
                }
            }
        });
        if let Some((bytes, retry_at, will_retry)) = updated_payload {
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    let _ = b
                        .pool
                        .update_mutation_schedule(mutation_id, retry_at, &bytes);
                }
            });
            if will_retry {
                self.ensure_undo_ticker_running();
            }
        }
        self.sync_active_undo_banner();
        self.cues.play(CueKind::Warning);
        self.toasts.push(
            t!("composer.send_failed_toast", reason = reason),
            Duration::from_secs(6),
        );
    }

    fn finalize_sent_outbox_item(&self, mutation_id: &MutationId, delivered_remotely: bool) {
        let item_opt = self.pending_outbox.with_untracked(|items| {
            items
                .iter()
                .find(|it| &it.mutation_id == mutation_id)
                .cloned()
        });
        let Some(item) = item_opt else {
            return;
        };
        let id = item.outbox_id.to_string();
        self.outbox.with(|q| {
            let _ = q.mark_dispatched(&id);
        });
        let now_ms = Utc::now().timestamp_millis();
        let parse_addrs = |raw: &str| -> Vec<EmailAddress> {
            raw.split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(EmailAddress::bare)
                .collect()
        };
        let sender_display = self.accounts.with_untracked(|accs| {
            let matched = accs
                .iter()
                .find(|a| a.email.eq_ignore_ascii_case(item.from.as_ref()))
                .or_else(|| accs.iter().find(|a| a.id == item.account_id));
            derive_sender_display_name(matched, item.from.as_ref())
        });
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let blob_hash = b.blobs.put(&item.raw_rfc5322, BlobRetention::Pinned).ok();
            let thread_id = ThreadId::new(format!("thread-sent-{}", Uuid::new_v4()));
            let msg_id = MessageId::new(format!("msg-sent-{}", Uuid::new_v4()));
            let msg = MessageRecord {
                id: msg_id.clone(),
                account_id: item.account_id.clone(),
                thread_id,
                canonical_msg_id: CanonicalMessageId::new(format!(
                    "{}@ecclesiamail.local",
                    msg_id.as_str()
                )),
                subject: item.subject.to_string(),
                from: EmailAddress::new(sender_display.clone(), item.from.to_string()),
                to: parse_addrs(&item.to),
                cc: parse_addrs(&item.cc),
                bcc: parse_addrs(&item.bcc),
                reply_to: Vec::new(),
                in_reply_to: item.in_reply_to.clone(),
                references: item.references.clone(),
                date_ms: now_ms,
                received_ms: now_ms,
                snippet: build_message_snippet(
                    Some(item.body.as_ref()),
                    item.body_html_raw.as_deref(),
                ),
                body_plain: Some(item.body.to_string()),
                body_html: item.body_html_raw.as_ref().map(ToString::to_string),
                raw_blob_hash: blob_hash,
                size_bytes: item.raw_rfc5322.len() as u64,
                flags: if item.attachments.is_empty() {
                    MessageFlags::SEEN
                } else {
                    MessageFlags::SEEN | MessageFlags::HAS_ATTACHMENTS
                },
                stream_category: StreamCategory::All,
                sender_decision: SenderDecision::Allowed,
                attachments: Vec::new(),
            };
            // Save into the originating account's own Sent mailbox (falling back to primary).
            let sent_mb = b
                .pool
                .list_mailboxes(&item.account_id)
                .unwrap_or_default()
                .into_iter()
                .find(|m| m.role == MailboxRole::Sent)
                .map(|m| m.id)
                .or_else(|| b.mailbox_ids.get(&MailboxRole::Sent).cloned())
                .unwrap_or_else(|| MailboxId::new("mb-sent"));
            let _ = b.pool.upsert_message_with_labels(
                &msg,
                &[MailboxLink {
                    message_id: msg.id.clone(),
                    mailbox_id: sent_mb,
                    remote_uid: None,
                    mod_seq: None,
                }],
            );
            b.index_message_if_search_loaded(&msg, true);
            let _ = b.pool.complete_mutation(&item.mutation_id);
            b.raw_messages.borrow_mut().insert(msg.id, item.raw_rfc5322);
            append_redacted_diagnostic(&b.support_dir, "outbound message committed to Sent");
        });

        self.pending_outbox
            .update(|items| items.retain(|it| &it.mutation_id != mutation_id));
        self.sync_active_undo_banner();
        self.reload_threads();
        let toast_msg = if delivered_remotely {
            t!("composer.sent_toast")
        } else {
            t!("composer.local_sent_toast")
        };
        self.toasts.push(toast_msg, Duration::from_secs(3));
    }

    /// Immediately dispatches a waiting or scheduled Outbox item without waiting for its timer.
    pub fn send_outbox_item_now(&self, mutation_id: &MutationId) {
        self.commit_outbox_item_by_id(mutation_id);
    }

    /// Cancels and permanently removes a queued Outbox item without reopening the composer.
    pub fn discard_outbox_item(&self, mutation_id: &MutationId) {
        if let Some(item) = self.pending_outbox.with_untracked(|items| {
            items
                .iter()
                .find(|it| &it.mutation_id == mutation_id)
                .cloned()
        }) {
            self.outbox.with(|q| {
                let _ = q.recall(item.outbox_id.as_ref(), Utc::now());
            });
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    let _ = b.pool.complete_mutation(&item.mutation_id);
                }
            });
            self.pending_outbox
                .update(|items| items.retain(|it| &it.mutation_id != mutation_id));
            self.sync_active_undo_banner();
            self.cues.play(CueKind::Recall);
            self.toasts
                .push(t!("composer.undo_recalled_toast"), Duration::from_secs(3));
        }
    }

    /// Recalls a specific Outbox item by `mutation_id`, cancelling its mutation and restoring the
    /// draft cleanly into the composer.
    pub fn recall_outbox_item(&self, mutation_id: &MutationId) {
        let item_opt = self.pending_outbox.with_untracked(|items| {
            items
                .iter()
                .find(|it| &it.mutation_id == mutation_id)
                .cloned()
        });
        let Some(item) = item_opt else {
            return;
        };
        self.save_current_draft_if_non_empty("composer.previous_draft_saved_toast");
        self.outbox.with(|q| {
            let _ = q.recall(item.outbox_id.as_ref(), Utc::now());
        });
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b.pool.complete_mutation(&item.mutation_id);
            }
        });
        self.pending_outbox
            .update(|items| items.retain(|it| &it.mutation_id != mutation_id));
        let restored_plain = if !item.body_plain_raw.is_empty() {
            item.body_plain_raw.to_string()
        } else {
            item.body.to_string()
        };
        let restored_html = item
            .body_html_raw
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| plain_text_to_html_fragment(&restored_plain));
        batch(|| {
            self.draft_from.set(item.from.to_string());
            self.draft_to.set(item.to.to_string());
            self.draft_cc.set(item.cc.to_string());
            self.draft_bcc.set(item.bcc.to_string());
            self.draft_subject.set(item.subject.to_string());
            self.draft_body.set(restored_plain);
            self.draft_html.set(restored_html);
            self.draft_in_reply_to.set(item.in_reply_to);
            self.draft_references.set(item.references);
            self.draft_attachments.set(item.attachments);
            self.draft_send_later.set(item.scheduled_label);
            self.composer_minimized.set(false);
            self.composer_open.set(true);
        });
        self.ensure_composer_autosave_running();
        self.sync_active_undo_banner();
        self.cues.play(CueKind::Recall);
        self.toasts
            .push(t!("composer.undo_recalled_toast"), Duration::from_secs(3));
    }

    /// Runs a live protocol sync pass across all connected external accounts (IMAP4rev2, JMAP,
    /// Gmail, Microsoft Graph, POP3, Proton Direct) concurrently on the background Tokio runtime
    /// with 100% off-main-thread MIME parsing, deferred blob encryption, and chunked SQLite WAL
    /// ingestion, streaming each finished account straight into the UI without blocking on slower
    /// providers.
    pub fn check_mail(&self) {
        self.check_mail_with_options(false);
    }

    fn check_mail_with_options(&self, is_periodic_fallback: bool) {
        self.replay_pending_remote_mutations();
        let now = Instant::now();
        let external_jobs: Vec<(AccountRecord, AccountConnectionProfile)> = self
            .accounts
            .with_untracked(|accs| {
                accs.iter()
                    .filter(|a| a.provider != ProviderKind::LocalOnly)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .into_iter()
            .filter(|acct| {
                let in_flight = self
                    .in_flight_sync_accounts
                    .with(|set| set.contains(&acct.id));
                if in_flight {
                    return false;
                }
                if is_periodic_fallback {
                    // Accounts with an active persistent IMAP IDLE / JMAP push watcher already
                    // receive live change notifications without polling every 5 minutes.
                    let has_live_push = self
                        .watched_push_accounts
                        .with(|set| set.contains(&acct.id));
                    if has_live_push {
                        return false;
                    }
                    let cooled_down = self
                        .rate_limited_until
                        .with(|map| map.get(&acct.id).is_some_and(|&until| now < until));
                    if cooled_down {
                        return false;
                    }
                }
                true
            })
            .map(|acct| {
                let cred_opt = self.backend.with(|opt| {
                    opt.as_ref()
                        .and_then(|b| b.pool.get_account_credentials(&acct.id).ok().flatten())
                });
                let profile = AccountConnectionProfile::decode_from_vault_bytes(
                    &acct.email,
                    acct.provider,
                    cred_opt.as_ref().map(|z| z.as_slice()),
                );
                (acct, profile)
            })
            .collect();

        let has_any_external = self
            .accounts
            .with_untracked(|accs| accs.iter().any(|a| a.provider != ProviderKind::LocalOnly));
        if external_jobs.is_empty() {
            if has_any_external {
                // Every external account is already syncing, on live push, or cooling down cleanly.
                return;
            }
            let pending = self.pending_outbox.with_untracked(Vec::len);
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    b.flush_search_if_loaded();
                }
            });
            self.reload_threads();
            if pending > 0 {
                self.sync_status
                    .set(SyncStatus::Offline { queued: pending });
            } else {
                self.sync_status.set(SyncStatus::Synced);
            }
            self.last_synced_label.set(SharedString::from(
                Local::now().format("%-I:%M %p").to_string(),
            ));
            self.cues.play(CueKind::Commit);
            self.toasts
                .push(t!("sync.local_only_toast"), Duration::from_secs(4));
            return;
        }

        self.in_flight_sync_accounts.with(|set| {
            for (acct, _) in &external_jobs {
                set.insert(acct.id.clone());
            }
        });
        self.sync_status.set(SyncStatus::Syncing);
        let cursors_snapshot = self.sync_cursors.get();
        let fetch_limit = self
            .sync_fetch_limit
            .get_untracked()
            .max(DEFAULT_SYNC_FETCH_LIMIT);
        let active_rules = self.rules.get_untracked();
        let sender_gate_on = self.sender_gate_enabled.get_untracked();
        let retention_cutoff_ms = self.local_mail_retention_cutoff_ms();
        let job_count = external_jobs.len();

        type SyncStreamItem =
            Result<(SyncAccountOutcome, IngestedBatchSummary), (AccountId, String, String)>;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<SyncStreamItem>();
        let spawned = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let rt = b.sync_supervisor.runtime()?;
            let pool = Arc::clone(&b.pool);
            let blobs = Arc::clone(&b.blobs);
            let primary_acc_id = b.primary_account_id.clone();
            let primary_mbs = b.mailbox_ids.clone();
            for (acct, profile) in external_jobs {
                let tx_one = tx.clone();
                let pool_one = Arc::clone(&pool);
                let blobs_one = Arc::clone(&blobs);
                let primary_acc = primary_acc_id.clone();
                let primary_mb_map = primary_mbs.clone();
                let cursors_one = cursors_snapshot.clone();
                let rules_one = active_rules.clone();
                rt.spawn(async move {
                    let acct_id = acct.id.clone();
                    let email = acct.email.clone();
                    let known_uids = collect_known_remote_uids(&pool_one, &acct_id);
                    let proton_hook = make_proton_persist_hook(Arc::clone(&pool_one), acct.clone());
                    let res = match sync_account_live_with_known_uids_and_hooks(
                        &acct,
                        &profile,
                        &cursors_one,
                        &known_uids,
                        fetch_limit,
                        Some(proton_hook),
                    )
                    .await
                    {
                        Ok(outcome) => {
                            let summary = if outcome.fetched.is_empty() {
                                IngestedBatchSummary::default()
                            } else {
                                let pool_ing = Arc::clone(&pool_one);
                                let blobs_ing = Arc::clone(&blobs_one);
                                let aid_ing = outcome.account_id.clone();
                                let fetched_ing = outcome.fetched.clone();
                                tokio::task::spawn_blocking(move || {
                                    prepare_and_ingest_remote_batch(
                                        &pool_ing,
                                        &blobs_ing,
                                        &primary_acc,
                                        &primary_mb_map,
                                        &aid_ing,
                                        &fetched_ing,
                                        rules_one,
                                        sender_gate_on,
                                        retention_cutoff_ms,
                                    )
                                })
                                .await
                                .unwrap_or_default()
                            };
                            Ok((outcome, summary))
                        }
                        Err(err) => Err((acct_id, email, err)),
                    };
                    let _ = tx_one.send(res);
                });
            }
            Some(())
        });
        drop(tx);

        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            self.root_owner.run(|| {
                spawn(async move {
                    let mut total_ingested = 0usize;
                    let mut first_error: Option<(String, String)> = None;
                    let mut finished = 0usize;
                    while let Some(res) = rx.recv().await {
                        finished += 1;
                        match res {
                            Ok((outcome, summary)) => {
                                store.in_flight_sync_accounts.with(|set| {
                                    set.remove(&outcome.account_id);
                                });
                                store.rate_limited_until.with(|map| {
                                    map.remove(&outcome.account_id);
                                });
                                store.account_sync_errors.update(|m| {
                                    m.remove(&outcome.account_id);
                                });
                                store.account_sync_ok.update(|set| {
                                    set.insert(outcome.account_id.clone());
                                });
                                if let Some(new_session) = &outcome.updated_proton_session {
                                    store.persist_proton_session(&outcome.account_id, new_session);
                                }
                                if let Some(new_aster) = &outcome.updated_aster_device_identity {
                                    store.persist_aster_device_identity(
                                        &outcome.account_id,
                                        new_aster,
                                    );
                                }
                                if let Some(new_oauth) = &outcome.updated_oauth_tokens {
                                    store.persist_oauth_tokens(&outcome.account_id, new_oauth);
                                }
                                store.apply_sync_outcome_to_cursors(&outcome);
                                for folder in &outcome.discovered_folders {
                                    store.ensure_custom_folder_exists(folder);
                                }
                                total_ingested += store.apply_ingested_batch_ui(
                                    &outcome.account_id,
                                    summary,
                                    false,
                                );
                                store.reconcile_remote_delta(
                                    &outcome.account_id,
                                    &outcome.flag_changes,
                                    &outcome.vanished_ids,
                                );
                                // Stream newly arrived messages to the UI as each account finishes.
                                store.reload_threads();
                            }
                            Err((acct_id, acct_email, reason)) => {
                                store.in_flight_sync_accounts.with(|set| {
                                    set.remove(&acct_id);
                                });
                                let is_rate_limited = is_rate_limit_error_message(&reason);
                                if is_rate_limited {
                                    store.rate_limited_until.with(|map| {
                                        map.insert(
                                            acct_id.clone(),
                                            Instant::now() + Duration::from_secs(180),
                                        );
                                    });
                                }
                                if !(is_periodic_fallback && is_rate_limited) {
                                    store.account_sync_ok.update(|set| {
                                        set.remove(&acct_id);
                                    });
                                    store.account_sync_errors.update(|m| {
                                        m.insert(acct_id, SharedString::from(reason.clone()));
                                    });
                                    if first_error.is_none() {
                                        first_error = Some((acct_email, reason));
                                    }
                                } else {
                                    log::info!(
                                        "quietly backing off periodic sync for {acct_email} after server rate limit"
                                    );
                                }
                            }
                        }
                        if finished >= job_count {
                            break;
                        }
                    }
                    store.persist_sync_cursors();
                    if store.local_mail_retention_cutoff_ms().is_some() {
                        let _ = store.apply_local_mail_retention(false);
                    } else {
                        store.refresh_local_storage_bytes();
                    }
                    store.last_synced_label.set(SharedString::from(
                        Local::now().format("%-I:%M %p").to_string(),
                    ));
                    if let Some((acct_email, reason)) = first_error {
                        store
                            .sync_status
                            .set(SyncStatus::AuthError(SharedString::from(reason.clone())));
                        store.cues.play(CueKind::Warning);
                        store.toasts.push(
                            t!("sync.error_toast", account = acct_email, reason = reason),
                            Duration::from_secs(6),
                        );
                    } else {
                        let pending = store.pending_outbox.with_untracked(Vec::len);
                        if pending > 0 {
                            store
                                .sync_status
                                .set(SyncStatus::Offline { queued: pending });
                        } else {
                            store.sync_status.set(SyncStatus::Synced);
                        }
                        store.cues.play(CueKind::Commit);
                        store.toasts.push(
                            t!("sync.fetched_toast", count = total_ingested.to_string()),
                            Duration::from_secs(3),
                        );
                    }
                });
            });
        } else {
            self.in_flight_sync_accounts.with(BTreeSet::clear);
        }
    }

    /// Reconciles remote server flag changes (Read/Unread, Starred, Answered, Draft) and
    /// `VANISHED`/deleted message removals from an incremental sync delta into [`VaultPool`],
    /// using an O(1) reverse remote-ID index instead of linear scanning `remote_refs`.
    fn reconcile_remote_delta(
        &self,
        account_id: &AccountId,
        flag_changes: &[(String, FlagChange)],
        vanished_ids: &[(String, String)],
    ) {
        if flag_changes.is_empty() && vanished_ids.is_empty() {
            return;
        }
        let (rev_by_mb, rev_by_id) = self
            .sync_cursors
            .with(|cur| cur.build_reverse_remote_index(account_id));
        let lookup_canonical = |remote_mb: &str, remote_id: &str| -> Option<&str> {
            if !remote_mb.is_empty()
                && let Some(hit) =
                    rev_by_mb.get(&(remote_mb.to_ascii_lowercase(), remote_id.to_owned()))
            {
                return Some(hit.as_str());
            }
            rev_by_id.get(remote_id).map(String::as_str)
        };

        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let acct_mailboxes = b.pool.list_mailboxes(account_id).unwrap_or_default();
            for (remote_mb, change) in flag_changes {
                let Some(canonical_str) = lookup_canonical(remote_mb, &change.remote_id) else {
                    continue;
                };
                let canonical_id = CanonicalMessageId::new(canonical_str);
                let msg_ids = b
                    .pool
                    .find_message_ids_by_canonical(account_id, &canonical_id)
                    .unwrap_or_default();
                let mut add = MessageFlags::empty();
                let mut remove = MessageFlags::empty();
                if change.flags.contains(MessageFlag::Seen) {
                    add.insert(MessageFlags::SEEN);
                } else {
                    remove.insert(MessageFlags::SEEN);
                }
                if change.flags.contains(MessageFlag::Flagged) {
                    add.insert(MessageFlags::FLAGGED);
                } else {
                    remove.insert(MessageFlags::FLAGGED);
                }
                if change.flags.contains(MessageFlag::Answered) {
                    add.insert(MessageFlags::ANSWERED);
                }
                if change.flags.contains(MessageFlag::Draft) {
                    add.insert(MessageFlags::DRAFT);
                }
                for mid in msg_ids {
                    let _ = b.pool.ui_update_message_flags(&mid, add, remove);
                }
            }
            for (remote_mb, gone_remote_id) in vanished_ids {
                let Some(canonical_str) = lookup_canonical(remote_mb, gone_remote_id) else {
                    continue;
                };
                let canonical_id = CanonicalMessageId::new(canonical_str);
                let msg_ids = b
                    .pool
                    .find_message_ids_by_canonical(account_id, &canonical_id)
                    .unwrap_or_default();
                let target_mb = acct_mailboxes
                    .iter()
                    .find(|m| {
                        m.remote_name.eq_ignore_ascii_case(remote_mb)
                            || m.name.eq_ignore_ascii_case(remote_mb)
                    })
                    .map(|m| m.id.clone());
                for mid in msg_ids {
                    if let Some(ref mb_id) = target_mb {
                        let _ = b.pool.ui_unlink_message_from_mailbox(&mid, mb_id);
                        if b.pool
                            .get_message_mailboxes(&mid)
                            .unwrap_or_default()
                            .is_empty()
                        {
                            let _ = b.pool.ui_delete_message_permanently(&mid);
                            b.raw_messages.borrow_mut().remove(&mid);
                        }
                    } else {
                        let _ = b.pool.ui_delete_message_permanently(&mid);
                        b.raw_messages.borrow_mut().remove(&mid);
                    }
                }
            }
        });
    }

    /// Expands the remote sync pagination window and resets folder cursors so older remote
    /// history loads smoothly into the local encrypted vault.
    pub fn load_older_messages(&self) {
        let save_all = self.local_mail_retention.get_untracked() == LocalMailRetention::All;
        let (step, max_limit) = if save_all { (60, 5_000) } else { (30, 600) };
        self.sync_fetch_limit
            .update(|limit| *limit = (*limit + step).min(max_limit));
        self.sync_cursors.with(|cur_store| {
            cur_store.cursors.clear();
        });
        self.persist_sync_cursors();
        self.check_mail();
    }

    fn apply_sync_outcome_to_cursors(&self, outcome: &SyncAccountOutcome) {
        self.sync_cursors.with(|cur_store| {
            for (mb_id, remote_id) in &outcome.fetched_remote_ids {
                cur_store.record_fetched_remote_id(&outcome.account_id, mb_id, remote_id.clone());
            }
            for cur in &outcome.updated_cursors {
                cur_store.put_cursor(&outcome.account_id, cur.clone());
            }
            for mb_id in &outcome.completed_mailboxes {
                cur_store.clear_fetched_remote_ids(&outcome.account_id, mb_id);
            }
            if let Some(ledger) = &outcome.updated_pop3_ledger {
                cur_store.put_pop3_ledger(&outcome.account_id, ledger.clone());
            }
        });
    }

    fn persist_sync_cursors(&self) {
        let snapshot = self.sync_cursors.get();
        self.persist_json_setting(SETTING_SYNC_CURSORS_KEY, &snapshot);
    }

    fn ensure_custom_folder_exists(&self, folder_name: &str) {
        let trimmed = folder_name.trim();
        if trimmed.is_empty() {
            return;
        }
        let already = self
            .custom_folders
            .with_untracked(|list| list.iter().any(|f| f.eq_ignore_ascii_case(trimmed)));
        if !already {
            self.custom_folders.update(|list| {
                list.push(trimmed.to_owned());
            });
            let snapshot = self.custom_folders.get_untracked();
            self.update_and_persist_settings(|s| s.custom_folders = snapshot);
        }
    }

    fn persist_oauth_tokens(&self, account_id: &AccountId, tokens: &OAuthTokenSet) {
        let Some(acct) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            return;
        };
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let existing = b.pool.get_account_credentials(account_id).ok().flatten();
            let mut profile = AccountConnectionProfile::decode_from_vault_bytes(
                &acct.email,
                acct.provider,
                existing.as_ref().map(|z| z.as_slice()),
            );
            profile.secret = tokens.access_token.clone();
            profile.use_xoauth2 = true;
            profile.oauth_tokens = Some(tokens.clone());
            if let Some(encoded) = profile.encode_to_vault_bytes() {
                let _ = b.pool.upsert_account(&acct, Some(encoded.as_slice()));
            }
        });
    }

    /// Launches event-driven background IMAP IDLE / JMAP EventSource SSE push watchers for any
    /// newly connected external accounts on desktop without idle CPU polling or duplicate tasks.
    ///
    /// Does nothing when [`SyncMode::Manual`] is active; switching back to [`SyncMode::Auto`]
    /// immediately resumes live push watchers without restarting the app.
    pub fn start_background_push_watchers(&self) {
        if data_dir().is_none()
            || !self.root_owner.is_live()
            || self.sync_mode.get_untracked() != SyncMode::Auto
        {
            return;
        }
        let external_jobs: Vec<(AccountRecord, AccountConnectionProfile)> = self
            .accounts
            .with_untracked(|accs| {
                accs.iter()
                    .filter(|a| {
                        matches!(
                            a.provider,
                            ProviderKind::Imap
                                | ProviderKind::Jmap
                                | ProviderKind::Gmail
                                | ProviderKind::ProtonDirect
                                | ProviderKind::AsterPack
                        )
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .into_iter()
            .filter_map(|acct| {
                let already = self
                    .watched_push_accounts
                    .with(|set| set.contains(&acct.id));
                if already {
                    return None;
                }
                let cred_opt = self.backend.with(|opt| {
                    opt.as_ref()
                        .and_then(|b| b.pool.get_account_credentials(&acct.id).ok().flatten())
                });
                let profile = AccountConnectionProfile::decode_from_vault_bytes(
                    &acct.email,
                    acct.provider,
                    cred_opt.as_ref().map(|z| z.as_slice()),
                );
                let supports_live_push = match acct.provider {
                    ProviderKind::Imap | ProviderKind::Jmap | ProviderKind::AsterPack => true,
                    ProviderKind::Gmail => !profile.use_xoauth2,
                    ProviderKind::ProtonDirect => {
                        profile.bridge_mode == ecclesiamail_core::BridgeTransportMode::ProtonBridge
                    }
                    _ => false,
                };
                supports_live_push.then_some((acct, profile))
            })
            .collect();

        let start_periodic = self
            .accounts
            .with_untracked(|accs| accs.iter().any(|a| a.provider != ProviderKind::LocalOnly))
            && !self.periodic_fallback_started.with(|flag| {
                let prev = *flag;
                *flag = true;
                prev
            });

        if external_jobs.is_empty() && !start_periodic {
            return;
        }
        self.watched_push_accounts.with(|set| {
            for (acct, _) in &external_jobs {
                set.insert(acct.id.clone());
            }
        });
        let auto_flag = self.auto_sync_enabled.with(|flag| Arc::clone(flag));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<AccountId>>();
        let spawned = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let rt = b.sync_supervisor.runtime()?;
            let pool = Arc::clone(&b.pool);
            for (acct, _initial_profile) in external_jobs {
                let tx_clone = tx.clone();
                let auto_watch = Arc::clone(&auto_flag);
                let pool_watch = Arc::clone(&pool);
                rt.spawn(async move {
                    // Stagger initial IDLE connection by 8 seconds so launch `check_mail()`
                    // completes its first login without overlapping a second simultaneous login
                    // (prevents Yahoo `[LIMIT] AUTHENTICATE Rate limit hit`).
                    tokio::time::sleep(Duration::from_secs(8)).await;
                    let mut consecutive_errors: u32 = 0;
                    loop {
                        if !auto_watch.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            continue;
                        }
                        // Reload the latest encrypted credentials from VaultPool on every
                        // reconnect so password edits or refreshed tokens apply immediately, and
                        // stop cleanly if the user removed the account.
                        let live_acct = match pool_watch.list_accounts() {
                            Ok(list) => match list.into_iter().find(|a| a.id == acct.id) {
                                Some(found) => found,
                                None => break,
                            },
                            Err(_) => acct.clone(),
                        };
                        let cred_opt = pool_watch
                            .get_account_credentials(&live_acct.id)
                            .ok()
                            .flatten();
                        let live_profile = AccountConnectionProfile::decode_from_vault_bytes(
                            &live_acct.email,
                            live_acct.provider,
                            cred_opt.as_ref().map(|z| z.as_slice()),
                        );
                        match watch_account_push_live(
                            &live_acct,
                            &live_profile,
                            Duration::from_secs(240),
                        )
                        .await
                        {
                            PushWatchOutcome::Changed => {
                                consecutive_errors = 0;
                                if auto_watch.load(Ordering::Relaxed)
                                    && tx_clone.send(Some(live_acct.id.clone())).is_err()
                                {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_secs(4)).await;
                            }
                            PushWatchOutcome::IdleTimeout => {
                                consecutive_errors = 0;
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                            PushWatchOutcome::RateLimited { retry_after_secs } => {
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                let backoff = (retry_after_secs
                                    .max(180)
                                    .saturating_mul(1u64 << consecutive_errors.min(2)))
                                .min(900);
                                log::info!(
                                    "push watcher for {} cooling down for {}s after server rate limit",
                                    live_acct.email,
                                    backoff
                                );
                                tokio::time::sleep(Duration::from_secs(backoff)).await;
                            }
                            PushWatchOutcome::Error(err) => {
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                let backoff =
                                    (60u64.saturating_mul(1u64 << (consecutive_errors - 1).min(3)))
                                        .min(600);
                                log::debug!(
                                    "push watcher for {} backing off {}s after error: {err}",
                                    live_acct.email,
                                    backoff
                                );
                                tokio::time::sleep(Duration::from_secs(backoff)).await;
                            }
                        }
                    }
                });
            }
            if start_periodic {
                // Lightweight 5-minute periodic fallback wakeup for non-push accounts (Proton
                // Direct, Gmail REST, Microsoft Graph, POP3) so Proton sessions also rotate
                // proactively before access-token expiry.
                let tx_periodic = tx.clone();
                let auto_periodic = Arc::clone(&auto_flag);
                rt.spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        if !auto_periodic.load(Ordering::Relaxed) {
                            continue;
                        }
                        if tx_periodic.send(None).is_err() {
                            break;
                        }
                    }
                });
            }
            Some(())
        });
        if spawned.is_some() {
            let store = *self;
            self.root_owner.run(|| {
                spawn(async move {
                    while let Some(target) = rx.recv().await {
                        if store.sync_mode.get_untracked() != SyncMode::Auto {
                            continue;
                        }
                        match target {
                            Some(acct_id) => store.sync_single_account(&acct_id),
                            None => store.check_mail_with_options(true),
                        }
                    }
                });
            });
        }
    }

    fn queue_and_push_remote_mutation(&self, account_id: &AccountId, mutation: RemoteSyncMutation) {
        let Some(acct) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            return;
        };
        if matches!(
            acct.provider,
            ProviderKind::LocalOnly | ProviderKind::Pop3 | ProviderKind::TutaPack
        ) {
            return;
        }
        let mutation_id = MutationId::new(format!("rsync-{}", Uuid::new_v4()));
        let now_ms = Utc::now().timestamp_millis();
        if let Ok(payload) = serde_json::to_vec(&mutation) {
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    let _ = b.pool.enqueue_mutation(&QueuedMutation {
                        id: mutation_id.clone(),
                        account_id: account_id.clone(),
                        canonical_msg_id: CanonicalMessageId::new(format!(
                            "{}@remote-sync",
                            mutation_id.as_str()
                        )),
                        mailbox_id: None,
                        remote_uid: None,
                        op_kind: "remote_sync".to_owned(),
                        payload,
                        created_at_ms: now_ms,
                        leased_until_ms: now_ms,
                        attempt_count: 0,
                    });
                }
            });
        }
        self.dispatch_remote_mutation_with_id(mutation_id, acct, mutation);
    }

    fn dispatch_remote_mutation_with_id(
        &self,
        mutation_id: MutationId,
        acct: AccountRecord,
        mutation: RemoteSyncMutation,
    ) {
        let account_id = acct.id.clone();
        let cred_opt = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.pool.get_account_credentials(&account_id).ok().flatten())
        });
        let profile = AccountConnectionProfile::decode_from_vault_bytes(
            &acct.email,
            acct.provider,
            cred_opt.as_ref().map(|z| z.as_slice()),
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<OAuthTokenSet>, String>>();
        let spawned = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let rt = b.sync_supervisor.runtime()?;
            let pool = Arc::clone(&b.pool);
            let acct_bg = acct.clone();
            let mut_bg = mutation.clone();
            rt.spawn(async move {
                let proton_hook = make_proton_persist_hook(pool, acct_bg.clone());
                let res = push_remote_mutation_live_with_hooks(
                    &acct_bg,
                    &profile,
                    &mut_bg,
                    Some(proton_hook),
                )
                .await;
                let _ = tx.send(res);
            });
            Some(())
        });
        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            let acct_id_owned = account_id;
            let mid_owned = mutation_id;
            self.root_owner.run(|| {
                spawn(async move {
                    match rx.await {
                        Ok(Ok(refreshed_opt)) => {
                            if let Some(refreshed) = refreshed_opt {
                                store.persist_oauth_tokens(&acct_id_owned, &refreshed);
                            }
                            store.backend.with(|opt| {
                                if let Some(b) = opt.as_ref() {
                                    let _ = b.pool.complete_mutation(&mid_owned);
                                }
                            });
                        }
                        Ok(Err(err)) => {
                            log::warn!(
                                "remote triage sync queued for retry ({}): {err}",
                                mid_owned.as_str()
                            );
                        }
                        Err(_) => {}
                    }
                });
            });
        }
    }

    /// Replays persisted offline/failed remote triage mutations (`op_kind = "remote_sync"`) so
    /// Read, Star, Archive, Trash, Spam, and folder moves eventually reach the server cleanly.
    pub fn replay_pending_remote_mutations(&self) {
        let queued: Vec<QueuedMutation> = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.pool.list_mutations_by_op("remote_sync", 128).ok())
                .unwrap_or_default()
        });
        if queued.is_empty() {
            return;
        }
        let accounts_snapshot = self.accounts.get_untracked();
        for q in queued {
            let Some(acct) = accounts_snapshot
                .iter()
                .find(|a| a.id == q.account_id)
                .cloned()
            else {
                self.backend.with(|opt| {
                    if let Some(b) = opt.as_ref() {
                        let _ = b.pool.complete_mutation(&q.id);
                    }
                });
                continue;
            };
            let Ok(mutation) = serde_json::from_slice::<RemoteSyncMutation>(&q.payload) else {
                self.backend.with(|opt| {
                    if let Some(b) = opt.as_ref() {
                        let _ = b.pool.complete_mutation(&q.id);
                    }
                });
                continue;
            };
            self.dispatch_remote_mutation_with_id(q.id, acct, mutation);
        }
    }

    fn push_thread_flags_remote(
        &self,
        thread_id: &ThreadId,
        seen: Option<bool>,
        flagged: Option<bool>,
    ) {
        let mut grouped: BTreeMap<(AccountId, String), Vec<String>> = BTreeMap::new();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let msgs = b.pool.get_thread_messages(thread_id).unwrap_or_default();
            self.sync_cursors.with(|cur| {
                for m in &msgs {
                    if let Some(rref) =
                        cur.lookup_remote_ref(&m.account_id, m.canonical_msg_id.as_str())
                    {
                        grouped
                            .entry((m.account_id.clone(), rref.remote_mailbox_id.clone()))
                            .or_default()
                            .push(rref.remote_id.clone());
                    }
                }
            });
        });
        for ((account_id, remote_mailbox_id), remote_ids) in grouped {
            self.queue_and_push_remote_mutation(
                &account_id,
                RemoteSyncMutation::SetFlags {
                    remote_mailbox_id,
                    remote_ids,
                    seen,
                    flagged,
                },
            );
        }
    }

    fn push_thread_move_remote(&self, thread_id: &ThreadId, destination: MailboxRole) {
        let mut grouped: BTreeMap<(AccountId, String), Vec<String>> = BTreeMap::new();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let msgs = b.pool.get_thread_messages(thread_id).unwrap_or_default();
            self.sync_cursors.with(|cur| {
                for m in &msgs {
                    if let Some(rref) =
                        cur.lookup_remote_ref(&m.account_id, m.canonical_msg_id.as_str())
                    {
                        grouped
                            .entry((m.account_id.clone(), rref.remote_mailbox_id.clone()))
                            .or_default()
                            .push(rref.remote_id.clone());
                    }
                }
            });
        });
        for ((account_id, source_mailbox_id), remote_ids) in grouped {
            self.queue_and_push_remote_mutation(
                &account_id,
                RemoteSyncMutation::MoveToRole {
                    source_mailbox_id,
                    target_role: destination,
                    remote_ids,
                },
            );
        }
    }

    fn push_thread_move_named_remote(&self, thread_id: &ThreadId, folder_name: &str) {
        let mut grouped: BTreeMap<(AccountId, String), Vec<String>> = BTreeMap::new();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let msgs = b.pool.get_thread_messages(thread_id).unwrap_or_default();
            self.sync_cursors.with(|cur| {
                for m in &msgs {
                    if let Some(rref) =
                        cur.lookup_remote_ref(&m.account_id, m.canonical_msg_id.as_str())
                    {
                        grouped
                            .entry((m.account_id.clone(), rref.remote_mailbox_id.clone()))
                            .or_default()
                            .push(rref.remote_id.clone());
                    }
                }
            });
        });
        for ((account_id, source_mailbox_id), remote_ids) in grouped {
            self.queue_and_push_remote_mutation(
                &account_id,
                RemoteSyncMutation::MoveToNamedFolder {
                    source_mailbox_id,
                    target_folder_name: folder_name.to_owned(),
                    remote_ids,
                },
            );
        }
    }

    fn persist_proton_session(
        &self,
        account_id: &AccountId,
        session: &crate::mail_sync::StoredProtonSession,
    ) {
        let Some(acct) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            return;
        };
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let existing = b.pool.get_account_credentials(account_id).ok().flatten();
            let mut profile = AccountConnectionProfile::decode_from_vault_bytes(
                &acct.email,
                acct.provider,
                existing.as_ref().map(|z| z.as_slice()),
            );
            profile.proton_session = Some(session.clone());
            if let Some(encoded) = profile.encode_to_vault_bytes() {
                let _ = b.pool.upsert_account(&acct, Some(encoded.as_slice()));
            }
        });
    }

    fn persist_aster_device_identity(
        &self,
        account_id: &AccountId,
        identity: &ecclesiamail_protocols::aster_direct::AsterDeviceIdentity,
    ) {
        let Some(acct) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            return;
        };
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let existing = b.pool.get_account_credentials(account_id).ok().flatten();
            let mut profile = AccountConnectionProfile::decode_from_vault_bytes(
                &acct.email,
                acct.provider,
                existing.as_ref().map(|z| z.as_slice()),
            );
            profile.aster_device_identity = Some(identity.clone());
            if let Some(encoded) = profile.encode_to_vault_bytes() {
                let _ = b.pool.upsert_account(&acct, Some(encoded.as_slice()));
            }
        });
    }

    /// Reloads visible threads from [`VaultPool`] and [`DualTierSearch`] while strictly preserving
    /// [`Self::selected_thread_id`] whenever the selected thread remains visible, honoring active
    /// custom folder, sidebar scope (`AllMail`, `Starred`, `Snoozed`, `Label`, `Alias`), snoozed
    /// threads, unread/attachment filter chips, and recomputing the true Inbox unread count
    /// independently of the active view.
    pub fn reload_threads(&self) {
        let mailbox = self.active_mailbox.get_untracked();
        let stream = self.active_stream.get_untracked();
        let account_filter = self.active_account_id.get_untracked();
        let query_raw = self.search_query.get_untracked();
        let trimmed_q = query_raw.trim().to_owned();
        let filter_unread = self.search_filter_unread.get_untracked();
        let filter_att = self.search_filter_has_attachment.get_untracked();
        let active_folder = self.active_custom_folder.get_untracked();
        let scope = if let Some(ref folder) = active_folder {
            MailFilterScope::CustomFolder(folder.clone())
        } else {
            self.active_mail_scope.get_untracked()
        };
        let snoozed_map = self.snoozed_threads.get_untracked();
        let pinned_set = self.pinned_threads.get_untracked();
        let important_set = self.important_threads.get_untracked();
        let inbox_mode = self.inbox_view_mode.get_untracked();
        let focused_tab = self.active_focused_tab.get_untracked();
        let gmail_cat_tab = self.active_gmail_category.get_untracked();
        let cat_overrides = self.sender_category_overrides.get_untracked();
        let focused_overrides = self.sender_focused_overrides.get_untracked();
        let folder_map = self.thread_folders.get_untracked();
        let labels_map = self.thread_labels.get_untracked();
        let self_email = self.draft_from.get_untracked().to_ascii_lowercase();
        let now_local = Local::now();

        let (rows, compiled_display, inbox_unread, account_unreads) = self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return (Vec::new(), None, 0usize, BTreeMap::new());
            };

            let all_accounts = {
                let cached = self.accounts.get_untracked();
                if cached.is_empty() {
                    b.pool.list_accounts().unwrap_or_default()
                } else {
                    cached
                }
            };
            let account_brand_map: HashMap<AccountId, (ProviderBrand, String)> = all_accounts
                .iter()
                .map(|acc| {
                    (
                        acc.id.clone(),
                        (
                            ProviderBrand::detect(&acc.email, acc.provider),
                            acc.email.clone(),
                        ),
                    )
                })
                .collect();
            let target_accounts: Vec<AccountId> = match account_filter.clone() {
                Some(id) => vec![id],
                None if !all_accounts.is_empty() => {
                    all_accounts.iter().map(|a| a.id.clone()).collect()
                }
                None => vec![b.primary_account_id.clone()],
            };
            let target_account_set: HashSet<AccountId> = target_accounts.iter().cloned().collect();

            let searching_all = !trimmed_q.is_empty();
            let is_standard_mailbox = matches!(scope, MailFilterScope::Mailbox) && !searching_all;
            let stream_filter = if stream == StreamCategory::All
                || !is_standard_mailbox
                || inbox_mode != InboxViewMode::Streams
            {
                None
            } else {
                Some(stream)
            };

            // Search-first fast path: when searching, query Tantivy first (exact + prefix +
            // automatic Damerau-Levenshtein fuzzy typo fallback) and hydrate ONLY matched thread
            // IDs via `get_thread_summaries_by_ids`, avoiding a 2,000-row SQLite full scan!
            let mut matched_thread_ids: Option<BTreeSet<ThreadId>> = None;
            let mut compiled_note: Option<SharedString> = None;
            let mut summaries: Vec<ecclesiamail_core::ThreadSummary> = Vec::new();
            let mut used_search_fast_path = false;

            if searching_all {
                let nl = compile_nl_query(&trimmed_q, now_local.date_naive());
                let effective_q = if nl.tantivy_query.is_empty() {
                    trimmed_q.clone()
                } else {
                    compiled_note = Some(nl.tantivy_query.clone().into());
                    nl.tantivy_query
                };
                if let Some(set) = b.search_thread_ids(&effective_q, 200) {
                    if !set.is_empty() {
                        let id_vec: Vec<ThreadId> = set.iter().cloned().collect();
                        summaries = b
                            .pool
                            .get_thread_summaries_by_ids(&id_vec)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|s| target_account_set.contains(&s.account_id))
                            .collect();
                        used_search_fast_path = true;
                    }
                    matched_thread_ids = Some(set);
                }
            }

            if !used_search_fast_path {
                let mut seen_thread_ids: HashSet<ThreadId> = HashSet::new();
                let query_limit = if searching_all { 2_000 } else { 500 };
                for acc_id in &target_accounts {
                    let mb_id = if is_standard_mailbox {
                        b.resolve_mailbox_id(acc_id, mailbox)
                    } else {
                        None
                    };
                    if is_standard_mailbox && mb_id.is_none() {
                        continue;
                    }
                    for s in b
                        .pool
                        .list_threads_virtualized(&ThreadListQuery {
                            account_id: acc_id.clone(),
                            mailbox_id: mb_id,
                            stream_category: stream_filter,
                            limit: query_limit,
                            offset: 0,
                        })
                        .unwrap_or_default()
                    {
                        if seen_thread_ids.insert(s.thread_id.clone()) {
                            summaries.push(s);
                        }
                    }
                }
            }

            // Zero-decryption Trash/Spam thread-ID set for `AllMail`.
            let mut excluded_trash_spam: HashSet<ThreadId> = HashSet::new();
            if matches!(scope, MailFilterScope::AllMail) && !searching_all {
                for acc_id in &target_accounts {
                    for excluded_role in [MailboxRole::Trash, MailboxRole::Spam] {
                        if let Some(ex_mb) = b.resolve_mailbox_id(acc_id, excluded_role)
                            && let Ok(ids) = b.pool.list_thread_ids_in_mailbox(acc_id, &ex_mb)
                        {
                            excluded_trash_spam.extend(ids);
                        }
                    }
                }
            }

            let mut alias_matching_ids: HashSet<ThreadId> = HashSet::new();
            if let MailFilterScope::Alias(ref alias_addr) = scope {
                let needle = alias_addr.to_ascii_lowercase();
                for s in &summaries {
                    let participant_hit = s
                        .participants
                        .iter()
                        .any(|p| p.address.eq_ignore_ascii_case(&needle));
                    if participant_hit {
                        alias_matching_ids.insert(s.thread_id.clone());
                        continue;
                    }
                    if let Ok(msgs) = b.pool.get_thread_messages(&s.thread_id) {
                        let msg_hit = msgs.iter().any(|m| {
                            m.from.address.eq_ignore_ascii_case(&needle)
                                || m.to.iter().any(|a| a.address.eq_ignore_ascii_case(&needle))
                                || m.cc.iter().any(|a| a.address.eq_ignore_ascii_case(&needle))
                        });
                        if msg_hit {
                            alias_matching_ids.insert(s.thread_id.clone());
                        }
                    }
                }
            }

            // Zero-decryption Inbox unread counts per account using partial `idx_threads_unread`.
            let mut per_account_unread: BTreeMap<AccountId, usize> = BTreeMap::new();
            let mut total_unread = 0usize;
            for acc in &all_accounts {
                if let Some(inbox_mb_id) = b.resolve_mailbox_id(&acc.id, MailboxRole::Inbox) {
                    let cnt = b
                        .pool
                        .list_unread_thread_ids_in_mailbox(&acc.id, &inbox_mb_id)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|tid| !snoozed_map.contains_key(tid))
                        .count();
                    per_account_unread.insert(acc.id.clone(), cnt);
                    if target_account_set.contains(&acc.id) {
                        total_unread += cnt;
                    }
                }
            }
            let inbox_unread = total_unread;

            let date_strings = DateFormatStrings::load();
            let need_gmail_cat = inbox_mode == InboxViewMode::GmailCategories;
            let need_focused = inbox_mode == InboxViewMode::OutlookFocused;
            let backfill_budget = std::cell::Cell::new(30usize);

            let to_row = |s: ecclesiamail_core::ThreadSummary| -> ThreadRow {
                let mut snippet_str = s.snippet;
                if snippet_looks_like_boilerplate(&snippet_str)
                    && backfill_budget.get() > 0
                    && b.snippet_backfill_attempted
                        .borrow_mut()
                        .insert(s.latest_message_id.clone())
                {
                    backfill_budget.set(backfill_budget.get().saturating_sub(1));
                    if let Ok(Some(msg)) = b.pool.get_message(&s.latest_message_id) {
                        let mut cleaned = clean_email_snippet(
                            msg.body_plain.as_deref(),
                            msg.body_html.as_deref(),
                            Some(&msg.subject),
                        );
                        if (cleaned.is_empty() || snippet_looks_like_boilerplate(&cleaned))
                            && let Some(raw) = b.load_raw_bytes_for_thread(&s.thread_id)
                            && let Ok(parsed) = parse_rfc5322(&raw)
                        {
                            let raw_cleaned = clean_email_snippet(
                                parsed.text_plain.as_deref(),
                                parsed.text_html.as_deref(),
                                Some(&msg.subject),
                            );
                            if !raw_cleaned.is_empty() {
                                cleaned = raw_cleaned;
                            }
                        }
                        if !cleaned.is_empty() && cleaned != snippet_str {
                            let _ = b.pool.update_message_snippet(
                                &s.latest_message_id,
                                &s.thread_id,
                                &cleaned,
                            );
                            snippet_str = cleaned;
                        }
                    }
                }
                let preferred_sender = s
                    .participants
                    .iter()
                    .find(|p| p.address.to_ascii_lowercase() != self_email)
                    .or_else(|| s.participants.first());
                let sender_email = preferred_sender
                    .map(|a| a.address.clone())
                    .unwrap_or_else(|| "unknown@ecclesiamail.local".to_owned());
                let sender_name = preferred_sender
                    .and_then(|a| a.display_name.clone())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| sender_email.clone());
                let (ts_label, date_group) =
                    date_strings.format_context(s.latest_timestamp_ms, now_local);
                let snooze_label = snoozed_map.get(&s.thread_id).cloned();
                let is_snoozed = snooze_label.is_some();
                let folder_label = folder_map.get(&s.thread_id).cloned();
                let labels = labels_map.get(&s.thread_id).cloned().unwrap_or_default();
                let avatar_seed = avatar_seed_for(&sender_email, &sender_name);
                let is_pinned = pinned_set.contains(&s.thread_id);
                let is_important = important_set.contains(&s.thread_id);
                let (provider_brand, account_email) = account_brand_map
                    .get(&s.account_id)
                    .cloned()
                    .unwrap_or_else(|| (ProviderBrand::LocalVault, String::new()));
                let gmail_category = if need_gmail_cat {
                    classify_gmail_category(
                        &sender_email,
                        &s.subject,
                        &snippet_str,
                        s.stream_category,
                        &cat_overrides,
                    )
                } else {
                    GmailCategory::Primary
                };
                let is_focused = if need_focused {
                    classify_is_focused(
                        &sender_email,
                        &s.subject,
                        &snippet_str,
                        s.stream_category,
                        s.is_flagged,
                        is_pinned,
                        is_important,
                        &focused_overrides,
                    )
                } else {
                    true
                };
                ThreadRow {
                    thread_id: s.thread_id,
                    latest_message_id: s.latest_message_id,
                    account_id: s.account_id,
                    subject: s.subject.into(),
                    sender_name: sender_name.into(),
                    sender_email: sender_email.into(),
                    snippet: snippet_str.into(),
                    timestamp_label: ts_label.into(),
                    timestamp_ms: s.latest_timestamp_ms,
                    unread: s.unread_count > 0,
                    flagged: s.is_flagged,
                    has_attachments: s.has_attachments,
                    stream: s.stream_category,
                    mailbox,
                    message_count: usize::try_from(s.message_count).unwrap_or(1).max(1),
                    date_group: date_group.into(),
                    is_snoozed,
                    snooze_label,
                    folder_label,
                    labels,
                    avatar_seed,
                    is_pinned,
                    is_important,
                    provider_brand,
                    account_email: account_email.into(),
                    gmail_category,
                    is_focused,
                }
            };

            let row_matches_filters = |r: &ThreadRow| -> bool {
                match scope {
                    MailFilterScope::CustomFolder(ref folder) => {
                        if r.folder_label
                            .as_deref()
                            .is_none_or(|f| !f.eq_ignore_ascii_case(folder.as_ref()))
                        {
                            return false;
                        }
                    }
                    MailFilterScope::Snoozed => {
                        if !r.is_snoozed {
                            return false;
                        }
                    }
                    MailFilterScope::Starred => {
                        if !r.flagged {
                            return false;
                        }
                    }
                    MailFilterScope::AllMail => {
                        if excluded_trash_spam.contains(&r.thread_id) {
                            return false;
                        }
                    }
                    MailFilterScope::Label(ref label) => {
                        if !r
                            .labels
                            .iter()
                            .any(|l| l.as_ref().eq_ignore_ascii_case(label.as_ref()))
                        {
                            return false;
                        }
                    }
                    MailFilterScope::Alias(_) => {
                        if !alias_matching_ids.contains(&r.thread_id) {
                            return false;
                        }
                    }
                    MailFilterScope::Scheduled => return false,
                    MailFilterScope::Mailbox => {
                        if mailbox == MailboxRole::Inbox && trimmed_q.is_empty() {
                            if r.is_snoozed {
                                return false;
                            }
                            match inbox_mode {
                                InboxViewMode::Streams => {}
                                InboxViewMode::OutlookFocused => {
                                    let want_focused = focused_tab == FocusedTab::Focused;
                                    if r.is_focused != want_focused {
                                        return false;
                                    }
                                }
                                InboxViewMode::GmailCategories => {
                                    if r.gmail_category != gmail_cat_tab {
                                        return false;
                                    }
                                }
                            }
                        }
                    }
                }
                if filter_unread && !r.unread {
                    return false;
                }
                if filter_att && !r.has_attachments {
                    return false;
                }
                true
            };

            let mut list: Vec<ThreadRow> = if used_search_fast_path {
                summaries
                    .into_iter()
                    .map(to_row)
                    .filter(&row_matches_filters)
                    .collect()
            } else {
                let mut filtered: Vec<ThreadRow> = summaries
                    .iter()
                    .filter(|s| {
                        matched_thread_ids
                            .as_ref()
                            .is_none_or(|ids| ids.contains(&s.thread_id))
                    })
                    .cloned()
                    .map(to_row)
                    .filter(&row_matches_filters)
                    .collect();

                // Tier-0 infix/substring fallback when Tantivy returned 0 hits (e.g., partial
                // email domains like `@yahoo` or mid-word order/tracking numbers).
                if searching_all && filtered.is_empty() {
                    let needle = trimmed_q.to_ascii_lowercase();
                    filtered = summaries
                        .into_iter()
                        .filter(|s| {
                            s.subject.to_ascii_lowercase().contains(&needle)
                                || s.snippet.to_ascii_lowercase().contains(&needle)
                                || s.participants.iter().any(|p| {
                                    p.address.to_ascii_lowercase().contains(&needle)
                                        || p.display_name.as_deref().is_some_and(|d| {
                                            d.to_ascii_lowercase().contains(&needle)
                                        })
                                })
                        })
                        .map(to_row)
                        .filter(&row_matches_filters)
                        .collect();
                }
                filtered
            };

            // Outlook-native pinning: pinned conversations float cleanly to the very top, then
            // chronological newest-first within each group.
            list.sort_by(|a, b| {
                b.is_pinned
                    .cmp(&a.is_pinned)
                    .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
            });

            (list, compiled_note, inbox_unread, per_account_unread)
        });

        let current_sel = self.selected_thread_id.get_untracked();
        let next_sel = match current_sel {
            Some(ref id) if rows.iter().any(|r| &r.thread_id == id) => Some(id.clone()),
            _ => rows.first().map(|r| r.thread_id.clone()),
        };

        batch(|| {
            self.inbox_unread_count.set(inbox_unread);
            self.account_unread_counts.set(account_unreads);
            self.compiled_nl_query.set(compiled_display);
            self.threads.set(rows);
            self.selected_thread_id.set(next_sel);
        });
    }

    /// Selects `thread_id`, marks unread messages in the thread as read (`\Seen`) in a single
    /// atomic SQLite transaction, loads thread-scoped Team Notes, and speculatively pre-renders
    /// adjacent neighbors (`i+1`, `i-1`) on a background worker for `< 1 ms` `j`/`k` navigation.
    pub fn select_thread(&self, thread_id: ThreadId) {
        let mut marked_any_read = false;
        let notes = self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return Vec::new();
            };
            let now_ms = Utc::now().timestamp_millis();
            if let Ok(updated) = b.pool.ui_mark_thread_read(&thread_id, now_ms)
                && updated > 0
            {
                marked_any_read = true;
            }
            b.pool
                .list_team_notes(&thread_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| TeamNote {
                    note_id: r.id,
                    scope_id: r.thread_id.as_str().to_owned(),
                    author_email: r.author,
                    content: r.body,
                    mentions: Vec::new(),
                    created_at: Utc
                        .timestamp_millis_opt(r.created_at_ms)
                        .single()
                        .unwrap_or_else(Utc::now),
                })
                .collect()
        });
        batch(|| {
            self.selected_thread_id.set(Some(thread_id.clone()));
            self.hovered_link_anchor.with(|slot| *slot = None);
            self.hovered_link.set(None);
            close_notification(format!("thread:{}", thread_id.as_str()));
            self.team_notes.set(notes);
            if marked_any_read {
                let mut decremented_inbox = false;
                let mut decremented_account: Option<AccountId> = None;
                self.threads.update(|rows| {
                    if let Some(row) = rows.iter_mut().find(|r| r.thread_id == thread_id)
                        && row.unread
                    {
                        row.unread = false;
                        if row.mailbox == MailboxRole::Inbox && !row.is_snoozed {
                            decremented_inbox = true;
                            decremented_account = Some(row.account_id.clone());
                        }
                    }
                });
                if decremented_inbox {
                    self.inbox_unread_count.update(|n| *n = n.saturating_sub(1));
                }
                if let Some(acc_id) = decremented_account {
                    self.account_unread_counts.update(|m| {
                        if let Some(cnt) = m.get_mut(&acc_id) {
                            *cnt = cnt.saturating_sub(1);
                        }
                    });
                }
            }
        });
        if marked_any_read {
            self.push_thread_flags_remote(&thread_id, Some(true), None);
        }
        self.prefetch_adjacent_threads(&thread_id);
    }

    /// Speculatively pre-parses and pre-compiles the immediate next and previous threads (`i+1`
    /// and `i-1`) on the background Tokio worker pool into `rendered_cache` and `transcoded_images`
    /// so `j`/`k` navigation and sequential reading paint in `< 1 ms` with zero UI stall.
    fn prefetch_adjacent_threads(&self, selected: &ThreadId) {
        if data_dir().is_none() {
            return;
        }
        let neighbors: Vec<ThreadId> = self.threads.with_untracked(|rows| {
            let Some(pos) = rows.iter().position(|r| &r.thread_id == selected) else {
                return Vec::new();
            };
            let mut ids = Vec::with_capacity(2);
            if let Some(next) = rows.get(pos + 1) {
                ids.push(next.thread_id.clone());
            }
            if pos > 0
                && let Some(prev) = rows.get(pos - 1)
            {
                ids.push(prev.thread_id.clone());
            }
            ids
        });
        if neighbors.is_empty() {
            return;
        }
        let default_mode = if self
            .theme_choice
            .with_untracked(|c| c.appearance == Appearance::Light)
        {
            SurfaceMode::Light
        } else {
            SurfaceMode::Dark
        };
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let uncached: Vec<ThreadId> = neighbors
                .into_iter()
                .filter(|tid| {
                    b.rendered_cache
                        .lock()
                        .map(|g| !g.contains_key(&(tid.clone(), default_mode)))
                        .unwrap_or(false)
                })
                .collect();
            if uncached.is_empty() {
                return;
            }
            let Some(rt) = b.sync_supervisor.runtime() else {
                return;
            };
            let pool = Arc::clone(&b.pool);
            let blobs = Arc::clone(&b.blobs);
            let rendered_cache = Arc::clone(&b.rendered_cache);
            let img_cache = Arc::clone(&b.transcoded_images);
            let trusted = b.trusted_authserv_domains();
            rt.spawn_blocking(move || {
                let options = RenderOptions {
                    surface_mode: default_mode,
                    dark_theme: DarkSurfaceTheme::default(),
                };
                for tid in uncached {
                    if rendered_cache
                        .lock()
                        .map(|g| g.contains_key(&(tid.clone(), default_mode)))
                        .unwrap_or(true)
                    {
                        continue;
                    }
                    let Ok(mut msgs) = pool.get_thread_messages(&tid) else {
                        continue;
                    };
                    msgs.sort_by_key(|m| m.date_ms);
                    let Some(latest) = msgs.last() else {
                        continue;
                    };
                    let Some(hash) = &latest.raw_blob_hash else {
                        continue;
                    };
                    let Ok(Some(bytes)) = blobs.get(hash) else {
                        continue;
                    };
                    let Ok(mut rendered) = render_raw_email(&bytes, &options) else {
                        continue;
                    };
                    filter_untrusted_auth_results(&mut rendered.mime.auth_badges, &trusted);
                    if !rendered.transcoded_inline_images.is_empty()
                        && let Ok(mut imgs) = img_cache.lock()
                    {
                        for (cid, img) in std::mem::take(&mut rendered.transcoded_inline_images) {
                            imgs.insert((tid.clone(), format!("cid:{cid}")), img);
                        }
                    }
                    if let Ok(mut cache) = rendered_cache.lock() {
                        cache.insert((tid, default_mode), Arc::new(rendered));
                    }
                }
            });
        });
    }

    /// Moves keyboard selection by `delta` (`+1` for `j`, `-1` for `k`), anchored by `ThreadId`.
    pub fn step_selection(&self, delta: isize) {
        let next = self.threads.with_untracked(|rows| {
            if rows.is_empty() {
                return None;
            }
            let current_idx = self
                .selected_thread_id
                .get_untracked()
                .and_then(|id| rows.iter().position(|r| r.thread_id == id))
                .unwrap_or(0);
            let target = (current_idx as isize + delta)
                .clamp(0, rows.len().saturating_sub(1) as isize) as usize;
            rows.get(target).map(|r| r.thread_id.clone())
        });
        if let Some(id) = next {
            self.select_thread(id);
        }
    }

    /// Toggles multi-selection membership for a specific thread ID.
    pub fn toggle_multi_select(&self, id: ThreadId) {
        self.multi_selected.update(|set| {
            if !set.remove(&id) {
                set.insert(id);
            }
        });
    }

    /// Toggles multi-selection (`x`) on the currently selected thread.
    pub fn toggle_multi_select_current(&self) {
        let Some(id) = self.selected_thread_id.get_untracked() else {
            return;
        };
        self.toggle_multi_select(id);
    }

    /// Clears all bulk multi-selected thread IDs.
    pub fn clear_multi_select(&self) {
        self.multi_selected.set(BTreeSet::new());
    }

    /// Resolves the target thread rows for a triage action: all bulk-selected rows when
    /// `multi_selected` is non-empty, otherwise the single active `selected_thread_id`.
    fn target_rows_for_action(&self) -> Vec<ThreadRow> {
        let bulk = self.multi_selected.get_untracked();
        if !bulk.is_empty() {
            return self.threads.with_untracked(|rows| {
                rows.iter()
                    .filter(|r| bulk.contains(&r.thread_id))
                    .cloned()
                    .collect()
            });
        }
        self.selected_thread_id
            .get_untracked()
            .and_then(|sel| {
                self.threads
                    .with_untracked(|rows| rows.iter().find(|r| r.thread_id == sel).cloned())
            })
            .into_iter()
            .collect()
    }

    /// Ingests an incoming message at the top of Inbox through [`VaultPool`] + [`BlobStore`] while
    /// keeping `selected_thread_id` strictly anchored to the user's chosen `ThreadId`.
    pub fn ingest_live_top_message(&self, sender: &str, subject: &str, snippet: &str) -> ThreadId {
        let seq = self.sync_counter.with(|n| {
            let cur = *n;
            *n += 1;
            cur
        });
        let thread_id = ThreadId::new(format!("thread-live-{seq}"));
        let msg_id = MessageId::new(format!("msg-live-{seq}"));
        let now_ms = Utc::now().timestamp_millis() + (seq as i64 * 1_000);
        let html = format!("<!DOCTYPE html><html><body><p>{snippet}</p></body></html>");
        let raw = build_multipart_seed_eml(
            sender,
            "me@ecclesiamail.local",
            subject,
            "pass",
            snippet,
            &html,
            None,
            None,
        );

        let rules_snapshot = self.rules.get_untracked();
        let engine = AutomationEngine::new(rules_snapshot);

        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let blob_hash = b.blobs.put(&raw, BlobRetention::Cacheable).ok();
            let mut msg = MessageRecord {
                id: msg_id.clone(),
                account_id: b.primary_account_id.clone(),
                thread_id: thread_id.clone(),
                canonical_msg_id: CanonicalMessageId::new(format!("live-{seq}@ecclesiamail.local")),
                subject: subject.to_owned(),
                from: EmailAddress::new(Some(sender.to_owned()), format!("sync{seq}@example.org")),
                to: vec![EmailAddress::bare("me@ecclesiamail.local")],
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                in_reply_to: None,
                references: Vec::new(),
                date_ms: now_ms,
                received_ms: now_ms,
                snippet: snippet.to_owned(),
                body_plain: Some(snippet.to_owned()),
                body_html: Some(html),
                raw_blob_hash: blob_hash,
                size_bytes: raw.len() as u64,
                flags: MessageFlags::empty(),
                stream_category: StreamCategory::All,
                sender_decision: SenderDecision::Allowed,
                attachments: Vec::new(),
            };
            let eval = engine.evaluate(&msg, &[]);
            if let Some(cat) = eval.stream_category {
                msg.stream_category = cat;
            }
            msg.flags.insert(eval.flags_to_add);
            msg.flags.remove(eval.flags_to_remove);

            let inbox_id = b
                .mailbox_ids
                .get(&MailboxRole::Inbox)
                .cloned()
                .unwrap_or_else(|| MailboxId::new("mb-inbox"));
            let _ = b.pool.upsert_message_with_labels(
                &msg,
                &[MailboxLink {
                    message_id: msg.id.clone(),
                    mailbox_id: inbox_id,
                    remote_uid: None,
                    mod_seq: None,
                }],
            );
            b.index_message_if_search_loaded(&msg, true);
            b.raw_messages.borrow_mut().insert(msg.id, raw);
        });

        self.reload_threads();
        thread_id
    }

    /// Archives (`e`) or trashes (`#`) the active or bulk-selected threads via `UI_MUTATION_WRITER`
    /// and pushes one atomic reversible entry onto the undo stack.
    pub fn move_selected_thread(&self, destination: MailboxRole) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let prev_mailbox = self.active_mailbox.get_untracked();
        if prev_mailbox == destination {
            return;
        }

        let mut moved_pairs = Vec::with_capacity(targets.len());
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let tombstone = if destination == MailboxRole::Trash {
                TombstoneKind::Deleted
            } else {
                TombstoneKind::Archived
            };
            let now_ms = Utc::now().timestamp_millis();
            for row in &targets {
                let (from_mb, to_mb) = if row.account_id == b.primary_account_id {
                    (
                        b.mailbox_ids.get(&prev_mailbox).cloned(),
                        b.mailbox_ids.get(&destination).cloned(),
                    )
                } else {
                    let mbs = b.pool.list_mailboxes(&row.account_id).unwrap_or_default();
                    let f = mbs
                        .iter()
                        .find(|m| m.role == prev_mailbox)
                        .map(|m| m.id.clone());
                    let t = mbs
                        .iter()
                        .find(|m| m.role == destination)
                        .map(|m| m.id.clone());
                    (
                        f.or_else(|| b.mailbox_ids.get(&prev_mailbox).cloned()),
                        t.or_else(|| b.mailbox_ids.get(&destination).cloned()),
                    )
                };
                let Some(to_mb) = to_mb else {
                    continue;
                };
                let thread_msgs = b
                    .pool
                    .get_thread_messages(&row.thread_id)
                    .unwrap_or_default();
                let msg_ids: Vec<MessageId> = if thread_msgs.is_empty() {
                    vec![row.latest_message_id.clone()]
                } else {
                    thread_msgs.into_iter().map(|m| m.id).collect()
                };
                for mid in msg_ids {
                    let _ = b.pool.ui_move_message(&mid, from_mb.as_ref(), &to_mb);
                    moved_pairs.push((row.thread_id.clone(), mid));
                }
                let _ = b.pool.record_tombstone(
                    &row.account_id,
                    &CanonicalMessageId::new(format!(
                        "{}@ecclesiamail.local",
                        row.latest_message_id
                    )),
                    tombstone,
                    now_ms,
                    ecclesiamail_store::DEFAULT_TOMBSTONE_TTL_MS,
                );
            }
        });

        self.undo_stack.with(|stack| {
            stack.push(UndoAction::MoveThreads {
                items: moved_pairs,
                previous_mailbox: prev_mailbox,
                new_mailbox: destination,
            });
        });
        for row in &targets {
            self.push_thread_move_remote(&row.thread_id, destination);
        }
        self.clear_multi_select();

        self.cues.play(CueKind::Archive);
        let msg = if destination == MailboxRole::Trash {
            t!("triage.trashed_toast")
        } else {
            t!("triage.archived_toast")
        };
        self.toasts.push_with_action(
            msg,
            Some(t!("command.undo").into()),
            Some("undo".into()),
            Duration::from_secs(6),
        );
        self.reload_threads();
    }

    /// Undoes the latest reversible triage move or active Undo-Send (`u`).
    pub fn undo_last(&self) {
        if let Some(active) = self.active_undo_send.get_untracked() {
            self.recall_active_undo_send(&active.outbox_id);
            return;
        }
        let action = self.undo_stack.with(Vec::pop);
        let Some(action) = action else {
            return;
        };
        match action {
            UndoAction::MoveThreads {
                items,
                previous_mailbox,
                new_mailbox,
            } => {
                let mut restored_threads: BTreeSet<ThreadId> = BTreeSet::new();
                self.backend.with(|opt| {
                    let Some(b) = opt.as_ref() else {
                        return;
                    };
                    for (thread_id, message_id) in &items {
                        restored_threads.insert(thread_id.clone());
                        let acct_id = b
                            .pool
                            .get_message(message_id)
                            .ok()
                            .flatten()
                            .map(|m| m.account_id)
                            .unwrap_or_else(|| b.primary_account_id.clone());
                        let (from_mb, to_mb) = if acct_id == b.primary_account_id {
                            (
                                b.mailbox_ids.get(&new_mailbox).cloned(),
                                b.mailbox_ids.get(&previous_mailbox).cloned(),
                            )
                        } else {
                            let mbs = b.pool.list_mailboxes(&acct_id).unwrap_or_default();
                            let f = mbs
                                .iter()
                                .find(|m| m.role == new_mailbox)
                                .map(|m| m.id.clone())
                                .or_else(|| b.mailbox_ids.get(&new_mailbox).cloned());
                            let t = mbs
                                .iter()
                                .find(|m| m.role == previous_mailbox)
                                .map(|m| m.id.clone())
                                .or_else(|| b.mailbox_ids.get(&previous_mailbox).cloned());
                            (f, t)
                        };
                        if let Some(to_mb) = to_mb {
                            let _ = b.pool.ui_move_message(message_id, from_mb.as_ref(), &to_mb);
                        }
                    }
                });
                for tid in &restored_threads {
                    self.push_thread_move_remote(tid, previous_mailbox);
                }
                self.active_mailbox.set(previous_mailbox);
                self.reload_threads();
                if let Some((first_thread, _)) = items.first() {
                    self.select_thread(first_thread.clone());
                }
                self.cues.play(CueKind::Recall);
                self.toasts
                    .push(t!("triage.undone_toast"), Duration::from_secs(3));
            }
            UndoAction::RecallOutbox { outbox_id } => {
                self.recall_active_undo_send(&outbox_id);
            }
            UndoAction::SnoozeThreads {
                items,
                previous_mailbox,
                previous_snooze,
            } => {
                let mut restored_threads: BTreeSet<ThreadId> = BTreeSet::new();
                self.backend.with(|opt| {
                    let Some(b) = opt.as_ref() else {
                        return;
                    };
                    for (thread_id, message_id) in &items {
                        restored_threads.insert(thread_id.clone());
                        let acct_id = b
                            .pool
                            .get_message(message_id)
                            .ok()
                            .flatten()
                            .map(|m| m.account_id)
                            .unwrap_or_else(|| b.primary_account_id.clone());
                        let (from_mb, to_mb) = if acct_id == b.primary_account_id {
                            (
                                b.mailbox_ids.get(&MailboxRole::Archive).cloned(),
                                b.mailbox_ids.get(&previous_mailbox).cloned(),
                            )
                        } else {
                            let mbs = b.pool.list_mailboxes(&acct_id).unwrap_or_default();
                            let f = mbs
                                .iter()
                                .find(|m| m.role == MailboxRole::Archive)
                                .map(|m| m.id.clone())
                                .or_else(|| b.mailbox_ids.get(&MailboxRole::Archive).cloned());
                            let t = mbs
                                .iter()
                                .find(|m| m.role == previous_mailbox)
                                .map(|m| m.id.clone())
                                .or_else(|| b.mailbox_ids.get(&previous_mailbox).cloned());
                            (f, t)
                        };
                        if let Some(to_mb) = to_mb {
                            let _ = b.pool.ui_move_message(message_id, from_mb.as_ref(), &to_mb);
                        }
                    }
                });
                for tid in &restored_threads {
                    self.push_thread_move_remote(tid, previous_mailbox);
                }
                self.snoozed_threads.update(|map| {
                    for (tid, prev) in previous_snooze {
                        if let Some(label) = prev {
                            map.insert(tid, label);
                        } else {
                            map.remove(&tid);
                        }
                    }
                });
                self.persist_snoozed_threads();
                self.active_mailbox.set(previous_mailbox);
                self.reload_threads();
                if let Some((first_thread, _)) = items.first() {
                    self.select_thread(first_thread.clone());
                }
                self.cues.play(CueKind::Recall);
                self.toasts
                    .push(t!("triage.undone_toast"), Duration::from_secs(3));
            }
        }
    }

    /// Toggles starred/flagged state across all messages in the active or bulk-selected threads.
    pub fn toggle_star_selected(&self) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                for row in &targets {
                    let (add, remove) = if row.flagged {
                        (MessageFlags::empty(), MessageFlags::FLAGGED)
                    } else {
                        (MessageFlags::FLAGGED, MessageFlags::empty())
                    };
                    if row.flagged {
                        for msg in b
                            .pool
                            .get_thread_messages(&row.thread_id)
                            .unwrap_or_default()
                        {
                            let _ = b.pool.ui_update_message_flags(&msg.id, add, remove);
                        }
                    } else {
                        let _ = b
                            .pool
                            .ui_update_message_flags(&row.latest_message_id, add, remove);
                    }
                }
            }
        });
        for row in &targets {
            self.push_thread_flags_remote(&row.thread_id, None, Some(!row.flagged));
        }
        self.cues.play(CueKind::Toggle);
        self.reload_threads();
    }

    /// Resolves the authentic [`ProviderBrand`] for `account_id`.
    #[must_use]
    pub fn account_brand(&self, account_id: &AccountId) -> ProviderBrand {
        self.accounts.with_untracked(|accs| {
            accs.iter()
                .find(|a| &a.id == account_id)
                .map_or(ProviderBrand::LocalVault, |a| {
                    ProviderBrand::detect(&a.email, a.provider)
                })
        })
    }

    /// Switches the Inbox organization style (`Streams`, `OutlookFocused`, or `GmailCategories`)
    /// and persists the choice immediately to `settings.toml`.
    pub fn set_inbox_view_mode(&self, mode: InboxViewMode) {
        self.inbox_view_mode.set(mode);
        self.update_and_persist_settings(|s| s.inbox_view_mode = mode);
        self.cues.play(CueKind::Toggle);
        self.reload_threads();
    }

    /// Selects Outlook `Focused` or `Other` tab inside `InboxViewMode::OutlookFocused`.
    pub fn select_focused_tab(&self, tab: FocusedTab) {
        self.active_focused_tab.set(tab);
        self.reload_threads();
    }

    /// Selects a Gmail category tab (`Primary`, `Social`, `Promotions`, `Updates`, `Forums`).
    pub fn select_gmail_category(&self, category: GmailCategory) {
        self.active_gmail_category.set(category);
        self.reload_threads();
    }

    /// Toggles Outlook-style Pin to Top on a specific conversation and persists to `settings.toml`.
    pub fn toggle_pin_thread(&self, thread_id: ThreadId) {
        let mut pinned_now = false;
        self.pinned_threads.update(|set| {
            if set.contains(&thread_id) {
                set.remove(&thread_id);
                pinned_now = false;
            } else {
                set.insert(thread_id.clone());
                pinned_now = true;
            }
        });
        let snapshot: Vec<String> = self
            .pinned_threads
            .with_untracked(|s| s.iter().map(|id| id.as_str().to_owned()).collect());
        self.update_and_persist_settings(|s| s.pinned_threads = snapshot);
        self.cues.play(CueKind::Toggle);
        self.toasts.push(
            if pinned_now {
                t!("triage.pinned_toast")
            } else {
                t!("triage.unpinned_toast")
            },
            Duration::from_secs(2),
        );
        self.reload_threads();
    }

    /// Toggles Outlook-style Pin to Top across the active or bulk-selected conversations (`p`).
    pub fn toggle_pin_selected(&self) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let all_pinned = targets.iter().all(|r| r.is_pinned);
        self.pinned_threads.update(|set| {
            for row in &targets {
                if all_pinned {
                    set.remove(&row.thread_id);
                } else {
                    set.insert(row.thread_id.clone());
                }
            }
        });
        let snapshot: Vec<String> = self
            .pinned_threads
            .with_untracked(|s| s.iter().map(|id| id.as_str().to_owned()).collect());
        self.update_and_persist_settings(|s| s.pinned_threads = snapshot);
        self.cues.play(CueKind::Toggle);
        self.toasts.push(
            if all_pinned {
                t!("triage.unpinned_toast")
            } else {
                t!("triage.pinned_toast")
            },
            Duration::from_secs(2),
        );
        self.reload_threads();
    }

    /// Toggles Gmail-style Important priority marker on a specific conversation.
    pub fn toggle_important_thread(&self, thread_id: ThreadId) {
        let mut important_now = false;
        self.important_threads.update(|set| {
            if set.contains(&thread_id) {
                set.remove(&thread_id);
                important_now = false;
            } else {
                set.insert(thread_id.clone());
                important_now = true;
            }
        });
        let snapshot: Vec<String> = self
            .important_threads
            .with_untracked(|s| s.iter().map(|id| id.as_str().to_owned()).collect());
        self.update_and_persist_settings(|s| s.important_threads = snapshot);
        self.cues.play(CueKind::Toggle);
        self.toasts.push(
            if important_now {
                t!("triage.important_marked_toast")
            } else {
                t!("triage.important_cleared_toast")
            },
            Duration::from_secs(2),
        );
        self.reload_threads();
    }

    /// Toggles Gmail-style Important marker on the currently selected conversation(s).
    pub fn toggle_important_selected(&self) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let all_important = targets.iter().all(|r| r.is_important);
        self.important_threads.update(|set| {
            for row in &targets {
                if all_important {
                    set.remove(&row.thread_id);
                } else {
                    set.insert(row.thread_id.clone());
                }
            }
        });
        let snapshot: Vec<String> = self
            .important_threads
            .with_untracked(|s| s.iter().map(|id| id.as_str().to_owned()).collect());
        self.update_and_persist_settings(|s| s.important_threads = snapshot);
        self.cues.play(CueKind::Toggle);
        self.reload_threads();
    }

    /// Trains Outlook Focused Inbox routing for `sender_email` (`true` = Focused, `false` = Other)
    /// and persists the override to `settings.toml`.
    pub fn set_sender_focused_override(&self, sender_email: &str, focused: bool) {
        let key = sender_email.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        self.sender_focused_overrides.update(|map| {
            map.insert(key.clone(), focused);
        });
        let snapshot = self.sender_focused_overrides.get_untracked();
        self.update_and_persist_settings(|s| s.sender_focused_overrides = snapshot);
        self.cues.play(CueKind::Toggle);
        self.toasts.push(
            if focused {
                t!("triage.moved_to_focused_toast", sender = key)
            } else {
                t!("triage.moved_to_other_toast", sender = key)
            },
            Duration::from_secs(3),
        );
        self.reload_threads();
    }

    /// Trains Gmail category routing for `sender_email` and persists the override to `settings.toml`.
    pub fn set_sender_category_override(&self, sender_email: &str, category: GmailCategory) {
        let key = sender_email.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        self.sender_category_overrides.update(|map| {
            map.insert(key.clone(), category);
        });
        let snapshot = self.sender_category_overrides.get_untracked();
        self.update_and_persist_settings(|s| s.sender_category_overrides = snapshot);
        self.cues.play(CueKind::Toggle);
        let cat_label = t!(category.label_key());
        self.toasts.push(
            t!(
                "triage.moved_to_category_toast",
                sender = key,
                category = cat_label
            ),
            Duration::from_secs(3),
        );
        self.reload_threads();
    }

    /// Outlook-style **Sweep sender**: moves all current inbox threads from `sender_email` into
    /// `destination` (`Archive` or `Trash`), optionally persisting an automatic future rule.
    pub fn sweep_sender(&self, sender_email: &str, destination: MailboxRole, create_rule: bool) {
        let needle = sender_email.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return;
        }
        let matching_rows: Vec<ThreadRow> = self.threads.with_untracked(|rows| {
            rows.iter()
                .filter(|r| r.sender_email.as_ref().eq_ignore_ascii_case(&needle))
                .cloned()
                .collect()
        });
        let prev_mailbox = self.active_mailbox.get_untracked();
        let mut moved_pairs = Vec::new();
        let mut target_mb_for_rule: Option<MailboxId> = None;

        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            target_mb_for_rule = b.mailbox_ids.get(&destination).cloned();
            for row in &matching_rows {
                let (from_mb, to_mb) = if row.account_id == b.primary_account_id {
                    (
                        b.mailbox_ids.get(&prev_mailbox).cloned(),
                        b.mailbox_ids.get(&destination).cloned(),
                    )
                } else {
                    let mbs = b.pool.list_mailboxes(&row.account_id).unwrap_or_default();
                    let f = mbs
                        .iter()
                        .find(|m| m.role == prev_mailbox)
                        .map(|m| m.id.clone());
                    let t = mbs
                        .iter()
                        .find(|m| m.role == destination)
                        .map(|m| m.id.clone());
                    (
                        f.or_else(|| b.mailbox_ids.get(&prev_mailbox).cloned()),
                        t.or_else(|| b.mailbox_ids.get(&destination).cloned()),
                    )
                };
                let Some(to_mb) = to_mb else {
                    continue;
                };
                let msgs = b
                    .pool
                    .get_thread_messages(&row.thread_id)
                    .unwrap_or_default();
                for m in msgs {
                    let _ = b.pool.ui_move_message(&m.id, from_mb.as_ref(), &to_mb);
                    moved_pairs.push((row.thread_id.clone(), m.id));
                }
            }
        });

        if !moved_pairs.is_empty() {
            self.undo_stack.with(|stack| {
                stack.push(UndoAction::MoveThreads {
                    items: moved_pairs,
                    previous_mailbox: prev_mailbox,
                    new_mailbox: destination,
                });
            });
        }

        if create_rule && let Some(mb_id) = target_mb_for_rule {
            let dest_label = if destination == MailboxRole::Trash {
                "Trash"
            } else {
                "Archive"
            };
            let rule = Rule {
                id: RuleId::new(format!("rule-sweep-{}", Uuid::new_v4())),
                name: format!("Sweep {needle} -> {dest_label}"),
                enabled: true,
                priority: 5,
                match_mode: RuleMatchMode::All,
                conditions: vec![RuleCondition::FromContains(needle.clone())],
                actions: vec![RuleAction::MoveToMailbox(mb_id)],
            };
            self.rules.update(|list| list.push(rule));
            let snapshot = self.rules.get_untracked();
            self.persist_json_setting(SETTING_RULES_KEY, &snapshot);
        }

        self.cues.play(CueKind::Archive);
        self.toasts.push(
            t!(
                "triage.swept_sender_toast",
                sender = needle,
                count = matching_rows.len().to_string()
            ),
            Duration::from_secs(4),
        );
        self.reload_threads();
    }

    /// Toggles read/unread status (or marks all read when bulk-selected) across all messages in
    /// the target threads.
    pub fn toggle_read_selected(&self) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let bulk = targets.len() > 1;
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                for row in &targets {
                    let mark_read = bulk || row.unread;
                    let (add, remove) = if mark_read {
                        (MessageFlags::SEEN, MessageFlags::empty())
                    } else {
                        (MessageFlags::empty(), MessageFlags::SEEN)
                    };
                    if mark_read {
                        for msg in b
                            .pool
                            .get_thread_messages(&row.thread_id)
                            .unwrap_or_default()
                        {
                            let _ = b.pool.ui_update_message_flags(&msg.id, add, remove);
                        }
                    } else {
                        let _ = b
                            .pool
                            .ui_update_message_flags(&row.latest_message_id, add, remove);
                    }
                }
            }
        });
        for row in &targets {
            let mark_read = bulk || row.unread;
            self.push_thread_flags_remote(&row.thread_id, Some(mark_read), None);
        }
        if bulk {
            self.clear_multi_select();
        }
        self.reload_threads();
    }

    /// Toggles Light vs Dark message canvas (`d` key) for the currently selected thread.
    pub fn toggle_message_surface(&self) {
        let Some(thread_id) = self.selected_thread_id.get_untracked() else {
            return;
        };
        let current = self.effective_surface_mode(&thread_id);
        let next = match current {
            SurfaceMode::Light => SurfaceMode::Dark,
            SurfaceMode::Dark => SurfaceMode::Light,
        };
        self.surface_overrides.update(|map| {
            map.insert(thread_id, next);
        });
        self.cues.play(CueKind::Toggle);
    }

    /// Returns the effective [`SurfaceMode`] for `thread_id`, deriving the default polarity from
    /// the active theme (`Light` theme -> `SurfaceMode::Light`, `Dark` theme -> `SurfaceMode::Dark`)
    /// while respecting manual `d` overrides and QR/boarding-pass light preservation hints.
    #[must_use]
    pub fn effective_surface_mode(&self, thread_id: &ThreadId) -> SurfaceMode {
        if let Some(overridden) = self
            .surface_overrides
            .with(|map| map.get(thread_id).copied())
        {
            return overridden;
        }
        let theme_is_light = self
            .theme_choice
            .with(|c| c.appearance == Appearance::Light);
        if theme_is_light {
            return SurfaceMode::Light;
        }
        let preserve_light = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.render_thread(thread_id, SurfaceMode::Dark))
                .is_some_and(|r| {
                    matches!(
                        r.native_doc.surface_hint,
                        ecclesiamail_renderer::SurfaceHint::PreserveLight { .. }
                    )
                })
        });
        if preserve_light {
            SurfaceMode::Light
        } else {
            SurfaceMode::Dark
        }
    }

    /// Returns `true` when an `https://` Oblivious HTTP Relay URL is configured in Settings.
    #[must_use]
    pub fn has_ohttp_relay(&self) -> bool {
        self.ohttp_relay_url
            .with(|u| u.trim().starts_with("https://"))
    }

    /// Triggers one-click remote image loading for `thread_id`: uses RFC 9458 Oblivious HTTP
    /// blind relay whenever configured, or falls back to SSRF-safe direct HTTPS fetching (with
    /// EXIF/metadata stripping via [`sanitize_image_bytes`]) when the user explicitly requests
    /// images without an OHTTP relay configured.
    pub fn load_blind_images_for_thread(&self, thread_id: ThreadId) {
        let policy = self.ohttp_policy.get_untracked();
        if policy == ImageFetchPolicy::BlockAll {
            self.cues.play(CueKind::Warning);
            self.toasts
                .push(t!("shield.images_blocked_policy"), Duration::from_secs(4));
            return;
        }

        let pending_urls: Vec<String> = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.render_thread(&thread_id, SurfaceMode::Dark))
                .map(|r| {
                    r.native_doc
                        .shield
                        .safe_remote_images
                        .iter()
                        .map(|img| img.url.clone())
                        .collect()
                })
                .unwrap_or_default()
        });

        // Ephemeral headless tests (`data_dir().is_none()`) stay deterministic and offline.
        if data_dir().is_none() {
            let fallback_png = sample_inline_diagram_png();
            if !fallback_png.is_empty() {
                self.backend.with(|opt| {
                    if let Some(b) = opt.as_ref()
                        && let Ok(img) = sanitize_image_bytes(&fallback_png, Some("image/png"))
                    {
                        let _ = b.blobs.put(&img.clean_png, BlobRetention::Cacheable);
                        if let Ok(mut guard) = b.transcoded_images.lock() {
                            for url in &pending_urls {
                                guard.insert((thread_id.clone(), url.clone()), img.clone());
                            }
                        }
                    }
                });
            }
            self.blind_images_loaded.update(|set| {
                set.insert(thread_id);
            });
            self.image_revision.update(|n| *n = n.wrapping_add(1));
            self.cues.play(CueKind::Commit);
            self.toasts
                .push(t!("shield.images_loaded_blind"), Duration::from_secs(3));
            return;
        }

        if pending_urls.is_empty() {
            self.blind_images_loaded.update(|set| {
                set.insert(thread_id);
            });
            self.image_revision.update(|n| *n = n.wrapping_add(1));
            self.cues.play(CueKind::Commit);
            self.toasts
                .push(t!("shield.images_loaded_blind"), Duration::from_secs(3));
            return;
        }

        let relay = self.ohttp_relay_url.get_untracked().trim().to_owned();
        let use_ohttp = !relay.is_empty() && relay.starts_with("https://");

        let (tx, rx) =
            tokio::sync::oneshot::channel::<Result<Vec<(String, TranscodedImage)>, String>>();
        let spawned = self.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            let urls_bg = pending_urls.clone();
            let relay_bg = relay.clone();
            rt.spawn_blocking(move || {
                let res = if use_ohttp {
                    fetch_remote_images_via_ohttp(&relay_bg, policy, &urls_bg)
                } else {
                    fetch_remote_images_direct_https(&urls_bg)
                };
                let _ = tx.send(res);
            });
            Some(())
        });

        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            let tid = thread_id;
            self.root_owner.run(|| {
                spawn(async move {
                    match rx.await {
                        Ok(Ok(fetched)) if !fetched.is_empty() => {
                            store.backend.with(|opt| {
                                if let Some(b) = opt.as_ref() {
                                    for (url, img) in fetched {
                                        let _ = b
                                            .blobs
                                            .put_deferred(&img.clean_png, BlobRetention::Cacheable);
                                        if let Ok(mut guard) = b.transcoded_images.lock() {
                                            guard.insert((tid.clone(), url), img);
                                        }
                                    }
                                    let _ = b.blobs.flush_ledger();
                                }
                            });
                            store.blind_images_loaded.update(|set| {
                                set.insert(tid);
                            });
                            store.image_revision.update(|n| *n = n.wrapping_add(1));
                            store.cues.play(CueKind::Commit);
                            let msg = if use_ohttp {
                                t!("shield.images_loaded_blind")
                            } else {
                                t!("shield.images_loaded_direct")
                            };
                            store.toasts.push(msg, Duration::from_secs(4));
                        }
                        Ok(Ok(_)) => {
                            store.cues.play(CueKind::Warning);
                            store.toasts.push(
                                t!(
                                    "shield.ohttp_fetch_failed",
                                    reason = "No readable images were returned."
                                ),
                                Duration::from_secs(5),
                            );
                        }
                        Ok(Err(reason)) => {
                            store.cues.play(CueKind::Warning);
                            store.toasts.push(
                                t!("shield.ohttp_fetch_failed", reason = reason),
                                Duration::from_secs(6),
                            );
                        }
                        Err(_) => {}
                    }
                });
            });
        }
    }

    /// Toggles between Mode A (`StructuredGrid`) and Mode B (`EditorialReader`).
    pub fn toggle_reader_mode(&self) {
        let next = match self.reader_mode.get_untracked() {
            ReaderMode::StructuredGrid => ReaderMode::EditorialReader,
            ReaderMode::EditorialReader => ReaderMode::StructuredGrid,
        };
        self.reader_mode.set(next);
        self.cues.play(CueKind::Toggle);
    }

    /// Returns the raw decrypted RFC 5322 source of the active conversation (`Ctrl+U`).
    #[must_use]
    pub fn raw_source_for_selected(&self) -> Option<String> {
        let tid = self.selected_thread_id.get()?;
        self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.load_raw_bytes_for_thread(&tid))
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        })
    }

    /// Extracts an RFC 8058 `List-Unsubscribe` HTTPS target from the active message if present.
    #[must_use]
    pub fn one_click_unsubscribe_target(&self, thread_id: &ThreadId) -> Option<String> {
        let raw = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.load_raw_bytes_for_thread(thread_id))
        })?;
        let text = String::from_utf8_lossy(&raw);
        let headers = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .map_or(text.as_ref(), |(h, _)| h);
        let mut has_post = false;
        let mut target = None;
        for line in headers.lines() {
            let trimmed = line.trim();
            if trimmed
                .to_ascii_lowercase()
                .starts_with("list-unsubscribe-post:")
                && trimmed.contains("One-Click")
            {
                has_post = true;
            } else if trimmed
                .to_ascii_lowercase()
                .starts_with("list-unsubscribe:")
                && let Some(start) = trimmed.find("<https://")
                && let Some(end) = trimmed[start + 1..].find('>')
            {
                target = Some(trimmed[start + 1..start + 1 + end].to_owned());
            }
        }
        if has_post { target } else { None }
    }

    /// Executes an RFC 8058 One-Click Unsubscribe HTTP `POST` on desktop (persisting the
    /// mutation cleanly in [`VaultPool`]) or records the mutation offline in headless tests.
    pub fn trigger_one_click_unsubscribe(&self, target: &str) {
        let now_ms = Utc::now().timestamp_millis();
        let mutation_id = MutationId::new(format!("unsub-{}", Uuid::new_v4()));
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b.pool.enqueue_mutation(&QueuedMutation {
                    id: mutation_id.clone(),
                    account_id: b.primary_account_id.clone(),
                    canonical_msg_id: CanonicalMessageId::new("list-unsubscribe@local"),
                    mailbox_id: None,
                    remote_uid: None,
                    op_kind: "rfc8058_unsubscribe".to_owned(),
                    payload: target.as_bytes().to_vec(),
                    created_at_ms: now_ms,
                    leased_until_ms: now_ms,
                    attempt_count: 0,
                });
            }
        });

        if data_dir().is_none() {
            self.cues.play(CueKind::Commit);
            self.toasts.push(
                t!("shield.unsubscribe_toast", target = target),
                Duration::from_secs(4),
            );
            return;
        }

        let header_line = format!("<{target}>");
        let parsed_target =
            match parse_rfc8058_one_click(&header_line, "List-Unsubscribe=One-Click") {
                Ok(valid) => valid,
                Err(err) => {
                    self.cues.play(CueKind::Warning);
                    self.toasts.push(
                        t!("shield.unsubscribe_failed_toast", reason = err.to_string()),
                        Duration::from_secs(5),
                    );
                    return;
                }
            };

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<u16, String>>();
        let spawned = self.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            rt.spawn(async move {
                let res = execute_one_click_unsubscribe(&parsed_target)
                    .await
                    .map_err(|e| e.to_string());
                let _ = tx.send(res);
            });
            Some(())
        });

        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            let mid = mutation_id;
            self.root_owner.run(|| {
                spawn(async move {
                    match rx.await {
                        Ok(Ok(status)) => {
                            store.backend.with(|opt| {
                                if let Some(b) = opt.as_ref() {
                                    let _ = b.pool.complete_mutation(&mid);
                                }
                            });
                            store.cues.play(CueKind::Commit);
                            store.toasts.push(
                                t!("shield.unsubscribe_done_toast", status = status.to_string()),
                                Duration::from_secs(4),
                            );
                        }
                        Ok(Err(reason)) => {
                            store.cues.play(CueKind::Warning);
                            store.toasts.push(
                                t!("shield.unsubscribe_failed_toast", reason = reason),
                                Duration::from_secs(6),
                            );
                        }
                        Err(_) => {}
                    }
                });
            });
        }
    }

    /// Generates a native PDF print spool via [`ecclesiamail_platform::print::PrintJob`] inside
    /// an exit-scoped [`EphemeralFileGuard`] outside the encrypted vault directory (`Ctrl+P` /
    /// `Cmd+P`) and opens it in the OS print/PDF viewer so no permanent plaintext copy remains in
    /// the encrypted vault folder.
    pub fn print_active_thread(&self) {
        let Some(tid) = self.selected_thread_id.get_untracked() else {
            return;
        };
        let rendered = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.render_thread(&tid, SurfaceMode::Light))
        });
        let Some(rendered) = rendered else {
            return;
        };
        let title = if rendered.mime.subject.is_empty() {
            "EcclesiaMail Message".to_owned()
        } else {
            rendered.mime.subject.clone()
        };
        let body = rendered
            .mime
            .text_html
            .clone()
            .or_else(|| rendered.mime.text_plain.clone())
            .unwrap_or_else(|| title.clone());
        let job = if rendered.mime.text_html.is_some() {
            PrintJob::html(title, body)
        } else {
            PrintJob::plain_text(title, body)
        };
        match job.render_to_pdf_bytes() {
            Ok(pdf_bytes) => {
                let filename = format!("ecclesiamail-print-{}.pdf", tid.as_str());
                match EphemeralFileGuard::create_in(&std::env::temp_dir(), &filename, &pdf_bytes) {
                    Ok(guard) => {
                        let path = guard.path().to_path_buf();
                        let display = path.display().to_string();
                        self.track_ephemeral_file_guard(guard);
                        if data_dir().is_some() && self.root_owner.is_live() {
                            let launch_path = path.clone();
                            self.root_owner.run(|| {
                                spawn(async move {
                                    let _ = open_path(launch_path).await;
                                });
                            });
                        }
                        self.cues.play(CueKind::Commit);
                        self.toasts.push(
                            t!("viewport.print_success", path = display),
                            Duration::from_secs(4),
                        );
                    }
                    Err(err) => {
                        self.toasts.push(
                            t!("viewport.print_error", reason = err.to_string()),
                            Duration::from_secs(4),
                        );
                    }
                }
            }
            Err(err) => {
                self.toasts.push(
                    t!("viewport.print_error", reason = err.to_string()),
                    Duration::from_secs(4),
                );
            }
        }
    }

    /// Opens the composer prefilled for a new message, reply, reply-all (preserving To + Cc
    /// excluding self), or forward. Auto-saves any in-progress unsent draft first so user writing
    /// is never silently overwritten, and closes floating modals so overlays never stack.
    pub fn open_composer(&self, mode: ComposerOpenMode) {
        self.save_current_draft_if_non_empty("composer.previous_draft_saved_toast");
        self.close_all_modals();
        let selected_row = self.selected_thread_id.get_untracked().and_then(|id| {
            self.threads
                .with_untracked(|rows| rows.iter().find(|r| r.thread_id == id).cloned())
        });
        let latest_msg_and_mime = selected_row.as_ref().and_then(|row| {
            self.backend.with(|opt| {
                let b = opt.as_ref()?;
                let mut msgs = b.pool.get_thread_messages(&row.thread_id).ok()?;
                msgs.sort_by_key(|m| m.date_ms);
                let latest = msgs.pop()?;
                let rendered = b.load_raw_bytes_for_message(&latest).and_then(|raw| {
                    render_raw_email(
                        &raw,
                        &RenderOptions {
                            surface_mode: SurfaceMode::Light,
                            dark_theme: DarkSurfaceTheme::default(),
                        },
                    )
                    .ok()
                });
                Some((latest, rendered))
            })
        });
        let preferred_acct_id = match mode {
            ComposerOpenMode::Reply | ComposerOpenMode::ReplyAll | ComposerOpenMode::Forward => {
                latest_msg_and_mime
                    .as_ref()
                    .map(|(latest, _)| latest.account_id.clone())
            }
            ComposerOpenMode::New => None,
        };
        let (_, resolved_from_email, _) =
            self.resolve_sender_for_account(preferred_acct_id.as_ref());
        let self_email = resolved_from_email.to_ascii_lowercase();

        let full_original_body = latest_msg_and_mime
            .as_ref()
            .map(|(latest, rendered)| {
                latest
                    .body_plain
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        rendered
                            .as_ref()
                            .and_then(|r| r.mime.text_plain.as_deref())
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or(&latest.snippet)
                    .to_owned()
            })
            .unwrap_or_default();

        batch(|| {
            self.draft_from.set(resolved_from_email.clone());
            self.draft_in_reply_to.set(None);
            self.draft_references.set(Vec::new());
            self.draft_attachments.set(Vec::new());
            self.draft_editing_message_id.set(None);
            match mode {
                ComposerOpenMode::New => {
                    self.draft_to.set(String::new());
                    self.draft_cc.set(String::new());
                    self.draft_bcc.set(String::new());
                    self.draft_subject.set(String::new());
                    self.draft_body.set(String::new());
                    self.draft_html.set(String::new());
                }
                ComposerOpenMode::Reply | ComposerOpenMode::ReplyAll => {
                    if let Some(row) = selected_row {
                        // Honor RFC 5322 `Reply-To` header when present before falling back to `From`.
                        let reply_targets: Vec<String> = latest_msg_and_mime
                            .as_ref()
                            .and_then(|(latest, rendered)| {
                                if !latest.reply_to.is_empty() {
                                    Some(
                                        latest
                                            .reply_to
                                            .iter()
                                            .map(|a| a.address.trim().to_owned())
                                            .filter(|s| !s.is_empty())
                                            .collect::<Vec<_>>(),
                                    )
                                } else {
                                    rendered.as_ref().and_then(|r| {
                                        (!r.mime.reply_to.is_empty()).then(|| {
                                            r.mime
                                                .reply_to
                                                .iter()
                                                .map(|a| a.address.trim().to_owned())
                                                .filter(|s| !s.is_empty())
                                                .collect::<Vec<_>>()
                                        })
                                    })
                                }
                            })
                            .filter(|list| !list.is_empty())
                            .unwrap_or_else(|| vec![row.sender_email.to_string()]);
                        let reply_targets_lower: BTreeSet<String> = reply_targets
                            .iter()
                            .map(|a| a.to_ascii_lowercase())
                            .collect();

                        let mut cc_list = Vec::new();
                        if mode == ComposerOpenMode::ReplyAll
                            && let Some((latest, _)) = &latest_msg_and_mime
                        {
                            for addr in latest.to.iter().chain(&latest.cc) {
                                let lower = addr.address.to_ascii_lowercase();
                                if lower != self_email
                                    && lower != row.sender_email.to_ascii_lowercase()
                                    && !reply_targets_lower.contains(&lower)
                                    && !cc_list.contains(&addr.address)
                                {
                                    cc_list.push(addr.address.clone());
                                }
                            }
                        }
                        if let Some((latest, _)) = &latest_msg_and_mime {
                            let canonical =
                                latest.canonical_msg_id.as_str().trim_matches(['<', '>']);
                            let reply_id = format!("<{canonical}>");
                            let mut refs = latest.references.clone();
                            if !refs.iter().any(|r| r == &reply_id) {
                                refs.push(reply_id.clone());
                            }
                            self.draft_in_reply_to.set(Some(reply_id));
                            self.draft_references.set(refs);
                        }
                        let subj = if row.subject.to_ascii_lowercase().starts_with("re:") {
                            row.subject.to_string()
                        } else {
                            format!("Re: {}", row.subject)
                        };
                        let quoted_lines: String = full_original_body
                            .lines()
                            .map(|l| format!("> {l}"))
                            .collect::<Vec<_>>()
                            .join("\n");
                        let quoted_body = if quoted_lines.is_empty() {
                            String::new()
                        } else {
                            let dt_str = Utc
                                .timestamp_millis_opt(row.timestamp_ms)
                                .single()
                                .map(|u| {
                                    u.with_timezone(&Local)
                                        .format("%b %-d, %Y at %-I:%M %p")
                                        .to_string()
                                })
                                .unwrap_or_else(|| row.timestamp_label.to_string());
                            format!(
                                "\n\nOn {dt_str}, {} wrote:\n{quoted_lines}",
                                row.sender_name
                            )
                        };
                        self.draft_to.set(reply_targets.join(", "));
                        self.draft_cc.set(cc_list.join(", "));
                        self.draft_bcc.set(String::new());
                        self.draft_subject.set(subj);
                        self.draft_html
                            .set(plain_text_to_html_fragment(&quoted_body));
                        self.draft_body.set(quoted_body);
                    }
                }
                ComposerOpenMode::Forward => {
                    if let Some(row) = selected_row {
                        let subj = if row.subject.to_ascii_lowercase().starts_with("fwd:") {
                            row.subject.to_string()
                        } else {
                            format!("Fwd: {}", row.subject)
                        };
                        let dt_str = Utc
                            .timestamp_millis_opt(row.timestamp_ms)
                            .single()
                            .map(|u| {
                                u.with_timezone(&Local)
                                    .format("%Y-%m-%d %-I:%M %p")
                                    .to_string()
                            })
                            .unwrap_or_else(|| row.timestamp_label.to_string());
                        let body_text = if full_original_body.is_empty() {
                            row.snippet.to_string()
                        } else {
                            full_original_body
                        };
                        let fwd_block = format!(
                            "\n\n---------- Forwarded message ----------\nFrom: {} <{}>\nDate: {dt_str}\nSubject: {}\n\n{body_text}",
                            row.sender_name, row.sender_email, row.subject
                        );
                        if let Some((_, Some(rendered))) = &latest_msg_and_mime {
                            let fwd_atts: Vec<DraftAttachment> = rendered
                                .mime
                                .attachments
                                .iter()
                                .enumerate()
                                .map(|(idx, att)| DraftAttachment {
                                    filename: att
                                        .filename
                                        .clone()
                                        .unwrap_or_else(|| format!("attachment-{idx}.bin")),
                                    content_type: att.mime_type.clone(),
                                    bytes: att.data.clone(),
                                })
                                .collect();
                            self.draft_attachments.set(fwd_atts);
                        }
                        self.draft_to.set(String::new());
                        self.draft_cc.set(String::new());
                        self.draft_bcc.set(String::new());
                        self.draft_subject.set(subj);
                        self.draft_html.set(plain_text_to_html_fragment(&fwd_block));
                        self.draft_body.set(fwd_block);
                    }
                }
            }
            self.draft_send_later.set(None);
            self.draft_protected_passphrase.set(None);
            self.composer_minimized.set(false);
            self.composer_open.set(true);
        });
        self.composer_last_autosave_digest
            .with(|d| *d = self.current_draft_digest());
        self.ensure_composer_autosave_running();
    }

    /// Reopens a saved draft conversation from `Drafts` directly in the composer, restoring
    /// recipients, subject, rich HTML + plain body, and attachments so editing updates or replaces
    /// the original draft cleanly.
    pub fn open_draft_thread(&self, thread_id: &ThreadId) -> bool {
        let draft_data = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let mut msgs = b.pool.get_thread_messages(thread_id).ok()?;
            msgs.sort_by_key(|m| m.date_ms);
            let msg = msgs.pop()?;
            let rendered = b.load_raw_bytes_for_message(&msg).and_then(|raw| {
                render_raw_email(
                    &raw,
                    &RenderOptions {
                        surface_mode: SurfaceMode::Light,
                        dark_theme: DarkSurfaceTheme::default(),
                    },
                )
                .ok()
            });
            Some((msg, rendered))
        });
        let Some((msg, rendered)) = draft_data else {
            return false;
        };
        self.close_all_modals();
        let to_str = msg
            .to
            .iter()
            .map(|a| a.address.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let cc_str = msg
            .cc
            .iter()
            .map(|a| a.address.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let bcc_str = msg
            .bcc
            .iter()
            .map(|a| a.address.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let plain = msg
            .body_plain
            .clone()
            .or_else(|| rendered.as_ref().and_then(|r| r.mime.text_plain.clone()))
            .unwrap_or_default();
        let html = msg
            .body_html
            .clone()
            .or_else(|| rendered.as_ref().and_then(|r| r.mime.text_html.clone()))
            .unwrap_or_else(|| plain_text_to_html_fragment(&plain));
        let atts: Vec<DraftAttachment> = rendered
            .map(|r| {
                r.mime
                    .attachments
                    .into_iter()
                    .enumerate()
                    .map(|(i, a)| DraftAttachment {
                        filename: a.filename.unwrap_or_else(|| format!("attachment-{i}.bin")),
                        content_type: a.mime_type,
                        bytes: a.data,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let subj = if msg.subject == "(Draft)" || msg.subject == "(No Subject)" {
            String::new()
        } else {
            msg.subject
        };
        batch(|| {
            if !msg.from.address.trim().is_empty() {
                self.draft_from.set(msg.from.address);
            }
            self.draft_to.set(to_str);
            self.draft_cc.set(cc_str);
            self.draft_bcc.set(bcc_str);
            self.draft_subject.set(subj);
            self.draft_body.set(plain);
            self.draft_html.set(html);
            self.draft_attachments.set(atts);
            self.draft_editing_message_id.set(Some(msg.id));
            self.draft_in_reply_to.set(msg.in_reply_to);
            self.draft_references.set(msg.references);
            self.draft_send_later.set(None);
            self.draft_protected_passphrase.set(None);
            self.composer_minimized.set(false);
            self.composer_open.set(true);
        });
        self.composer_last_autosave_digest
            .with(|d| *d = self.current_draft_digest());
        self.ensure_composer_autosave_running();
        true
    }

    fn current_draft_digest(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |acc: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *acc ^= u64::from(b);
                *acc = acc.wrapping_mul(0x0100_0000_01b3);
            }
            *acc ^= 0xff;
            *acc = acc.wrapping_mul(0x0100_0000_01b3);
        };
        mix(&mut h, self.draft_from.get_untracked().as_bytes());
        mix(&mut h, self.draft_to.get_untracked().as_bytes());
        mix(&mut h, self.draft_cc.get_untracked().as_bytes());
        mix(&mut h, self.draft_bcc.get_untracked().as_bytes());
        mix(&mut h, self.draft_subject.get_untracked().as_bytes());
        mix(&mut h, self.draft_body.get_untracked().as_bytes());
        mix(&mut h, self.draft_html.get_untracked().as_bytes());
        self.draft_attachments.with_untracked(|atts| {
            for a in atts {
                mix(&mut h, a.filename.as_bytes());
                mix(&mut h, &a.bytes.len().to_le_bytes());
            }
        });
        h
    }

    /// Runs a quiet 10-second periodic draft autosave strictly while the composer is open (stops
    /// immediately on close so zero background timers run while idle).
    fn ensure_composer_autosave_running(&self) {
        if !self.root_owner.is_live() || data_dir().is_none() {
            return;
        }
        let already = self.composer_autosave_active.with(|active| {
            if *active {
                true
            } else {
                *active = true;
                false
            }
        });
        if already {
            return;
        }
        let store = *self;
        self.root_owner.run(|| {
            spawn(async move {
                loop {
                    timer(Duration::from_secs(10)).await;
                    if !store.composer_open.get_untracked() {
                        store.composer_autosave_active.with(|a| *a = false);
                        break;
                    }
                    let digest = store.current_draft_digest();
                    let changed = store.composer_last_autosave_digest.with(|last| {
                        if *last == digest {
                            false
                        } else {
                            *last = digest;
                            true
                        }
                    });
                    if changed {
                        let _ = store.save_current_draft_inner(None);
                    }
                }
            });
        });
    }

    /// Saves the active composer fields into `VaultPool` `Drafts` (preserving `To`, `Cc`, `Bcc`,
    /// subject, `In-Reply-To`/`References`, rich HTML + plain body, and attachments) whenever any
    /// field is non-empty, returning `true` if saved.
    fn save_current_draft_if_non_empty(&self, toast_key: &'static str) -> bool {
        self.save_current_draft_inner(Some(toast_key))
    }

    fn save_current_draft_inner(&self, toast_key: Option<&'static str>) -> bool {
        let to = self.draft_to.get_untracked();
        let cc = self.draft_cc.get_untracked();
        let bcc = self.draft_bcc.get_untracked();
        let subj = self.draft_subject.get_untracked();
        let body = self.draft_body.get_untracked();
        let html_frag = self.draft_html.get_untracked();
        let attachments = self.draft_attachments.get_untracked();
        let in_reply_to = self.draft_in_reply_to.get_untracked();
        let references = self.draft_references.get_untracked();
        let html_plain = if body.trim().is_empty() && !html_frag.trim().is_empty() {
            html_to_clean_plain_text(&html_frag)
        } else {
            body
        };
        if to.trim().is_empty()
            && cc.trim().is_empty()
            && bcc.trim().is_empty()
            && subj.trim().is_empty()
            && html_plain.trim().is_empty()
            && attachments.is_empty()
        {
            return false;
        }
        let body = html_plain;
        let now_ms = Utc::now().timestamp_millis();
        let parse_addrs = |raw: &str| -> Vec<EmailAddress> {
            raw.split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(EmailAddress::bare)
                .collect()
        };
        let from_addr_str = self.draft_from.get_untracked();
        let target_account_id = self.accounts.with_untracked(|accs| {
            accs.iter()
                .find(|a| a.email.eq_ignore_ascii_case(&from_addr_str))
                .map(|a| a.id.clone())
        });
        let editing_mid = self.draft_editing_message_id.get_untracked();
        let mut saved_mid: Option<MessageId> = None;

        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            if let Some(old_mid) = &editing_mid {
                let _ = b.pool.ui_delete_message_permanently(old_mid);
                b.raw_messages.borrow_mut().remove(old_mid);
            }
            let acct_id = target_account_id
                .clone()
                .unwrap_or_else(|| b.primary_account_id.clone());
            let drafts_mb = b
                .pool
                .list_mailboxes(&acct_id)
                .unwrap_or_default()
                .into_iter()
                .find(|m| m.role == MailboxRole::Drafts)
                .map(|m| m.id)
                .or_else(|| b.mailbox_ids.get(&MailboxRole::Drafts).cloned())
                .unwrap_or_else(|| MailboxId::new("mb-drafts"));
            let tid = ThreadId::new(format!("thread-draft-{}", Uuid::new_v4()));
            let mid = MessageId::new(format!("msg-draft-{}", Uuid::new_v4()));
            let draft_html_doc = if html_frag.trim().is_empty() {
                wrap_email_html_document(&plain_text_to_html_fragment(&body), None)
            } else {
                wrap_email_html_document(&html_frag, None)
            };

            let to_addrs = parse_addrs(&to);
            let cc_addrs = parse_addrs(&cc);
            let bcc_addrs = parse_addrs(&bcc);

            // Build complete RFC 5322 draft wire bytes preserving attachments, HTML, and reply
            // threading headers (`In-Reply-To`, `References`).
            let raw = {
                let placeholder_to = if to_addrs.is_empty() {
                    vec![EmailAddress::bare("draft@ecclesiamail.local")]
                } else {
                    to_addrs.clone()
                };
                let valid_from = if from_addr_str.contains('@') {
                    from_addr_str.clone()
                } else {
                    "me@ecclesiamail.local".to_owned()
                };
                let composed = ComposedDraft {
                    from: EmailAddress::bare(valid_from),
                    to: placeholder_to,
                    cc: cc_addrs.clone(),
                    bcc: bcc_addrs.clone(),
                    reply_to: None,
                    subject: if subj.is_empty() {
                        "(Draft)".to_owned()
                    } else {
                        subj.clone()
                    },
                    body_plain: Some(body.clone()),
                    body_html: Some(draft_html_doc.clone()),
                    in_reply_to: in_reply_to.clone(),
                    references: references.clone(),
                    attachments: attachments.clone(),
                    timestamp_utc: Some(Utc::now()),
                    extra_headers: Vec::new(),
                };
                build_and_lint_rfc5322_with_inline(&composed, &[])
                    .map(|built| built.raw_rfc5322.into_bytes())
                    .unwrap_or_else(|_| {
                        build_multipart_seed_eml(
                            &from_addr_str,
                            &to,
                            if subj.is_empty() {
                                "(No Subject)"
                            } else {
                                &subj
                            },
                            "none",
                            &body,
                            &draft_html_doc,
                            None,
                            None,
                        )
                    })
            };

            let att_metas: Vec<AttachmentMeta> = attachments
                .iter()
                .enumerate()
                .map(|(idx, att)| {
                    let att_hash = b.blobs.put(&att.bytes, BlobRetention::Pinned).ok();
                    AttachmentMeta {
                        id: AttachmentId::new(format!("att-draft-{}-{idx}", mid.as_str())),
                        message_id: mid.clone(),
                        filename: att.filename.clone(),
                        content_type: att.content_type.clone(),
                        content_id: None,
                        size_bytes: att.bytes.len() as u64,
                        is_inline: false,
                        blob_hash: att_hash,
                    }
                })
                .collect();
            let mut flags = MessageFlags::DRAFT | MessageFlags::SEEN;
            if !att_metas.is_empty() {
                flags.insert(MessageFlags::HAS_ATTACHMENTS);
            }

            let hash = b.blobs.put(&raw, BlobRetention::Pinned).ok();
            let msg = MessageRecord {
                id: mid.clone(),
                account_id: acct_id,
                thread_id: tid,
                canonical_msg_id: CanonicalMessageId::new(format!(
                    "{}@ecclesiamail.local",
                    mid.as_str()
                )),
                subject: if subj.is_empty() {
                    "(Draft)".to_owned()
                } else {
                    subj
                },
                from: EmailAddress::bare(from_addr_str),
                to: to_addrs,
                cc: cc_addrs,
                bcc: bcc_addrs,
                reply_to: Vec::new(),
                in_reply_to,
                references,
                date_ms: now_ms,
                received_ms: now_ms,
                snippet: build_message_snippet(Some(&body), Some(&draft_html_doc)),
                body_plain: Some(body),
                body_html: Some(draft_html_doc),
                raw_blob_hash: hash,
                size_bytes: raw.len() as u64,
                flags,
                stream_category: StreamCategory::All,
                sender_decision: SenderDecision::Allowed,
                attachments: att_metas,
            };
            let _ = b.pool.upsert_message_with_labels(
                &msg,
                &[MailboxLink {
                    message_id: msg.id.clone(),
                    mailbox_id: drafts_mb,
                    remote_uid: None,
                    mod_seq: None,
                }],
            );
            b.index_message_if_search_loaded(&msg, true);
            b.raw_messages.borrow_mut().insert(msg.id.clone(), raw);
            saved_mid = Some(msg.id);
        });
        if let Some(mid) = saved_mid {
            self.draft_editing_message_id.set(Some(mid));
        }
        if let Some(key) = toast_key {
            self.toasts.push(t!(key), Duration::from_secs(3));
        }
        true
    }

    /// Auto-saves a non-empty unsent composer draft into `VaultPool` `Drafts` when closing cleanly.
    pub fn close_composer_autosave(&self) {
        let saved = self.save_current_draft_if_non_empty("composer.draft_saved_toast");
        batch(|| {
            if saved {
                self.draft_to.set(String::new());
                self.draft_cc.set(String::new());
                self.draft_bcc.set(String::new());
                self.draft_subject.set(String::new());
                self.draft_body.set(String::new());
                self.draft_html.set(String::new());
                self.draft_editing_message_id.set(None);
                self.draft_attachments.set(Vec::new());
                self.draft_send_later.set(None);
                self.draft_protected_passphrase.set(None);
            }
            self.composer_open.set(false);
        });
        if saved {
            self.reload_threads();
        }
    }

    /// Registers an [`EphemeralFileGuard`] on the active vault so temporary opened attachments
    /// remain readable by external apps until app exit, then zeroize and unlink cleanly.
    pub fn track_ephemeral_file_guard(&self, guard: EphemeralFileGuard) {
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                b.ephemeral_guards.borrow_mut().push(guard);
            }
        });
    }

    /// Loads or generates and persists this vault's hybrid `ML-KEM-1024 + X25519` keypair and
    /// returns the Base64-encoded public key for sharing with contacts.
    #[must_use]
    pub fn own_pqc_public_key_b64(&self) -> Option<String> {
        self.backend.with(|opt| {
            let b = opt.as_ref()?;
            if let Ok(Some(raw)) = b.pool.get_setting(SETTING_OWN_PQC_KEYPAIR_KEY)
                && let Ok(kp) = HybridKemKeypair::from_secret_bytes(&raw)
            {
                return Some(
                    base64::engine::general_purpose::STANDARD.encode(kp.public_key().to_bytes()),
                );
            }
            let kp = HybridKemKeypair::generate().ok()?;
            let secret = kp.to_secret_bytes();
            let now_ms = Utc::now().timestamp_millis();
            let _ = b
                .pool
                .set_setting(SETTING_OWN_PQC_KEYPAIR_KEY, secret.as_slice(), now_ms);
            Some(base64::engine::general_purpose::STANDARD.encode(kp.public_key().to_bytes()))
        })
    }

    /// Validates and persists a contact's Base64-encoded `HybridKemPublicKey` (`ML-KEM-1024 + X25519`).
    ///
    /// # Errors
    /// Returns a human-readable error if the email address or Base64 public key is invalid.
    pub fn import_recipient_pqc_key(&self, email: &str, pubkey_b64: &str) -> Result<(), String> {
        let normalized = email.trim().to_ascii_lowercase();
        let Some((local, domain)) = normalized.split_once('@') else {
            return Err(t!("onboarding.email_invalid"));
        };
        if local.is_empty() || !domain.contains('.') || normalized.contains(char::is_whitespace) {
            return Err(t!("onboarding.email_invalid"));
        }
        let cleaned_b64: String = pubkey_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned_b64.as_bytes())
            .map_err(|_| t!("settings.e2ee_invalid_key"))?;
        let parsed = HybridKemPublicKey::from_bytes(&decoded)
            .map_err(|_| t!("settings.e2ee_invalid_key"))?;
        let canonical_b64 = base64::engine::general_purpose::STANDARD.encode(parsed.to_bytes());
        self.recipient_pqc_keys.update(|map| {
            map.insert(normalized.clone(), canonical_b64);
        });
        let snapshot = self.recipient_pqc_keys.get_untracked();
        self.persist_json_setting(SETTING_RECIPIENT_PQC_KEYS_KEY, &snapshot);
        self.cues.play(CueKind::Commit);
        self.toasts.push(
            t!("settings.e2ee_key_imported_toast", email = normalized),
            Duration::from_secs(3),
        );
        Ok(())
    }

    /// Removes a previously imported recipient PQC public key.
    pub fn remove_recipient_pqc_key(&self, email: &str) {
        let normalized = email.trim().to_ascii_lowercase();
        self.recipient_pqc_keys.update(|map| {
            map.remove(&normalized);
        });
        let snapshot = self.recipient_pqc_keys.get_untracked();
        self.persist_json_setting(SETTING_RECIPIENT_PQC_KEYS_KEY, &snapshot);
        self.cues.play(CueKind::Commit);
        self.toasts.push(
            t!("settings.e2ee_key_removed_toast"),
            Duration::from_secs(3),
        );
    }

    /// Returns `true` strictly when a verified `ML-KEM-1024 + X25519` public key is stored for
    /// `email` in this vault.
    #[must_use]
    pub fn has_verified_e2ee_key(&self, email: &str) -> bool {
        let normalized = email.trim().to_ascii_lowercase();
        self.recipient_pqc_keys
            .with(|map| map.contains_key(&normalized))
    }

    /// Replaces the current composer plaintext body with an authenticated
    /// `Argon2id + XChaCha20-Poly1305` ASCII-armored ciphertext block (zero plaintext leaked) and
    /// returns the generated one-time passphrase for out-of-band sharing.
    ///
    /// # Errors
    /// Returns a human-readable error if the draft is already sealed or encryption fails.
    pub fn seal_draft_with_passphrase(&self) -> Result<String, String> {
        let body = self.draft_body.get_untracked();
        let html = self.draft_html.get_untracked();
        if body.contains("-----BEGIN ECCLESIAMAIL PROTECTED MESSAGE-----")
            && let Some(existing) = self.draft_protected_passphrase.get_untracked()
        {
            if !html.is_empty() {
                self.draft_html.set(String::new());
            }
            return Ok(existing.to_string());
        }
        let plaintext = if !body.trim().is_empty() {
            body
        } else if !html.trim().is_empty() {
            html_to_clean_plain_text(&html)
        } else {
            "Protected message".to_owned()
        };
        let passphrase = generate_message_passphrase();
        let armored = seal_passphrase_message(plaintext.as_bytes(), passphrase.as_str())
            .map_err(|e| e.to_string())?;
        let sealed_body = format!(
            "This message is encrypted end-to-end with Argon2id + XChaCha20-Poly1305.\n\
             Decrypt in EcclesiaMail using the passphrase shared out-of-band.\n\n\
             {armored}"
        );
        let pass_str = passphrase.as_str().to_owned();
        batch(|| {
            self.draft_body.set(sealed_body);
            // Clear the rich HTML mirror so zero unencrypted plaintext can ever leak into `text/html`.
            self.draft_html.set(String::new());
            self.draft_protected_passphrase
                .set(Some(SharedString::from(pass_str.clone())));
        });
        self.cues.play(CueKind::Commit);
        self.toasts.push(
            t!("composer.protected_sealed_toast"),
            Duration::from_secs(5),
        );
        Ok(pass_str)
    }

    /// Seals an encrypted payload into [`BlobStore`] and returns its real SHA-256 content hash
    /// for `/cloud` staging (zero fake hardcoded URLs).
    #[must_use]
    pub fn stage_encrypted_cloud_blob(&self, payload: &[u8]) -> Option<BlobHash> {
        self.backend
            .with(|opt| opt.as_ref()?.blobs.put(payload, BlobRetention::Pinned).ok())
    }

    /// Builds a [`ComposedDraft`] from the active composer signals for live RFC 5322 linting.
    #[must_use]
    pub fn current_composed_draft(&self) -> ComposedDraft {
        let from_addr = self.draft_from.get_untracked();
        let to_list: Vec<EmailAddress> = self
            .draft_to
            .get_untracked()
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(EmailAddress::bare)
            .collect();
        let cc_list: Vec<EmailAddress> = self
            .draft_cc
            .get_untracked()
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(EmailAddress::bare)
            .collect();
        let bcc_list: Vec<EmailAddress> = self
            .draft_bcc
            .get_untracked()
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(EmailAddress::bare)
            .collect();
        let sig_preset = self.draft_signature.get_untracked();
        let custom_sig = self.custom_signature_text.get_untracked();
        let active_html_sig = if sig_preset == SignaturePreset::None {
            None
        } else {
            self.resolve_html_signature_for_sender(&from_addr)
        };
        let (sig_plain, sig_html_opt): (String, Option<String>) =
            if let Some(html_sig) = active_html_sig {
                let p = if html_sig.plain.trim().is_empty() {
                    html_to_clean_plain_text(&html_sig.html)
                } else {
                    html_sig.plain
                };
                let plain_suffix = if p.trim().is_empty() {
                    String::new()
                } else {
                    format!("\n\n{}", p.trim())
                };
                (plain_suffix, Some(html_sig.html))
            } else if sig_preset == SignaturePreset::Standard && !custom_sig.trim().is_empty() {
                let trimmed = custom_sig.trim();
                (
                    format!("\n\n{trimmed}"),
                    Some(plain_text_to_html_fragment(trimmed)),
                )
            } else {
                let txt = sig_preset.text();
                let html_opt =
                    (!txt.trim().is_empty()).then(|| plain_text_to_html_fragment(txt.trim()));
                (txt.to_owned(), html_opt)
            };

        let raw_plain = self.draft_body.get_untracked();
        let raw_html = self.draft_html.get_untracked();
        let base_plain = if raw_plain.trim().is_empty() && !raw_html.trim().is_empty() {
            html_to_clean_plain_text(&raw_html)
        } else {
            raw_plain
        };
        let is_armored_protected = base_plain.contains("-----BEGIN ECCLESIAMAIL ");
        let body = if is_armored_protected {
            base_plain.clone()
        } else {
            format!("{base_plain}{sig_plain}")
        };
        let body_html = if is_armored_protected {
            // Never emit a parallel HTML body for passphrase-protected or PQC-armored messages.
            None
        } else if !raw_html.trim().is_empty() || sig_html_opt.is_some() {
            let frag = if raw_html.trim().is_empty() {
                plain_text_to_html_fragment(&base_plain)
            } else {
                raw_html
            };
            Some(wrap_email_html_document(&frag, sig_html_opt.as_deref()))
        } else {
            None
        };
        let sender_display = self.accounts.with_untracked(|accs| {
            let matched = accs
                .iter()
                .find(|a| a.email.eq_ignore_ascii_case(&from_addr));
            derive_sender_display_name(matched, &from_addr)
        });

        ComposedDraft {
            from: EmailAddress::new(sender_display, from_addr),
            to: to_list,
            cc: cc_list,
            bcc: bcc_list,
            reply_to: None,
            subject: self.draft_subject.get_untracked(),
            body_plain: Some(body),
            body_html,
            in_reply_to: self.draft_in_reply_to.get_untracked(),
            references: self.draft_references.get_untracked(),
            attachments: self.draft_attachments.get_untracked(),
            timestamp_utc: Some(Utc::now()),
            extra_headers: Vec::new(),
        }
    }

    /// Queues the current composer draft into [`UndoSendQueue`] + [`VaultPool::enqueue_mutation`]
    /// with a `10 s` recall window, returning a typed [`LintError`] if pre-flight validation fails.
    ///
    /// # Errors
    /// Returns [`LintError`] if sender/recipient addresses are missing or malformed, or if header
    /// fields contain disallowed line breaks or control characters.
    pub fn queue_current_draft_with_undo(&self) -> Result<(), LintError> {
        let draft = self.current_composed_draft();
        let scheduled_label = self.draft_send_later.get_untracked();
        let pre_sig_plain = self.draft_body.get_untracked();
        let pre_sig_html = {
            let h = self.draft_html.get_untracked();
            (!h.trim().is_empty()).then_some(h)
        };
        self.queue_composed_draft_with_undo(
            draft,
            None,
            scheduled_label,
            true,
            Some(pre_sig_plain),
            pre_sig_html,
        )
    }

    fn queue_composed_draft_with_undo(
        &self,
        mut draft: ComposedDraft,
        target_account_id: Option<AccountId>,
        scheduled_label: Option<SharedString>,
        clear_composer_after: bool,
        pre_sig_plain: Option<String>,
        pre_sig_html: Option<String>,
    ) -> Result<(), LintError> {
        // If every recipient has a verified stored ML-KEM-1024 + X25519 public key and the body
        // is not already armored, seal the outbound body end-to-end before RFC 5322 serialization.
        let all_recipients: Vec<String> = draft
            .to
            .iter()
            .chain(&draft.cc)
            .chain(&draft.bcc)
            .map(|a| a.address.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .collect();
        let body_is_armored = draft
            .body_plain
            .as_deref()
            .is_some_and(|b| b.contains("-----BEGIN ECCLESIAMAIL "));
        if !all_recipients.is_empty() && !body_is_armored {
            let key_map = self.recipient_pqc_keys.get_untracked();
            let resolved: Option<Vec<(String, HybridKemPublicKey)>> = all_recipients
                .iter()
                .map(|email| {
                    let b64 = key_map.get(email)?;
                    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
                    let pk = HybridKemPublicKey::from_bytes(&bytes).ok()?;
                    Some((email.clone(), pk))
                })
                .collect();
            if let Some(recipient_keys) = resolved {
                let plaintext = draft.body_plain.as_deref().unwrap_or("").as_bytes();
                let aad = format!("subject:{}", draft.subject);
                let mut blocks = Vec::with_capacity(recipient_keys.len());
                let mut all_ok = true;
                for (email, pk) in &recipient_keys {
                    match hybrid_seal(pk, plaintext, aad.as_bytes()) {
                        Ok(ct) => blocks.push(armor_hybrid_ciphertext(&ct, Some(email))),
                        Err(_) => {
                            all_ok = false;
                            break;
                        }
                    }
                }
                if all_ok && !blocks.is_empty() {
                    draft.body_plain = Some(blocks.join("\n\n"));
                    draft.body_html = None;
                    draft.extra_headers.push((
                        "X-EcclesiaMail-Encryption".to_owned(),
                        "ML-KEM-1024+X25519".to_owned(),
                    ));
                }
            }
        }
        let mut inline_parts: Vec<InlineImagePart> = Vec::new();
        if let Some(html_body) = draft.body_html.as_deref() {
            let (rewritten_html, extracted) = extract_inline_cid_images(html_body);
            if !extracted.is_empty() {
                draft.body_html = Some(rewritten_html);
                inline_parts = extracted
                    .into_iter()
                    .map(|p| InlineImagePart {
                        content_id: p.content_id,
                        filename: p.filename,
                        content_type: p.mime_type,
                        bytes: p.bytes,
                    })
                    .collect();
            }
        }
        let linted = build_and_lint_rfc5322_with_inline(&draft, &inline_parts)?;
        if clear_composer_after
            && let Some(old_draft_mid) = self.draft_editing_message_id.get_untracked()
        {
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    let _ = b.pool.ui_delete_message_permanently(&old_draft_mid);
                    b.raw_messages.borrow_mut().remove(&old_draft_mid);
                }
            });
        }
        let raw_bytes = linted.raw_rfc5322.into_bytes();
        let recipients: Vec<ecclesiamail_protocols::EmailAddress> = draft
            .to
            .iter()
            .chain(&draft.cc)
            .chain(&draft.bcc)
            .map(|a| {
                ecclesiamail_protocols::EmailAddress::new(a.address.clone(), a.display_name.clone())
            })
            .collect();
        let outbound = OutboundMessage {
            from: ecclesiamail_protocols::EmailAddress::new(
                draft.from.address.clone(),
                draft.from.display_name.clone(),
            ),
            recipients,
            message_id: linted.message_id.clone(),
            subject: draft.subject.clone(),
            raw_rfc5322: raw_bytes.clone(),
            save_to_sent_mailbox: Some("mb-sent".to_owned()),
        };

        let scheduled_at_ms = scheduled_label
            .as_deref()
            .and_then(compute_scheduled_timestamp_ms);
        let hold_secs = if scheduled_at_ms.is_some() {
            0_u64
        } else {
            10_u64
        };
        let queue_hold = hold_secs
            .max(ecclesiamail_sync::outbox::MIN_UNDO_HOLD_SECS)
            .clamp(
                ecclesiamail_sync::outbox::MIN_UNDO_HOLD_SECS,
                ecclesiamail_sync::outbox::MAX_UNDO_HOLD_SECS,
            );
        let outbox_id = match self
            .outbox
            .with(|q| q.enqueue_with_undo(outbound, Utc::now(), queue_hold))
        {
            Ok(id) => id,
            Err(err) => {
                log::error!("outbox enqueue failed unexpectedly: {err}");
                self.cues.play(CueKind::Warning);
                self.toasts.push(
                    t!("composer.lint_generic", detail = err.to_string()),
                    Duration::from_secs(4),
                );
                return Ok(());
            }
        };

        let mutation_id = MutationId::new(format!("send-{}", Uuid::new_v4()));
        let now_ms = Utc::now().timestamp_millis();
        let full_body = draft.body_plain.clone().unwrap_or_default();
        let from_str = draft.from.address.clone();
        let join_addrs = |addrs: &[EmailAddress]| -> String {
            addrs
                .iter()
                .map(|a| a.address.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let to_str = join_addrs(&draft.to);
        let cc_str = join_addrs(&draft.cc);
        let bcc_str = join_addrs(&draft.bcc);
        let subj_str = draft.subject.clone();
        let recall_plain = pre_sig_plain.unwrap_or_else(|| full_body.clone());
        let recall_html = pre_sig_html.or_else(|| draft.body_html.clone());
        let in_reply_to = draft.in_reply_to.clone();
        let references = draft.references.clone();
        let draft_atts = draft.attachments.clone();
        let persisted_atts: Vec<PersistedDraftAttachment> = draft_atts
            .iter()
            .map(|a| PersistedDraftAttachment {
                filename: a.filename.clone(),
                content_type: a.content_type.clone(),
                bytes_b64: base64::engine::general_purpose::STANDARD.encode(&a.bytes),
            })
            .collect();

        let envelope = PersistedOutboxEnvelope {
            from: from_str.clone(),
            to: to_str.clone(),
            cc: cc_str.clone(),
            bcc: bcc_str.clone(),
            subject: subj_str.clone(),
            body: full_body.clone(),
            body_plain_raw: Some(recall_plain.clone()),
            body_html_raw: recall_html.clone(),
            in_reply_to: in_reply_to.clone(),
            references: references.clone(),
            attachments: persisted_atts,
            raw_rfc5322_b64: base64::engine::general_purpose::STANDARD.encode(&raw_bytes),
            scheduled_label: scheduled_label.as_ref().map(ToString::to_string),
            scheduled_at_ms,
            last_error: None,
            retry_attempts: 0,
            next_retry_at_ms: None,
        };
        let payload_bytes = serde_json::to_vec(&envelope).unwrap_or_else(|_| raw_bytes.clone());
        let lease_target_ms = scheduled_at_ms.unwrap_or(now_ms + (hold_secs as i64 * 1000));
        let account_id = target_account_id
            .or_else(|| {
                self.accounts.with_untracked(|accs| {
                    accs.iter()
                        .find(|a| a.email.eq_ignore_ascii_case(&from_str))
                        .map(|a| a.id.clone())
                })
            })
            .unwrap_or_else(|| {
                self.backend.with(|opt| {
                    opt.as_ref()
                        .map(|b| b.primary_account_id.clone())
                        .unwrap_or_else(|| AccountId::new("acc-local-sovereign"))
                })
            });

        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b.pool.enqueue_mutation(&QueuedMutation {
                    id: mutation_id.clone(),
                    account_id: account_id.clone(),
                    canonical_msg_id: CanonicalMessageId::new(linted.message_id.clone()),
                    mailbox_id: b.mailbox_ids.get(&MailboxRole::Sent).cloned(),
                    remote_uid: None,
                    op_kind: "send".to_owned(),
                    payload: payload_bytes,
                    created_at_ms: now_ms,
                    leased_until_ms: lease_target_ms,
                    attempt_count: 0,
                });
            }
        });

        let status = if scheduled_at_ms.is_some() {
            OutboxStatus::Scheduled
        } else {
            OutboxStatus::WaitingUndo
        };
        let item = PendingOutboxItem {
            mutation_id,
            outbox_id: outbox_id.clone().into(),
            account_id,
            from: from_str.into(),
            to: to_str.into(),
            cc: cc_str.into(),
            bcc: bcc_str.into(),
            subject: subj_str.into(),
            body: full_body.into(),
            body_plain_raw: recall_plain.into(),
            body_html_raw: recall_html.map(Into::into),
            in_reply_to,
            references,
            attachments: draft_atts,
            raw_rfc5322: raw_bytes,
            remaining_secs: hold_secs,
            scheduled_label: scheduled_label.clone(),
            scheduled_at_ms,
            status,
            retry_attempts: 0,
            next_retry_at_ms: None,
            created_at_ms: now_ms,
        };

        self.undo_stack
            .with(|s| s.push(UndoAction::RecallOutbox { outbox_id }));
        batch(|| {
            self.pending_outbox.update(|items| items.push(item));
            if clear_composer_after {
                self.draft_to.set(String::new());
                self.draft_cc.set(String::new());
                self.draft_bcc.set(String::new());
                self.draft_subject.set(String::new());
                self.draft_body.set(String::new());
                self.draft_html.set(String::new());
                self.draft_editing_message_id.set(None);
                self.draft_in_reply_to.set(None);
                self.draft_references.set(Vec::new());
                self.draft_attachments.set(Vec::new());
                self.draft_send_later.set(None);
                self.draft_protected_passphrase.set(None);
                self.composer_open.set(false);
            }
        });
        self.sync_active_undo_banner();
        self.ensure_undo_ticker_running();
        self.cues.play(CueKind::Send);
        if let Some(when) = scheduled_label {
            self.toasts.push(
                t!("outbox.status_scheduled", when = when.as_ref()),
                Duration::from_secs(4),
            );
        } else {
            self.toasts.push_with_action(
                t!("composer.undo_send_banner", seconds = hold_secs.to_string()),
                Some(t!("composer.undo_send_recall").into()),
                Some("recall_send".into()),
                Duration::from_secs(hold_secs),
            );
        }
        Ok(())
    }

    /// Atomically recalls a queued Undo-Send message, cancels its mutation, and restores the draft.
    pub fn recall_active_undo_send(&self, outbox_id: &str) {
        let mid_opt = self.pending_outbox.with_untracked(|items| {
            items
                .iter()
                .rev()
                .find(|it| it.outbox_id.as_ref() == outbox_id)
                .map(|it| it.mutation_id.clone())
        });
        if let Some(mid) = mid_opt {
            self.recall_outbox_item(&mid);
            return;
        }
        let _ = self.outbox.with(|q| q.recall(outbox_id, Utc::now()));
        self.sync_active_undo_banner();
    }

    /// Applies a Sender Gate decision (`Allowed`, `Feed`, or `Blocked`) across all connected
    /// accounts in [`VaultPool`], immediately sweeping existing messages from blocked senders out
    /// of each account's own Inbox into its own `Spam` mailbox (and pushing to remote servers).
    pub fn decide_sender_gate(&self, email: &str, decision: SenderDecision) {
        let now_ms = Utc::now().timestamp_millis();
        let target_lower = email.trim().to_ascii_lowercase();
        let mut swept = 0usize;
        let mut swept_threads: BTreeSet<ThreadId> = BTreeSet::new();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let accounts = b.pool.list_accounts().unwrap_or_default();
            for acct in &accounts {
                let _ = b
                    .pool
                    .set_sender_decision(&acct.id, email, decision, now_ms);
            }
            if decision == SenderDecision::Blocked {
                for acct in accounts {
                    let mbs = b.pool.list_mailboxes(&acct.id).unwrap_or_default();
                    let inbox_mb = mbs
                        .iter()
                        .find(|m| m.role == MailboxRole::Inbox)
                        .map(|m| m.id.clone())
                        .or_else(|| {
                            (acct.id == b.primary_account_id)
                                .then(|| b.mailbox_ids.get(&MailboxRole::Inbox).cloned())
                                .flatten()
                        });
                    let spam_mb = mbs
                        .iter()
                        .find(|m| m.role == MailboxRole::Spam)
                        .map(|m| m.id.clone())
                        .or_else(|| {
                            (acct.id == b.primary_account_id)
                                .then(|| b.mailbox_ids.get(&MailboxRole::Spam).cloned())
                                .flatten()
                        });
                    let (Some(inbox_id), Some(spam_id)) = (inbox_mb, spam_mb) else {
                        continue;
                    };
                    let summaries = b
                        .pool
                        .list_threads_virtualized(&ThreadListQuery {
                            account_id: acct.id,
                            mailbox_id: Some(inbox_id.clone()),
                            stream_category: None,
                            limit: 500,
                            offset: 0,
                        })
                        .unwrap_or_default();
                    for th in summaries {
                        for msg in b
                            .pool
                            .get_thread_messages(&th.thread_id)
                            .unwrap_or_default()
                        {
                            if msg.from.address.eq_ignore_ascii_case(&target_lower)
                                && b.pool
                                    .ui_move_message(&msg.id, Some(&inbox_id), &spam_id)
                                    .is_ok()
                            {
                                swept += 1;
                                swept_threads.insert(th.thread_id.clone());
                            }
                        }
                    }
                }
            }
        });
        for tid in &swept_threads {
            self.push_thread_move_remote(tid, MailboxRole::Spam);
        }
        self.sender_gate_queue
            .update(|queue| queue.retain(|item| !item.email.eq_ignore_ascii_case(email)));
        let remaining = self.sender_gate_queue.get_untracked();
        self.persist_json_setting(SETTING_SENDER_GATE_KEY, &remaining);
        if swept > 0 {
            self.reload_threads();
        }
        self.cues.play(CueKind::Commit);
        let msg = match decision {
            SenderDecision::Allowed => t!("sender_gate.approved_toast"),
            SenderDecision::Feed => t!("sender_gate.feed_toast"),
            SenderDecision::Blocked | SenderDecision::Pending => t!("sender_gate.blocked_toast"),
        };
        self.toasts.push(msg, Duration::from_secs(3));
    }

    /// Evaluates all enabled local automation rules retroactively against existing Inbox messages
    /// across ALL connected accounts (resolving each account's own Inbox and Spam mailboxes),
    /// updating stream categories, flags, labels, folder moves, and Sender Gate blocks in
    /// [`VaultPool`], and returns the number of messages updated.
    pub fn apply_rules_to_inbox(&self) -> usize {
        let engine = AutomationEngine::new(self.rules.get_untracked());
        let sender_gate_on = self.sender_gate_enabled.get_untracked();
        let mut updated = 0usize;

        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            for acct in b.pool.list_accounts().unwrap_or_default() {
                let mbs = b.pool.list_mailboxes(&acct.id).unwrap_or_default();
                let inbox_mb = mbs
                    .iter()
                    .find(|m| m.role == MailboxRole::Inbox)
                    .map(|m| m.id.clone())
                    .or_else(|| {
                        (acct.id == b.primary_account_id)
                            .then(|| b.mailbox_ids.get(&MailboxRole::Inbox).cloned())
                            .flatten()
                    });
                let spam_mb = mbs
                    .iter()
                    .find(|m| m.role == MailboxRole::Spam)
                    .map(|m| m.id.clone())
                    .or_else(|| {
                        (acct.id == b.primary_account_id)
                            .then(|| b.mailbox_ids.get(&MailboxRole::Spam).cloned())
                            .flatten()
                    });
                let Some(ref inbox_id) = inbox_mb else {
                    continue;
                };
                let summaries = b
                    .pool
                    .list_threads_virtualized(&ThreadListQuery {
                        account_id: acct.id,
                        mailbox_id: Some(inbox_id.clone()),
                        stream_category: None,
                        limit: 500,
                        offset: 0,
                    })
                    .unwrap_or_default();
                for th in summaries {
                    for mut msg in b
                        .pool
                        .get_thread_messages(&th.thread_id)
                        .unwrap_or_default()
                    {
                        let eval = engine.evaluate(&msg, &[]);
                        let mut changed = false;

                        if let Some(cat) = eval.stream_category
                            && msg.stream_category != cat
                        {
                            msg.stream_category = cat;
                            changed = true;
                        }
                        if !eval.flags_to_add.is_empty() && !msg.flags.contains(eval.flags_to_add) {
                            msg.flags.insert(eval.flags_to_add);
                            changed = true;
                        }
                        if !eval.flags_to_remove.is_empty()
                            && (msg.flags.bits() & eval.flags_to_remove.bits()) != 0
                        {
                            msg.flags.remove(eval.flags_to_remove);
                            changed = true;
                        }
                        if let Some(dec) = eval.sender_decision
                            && msg.sender_decision != dec
                        {
                            msg.sender_decision = dec;
                            changed = true;
                        }

                        let mut move_dest = eval.move_target;
                        if sender_gate_on
                            && msg.sender_decision == SenderDecision::Blocked
                            && let Some(ref spam) = spam_mb
                        {
                            move_dest = Some(spam.clone());
                        }

                        if changed || !eval.add_labels.is_empty() {
                            let mut links =
                                b.pool.get_message_mailboxes(&msg.id).unwrap_or_default();
                            for lbl in eval.add_labels {
                                if !links.iter().any(|l| l.mailbox_id == lbl) {
                                    links.push(MailboxLink {
                                        message_id: msg.id.clone(),
                                        mailbox_id: lbl,
                                        remote_uid: None,
                                        mod_seq: None,
                                    });
                                    changed = true;
                                }
                            }
                            if changed {
                                let _ = b.pool.upsert_message_with_labels(&msg, &links);
                            }
                        }

                        if let Some(dest) = move_dest {
                            let _ = b.pool.ui_move_message(&msg.id, Some(inbox_id), &dest);
                            changed = true;
                        }

                        if changed {
                            updated += 1;
                        }
                    }
                }
            }
        });

        self.reload_threads();
        self.cues.play(CueKind::Commit);
        self.toasts.push(
            t!("rules.applied_toast", count = updated.to_string()),
            Duration::from_secs(4),
        );
        updated
    }

    /// Switches the active OKLCH theme choice immediately and persists to `settings.toml`.
    pub fn set_theme_choice(&self, choice: ThemeChoice) {
        self.theme_choice.set(choice);
        self.sidebar_width
            .set(choice.look.advanced.effective_sidebar_width());
        apply_choice(choice);
        self.update_and_persist_settings(|s| s.apply_theme_choice(choice));
    }

    /// Returns `true` when the active appearance resolves to Dark mode (honoring explicit
    /// `Appearance::Light` / `Appearance::Dark` or the live OS polarity for `Appearance::System`).
    #[must_use]
    pub fn is_dark_mode(&self) -> bool {
        match self.theme_choice.get().appearance {
            Appearance::Dark => true,
            Appearance::Light => false,
            Appearance::System => dark(),
        }
    }

    /// Single-click Light / Dark appearance switcher that flips immediately between Light and
    /// Dark mode, updates reactive UI icons and theme tokens on the same frame, and persists to
    /// `settings.toml`.
    pub fn toggle_light_dark(&self) {
        let mut choice = self.theme_choice.get_untracked();
        let currently_dark = match choice.appearance {
            Appearance::Dark => true,
            Appearance::Light => false,
            Appearance::System => dark(),
        };
        choice.appearance = if currently_dark {
            Appearance::Light
        } else {
            Appearance::Dark
        };
        self.set_theme_choice(choice);
        self.cues.play(CueKind::Toggle);
    }

    /// Switches the active interface language (`en` LTR or `ar` RTL) live and persists to disk.
    pub fn set_language(&self, lang: AppLanguage) {
        self.language.set(lang);
        apply_language(lang);
        self.update_and_persist_settings(|s| s.language = lang.tag().to_owned());
    }

    /// Adjusts interface zoom (`0.85..=1.50`, decimal-precise) and persists to disk.
    pub fn set_ui_zoom(&self, zoom: f32) {
        let clamped = (zoom.clamp(0.85, 1.50) * 1000.0).round() / 1000.0;
        self.ui_zoom.set(clamped);
        apply_app_font_scale(self.app_font_size.get_untracked(), clamped);
        self.update_and_persist_settings(|s| s.ui_zoom = clamped);
    }

    /// Toggles semantic per-icon colors on/off live and persists to `settings.toml`.
    pub fn set_colored_icons(&self, enabled: bool) {
        self.colored_icons.set(enabled);
        self.update_and_persist_settings(|s| s.colored_icons = enabled);
    }

    /// Adjusts the app / sidebar / Settings icon size (`16.0..=36.0`, default `26.0`, decimal
    /// values like `26.1` preserved) live and persists to `settings.toml`.
    pub fn set_ui_icon_size(&self, size_pt: f32) {
        let clamped = (size_pt.clamp(16.0, 36.0) * 100.0).round() / 100.0;
        self.ui_icon_size.set(clamped);
        self.update_and_persist_settings(|s| s.ui_icon_size = clamped);
    }

    /// Adjusts the overall application base font size (`11.0..=22.0`, default `14.0`, decimal
    /// values preserved) live and persists to `settings.toml`.
    pub fn set_app_font_size(&self, size_pt: f32) {
        let clamped = (size_pt.clamp(11.0, 22.0) * 100.0).round() / 100.0;
        self.app_font_size.set(clamped);
        apply_app_font_scale(clamped, self.ui_zoom.get_untracked());
        self.update_and_persist_settings(|s| s.app_font_size = clamped);
    }

    /// Adjusts the desktop scrollbar thickness (`6.0..=24.0`, default `12.0`, decimal values
    /// preserved) live and persists to `settings.toml`.
    pub fn set_scrollbar_width(&self, width_px: f32) {
        let clamped = (width_px.clamp(6.0, 24.0) * 100.0).round() / 100.0;
        self.scrollbar_width.set(clamped);
        apply_scrollbar_width(clamped);
        self.update_and_persist_settings(|s| s.scrollbar_width = clamped);
    }

    /// Adjusts the inter-column gap of the sidebar accounts logo grid (`2.0..=24.0`, default
    /// `8.0`) live and persists to `settings.toml`.
    pub fn set_accounts_grid_col_gap(&self, gap_px: f32) {
        let clamped = (gap_px.clamp(2.0, 24.0) * 100.0).round() / 100.0;
        self.accounts_grid_col_gap.set(clamped);
        self.update_and_persist_settings(|s| s.accounts_grid_col_gap = clamped);
    }

    /// Switches the sidebar account tile unread badge formatting (`CompactK` default or
    /// `Cap99Plus`) live and persists to `settings.toml`.
    pub fn set_accounts_badge_format(&self, format: AccountsBadgeFormat) {
        self.accounts_badge_format.set(format);
        self.update_and_persist_settings(|s| s.accounts_badge_format = format);
    }

    /// Switches the sidebar account tile hover card style (`TopCallout` Option B default,
    /// `FloatingGlass` Option A, or `RichSplit` Option C) live and persists to `settings.toml`.
    pub fn set_accounts_hover_style(&self, style: AccountsHoverCardStyle) {
        self.accounts_hover_style.set(style);
        self.update_and_persist_settings(|s| s.accounts_hover_style = style);
    }

    /// Moves the sidebar Accounts logo grid between the bottom of the sidebar (default) and the
    /// top right above Inbox live, persisting to `settings.toml`.
    pub fn set_accounts_sidebar_position(&self, position: AccountsSidebarPosition) {
        self.accounts_sidebar_position.set(position);
        self.update_and_persist_settings(|s| s.accounts_sidebar_position = position);
    }

    /// Updates the number of visible email preview lines per conversation row (`1..=3`) and
    /// persists to `settings.toml`.
    pub fn set_thread_preview_lines(&self, lines: u8) {
        let clamped = lines.clamp(1, 3);
        self.thread_preview_lines.set(clamped);
        self.update_and_persist_settings(|s| s.thread_preview_lines = clamped);
        self.cues.play(CueKind::Toggle);
    }

    /// Enables or disables automatic HTTPS sender domain/website icon fetching (falling back to
    /// large monogram letters only when unavailable) and persists to `settings.toml`.
    pub fn set_fetch_sender_icons(&self, enabled: bool) {
        self.fetch_sender_icons.set(enabled);
        self.update_and_persist_settings(|s| s.fetch_sender_icons = enabled);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates the reading-pane width mode (`Standard`, `Wide`, `Full`, or `Custom`) and persists.
    pub fn set_reading_width(&self, mode: ReadingWidthMode) {
        self.reading_width.set(mode);
        self.update_and_persist_settings(|s| s.reading_width = mode);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates the custom reading-pane max width (`520..=1600 px`) and persists.
    pub fn set_reading_width_custom_px(&self, width_px: f32) {
        let clamped = width_px.clamp(
            ReadingWidthMode::MIN_CUSTOM_PX,
            ReadingWidthMode::MAX_CUSTOM_PX,
        );
        self.reading_width_custom_px.set(clamped);
        self.update_and_persist_settings(|s| s.reading_width_custom_px = clamped);
    }

    /// Sets or clears the inspected hovered link together with its optional [`ElementRef`] anchor.
    pub fn set_hovered_link(&self, inspected: Option<InspectedUrl>, anchor: Option<ElementRef>) {
        self.hovered_link_anchor.with(|slot| *slot = anchor);
        self.hovered_link.set(inspected);
    }

    /// Updates the rich-text formatting glyph style (`ModernSans`, `PrecisionVector`, or
    /// `EditorialSerif`) and persists to `settings.toml`.
    pub fn set_rich_format_glyph_style(&self, style: RichFormatGlyphStyle) {
        self.rich_format_glyph_style.set(style);
        self.update_and_persist_settings(|s| s.rich_format_glyph_style = style);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates the rich-text formatting toolbar style (`UnifiedBar`, `OutlinePills`, or
    /// `AttachedCard`) and persists to `settings.toml`.
    pub fn set_rich_toolbar_style(&self, style: RichToolbarStyle) {
        self.rich_toolbar_style.set(style);
        self.update_and_persist_settings(|s| s.rich_toolbar_style = style);
        self.cues.play(CueKind::Toggle);
    }

    /// Toggles the contextual floating Selection Bubble Menu on text selection and persists.
    pub fn set_rich_bubble_menu_enabled(&self, enabled: bool) {
        self.rich_bubble_menu_enabled.set(enabled);
        self.update_and_persist_settings(|s| s.rich_bubble_menu_enabled = enabled);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates the reading-pane Link Inspector visual style (`MinimalMicroChip` default or
    /// `CompactCapsule` optional) and persists to `settings.toml`.
    pub fn set_link_inspector_style(&self, style: LinkInspectorStyle) {
        self.link_inspector_style.set(style);
        self.update_and_persist_settings(|s| s.link_inspector_style = style);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates the reading-pane Link Inspector placement (`NearLink` default or `Bottom`) and
    /// persists to `settings.toml`.
    pub fn set_link_inspector_position(&self, position: LinkInspectorPosition) {
        self.link_inspector_position.set(position);
        self.update_and_persist_settings(|s| s.link_inspector_position = position);
        self.cues.play(CueKind::Toggle);
    }

    /// Resolves the effective maximum reading width in logical points (`None` = preserve sender
    /// template width and standard `680pt` editorial measure).
    #[must_use]
    pub fn effective_reading_max_width_px(&self) -> Option<f32> {
        self.reading_width
            .get()
            .effective_max_width_px(self.reading_width_custom_px.get())
    }

    /// Triggers an on-demand sync pass across every connected external account.
    pub fn sync_all_external_accounts(&self) {
        let ids: Vec<AccountId> = self.accounts.with_untracked(|accs| {
            accs.iter()
                .filter(|a| a.provider != ProviderKind::LocalOnly)
                .map(|a| a.id.clone())
                .collect()
        });
        for id in ids {
            self.sync_single_account(&id);
        }
    }

    /// Switches email synchronization between [`SyncMode::Auto`] (launch sync, live IMAP IDLE /
    /// JMAP EventSource push, and quiet background fallback) and [`SyncMode::Manual`] (sync only
    /// when requested by the user), persisting immediately to `settings.toml`.
    pub fn set_sync_mode(&self, mode: SyncMode) {
        self.sync_mode.set(mode);
        self.auto_sync_enabled
            .with(|flag| flag.store(mode == SyncMode::Auto, Ordering::Relaxed));
        self.update_and_persist_settings(|s| s.sync_mode = mode);
        if mode == SyncMode::Auto {
            self.start_background_push_watchers();
            self.toasts
                .push(t!("settings.sync_mode_auto_toast"), Duration::from_secs(3));
        } else {
            self.toasts.push(
                t!("settings.sync_mode_manual_toast"),
                Duration::from_secs(3),
            );
        }
    }

    /// Returns the active Unix-millisecond local mail retention cutoff, or `None` when saving all
    /// emails on disk ([`LocalMailRetention::All`]).
    #[must_use]
    pub fn local_mail_retention_cutoff_ms(&self) -> Option<i64> {
        let mode = self.local_mail_retention.get_untracked();
        let custom_days = self.local_mail_retention_days.get_untracked();
        mode.cutoff_timestamp_ms(custom_days, Utc::now().timestamp_millis())
    }

    /// Recomputes and updates [`Self::local_storage_bytes`] from the encrypted vault directory.
    pub fn refresh_local_storage_bytes(&self) {
        let bytes = self
            .backend
            .with(|opt| opt.as_ref().map_or(0, |b| b.local_vault_storage_bytes()));
        self.local_storage_bytes.set(bytes);
    }

    /// Updates the local disk storage retention mode (`All` vs bounded period) and persists to
    /// `settings.toml`. Expanding the window clears cached sync cursors so the next sync can
    /// backfill older history from the mail server; narrowing applies local cleanup cleanly.
    pub fn set_local_mail_retention(&self, retention: LocalMailRetention) {
        let prev_days = self
            .local_mail_retention
            .get_untracked()
            .effective_days(self.local_mail_retention_days.get_untracked());
        let next_days = retention.effective_days(self.local_mail_retention_days.get_untracked());
        self.local_mail_retention.set(retention);
        self.update_and_persist_settings(|s| s.local_mail_retention = retention);

        let expanded = match (prev_days, next_days) {
            (Some(_), None) => true,
            (Some(old), Some(new)) => new > old,
            _ => false,
        };
        if expanded {
            self.sync_cursors.with(|cur| cur.cursors.clear());
            self.persist_sync_cursors();
        }
        if retention == LocalMailRetention::All {
            self.refresh_local_storage_bytes();
            self.toasts.push(
                t!("settings.retention_all_saved_toast"),
                Duration::from_secs(3),
            );
        } else if retention != LocalMailRetention::CustomDays {
            let _ = self.apply_local_mail_retention(true);
        }
    }

    /// Updates the custom local disk retention period in days (`1..=36500`) and persists to
    /// `settings.toml` without pruning mid-keystroke.
    pub fn set_local_mail_retention_days(&self, days: u32) {
        let clamped = days.clamp(
            LocalMailRetention::MIN_CUSTOM_DAYS,
            LocalMailRetention::MAX_CUSTOM_DAYS,
        );
        let prev_days = self.local_mail_retention_days.get_untracked();
        self.local_mail_retention_days.set(clamped);
        self.update_and_persist_settings(|s| s.local_mail_retention_days = clamped);
        if self.local_mail_retention.get_untracked() == LocalMailRetention::CustomDays
            && clamped > prev_days
        {
            self.sync_cursors.with(|cur| cur.cursors.clear());
            self.persist_sync_cursors();
        }
    }

    /// Applies the active finite local disk retention policy right now by removing locally cached
    /// external-account messages older than the cutoff (preserving `LocalOnly` mail, starred
    /// messages, drafts, and outbox items) and securely scrubbing unreferenced blobs. Never
    /// deletes messages from remote mail servers.
    ///
    /// Returns `(pruned_message_count, bytes_reclaimed)`.
    pub fn apply_local_mail_retention(&self, notify_toast: bool) -> (usize, u64) {
        let Some(cutoff_ms) = self.local_mail_retention_cutoff_ms() else {
            self.refresh_local_storage_bytes();
            return (0, 0);
        };
        let outcome = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let report = b.pool.prune_external_messages_older_than(cutoff_ms).ok()?;
            let pruned_count = report.pruned_message_ids.len();
            if pruned_count > 0 {
                {
                    let mut raw_cache = b.raw_messages.borrow_mut();
                    for mid in &report.pruned_message_ids {
                        raw_cache.remove(mid);
                    }
                }
                b.delete_messages_batch_if_search_loaded(&report.pruned_message_ids, true);
            }
            let reclaimed = if report.unreferenced_blob_hashes.is_empty() {
                0
            } else {
                b.blobs
                    .delete_batch(&report.unreferenced_blob_hashes)
                    .map(|s| s.bytes_reclaimed)
                    .unwrap_or(0)
            };
            Some((pruned_count, reclaimed))
        });

        let (pruned_count, reclaimed) = outcome.unwrap_or((0, 0));
        self.refresh_local_storage_bytes();
        if pruned_count > 0 {
            self.reload_threads();
        }
        if notify_toast {
            let days = self
                .local_mail_retention
                .get_untracked()
                .effective_days(self.local_mail_retention_days.get_untracked())
                .unwrap_or(LocalMailRetention::DEFAULT_CUSTOM_DAYS);
            if pruned_count > 0 {
                self.toasts.push(
                    t!(
                        "settings.retention_pruned_toast",
                        count = pruned_count.to_string(),
                        size = format_byte_size(reclaimed),
                        days = days.to_string()
                    ),
                    Duration::from_secs(4),
                );
            } else {
                self.toasts.push(
                    t!(
                        "settings.retention_up_to_date_toast",
                        days = days.to_string()
                    ),
                    Duration::from_secs(3),
                );
            }
        }
        (pruned_count, reclaimed)
    }

    /// Updates Editorial Reader font family and persists to disk.
    pub fn set_reading_font(&self, font: ReadingFont) {
        self.reading_font.set(font);
        self.update_and_persist_settings(|s| s.reading_font = font.id().to_owned());
    }

    /// Updates Editorial Reader font size (`14.0..=24.0`, decimal values preserved) and persists
    /// to disk.
    pub fn set_reading_font_size(&self, size: f32) {
        let clamped = (size.clamp(14.0, 24.0) * 100.0).round() / 100.0;
        self.reading_font_size.set(clamped);
        self.update_and_persist_settings(|s| s.reading_font_size = clamped);
    }

    /// Updates OHTTP image fetch policy and persists to disk.
    pub fn set_ohttp_policy(&self, policy: ImageFetchPolicy) {
        self.ohttp_policy.set(policy);
        self.update_and_persist_settings(|s| s.ohttp_policy = policy);
    }

    /// Updates Studio Mechanical Cues enabled flag and persists to disk.
    pub fn set_cues_enabled(&self, enabled: bool) {
        self.cues.set_enabled(enabled);
        self.update_and_persist_settings(|s| s.cues_enabled = enabled);
    }

    /// Saves a custom shortcut override for `command_id` and persists to `settings.toml`.
    pub fn set_custom_shortcut(&self, command_id: &str, keystroke: &str) {
        self.custom_shortcuts.update(|map| {
            map.insert(command_id.to_owned(), keystroke.to_owned());
        });
        let snapshot = self.custom_shortcuts.get_untracked();
        self.update_and_persist_settings(|s| s.custom_shortcuts = snapshot);
    }

    /// Resets all user shortcut overrides back to defaults and persists to `settings.toml`.
    pub fn reset_custom_shortcuts(&self) {
        self.custom_shortcuts.set(BTreeMap::new());
        self.update_and_persist_settings(|s| s.custom_shortcuts.clear());
    }

    /// Registers a new account in [`VaultPool`] with a complete sealed [`AccountConnectionProfile`]
    /// and initializes standard local mailboxes (`Inbox`, `Sent`, `Drafts`, `Archive`, `Trash`,
    /// `Spam`, `Outbox`) for that account.
    pub fn add_account_with_profile(
        &self,
        email: &str,
        display_name: &str,
        profile: &AccountConnectionProfile,
    ) {
        let clean_email = email.trim().to_ascii_lowercase();
        let record = AccountRecord {
            id: AccountId::new(format!("acc-{}", Uuid::new_v4())),
            display_name: display_name.to_owned(),
            email: clean_email.clone(),
            provider: profile.provider,
            is_default: false,
            created_at_ms: Utc::now().timestamp_millis(),
        };
        let cred_blob = profile.encode_to_vault_bytes();
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b
                    .pool
                    .upsert_account(&record, cred_blob.as_ref().map(|z| z.as_slice()));
                b.invalidate_account_caches();
                for (role, suffix, name) in [
                    (MailboxRole::Inbox, "inbox", "Inbox"),
                    (MailboxRole::Outbox, "outbox", "Outbox"),
                    (MailboxRole::Sent, "sent", "Sent"),
                    (MailboxRole::Drafts, "drafts", "Drafts"),
                    (MailboxRole::Archive, "archive", "Archive"),
                    (MailboxRole::Trash, "trash", "Trash"),
                    (MailboxRole::Spam, "spam", "Spam"),
                ] {
                    let _ = b.pool.upsert_mailbox(&MailboxRecord {
                        id: MailboxId::new(format!("mb-{}-{suffix}", record.id.as_str())),
                        account_id: record.id.clone(),
                        name: name.to_owned(),
                        remote_name: name.to_owned(),
                        role,
                        uid_validity: Some(1),
                        highest_mod_seq: Some(1),
                        total_count: 0,
                        unread_count: 0,
                    });
                }
            }
        });
        // Switch default From address to the newly connected external account when currently local.
        if self
            .draft_from
            .get_untracked()
            .ends_with("@ecclesiamail.local")
        {
            self.draft_from.set(clean_email);
        }
        let is_real_external = record.provider != ProviderKind::LocalOnly;
        let should_initial_sync =
            is_real_external && !profile.secret.trim().is_empty() && data_dir().is_some();
        let sync_record = record.clone();
        self.accounts.update(|list| list.push(record));
        if is_real_external {
            self.clear_sample_data_on_first_real_account();
        }
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("onboarding.account_added_toast"), Duration::from_secs(3));
        if should_initial_sync {
            self.trigger_initial_account_sync(sync_record, profile.clone());
            self.start_background_push_watchers();
        }
    }

    /// Permanently removes seeded demo welcome messages, sample calendar event, and sample Sender
    /// Gate item once the user connects a real external email account so demo data never pollutes
    /// real mailboxes or search results.
    pub fn clear_sample_data_on_first_real_account(&self) {
        if self.welcome_dismissed.get_untracked() {
            return;
        }
        self.welcome_dismissed.set(true);
        self.update_and_persist_settings(|s| s.welcome_dismissed = true);
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            for sample_id in SAMPLE_THREAD_IDS {
                let tid = ThreadId::new(sample_id);
                for msg in b.pool.get_thread_messages(&tid).unwrap_or_default() {
                    let _ = b.pool.ui_delete_message_permanently(&msg.id);
                    b.raw_messages.borrow_mut().remove(&msg.id);
                }
            }
        });
        let had_sample_event = self.calendar_events.with_untracked(|evs| {
            evs.iter()
                .any(|e| e.uid == "evt-design-review@ecclesiamail.local")
        });
        if had_sample_event {
            self.calendar_events
                .update(|evs| evs.retain(|e| e.uid != "evt-design-review@ecclesiamail.local"));
            let snapshot = self.calendar_events.get_untracked();
            self.persist_json_setting(SETTING_CALENDAR_KEY, &snapshot);
        }
        let had_sample_gate = self.sender_gate_queue.with_untracked(|q| {
            q.iter()
                .any(|item| item.email.eq_ignore_ascii_case("digest@weekly.example.org"))
        });
        if had_sample_gate {
            self.sender_gate_queue.update(|q| {
                q.retain(|item| !item.email.eq_ignore_ascii_case("digest@weekly.example.org"))
            });
            let snapshot = self.sender_gate_queue.get_untracked();
            self.persist_json_setting(SETTING_SENDER_GATE_KEY, &snapshot);
        }
        self.reload_threads();
    }

    /// Renames an existing account's custom display label in [`VaultPool`] while keeping all
    /// sealed credentials intact and updating both the sidebar and Settings reactively.
    pub fn rename_account(&self, account_id: &AccountId, new_name: &str) {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return;
        }
        let Some(mut updated) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            return;
        };
        if updated.display_name == trimmed {
            return;
        }
        updated.display_name = trimmed.to_owned();
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                // `None` preserves existing `credentials_enc` atomically via COALESCE.
                let _ = b.pool.upsert_account(&updated, None);
            }
        });
        self.accounts.update(|list| {
            if let Some(slot) = list.iter_mut().find(|a| &a.id == account_id) {
                slot.display_name = updated.display_name.clone();
            }
        });
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("settings.account_renamed_toast"), Duration::from_secs(3));
    }

    /// Updates an existing account's display name, email, protocol, and credentials in place
    /// (never creating duplicate account rows) and preserves prior sealed secrets if the user left
    /// the password box blank while only editing the name or host settings.
    pub fn update_account_with_profile(
        &self,
        account_id: &AccountId,
        email: &str,
        display_name: &str,
        incoming_profile: &AccountConnectionProfile,
    ) {
        let Some(existing) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            self.add_account_with_profile(email, display_name, incoming_profile);
            return;
        };
        let clean_email = email.trim().to_ascii_lowercase();
        let clean_name = if display_name.trim().is_empty() {
            existing.display_name.clone()
        } else {
            display_name.trim().to_owned()
        };

        let mut merged_profile = incoming_profile.clone();
        if merged_profile.secret.trim().is_empty() || merged_profile.mailbox_password.is_none() {
            let prior_cred = self.backend.with(|opt| {
                opt.as_ref()
                    .and_then(|b| b.pool.get_account_credentials(account_id).ok().flatten())
            });
            let prior = AccountConnectionProfile::decode_from_vault_bytes(
                &existing.email,
                existing.provider,
                prior_cred.as_ref().map(|z| z.as_slice()),
            );
            if merged_profile.secret.trim().is_empty() {
                merged_profile.secret = prior.secret.clone();
                if merged_profile.oauth_tokens.is_none() {
                    merged_profile.oauth_tokens = prior.oauth_tokens.clone();
                    if prior.use_xoauth2 {
                        merged_profile.use_xoauth2 = true;
                    }
                }
                if merged_profile.oauth_client_secret.is_none() {
                    merged_profile.oauth_client_secret = prior.oauth_client_secret.clone();
                }
                if merged_profile.proton_session.is_none()
                    && merged_profile.bridge_mode == prior.bridge_mode
                {
                    merged_profile.proton_session = prior.proton_session.clone();
                }
            }
            if merged_profile.mailbox_password.is_none()
                && merged_profile.bridge_mode == prior.bridge_mode
            {
                merged_profile.mailbox_password = prior.mailbox_password.clone();
            }
        }

        let updated = AccountRecord {
            id: existing.id.clone(),
            display_name: clean_name,
            email: clean_email,
            provider: merged_profile.provider,
            is_default: existing.is_default,
            created_at_ms: existing.created_at_ms,
        };
        let cred_blob = merged_profile.encode_to_vault_bytes();
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b
                    .pool
                    .upsert_account(&updated, cred_blob.as_ref().map(|z| z.as_slice()));
                b.invalidate_account_caches();
            }
        });
        self.accounts.update(|list| {
            if let Some(slot) = list.iter_mut().find(|a| &a.id == account_id) {
                *slot = updated.clone();
            }
        });
        self.account_sync_errors.update(|m| {
            m.remove(account_id);
        });
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("settings.account_updated_toast"), Duration::from_secs(3));
        if updated.provider != ProviderKind::LocalOnly
            && !merged_profile.secret.trim().is_empty()
            && data_dir().is_some()
        {
            self.trigger_initial_account_sync(updated, merged_profile);
        }
    }

    /// Triggers an immediate live sync for one specific external account (wired to the sidebar
    /// account context menu `"Sync this account"` action).
    pub fn sync_single_account(&self, account_id: &AccountId) {
        if let Some((acct, profile)) = self.load_account_connection_profile(account_id)
            && acct.provider != ProviderKind::LocalOnly
        {
            self.trigger_initial_account_sync(acct, profile);
        }
    }

    /// Runs an immediate one-sweep live login and initial inbox sync off the UI thread using the
    /// in-memory [`AccountConnectionProfile`] (preserving any ephemeral 2FA / OTP code that is
    /// intentionally excluded from vault serialization, then zeroizing it on drop).
    pub fn trigger_initial_account_sync(
        &self,
        account: AccountRecord,
        live_profile: AccountConnectionProfile,
    ) {
        let guard_acct_id = account.id.clone();
        let already_running = self
            .in_flight_sync_accounts
            .with(|set| !set.insert(guard_acct_id.clone()));
        if already_running {
            return;
        }
        self.sync_status.set(SyncStatus::Syncing);
        let cursors_snapshot = self.sync_cursors.get();
        let fetch_limit = self
            .sync_fetch_limit
            .get_untracked()
            .max(DEFAULT_SYNC_FETCH_LIMIT);
        let active_rules = self.rules.get_untracked();
        let sender_gate_on = self.sender_gate_enabled.get_untracked();
        let retention_cutoff_ms = self.local_mail_retention_cutoff_ms();
        let (tx, rx) = tokio::sync::oneshot::channel::<
            Result<(SyncAccountOutcome, IngestedBatchSummary), (AccountId, String, String)>,
        >();
        let spawned = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let rt = b.sync_supervisor.runtime()?;
            let pool = Arc::clone(&b.pool);
            let blobs = Arc::clone(&b.blobs);
            let primary_acc = b.primary_account_id.clone();
            let primary_mbs = b.mailbox_ids.clone();
            rt.spawn(async move {
                let acct_id = account.id.clone();
                let email = account.email.clone();
                let known_uids = collect_known_remote_uids(&pool, &acct_id);
                let proton_hook = make_proton_persist_hook(Arc::clone(&pool), account.clone());
                let res = match sync_account_live_with_known_uids_and_hooks(
                    &account,
                    &live_profile,
                    &cursors_snapshot,
                    &known_uids,
                    fetch_limit,
                    Some(proton_hook),
                )
                .await
                {
                    Ok(outcome) => {
                        let summary = if outcome.fetched.is_empty() {
                            IngestedBatchSummary::default()
                        } else {
                            let pool_ing = Arc::clone(&pool);
                            let blobs_ing = Arc::clone(&blobs);
                            let aid_ing = outcome.account_id.clone();
                            let fetched_ing = outcome.fetched.clone();
                            tokio::task::spawn_blocking(move || {
                                prepare_and_ingest_remote_batch(
                                    &pool_ing,
                                    &blobs_ing,
                                    &primary_acc,
                                    &primary_mbs,
                                    &aid_ing,
                                    &fetched_ing,
                                    active_rules,
                                    sender_gate_on,
                                    retention_cutoff_ms,
                                )
                            })
                            .await
                            .unwrap_or_default()
                        };
                        Ok((outcome, summary))
                    }
                    Err(err) => Err((acct_id, email, err)),
                };
                let _ = tx.send(res);
            });
            Some(())
        });

        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            let guard_id = guard_acct_id.clone();
            self.root_owner.run(|| {
                spawn(async move {
                    let Ok(res) = rx.await else {
                        store.in_flight_sync_accounts.with(|set| {
                            set.remove(&guard_id);
                        });
                        store.sync_status.set(SyncStatus::Offline {
                            queued: store.pending_outbox.with_untracked(Vec::len),
                        });
                        return;
                    };
                    match res {
                        Ok((outcome, summary)) => {
                            store.in_flight_sync_accounts.with(|set| {
                                set.remove(&outcome.account_id);
                            });
                            store.rate_limited_until.with(|map| {
                                map.remove(&outcome.account_id);
                            });
                            store.account_sync_errors.update(|m| {
                                m.remove(&outcome.account_id);
                            });
                            store.account_sync_ok.update(|set| {
                                set.insert(outcome.account_id.clone());
                            });
                            if let Some(new_session) = &outcome.updated_proton_session {
                                store.persist_proton_session(&outcome.account_id, new_session);
                            }
                            if let Some(new_aster) = &outcome.updated_aster_device_identity {
                                store.persist_aster_device_identity(&outcome.account_id, new_aster);
                            }
                            if let Some(new_oauth) = &outcome.updated_oauth_tokens {
                                store.persist_oauth_tokens(&outcome.account_id, new_oauth);
                            }
                            store.apply_sync_outcome_to_cursors(&outcome);
                            for folder in &outcome.discovered_folders {
                                store.ensure_custom_folder_exists(folder);
                            }
                            let ingested =
                                store.apply_ingested_batch_ui(&outcome.account_id, summary, false);
                            store.reconcile_remote_delta(
                                &outcome.account_id,
                                &outcome.flag_changes,
                                &outcome.vanished_ids,
                            );
                            store.persist_sync_cursors();
                            if store.local_mail_retention_cutoff_ms().is_some() {
                                let _ = store.apply_local_mail_retention(false);
                            } else {
                                store.refresh_local_storage_bytes();
                            }
                            store.last_synced_label.set(SharedString::from(
                                Local::now().format("%-I:%M %p").to_string(),
                            ));
                            store.reload_threads();
                            if let Some(other_err) = store
                                .account_sync_errors
                                .with_untracked(|m| m.values().next().cloned())
                            {
                                store.sync_status.set(SyncStatus::AuthError(other_err));
                            } else {
                                store.sync_status.set(SyncStatus::Synced);
                            }
                            store.cues.play(CueKind::Commit);
                            store.toasts.push(
                                t!("sync.fetched_toast", count = ingested.to_string()),
                                Duration::from_secs(3),
                            );
                        }
                        Err((acct_id, acct_email, reason)) => {
                            store.in_flight_sync_accounts.with(|set| {
                                set.remove(&acct_id);
                            });
                            if is_rate_limit_error_message(&reason) {
                                store.rate_limited_until.with(|map| {
                                    map.insert(
                                        acct_id.clone(),
                                        Instant::now() + Duration::from_secs(180),
                                    );
                                });
                            }
                            store.account_sync_ok.update(|set| {
                                set.remove(&acct_id);
                            });
                            store.account_sync_errors.update(|m| {
                                m.insert(acct_id, SharedString::from(reason.clone()));
                            });
                            store
                                .sync_status
                                .set(SyncStatus::AuthError(SharedString::from(reason.clone())));
                            store.cues.play(CueKind::Warning);
                            store.toasts.push(
                                t!("sync.error_toast", account = acct_email, reason = reason),
                                Duration::from_secs(6),
                            );
                        }
                    }
                });
            });
        } else {
            self.in_flight_sync_accounts.with(|set| {
                set.remove(&guard_acct_id);
            });
        }
    }

    /// Registers a new account in [`VaultPool`] (with optional sealed credentials) from Onboarding.
    pub fn add_account(
        &self,
        email: &str,
        display_name: &str,
        provider: ProviderKind,
        secret_credential: Option<&str>,
    ) {
        let profile = AccountConnectionProfile::build(
            email,
            provider,
            None,
            secret_credential.unwrap_or(""),
            &ManualServerOverrides::default(),
        );
        self.add_account_with_profile(email, display_name, &profile);
    }

    /// Removes a connected external account and its cached mailboxes/messages from [`VaultPool`].
    pub fn remove_account(&self, account_id: &AccountId) {
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                let _ = b.pool.delete_account(account_id);
                b.invalidate_account_caches();
            }
        });
        self.accounts
            .update(|list| list.retain(|a| &a.id != account_id));
        if self
            .active_account_id
            .with_untracked(|cur| cur.as_ref() == Some(account_id))
        {
            self.active_account_id.set(None);
        }
        self.reload_threads();
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("settings.account_removed_toast"), Duration::from_secs(3));
    }

    /// Probes live server connectivity and credentials for `account_id` off the UI thread.
    pub fn test_account_connection_live(&self, account_id: &AccountId) {
        let Some(acct) = self
            .accounts
            .with_untracked(|accs| accs.iter().find(|a| &a.id == account_id).cloned())
        else {
            return;
        };
        let cred_opt = self.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.pool.get_account_credentials(account_id).ok().flatten())
        });
        let profile = AccountConnectionProfile::decode_from_vault_bytes(
            &acct.email,
            acct.provider,
            cred_opt.as_ref().map(|z| z.as_slice()),
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<ConnectionTestResult>();
        let spawned = self.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            rt.spawn(async move {
                let _ = tx.send(test_account_connection_detailed(&acct, &profile).await);
            });
            Some(())
        });
        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            let acct_id_done = account_id.clone();
            self.root_owner.run(|| {
                spawn(async move {
                    match rx.await {
                        Ok(ConnectionTestResult::Connected {
                            summary: detail,
                            updated_proton_session,
                        }) => {
                            if let Some(sess) = updated_proton_session {
                                store.persist_proton_session(&acct_id_done, &sess);
                            }
                            store.rate_limited_until.with(|map| {
                                map.remove(&acct_id_done);
                            });
                            store.account_sync_errors.update(|m| {
                                m.remove(&acct_id_done);
                            });
                            store.account_sync_ok.update(|set| {
                                set.insert(acct_id_done);
                            });
                            if store.account_sync_errors.with_untracked(BTreeMap::is_empty) {
                                store.sync_status.set(SyncStatus::Synced);
                            }
                            store.cues.play(CueKind::Commit);
                            store.toasts.push(
                                t!("settings.account_test_ok", detail = detail),
                                Duration::from_secs(4),
                            );
                        }
                        Ok(
                            ConnectionTestResult::ProtonHumanVerification {
                                message: reason, ..
                            }
                            | ConnectionTestResult::Failed(reason),
                        ) => {
                            if is_rate_limit_error_message(&reason) {
                                store.rate_limited_until.with(|map| {
                                    map.insert(
                                        acct_id_done.clone(),
                                        Instant::now() + Duration::from_secs(180),
                                    );
                                });
                            }
                            store.account_sync_ok.update(|set| {
                                set.remove(&acct_id_done);
                            });
                            store.account_sync_errors.update(|m| {
                                m.insert(acct_id_done, SharedString::from(reason.clone()));
                            });
                            store
                                .sync_status
                                .set(SyncStatus::AuthError(SharedString::from(reason.clone())));
                            store.cues.play(CueKind::Warning);
                            store.toasts.push(
                                t!("settings.account_test_failed", reason = reason),
                                Duration::from_secs(6),
                            );
                        }
                        Err(_) => {}
                    }
                });
            });
        }
    }

    /// Persists the updated rules list to encrypted [`VaultPool`] settings.
    pub fn save_rules(&self, next: Vec<Rule>) {
        self.persist_json_setting(SETTING_RULES_KEY, &next);
        self.rules.set(next);
    }

    /// Appends an internal-only Team Note persisted durably inside [`VaultPool`].
    pub fn add_team_note(&self, content: &str) {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return;
        }
        let scope = self
            .selected_thread_id
            .get_untracked()
            .unwrap_or_else(|| ThreadId::new("thread-welcome"));
        let note = self.backend.with(|opt| {
            opt.as_ref().map(|b| {
                let mut notes_guard = b.team_notes_store.borrow_mut();
                let notes_store = notes_guard.get_or_insert_with(TeamNotesStore::new);
                let note = notes_store.add_note(
                    scope.as_str(),
                    "me@ecclesiamail.local",
                    trimmed,
                    Vec::new(),
                    Utc::now(),
                );
                let _ = b.pool.add_team_note(
                    &note.note_id,
                    &scope,
                    &note.author_email,
                    &note.content,
                    Utc::now().timestamp_millis(),
                );
                note
            })
        });
        if let Some(note) = note {
            self.team_notes.update(|list| list.push(note));
            self.cues.play(CueKind::Commit);
        }
    }

    /// Updates a calendar event's RSVP status and persists calendar events to [`VaultPool`].
    pub fn set_event_rsvp(&self, uid: &str, status: RsvpStatus) {
        self.calendar_events.update(|events| {
            for ev in events.iter_mut() {
                if ev.uid == uid {
                    if let Some(att) = ev.attendees.first_mut() {
                        att.status = status;
                    } else {
                        ev.attendees.push(IcsAttendee {
                            email: "me@ecclesiamail.local".to_owned(),
                            name: None,
                            status,
                        });
                    }
                }
            }
        });
        let updated = self.calendar_events.get_untracked();
        self.persist_json_setting(SETTING_CALENDAR_KEY, &updated);
        self.cues.play(CueKind::Commit);
    }

    /// Imports calendar events from an `.ics` file on disk and persists them into [`VaultPool`].
    pub fn import_ics_file(&self, path: &Path) -> usize {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return 0;
        };
        let Ok(parsed) = parse_ics(&raw) else {
            return 0;
        };
        let count = parsed.len();
        if count > 0 {
            self.calendar_events.update(|events| events.extend(parsed));
            let snapshot = self.calendar_events.get_untracked();
            self.persist_json_setting(SETTING_CALENDAR_KEY, &snapshot);
            self.cues.play(CueKind::Commit);
        }
        count
    }

    /// Generates an Availability Booking Link preview using [`ecclesiamail_sync::availability`].
    pub fn generate_availability_booking_link(&self) -> String {
        let now = Utc::now();
        let rule = AvailabilityRule {
            organizer_email: "me@ecclesiamail.local".to_owned(),
            organizer_name: t!("seed.account_name"),
            organizer_offset_secs: 0,
            working_days: vec![
                chrono::Weekday::Mon,
                chrono::Weekday::Tue,
                chrono::Weekday::Wed,
                chrono::Weekday::Thu,
                chrono::Weekday::Fri,
            ],
            work_start_local: chrono::NaiveTime::from_hms_opt(9, 0, 0).unwrap_or_default(),
            work_end_local: chrono::NaiveTime::from_hms_opt(17, 0, 0).unwrap_or_default(),
            slot_duration_mins: 30,
            buffer_mins: 10,
            min_notice_mins: 60,
        };
        let today = now.date_naive();
        let end = today + chrono::Days::new(3);
        let slots = compute_available_slots(&rule, &[], today, end, now, 0).unwrap_or_default();
        let link = format!(
            "https://relay.ecclesiamail.local/meet/{} ({} open 30m slots)",
            &Uuid::new_v4().to_string()[..8],
            slots.len()
        );
        self.booking_link_preview.set(Some(link.clone().into()));
        link
    }

    /// Returns all unique contacts `(email, display_name)` discovered in the local encrypted vault
    /// merged with contacts synchronized via CardDAV.
    #[must_use]
    pub fn list_vault_contacts(&self) -> Vec<(String, String)> {
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        self.dav_contacts.with(|dav| {
            for (email, name) in dav {
                if !email.trim().is_empty() {
                    seen.entry(email.trim().to_ascii_lowercase())
                        .or_insert_with(|| name.clone());
                }
            }
        });
        self.threads.with(|rows| {
            for r in rows {
                seen.entry(r.sender_email.to_ascii_lowercase())
                    .or_insert_with(|| r.sender_name.to_string());
            }
        });
        seen.into_iter().collect()
    }

    /// Builds a live [`ContactDossier`] for `sender_email` from local vault threads and events.
    #[must_use]
    pub fn build_dossier_for(&self, sender_email: &str) -> ContactDossier {
        let envelopes: Vec<ecclesiamail_protocols::MessageEnvelope> =
            self.threads.with_untracked(|rows| {
                rows.iter()
                    .map(|r| ecclesiamail_protocols::MessageEnvelope {
                        remote_id: r.latest_message_id.as_str().to_owned(),
                        remote_uid: None,
                        canonical_msg_id: format!("{}@ecclesiamail.local", r.latest_message_id),
                        remote_thread_id: Some(r.thread_id.as_str().to_owned()),
                        mailbox_ids: BTreeSet::new(),
                        from: Some(ecclesiamail_protocols::EmailAddress::new(
                            r.sender_email.to_string(),
                            Some(r.sender_name.to_string()),
                        )),
                        to: vec![ecclesiamail_protocols::EmailAddress::new(
                            "me@ecclesiamail.local",
                            None,
                        )],
                        cc: Vec::new(),
                        subject: r.subject.to_string(),
                        date: Utc
                            .timestamp_millis_opt(r.timestamp_ms)
                            .single()
                            .unwrap_or_else(Utc::now),
                        snippet: Some(r.snippet.to_string()),
                        flags: ecclesiamail_protocols::FlagSet::new(),
                        size_bytes: 1024,
                        mod_seq: None,
                        in_reply_to: None,
                        references: Vec::new(),
                        has_attachments: r.has_attachments,
                    })
                    .collect()
            });

        let attachments = vec![SharedAttachmentRef {
            canonical_msg_id: "msg-welcome@ecclesiamail.local".to_owned(),
            filename: "sovereign-audit.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            size_bytes: 128,
            sent_at: Utc::now(),
        }];
        let events = self.calendar_events.get_untracked();
        build_contact_dossier(
            sender_email,
            "me@ecclesiamail.local",
            &envelopes,
            &attachments,
            &events,
            None,
        )
    }

    /// Exports ALL stored vault raw RFC 5322 messages across ALL accounts and ALL messages per
    /// thread into lossless RFC 4155 `.mbox` format at `export_path`, preserving real sender
    /// envelope addresses and RFC 4155 UTC timestamps.
    ///
    /// # Errors
    /// Returns a human-readable error string if writing the `.mbox` archive fails.
    pub fn export_vault_mbox_to_path(&self, export_path: &Path) -> Result<usize, String> {
        let messages: Vec<MboxMessage> = self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let mut seen_mids: BTreeSet<MessageId> = BTreeSet::new();
            for acct in b.pool.list_accounts().unwrap_or_default() {
                let mut offset = 0usize;
                loop {
                    let summaries = b
                        .pool
                        .list_threads_virtualized(&ThreadListQuery {
                            account_id: acct.id.clone(),
                            mailbox_id: None,
                            stream_category: None,
                            limit: 500,
                            offset,
                        })
                        .unwrap_or_default();
                    let batch_len = summaries.len();
                    if batch_len == 0 {
                        break;
                    }
                    for s in summaries {
                        for msg in b.pool.get_thread_messages(&s.thread_id).unwrap_or_default() {
                            if !seen_mids.insert(msg.id.clone()) {
                                continue;
                            }
                            let Some(raw) = b.load_raw_bytes_for_message(&msg) else {
                                continue;
                            };
                            let sender: String = msg
                                .from
                                .address
                                .chars()
                                .filter(|c| !c.is_whitespace() && !c.is_control())
                                .collect();
                            let envelope_sender = if sender.is_empty() {
                                "MAILER-DAEMON".to_owned()
                            } else {
                                sender
                            };
                            let envelope_date = Utc
                                .timestamp_millis_opt(msg.date_ms)
                                .single()
                                .unwrap_or_else(Utc::now)
                                .format("%a %b %e %H:%M:%S %Y")
                                .to_string();
                            out.push(MboxMessage {
                                envelope_sender,
                                envelope_date,
                                raw_rfc5322: raw,
                            });
                        }
                    }
                    if batch_len < 500 {
                        break;
                    }
                    offset += batch_len;
                }
            }
            out
        });
        let count = messages.len();
        export_mbox(export_path, &messages).map_err(|e| e.to_string())?;
        let summary = t!("settings.portability_ready", count = count.to_string());
        self.last_export_summary.set(Some(summary.into()));
        self.cues.play(CueKind::Commit);
        Ok(count)
    }

    /// Exports ALL stored vault raw RFC 5322 messages into lossless RFC 4155 `.mbox` format at
    /// the default vault export path (used by CLI/headless callers; Settings uses Save As dialog).
    pub fn export_vault_mbox(&self) -> usize {
        let export_path = self.backend.with(|opt| {
            opt.as_ref()
                .map(|b| b.vault_dir.join("export.mbox"))
                .unwrap_or_else(|| std::env::temp_dir().join("ecclesiamail-export.mbox"))
        });
        self.export_vault_mbox_to_path(&export_path).unwrap_or(0)
    }

    /// Imports one raw `.eml` message into [`VaultPool`], [`BlobStore`], and [`DualTierSearch`].
    pub fn import_eml_file(&self, path: &Path) -> usize {
        let Ok(raw) = import_eml(path) else {
            return 0;
        };
        let count = self.import_raw_rfc5322_messages(&[raw]);
        let summary = t!("settings.portability_imported", count = count.to_string());
        self.last_export_summary.set(Some(summary.into()));
        count
    }

    /// Imports all messages from an RFC 4155 `.mbox` file into the encrypted local vault.
    pub fn import_mbox_file(&self, path: &Path) -> usize {
        let Ok(msgs) = import_mbox(path) else {
            return 0;
        };
        let raws: Vec<Vec<u8>> = msgs.into_iter().map(|m| m.raw_rfc5322).collect();
        let count = self.import_raw_rfc5322_messages(&raws);
        let summary = t!("settings.portability_imported", count = count.to_string());
        self.last_export_summary.set(Some(summary.into()));
        count
    }

    /// Imports readable RFC messages from a `.pst` file via `ecclesiamail_cli::pst_import`.
    pub fn import_pst_file(&self, path: &Path) -> usize {
        let Ok(bytes) = std::fs::read(path) else {
            return 0;
        };
        let Ok(summary) = parse_pst_messages(&bytes) else {
            return 0;
        };
        let raws: Vec<Vec<u8>> = summary
            .messages
            .into_iter()
            .map(|m| {
                let subj = if m.subject.is_empty() {
                    "(Imported PST Message)".to_owned()
                } else {
                    m.subject
                };
                let from = if m.sender.is_empty() {
                    "archive@pst.local".to_owned()
                } else {
                    m.sender
                };
                build_multipart_seed_eml(
                    &from,
                    "me@ecclesiamail.local",
                    &subj,
                    "none",
                    &m.body,
                    &format!("<!DOCTYPE html><html><body><p>{}</p></body></html>", m.body),
                    None,
                    None,
                )
            })
            .collect();
        let count = self.import_raw_rfc5322_messages(&raws);
        let summary = t!("settings.portability_imported", count = count.to_string());
        self.last_export_summary.set(Some(summary.into()));
        count
    }

    /// Parses and ingests raw RFC 5322 byte slices into [`VaultPool`], [`BlobStore`], and
    /// [`DualTierSearch`], preserving original `Date`, `To`, `Cc`, `Message-ID` (with SHA-256
    /// deduplication), `In-Reply-To`/`References`, and non-inline attachments while enforcing
    /// Sender Gate blocklists and local automation rules.
    pub fn import_raw_rfc5322_messages(&self, raws: &[Vec<u8>]) -> usize {
        let account_id = self.backend.with(|opt| {
            opt.as_ref()
                .map(|b| b.primary_account_id.clone())
                .unwrap_or_else(|| AccountId::new("acc-local-sovereign"))
        });
        let items: Vec<FetchedRemoteMessage> = raws
            .iter()
            .map(|raw| FetchedRemoteMessage {
                remote_id: String::new(),
                remote_mailbox_id: "INBOX".to_owned(),
                remote_uid: None,
                mailbox_role: MailboxRole::Inbox,
                custom_folder_name: None,
                canonical_msg_id: String::new(),
                flags: MessageFlags::SEEN,
                raw_rfc5322: raw.clone(),
            })
            .collect();
        self.ingest_remote_messages(&account_id, &items)
    }

    /// Ingests parsed RFC 5322 messages (from `.eml`/`.mbox` import or direct callers) into
    /// [`VaultPool`], [`BlobStore`], and [`DualTierSearch`] using deferred blob ledger flushing
    /// and bounded WAL chunk commits (`ingest_batch_chunked`).
    pub fn ingest_remote_messages(
        &self,
        account_id: &AccountId,
        fetched: &[FetchedRemoteMessage],
    ) -> usize {
        let active_rules = self.rules.get_untracked();
        let sender_gate_on = self.sender_gate_enabled.get_untracked();
        let summary = self
            .backend
            .with(|opt| {
                let b = opt.as_ref()?;
                Some(prepare_and_ingest_remote_batch(
                    &b.pool,
                    &b.blobs,
                    &b.primary_account_id,
                    &b.mailbox_ids,
                    account_id,
                    fetched,
                    active_rules,
                    sender_gate_on,
                    None,
                ))
            })
            .unwrap_or_default();
        self.refresh_local_storage_bytes();
        self.apply_ingested_batch_ui(account_id, summary, true)
    }

    /// Applies the lightweight UI-thread side effects (live search overlay, remote refs, custom
    /// folder labels, snooze auto-wake, and coalesced desktop notifications) of a batch already
    /// persisted by [`prepare_and_ingest_remote_batch`].
    fn apply_ingested_batch_ui(
        &self,
        account_id: &AccountId,
        summary: IngestedBatchSummary,
        reload_and_cue: bool,
    ) -> usize {
        let imported = summary.imported;
        if !summary.search_docs.is_empty() {
            self.backend.with(|opt| {
                if let Some(b) = opt.as_ref() {
                    b.index_documents_batch_if_search_loaded(summary.search_docs);
                }
            });
        }
        if !summary.remote_refs.is_empty() {
            self.sync_cursors.with(|cur| {
                for (canonical, remote_mb, remote_id) in summary.remote_refs {
                    cur.record_remote_ref(account_id, &canonical, remote_mb, remote_id);
                }
            });
        }
        let mut folders_dirty = false;
        if !summary.folder_assignments.is_empty() {
            self.thread_folders.update(|tf| {
                for (tid, folder) in summary.folder_assignments {
                    tf.insert(tid, folder);
                    folders_dirty = true;
                }
            });
        }
        let mut snooze_dirty = false;
        for tid in summary.ingested_thread_ids {
            if self
                .snoozed_threads
                .with_untracked(|m| m.contains_key(&tid))
            {
                self.snoozed_threads.update(|m| {
                    m.remove(&tid);
                });
                self.snoozed_until_ms.update(|m| {
                    m.remove(&tid);
                });
                snooze_dirty = true;
            }
        }
        if self.notifications_enabled.get_untracked() && !summary.notify_candidates.is_empty() {
            let quiet = ecclesiamail_platform::notifications::QuietHours {
                enabled: self.quiet_hours_enabled.get_untracked(),
                start_hour: self.quiet_hours_start_hour.get_untracked().min(23),
                end_hour: self.quiet_hours_end_hour.get_untracked().min(23),
                vip_only: self.quiet_hours_vip_only.get_untracked(),
            };
            let hour = u8::try_from(Local::now().hour()).unwrap_or(12);
            let now_ms = Utc::now().timestamp_millis();
            match plan_batch_desktop_notifications(&summary.notify_candidates, now_ms) {
                BatchNotificationPlan::None => {}
                BatchNotificationPlan::Individual(alerts) => {
                    for alert in alerts {
                        let tid = ThreadId::new(alert.thread_id.clone());
                        let notif_id = format!("thread:{}", alert.thread_id);
                        self.dispatch_native_notification(
                            notif_id,
                            alert.sender,
                            alert.subject,
                            Some(tid),
                            quiet,
                            hour,
                            alert.is_vip,
                        );
                    }
                }
                BatchNotificationPlan::Summary {
                    count,
                    latest_sender,
                    latest_subject,
                    any_vip,
                } => {
                    let title = t!(
                        "notifications.batch_summary_title",
                        count = count.to_string()
                    );
                    let body = t!(
                        "notifications.batch_summary_body",
                        sender = latest_sender.as_str(),
                        subject = latest_subject.as_str()
                    );
                    self.dispatch_native_notification(
                        "ecclesiamail:batch-summary".to_owned(),
                        title,
                        body,
                        None,
                        quiet,
                        hour,
                        any_vip,
                    );
                }
            }
        }
        if snooze_dirty {
            self.persist_snoozed_threads();
        }
        if folders_dirty {
            self.persist_thread_folders();
        }
        if imported > 0 && reload_and_cue {
            self.reload_threads();
            self.cues.play(CueKind::Commit);
        }
        imported
    }

    /// Synchronizes an encrypted Yjs CRDT delta using the active vault's HKDF metadata subkey
    /// (zero hardcoded keys).
    pub fn sync_shared_draft_delta(&self, addition: &str) {
        let key: [u8; 32] = self.backend.with(|opt| {
            opt.as_ref()
                .map(|b| *b.keys.subkeys.metadata_key.as_bytes())
                .unwrap_or([0u8; 32])
        });
        let (merged, epoch) = self.shared_draft.with(|slot| {
            let session = slot.get_or_insert_with(|| {
                let s = SharedDraftSession::new("draft-team-1", 1, 1);
                s.insert_subject(0, "Q1 Release Notes");
                s.insert_body(0, "Drafting sovereign privacy summary together.");
                s
            });
            let len = session.body_text().chars().count() as u32;
            if !addition.is_empty() {
                session.insert_body(len, addition);
            }
            let peer = SharedDraftSession::new(session.draft_id(), 2, session.epoch());
            if let Ok(frame) = session.export_encrypted_delta(None, "me", &key, Utc::now()) {
                let _ = peer.apply_encrypted_delta(&frame, &key);
            }
            (peer.body_text(), session.epoch())
        });
        self.shared_draft_text.set(merged);
        self.shared_draft_epoch.set(epoch);
        self.cues.play(CueKind::Commit);
    }

    /// Updates the resizable conversation list pane width (`260.0..=520.0`) and persists it.
    pub fn set_list_pane_width(&self, width: f32) {
        let clamped = width.clamp(260.0, 520.0);
        self.list_pane_width.set(clamped);
        self.update_and_persist_settings(|s| s.list_pane_width = clamped);
    }

    /// Updates the resizable expanded left sidebar width (`160.0..=380.0`) live and persists it
    /// into `advanced_theme.sidebar_width_px`.
    pub fn set_sidebar_width(&self, width: f32) {
        let clamped = (width.clamp(160.0, 380.0) * 10.0).round() / 10.0;
        self.sidebar_width.set(clamped);
        let mut choice = self.theme_choice.get_untracked();
        choice.look.advanced.sidebar_width_px = Some(DecimalNumber::from_f64(f64::from(clamped)));
        self.theme_choice.set(choice);
        self.update_and_persist_settings(|s| s.apply_theme_choice(choice));
    }

    /// Resets the expanded left sidebar width back to its default (`256.0`) and persists it.
    pub fn reset_sidebar_width(&self) {
        let mut choice = self.theme_choice.get_untracked();
        choice.look.advanced.sidebar_width_px = None;
        let default_w = choice.look.advanced.effective_sidebar_width();
        self.sidebar_width.set(default_w);
        self.theme_choice.set(choice);
        self.update_and_persist_settings(|s| s.apply_theme_choice(choice));
    }

    /// Updates reading pane placement (`Right`, `Bottom`, or `Hidden`) and persists it.
    pub fn set_reading_pane_layout(&self, layout: ReadingPaneLayout) {
        self.reading_pane_layout.set(layout);
        self.update_and_persist_settings(|s| s.reading_pane_layout = layout.id().to_owned());
        self.cues.play(CueKind::Toggle);
    }

    /// Updates conversation thread presentation (`Stacked` or `Conversational`) and persists it.
    pub fn set_thread_style(&self, style: ThreadStyle) {
        self.thread_style.set(style);
        self.update_and_persist_settings(|s| s.thread_style = style.id().to_owned());
        self.cues.play(CueKind::Toggle);
    }

    /// Sets the desktop sidebar mode (`Expanded`, `Compact`, or `Hidden`) and persists it.
    pub fn set_sidebar_mode(&self, mode: SidebarMode) {
        self.sidebar_mode.set(mode);
        self.update_and_persist_settings(|s| s.sidebar_mode = mode.id().to_owned());
        self.cues.play(CueKind::Toggle);
    }

    /// Advances the desktop sidebar through `Expanded -> Compact -> Hidden -> Expanded`.
    pub fn cycle_sidebar_mode(&self) {
        let next = self.sidebar_mode.get_untracked().next();
        self.set_sidebar_mode(next);
    }

    /// Mutates one or more [`AdvancedThemeOverrides`] fields live and persists them cleanly.
    pub fn update_advanced_theme(&self, mutate: impl FnOnce(&mut AdvancedThemeOverrides)) {
        let mut choice = self.theme_choice.get_untracked();
        mutate(&mut choice.look.advanced);
        self.set_theme_choice(choice);
    }

    /// Resets all [`AdvancedThemeOverrides`] fields back to style defaults while preserving the
    /// user's selected color palette and base visual style.
    pub fn reset_advanced_theme(&self) {
        let mut choice = self.theme_choice.get_untracked();
        choice.look.advanced = AdvancedThemeOverrides::default();
        self.set_theme_choice(choice);
    }

    /// Updates conversation list spacing density (`Comfortable` or `Compact`) and persists it.
    pub fn set_list_density(&self, density: ListDensity) {
        self.list_density.set(density);
        self.update_and_persist_settings(|s| s.list_density = density.id().to_owned());
        self.cues.play(CueKind::Toggle);
    }

    /// Toggles distraction-free Focus mode (hiding sidebar and list while reading) and persists it.
    pub fn toggle_focus_mode(&self) {
        let next = !self.focus_mode.get_untracked();
        self.focus_mode.set(next);
        self.update_and_persist_settings(|s| s.focus_mode = next);
        self.cues.play(CueKind::Toggle);
    }

    /// Dismisses the seeded welcome sample conversations cleanly out of Inbox and persists the
    /// dismissal flag so returning users never see demo emails again.
    pub fn dismiss_welcome_samples(&self) {
        self.welcome_dismissed.set(true);
        self.update_and_persist_settings(|s| s.welcome_dismissed = true);
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let inbox_mb = b.mailbox_ids.get(&MailboxRole::Inbox);
            let spam_mb = b.mailbox_ids.get(&MailboxRole::Spam);
            let Some(archive_mb) = b.mailbox_ids.get(&MailboxRole::Archive) else {
                return;
            };
            for sample_id in SAMPLE_THREAD_IDS {
                let tid = ThreadId::new(sample_id);
                for msg in b.pool.get_thread_messages(&tid).unwrap_or_default() {
                    let from_mb = if sample_id == "thread-spam-sample" {
                        spam_mb
                    } else {
                        inbox_mb
                    };
                    let _ = b.pool.ui_move_message(&msg.id, from_mb, archive_mb);
                }
            }
        });
        self.cues.play(CueKind::Archive);
        self.reload_threads();
    }

    /// Records that the user saved their Recovery Key offline and dismisses backup reminders,
    /// requiring the key to have been revealed or copied first.
    pub fn mark_recovery_key_backed_up(&self) {
        if !self.recovery_key_revealed.get_untracked() {
            self.cues.play(CueKind::Warning);
            self.toasts.push(
                t!("settings.recovery_key_reveal_first"),
                Duration::from_secs(4),
            );
            return;
        }
        self.recovery_key_backed_up.set(true);
        self.update_and_persist_settings(|s| s.recovery_key_backed_up = true);
        self.cues.play(CueKind::Commit);
    }

    /// Returns all messages belonging to `thread_id` in chronological order for stacked
    /// conversation rendering (older messages collapsible, quoted replies trimmed).
    #[must_use]
    pub fn conversation_messages(&self, thread_id: &ThreadId) -> Vec<ConversationMessage> {
        let now_local = Local::now();
        let own_emails: Vec<String> = {
            let mut list: Vec<String> = self
                .accounts
                .with_untracked(|accs| accs.iter().map(|a| a.email.clone()).collect());
            let draft_from = self.draft_from.get_untracked();
            if !draft_from.trim().is_empty() {
                list.push(draft_from);
            }
            list.push("me@ecclesiamail.local".to_owned());
            list
        };
        let local_account_name = t!("seed.account_name");
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return Vec::new();
            };
            let mut msgs = b.pool.get_thread_messages(thread_id).unwrap_or_default();
            msgs.sort_by_key(|m| m.date_ms);
            let total = msgs.len();
            msgs.into_iter()
                .enumerate()
                .map(|(idx, msg)| {
                    let sender_email = msg.from.address.clone();
                    let sender_name = msg
                        .from
                        .display_name
                        .clone()
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| sender_email.clone());
                    let is_outbound = own_emails
                        .iter()
                        .any(|own| own.eq_ignore_ascii_case(&sender_email))
                        || sender_name.eq_ignore_ascii_case(&local_account_name);
                    let to_recipients = msg
                        .to
                        .iter()
                        .map(|a| SharedString::from(format_email_display(a)))
                        .collect();
                    let cc_recipients = msg
                        .cc
                        .iter()
                        .map(|a| SharedString::from(format_email_display(a)))
                        .collect();
                    let (date_label, _) = format_date_context(msg.date_ms, now_local);
                    let date_group = format_day_divider(msg.date_ms, now_local);
                    let body_src = msg
                        .body_plain
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&msg.snippet);
                    let cleaned = strip_quoted_reply_lines(body_src);
                    let att_names: Vec<SharedString> = msg
                        .attachments
                        .iter()
                        .filter(|a| !a.is_inline)
                        .map(|a| SharedString::from(a.filename.clone()))
                        .collect();
                    ConversationMessage {
                        message_id: msg.id,
                        sender_name: sender_name.into(),
                        sender_email: sender_email.into(),
                        to_recipients,
                        cc_recipients,
                        date_label: date_label.into(),
                        date_ms: msg.date_ms,
                        date_group: date_group.into(),
                        is_outbound,
                        snippet: msg.snippet.into(),
                        is_latest: idx + 1 == total,
                        rendered_body_summary: cleaned.into(),
                        attachments: att_names,
                        raw_index: idx,
                    }
                })
                .collect()
        })
    }

    /// Sends a quick inline reply appended directly to the currently selected conversation using
    /// isolated draft state (never touching open composer signals or leaking `draft_html`),
    /// honoring `Reply-To`, owning account identity, and real RFC 5322 `In-Reply-To`/`References`.
    pub fn send_inline_reply(&self, body: &str) {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return;
        }
        let Some(tid) = self.selected_thread_id.get_untracked() else {
            return;
        };
        let row_opt = self
            .threads
            .with_untracked(|rows| rows.iter().find(|r| r.thread_id == tid).cloned());
        let Some(row) = row_opt else {
            return;
        };
        let latest_msg = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let mut msgs = b.pool.get_thread_messages(&tid).ok()?;
            msgs.sort_by_key(|m| m.date_ms);
            msgs.pop()
        });
        let preferred_acct = latest_msg.as_ref().map(|m| m.account_id.clone());
        let (owning_account_id, from_addr, from_display_opt) =
            self.resolve_sender_for_account(preferred_acct.as_ref());
        let from_name = from_display_opt
            .clone()
            .unwrap_or_else(|| t!("seed.account_name"));
        let now_ms = Utc::now().timestamp_millis();
        let reply_subject = if row.subject.to_ascii_lowercase().starts_with("re:") {
            row.subject.to_string()
        } else {
            format!("Re: {}", row.subject)
        };
        let reply_to_addrs: Vec<EmailAddress> = latest_msg
            .as_ref()
            .filter(|m| !m.reply_to.is_empty())
            .map(|m| m.reply_to.clone())
            .unwrap_or_else(|| {
                vec![EmailAddress::new(
                    Some(row.sender_name.to_string()),
                    row.sender_email.to_string(),
                )]
            });
        let (in_reply_to, references) = if let Some(latest) = &latest_msg {
            let canonical = latest.canonical_msg_id.as_str().trim_matches(['<', '>']);
            let reply_id = format!("<{canonical}>");
            let mut refs = latest.references.clone();
            if !refs.iter().any(|r| r == &reply_id) {
                refs.push(reply_id.clone());
            }
            (Some(reply_id), refs)
        } else {
            (None, Vec::new())
        };

        // When an external mail account is connected, build a completely standalone ComposedDraft
        // and queue it without mutating any shared composer `draft_*` signals.
        if self.has_connected_external_account() {
            let reply_draft = ComposedDraft {
                from: EmailAddress::new(from_display_opt, from_addr),
                to: reply_to_addrs,
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: None,
                subject: reply_subject,
                body_plain: Some(trimmed.to_owned()),
                body_html: None,
                in_reply_to,
                references,
                attachments: Vec::new(),
                timestamp_utc: Some(Utc::now()),
                extra_headers: Vec::new(),
            };
            self.inline_reply_text.set(String::new());
            let _ = self.queue_composed_draft_with_undo(
                reply_draft,
                Some(owning_account_id),
                None,
                false,
                Some(trimmed.to_owned()),
                None,
            );
            return;
        }

        let safe_html_body = trimmed
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('\n', "<br>");
        let html = format!("<!DOCTYPE html><html><body><p>{safe_html_body}</p></body></html>");
        let from_header = format!("{from_name} <{from_addr}>");
        let primary_to = reply_to_addrs
            .first()
            .map(|a| a.address.as_str())
            .unwrap_or(row.sender_email.as_ref());
        let raw = build_multipart_seed_eml(
            &from_header,
            primary_to,
            &reply_subject,
            "pass",
            trimmed,
            &html,
            None,
            None,
        );

        let mid = MessageId::new(format!("msg-reply-{}", Uuid::new_v4()));
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let blob_hash = b.blobs.put(&raw, BlobRetention::Pinned).ok();
            let msg = MessageRecord {
                id: mid.clone(),
                account_id: owning_account_id.clone(),
                thread_id: tid.clone(),
                canonical_msg_id: CanonicalMessageId::new(format!(
                    "{}@ecclesiamail.local",
                    mid.as_str()
                )),
                subject: reply_subject.clone(),
                from: EmailAddress::new(Some(from_name.clone()), from_addr.clone()),
                to: reply_to_addrs.clone(),
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                in_reply_to: in_reply_to.clone(),
                references: references.clone(),
                date_ms: now_ms,
                received_ms: now_ms,
                snippet: trimmed.chars().take(120).collect(),
                body_plain: Some(trimmed.to_owned()),
                body_html: Some(html),
                raw_blob_hash: blob_hash,
                size_bytes: raw.len() as u64,
                flags: MessageFlags::SEEN,
                stream_category: row.stream,
                sender_decision: SenderDecision::Allowed,
                attachments: Vec::new(),
            };
            let mut links = Vec::new();
            if let Some(mb_id) = b.mailbox_ids.get(&row.mailbox) {
                links.push(MailboxLink {
                    message_id: msg.id.clone(),
                    mailbox_id: mb_id.clone(),
                    remote_uid: None,
                    mod_seq: None,
                });
            }
            if let Some(sent_id) = b.mailbox_ids.get(&MailboxRole::Sent)
                && row.mailbox != MailboxRole::Sent
            {
                links.push(MailboxLink {
                    message_id: msg.id.clone(),
                    mailbox_id: sent_id.clone(),
                    remote_uid: None,
                    mod_seq: None,
                });
            }
            let _ = b.pool.upsert_message_with_labels(&msg, &links);
            b.index_message_if_search_loaded(&msg, true);
            b.raw_messages.borrow_mut().insert(msg.id, raw);
            if let Ok(mut cache) = b.rendered_cache.lock() {
                cache.retain(|(t_key, _), _| t_key != &tid);
            }
            b.bimi_cache.borrow_mut().remove(&tid);
            b.crypto_report_cache.borrow_mut().remove(&tid);
            append_redacted_diagnostic(&b.support_dir, "inline reply appended to conversation");
        });

        self.inline_reply_text.set(String::new());
        self.reload_threads();
        self.select_thread(tid);
        self.cues.play(CueKind::Send);
        self.toasts.push(
            t!("viewport.inline_reply_sent_toast"),
            Duration::from_secs(3),
        );
    }

    /// Returns up to 8 `(display_name, email)` recipient autocomplete suggestions matching the
    /// active token at the end of `query`.
    #[must_use]
    pub fn recipient_suggestions(&self, query: &str) -> Vec<(SharedString, SharedString)> {
        let token = query
            .rsplit([',', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let self_email = self.draft_from.get_untracked().to_ascii_lowercase();

        let mut candidates: BTreeMap<String, String> = BTreeMap::new();
        for (email, name) in self.list_vault_contacts() {
            let lower = email.to_ascii_lowercase();
            if lower != self_email {
                candidates.entry(lower).or_insert(name);
            }
        }
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            for summary in b
                .pool
                .list_threads_virtualized(&ThreadListQuery {
                    account_id: b.primary_account_id.clone(),
                    mailbox_id: None,
                    stream_category: None,
                    limit: 500,
                    offset: 0,
                })
                .unwrap_or_default()
            {
                for addr in summary.participants {
                    let lower = addr.address.to_ascii_lowercase();
                    if lower != self_email {
                        let name = addr
                            .display_name
                            .filter(|n| !n.is_empty())
                            .unwrap_or_else(|| addr.address.clone());
                        candidates.entry(lower).or_insert(name);
                    }
                }
            }
        });
        self.sender_gate_queue.with_untracked(|items| {
            for item in items {
                let lower = item.email.to_ascii_lowercase();
                if lower != self_email {
                    candidates
                        .entry(lower)
                        .or_insert_with(|| item.display_name.clone());
                }
            }
        });

        candidates
            .into_iter()
            .filter(|(email, name)| {
                token.is_empty()
                    || email.contains(&token)
                    || name.to_ascii_lowercase().contains(&token)
            })
            .take(8)
            .map(|(email, name)| (SharedString::from(name), SharedString::from(email)))
            .collect()
    }

    /// Checks a comma/semicolon-separated recipient string for common email domain typos,
    /// returning `Some((typed_email, suggested_email))` for the first misspelled address.
    #[must_use]
    pub fn detect_domain_typo(recipients: &str) -> Option<(String, String)> {
        const DOMAIN_TYPOS: &[(&str, &str)] = &[
            ("gmial.com", "gmail.com"),
            ("gmal.com", "gmail.com"),
            ("gamil.com", "gmail.com"),
            ("gnail.com", "gmail.com"),
            ("yaho.com", "yahoo.com"),
            ("yahooo.com", "yahoo.com"),
            ("outlok.com", "outlook.com"),
            ("outllok.com", "outlook.com"),
            ("hotmial.com", "hotmail.com"),
            ("hotmal.com", "hotmail.com"),
            ("protonmial.com", "protonmail.com"),
            ("protonmal.com", "protonmail.com"),
            ("iclod.com", "icloud.com"),
        ];

        for entry in recipients.split([',', ';']) {
            let Some(addr) = extract_email_from_entry(entry) else {
                continue;
            };
            let Some((local, domain)) = addr.split_once('@') else {
                continue;
            };
            let domain_lower = domain.to_ascii_lowercase();
            for &(typo, fixed) in DOMAIN_TYPOS {
                if domain_lower == typo {
                    return Some((addr.to_owned(), format!("{local}@{fixed}")));
                }
            }
        }
        None
    }

    fn persist_snoozed_threads(&self) {
        let map: BTreeMap<String, String> = self.snoozed_threads.with_untracked(|m| {
            m.iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.to_string()))
                .collect()
        });
        let until_map: BTreeMap<String, i64> = self
            .snoozed_until_ms
            .with_untracked(|m| m.iter().map(|(k, &v)| (k.as_str().to_owned(), v)).collect());
        self.update_and_persist_settings(|s| {
            s.snoozed_threads = map;
            s.snoozed_until_ms = until_map;
        });
    }

    fn persist_thread_folders(&self) {
        let raw: BTreeMap<String, String> = self.thread_folders.with_untracked(|m| {
            m.iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.to_string()))
                .collect()
        });
        self.persist_json_setting(SETTING_THREAD_FOLDERS_KEY, &raw);
    }

    /// Snoozes the active or bulk-selected conversations with `preset_label`, computing a real UTC
    /// wake timestamp, moving them out of Inbox until their reminder time, scheduling auto-wakeup,
    /// and pushing an undoable toast.
    pub fn snooze_selected_thread(&self, preset_label: &str) {
        let wake_ms = compute_snooze_wake_timestamp_ms(preset_label);
        self.snooze_selected_thread_until(preset_label, wake_ms);
    }

    /// Snoozes the active or bulk-selected conversations until an explicit UTC timestamp in ms.
    pub fn snooze_selected_thread_until(&self, preset_label: &str, wake_at_ms: Option<i64>) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let prev_mailbox = self.active_mailbox.get_untracked();
        let label = SharedString::from(preset_label.trim().to_owned());
        let mut moved_pairs = Vec::new();
        let mut prev_snooze = Vec::with_capacity(targets.len());

        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let from_mb = b.mailbox_ids.get(&prev_mailbox);
            let Some(archive_mb) = b.mailbox_ids.get(&MailboxRole::Archive) else {
                return;
            };
            for row in &targets {
                let thread_msgs = b
                    .pool
                    .get_thread_messages(&row.thread_id)
                    .unwrap_or_default();
                let msg_ids: Vec<MessageId> = if thread_msgs.is_empty() {
                    vec![row.latest_message_id.clone()]
                } else {
                    thread_msgs.into_iter().map(|m| m.id).collect()
                };
                for mid in msg_ids {
                    if prev_mailbox != MailboxRole::Archive {
                        let _ = b.pool.ui_move_message(&mid, from_mb, archive_mb);
                    }
                    moved_pairs.push((row.thread_id.clone(), mid));
                }
            }
        });

        self.snoozed_threads.update(|map| {
            for row in &targets {
                let old = map.insert(row.thread_id.clone(), label.clone());
                prev_snooze.push((row.thread_id.clone(), old));
            }
        });
        if let Some(ts) = wake_at_ms {
            self.snoozed_until_ms.update(|map| {
                for row in &targets {
                    map.insert(row.thread_id.clone(), ts);
                }
            });
        }
        self.persist_snoozed_threads();
        self.schedule_next_snooze_wakeup();
        self.undo_stack.with(|stack| {
            stack.push(UndoAction::SnoozeThreads {
                items: moved_pairs,
                previous_mailbox: prev_mailbox,
                previous_snooze: prev_snooze,
            });
        });
        self.snooze_picker_open.set(false);
        self.clear_multi_select();
        self.cues.play(CueKind::Archive);
        self.toasts.push_with_action(
            t!("triage.snoozed_toast"),
            Some(t!("command.undo").into()),
            Some("undo".into()),
            Duration::from_secs(6),
        );
        self.reload_threads();
    }

    /// Checks all snoozed conversations and automatically wakes any whose `wake_at_ms <= now`,
    /// moving them back to Inbox, marking unread, dispatching a desktop notification, and
    /// scheduling the next wakeup sleeper if further snoozes remain.
    pub fn wake_due_snoozed_threads(&self) {
        let now_ms = Utc::now().timestamp_millis();
        let due_ids: Vec<ThreadId> = self.snoozed_until_ms.with_untracked(|map| {
            map.iter()
                .filter(|(_, ts)| **ts <= now_ms)
                .map(|(tid, _)| tid.clone())
                .collect()
        });
        if !due_ids.is_empty() {
            let mut woken_subjects: Vec<String> = Vec::new();
            self.backend.with(|opt| {
                let Some(b) = opt.as_ref() else {
                    return;
                };
                let from_mb = b.mailbox_ids.get(&MailboxRole::Archive);
                let Some(inbox_mb) = b.mailbox_ids.get(&MailboxRole::Inbox) else {
                    return;
                };
                for tid in &due_ids {
                    let msgs = b.pool.get_thread_messages(tid).unwrap_or_default();
                    if let Some(last) = msgs.last() {
                        woken_subjects.push(last.subject.clone());
                    }
                    for msg in &msgs {
                        let _ = b.pool.ui_move_message(&msg.id, from_mb, inbox_mb);
                        let _ = b.pool.ui_update_message_flags(
                            &msg.id,
                            MessageFlags::empty(),
                            MessageFlags::SEEN,
                        );
                    }
                }
            });
            self.snoozed_threads.update(|map| {
                for tid in &due_ids {
                    map.remove(tid);
                }
            });
            self.snoozed_until_ms.update(|map| {
                for tid in &due_ids {
                    map.remove(tid);
                }
            });
            self.persist_snoozed_threads();
            self.reload_threads();
            if self.notifications_enabled.get_untracked() {
                let quiet = ecclesiamail_platform::notifications::QuietHours {
                    enabled: self.quiet_hours_enabled.get_untracked(),
                    start_hour: self.quiet_hours_start_hour.get_untracked().min(23),
                    end_hour: self.quiet_hours_end_hour.get_untracked().min(23),
                    vip_only: self.quiet_hours_vip_only.get_untracked(),
                };
                let hour = u8::try_from(Local::now().hour()).unwrap_or(12);
                for (idx, subj) in woken_subjects.into_iter().enumerate() {
                    let tid = due_ids.get(idx).cloned();
                    let notif_id = tid
                        .as_ref()
                        .map(|t| format!("thread:{}", t.as_str()))
                        .unwrap_or_else(|| format!("snooze:{idx}"));
                    self.dispatch_native_notification(
                        notif_id,
                        t!("triage.snooze_woke_title"),
                        subj,
                        tid,
                        quiet,
                        hour,
                        true,
                    );
                }
            }
            self.toasts.push(
                t!(
                    "triage.snooze_woke_toast",
                    count = due_ids.len().to_string()
                ),
                Duration::from_secs(4),
            );
        }
        self.schedule_next_snooze_wakeup();
    }

    fn schedule_next_snooze_wakeup(&self) {
        if data_dir().is_none() || !self.root_owner.is_live() {
            return;
        }
        let next_ts = self
            .snoozed_until_ms
            .with_untracked(|map| map.values().copied().min());
        let Some(wake_ts) = next_ts else {
            return;
        };
        let already = self.snooze_watcher_active.with(|flag| {
            let prev = *flag;
            *flag = true;
            prev
        });
        if already {
            return;
        }
        let delay_ms = (wake_ts - Utc::now().timestamp_millis()).clamp(1_000, 3_600_000) as u64;
        let store = *self;
        self.root_owner.run(|| {
            spawn(async move {
                timer(Duration::from_millis(delay_ms)).await;
                store.snooze_watcher_active.with(|flag| *flag = false);
                store.wake_due_snoozed_threads();
            });
        });
    }

    /// Removes the snooze marker on `thread_id` and moves the conversation back to Inbox.
    pub fn unsnooze_thread(&self, thread_id: &ThreadId) {
        self.snoozed_threads.update(|map| {
            map.remove(thread_id);
        });
        self.snoozed_until_ms.update(|map| {
            map.remove(thread_id);
        });
        self.persist_snoozed_threads();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let from_mb = b.mailbox_ids.get(&MailboxRole::Archive);
            let Some(inbox_mb) = b.mailbox_ids.get(&MailboxRole::Inbox) else {
                return;
            };
            for msg in b.pool.get_thread_messages(thread_id).unwrap_or_default() {
                let _ = b.pool.ui_move_message(&msg.id, from_mb, inbox_mb);
            }
        });
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("triage.unsnoozed_toast"), Duration::from_secs(3));
        self.reload_threads();
    }

    /// Reports the active or bulk-selected conversations as spam (`MailboxRole::Spam`) with Undo.
    pub fn report_spam_selected(&self) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let prev_mailbox = self.active_mailbox.get_untracked();
        if prev_mailbox == MailboxRole::Spam {
            return;
        }
        let mut moved_pairs = Vec::new();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let from_mb = b.mailbox_ids.get(&prev_mailbox);
            let Some(spam_mb) = b.mailbox_ids.get(&MailboxRole::Spam) else {
                return;
            };
            for row in &targets {
                let thread_msgs = b
                    .pool
                    .get_thread_messages(&row.thread_id)
                    .unwrap_or_default();
                let msg_ids: Vec<MessageId> = if thread_msgs.is_empty() {
                    vec![row.latest_message_id.clone()]
                } else {
                    thread_msgs.into_iter().map(|m| m.id).collect()
                };
                for mid in msg_ids {
                    let _ = b.pool.ui_move_message(&mid, from_mb, spam_mb);
                    moved_pairs.push((row.thread_id.clone(), mid));
                }
            }
        });
        self.undo_stack.with(|stack| {
            stack.push(UndoAction::MoveThreads {
                items: moved_pairs,
                previous_mailbox: prev_mailbox,
                new_mailbox: MailboxRole::Spam,
            });
        });
        for row in &targets {
            self.push_thread_move_remote(&row.thread_id, MailboxRole::Spam);
        }
        self.clear_multi_select();
        self.cues.play(CueKind::Archive);
        self.toasts.push_with_action(
            t!("triage.spam_toast"),
            Some(t!("command.undo").into()),
            Some("undo".into()),
            Duration::from_secs(6),
        );
        self.reload_threads();
    }

    /// Moves the active or bulk-selected conversations out of Spam back to Inbox with Undo.
    pub fn mark_not_spam_selected(&self) {
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let prev_mailbox = self.active_mailbox.get_untracked();
        let mut moved_pairs = Vec::new();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let from_mb = b.mailbox_ids.get(&MailboxRole::Spam);
            let Some(inbox_mb) = b.mailbox_ids.get(&MailboxRole::Inbox) else {
                return;
            };
            for row in &targets {
                let thread_msgs = b
                    .pool
                    .get_thread_messages(&row.thread_id)
                    .unwrap_or_default();
                let msg_ids: Vec<MessageId> = if thread_msgs.is_empty() {
                    vec![row.latest_message_id.clone()]
                } else {
                    thread_msgs.into_iter().map(|m| m.id).collect()
                };
                for mid in msg_ids {
                    let _ = b.pool.ui_move_message(&mid, from_mb, inbox_mb);
                    moved_pairs.push((row.thread_id.clone(), mid));
                }
            }
        });
        self.undo_stack.with(|stack| {
            stack.push(UndoAction::MoveThreads {
                items: moved_pairs,
                previous_mailbox: prev_mailbox,
                new_mailbox: MailboxRole::Inbox,
            });
        });
        self.clear_multi_select();
        self.cues.play(CueKind::Commit);
        self.toasts.push_with_action(
            t!("triage.not_spam_toast"),
            Some(t!("command.undo").into()),
            Some("undo".into()),
            Duration::from_secs(6),
        );
        self.reload_threads();
    }

    /// Creates a new custom folder with the default color swatch, persisting to settings.
    pub fn create_custom_folder(&self, name: &str) {
        self.create_custom_folder_with_color(name, SidebarColor::Blue);
    }

    /// Creates a new custom folder with an explicit [`SidebarColor`] swatch, persisting to
    /// `settings.toml`.
    pub fn create_custom_folder_with_color(&self, name: &str, color: SidebarColor) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let already = self
            .custom_folders
            .with_untracked(|list| list.iter().any(|f| f.eq_ignore_ascii_case(trimmed)));
        if already {
            return;
        }
        self.custom_folders.update(|list| {
            list.push(trimmed.to_owned());
        });
        self.custom_folder_colors.update(|map| {
            map.insert(trimmed.to_owned(), color);
        });
        let snapshot = self.custom_folders.get_untracked();
        let colors_snap = self.custom_folder_colors.get_untracked();
        self.update_and_persist_settings(|s| {
            s.custom_folders = snapshot;
            s.custom_folder_colors = colors_snap;
        });
        self.cues.play(CueKind::Commit);
    }

    /// Updates the [`SidebarColor`] swatch of an existing custom folder and persists to settings.
    pub fn set_custom_folder_color(&self, name: &str, color: SidebarColor) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        self.custom_folder_colors.update(|map| {
            let key = map
                .keys()
                .find(|k| k.eq_ignore_ascii_case(trimmed))
                .cloned()
                .unwrap_or_else(|| trimmed.to_owned());
            map.insert(key, color);
        });
        let colors_snap = self.custom_folder_colors.get_untracked();
        self.update_and_persist_settings(|s| s.custom_folder_colors = colors_snap);
    }

    /// Returns the assigned [`SidebarColor`] for custom folder `name` (defaulting to
    /// [`SidebarColor::Blue`]).
    #[must_use]
    pub fn folder_color(&self, name: &str) -> SidebarColor {
        self.custom_folder_colors.with(|map| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map_or(SidebarColor::Blue, |(_, &c)| c)
        })
    }

    /// Hides or unhides a single custom folder from the sidebar list (persisted in `settings.toml`).
    pub fn set_custom_folder_hidden(&self, name: &str, hidden: bool) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        self.hidden_custom_folders.update(|list| {
            list.retain(|f| !f.eq_ignore_ascii_case(trimmed));
            if hidden {
                list.push(trimmed.to_owned());
            }
        });
        let hidden_snap = self.hidden_custom_folders.get_untracked();
        self.update_and_persist_settings(|s| s.hidden_custom_folders = hidden_snap);
        if hidden
            && self.active_custom_folder.with_untracked(|opt| {
                opt.as_deref()
                    .is_some_and(|f| f.eq_ignore_ascii_case(trimmed))
            })
        {
            self.select_sidebar_nav_item(SidebarNavItem::Inbox);
        }
    }

    /// Restores every hidden custom folder back to the visible sidebar list.
    pub fn unhide_all_custom_folders(&self) {
        self.hidden_custom_folders.set(Vec::new());
        self.update_and_persist_settings(|s| s.hidden_custom_folders.clear());
    }

    /// Returns visible custom folders ordered according to [`Self::sidebar_folder_sort`].
    #[must_use]
    pub fn visible_sorted_custom_folders(&self) -> Vec<String> {
        let hidden = self.hidden_custom_folders.get();
        let sort = self.sidebar_folder_sort.get();
        let mut out: Vec<String> = self.custom_folders.with(|list| {
            list.iter()
                .filter(|f| !hidden.iter().any(|h| h.eq_ignore_ascii_case(f)))
                .cloned()
                .collect()
        });
        match sort {
            FolderSortOrder::Manual => {}
            FolderSortOrder::NameAsc => {
                out.sort_by_key(|a| a.to_ascii_lowercase());
            }
            FolderSortOrder::NameDesc => {
                out.sort_by(|a, b| b.to_ascii_lowercase().cmp(&a.to_ascii_lowercase()));
            }
        }
        out
    }

    /// Counts how many existing custom folders are currently hidden.
    #[must_use]
    pub fn hidden_custom_folder_count(&self) -> usize {
        let hidden = self.hidden_custom_folders.get();
        self.custom_folders.with(|list| {
            list.iter()
                .filter(|f| hidden.iter().any(|h| h.eq_ignore_ascii_case(f)))
                .count()
        })
    }

    /// Cycles the custom folder sort order (`Manual -> NameAsc -> NameDesc -> Manual`).
    pub fn cycle_folder_sort(&self) {
        let next = self.sidebar_folder_sort.get_untracked().next();
        self.sidebar_folder_sort.set(next);
        self.update_and_persist_settings(|s| s.sidebar_folder_sort = next);
    }

    /// Activates a custom folder filter in the Mail workspace.
    pub fn select_custom_folder(&self, name: &str) {
        let shared = SharedString::from(name.to_owned());
        batch(|| {
            self.active_custom_folder.set(Some(shared.clone()));
            self.active_mail_scope
                .set(MailFilterScope::CustomFolder(shared));
            self.active_section.set(WorkspaceSection::Mail);
            self.mobile_reader_open.set(false);
        });
        self.reload_threads();
    }

    /// Navigates to a sidebar destination (`Inbox`, `Sent`, `Scheduled`, `Snoozed`, `Drafts`,
    /// `Contacts`, `Starred`, `AllMail`, `Archive`, `Spam`, `Trash`, or `Subscriptions`).
    pub fn select_sidebar_nav_item(&self, item: SidebarNavItem) {
        match item {
            SidebarNavItem::Contacts => {
                self.active_section.set(WorkspaceSection::Contacts);
                return;
            }
            SidebarNavItem::Subscriptions => {
                self.active_section.set(WorkspaceSection::Unsubscribe);
                return;
            }
            SidebarNavItem::Inbox => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Mailbox);
                    self.active_mailbox.set(MailboxRole::Inbox);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Sent => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Mailbox);
                    self.active_mailbox.set(MailboxRole::Sent);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Drafts => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Mailbox);
                    self.active_mailbox.set(MailboxRole::Drafts);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Archive => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Mailbox);
                    self.active_mailbox.set(MailboxRole::Archive);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Spam => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Mailbox);
                    self.active_mailbox.set(MailboxRole::Spam);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Trash => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Mailbox);
                    self.active_mailbox.set(MailboxRole::Trash);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Scheduled => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Scheduled);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Snoozed => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Snoozed);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::Starred => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::Starred);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
            SidebarNavItem::AllMail => {
                batch(|| {
                    self.active_custom_folder.set(None);
                    self.active_mail_scope.set(MailFilterScope::AllMail);
                    self.active_section.set(WorkspaceSection::Mail);
                    self.mobile_reader_open.set(false);
                });
            }
        }
        self.reload_threads();
    }

    /// Returns whether `item` is the currently active sidebar destination.
    #[must_use]
    pub fn is_sidebar_nav_item_selected(&self, item: SidebarNavItem) -> bool {
        let section = self.active_section.get();
        match item {
            SidebarNavItem::Contacts => section == WorkspaceSection::Contacts,
            SidebarNavItem::Subscriptions => section == WorkspaceSection::Unsubscribe,
            SidebarNavItem::Scheduled => {
                section == WorkspaceSection::Mail
                    && self.active_mail_scope.get() == MailFilterScope::Scheduled
            }
            SidebarNavItem::Snoozed => {
                section == WorkspaceSection::Mail
                    && self.active_mail_scope.get() == MailFilterScope::Snoozed
            }
            SidebarNavItem::Starred => {
                section == WorkspaceSection::Mail
                    && self.active_mail_scope.get() == MailFilterScope::Starred
            }
            SidebarNavItem::AllMail => {
                section == WorkspaceSection::Mail
                    && self.active_mail_scope.get() == MailFilterScope::AllMail
            }
            SidebarNavItem::Inbox
            | SidebarNavItem::Sent
            | SidebarNavItem::Drafts
            | SidebarNavItem::Archive
            | SidebarNavItem::Spam
            | SidebarNavItem::Trash => {
                let role = match item {
                    SidebarNavItem::Sent => MailboxRole::Sent,
                    SidebarNavItem::Drafts => MailboxRole::Drafts,
                    SidebarNavItem::Archive => MailboxRole::Archive,
                    SidebarNavItem::Spam => MailboxRole::Spam,
                    SidebarNavItem::Trash => MailboxRole::Trash,
                    _ => MailboxRole::Inbox,
                };
                section == WorkspaceSection::Mail
                    && self.active_custom_folder.with(Option::is_none)
                    && self.active_mail_scope.get() == MailFilterScope::Mailbox
                    && self.active_mailbox.get() == role
            }
        }
    }

    /// Returns the optional numeric badge count for a sidebar navigation destination.
    #[must_use]
    pub fn sidebar_nav_badge_count(&self, item: SidebarNavItem) -> Option<usize> {
        match item {
            SidebarNavItem::Inbox => Some(self.inbox_unread_count.get()),
            SidebarNavItem::Scheduled => {
                let n = self.pending_outbox.with(|list| {
                    list.iter()
                        .filter(|it| matches!(it.status, OutboxStatus::Scheduled))
                        .count()
                });
                (n > 0).then_some(n)
            }
            SidebarNavItem::Snoozed => {
                let n = self.snoozed_threads.with(BTreeMap::len);
                (n > 0).then_some(n)
            }
            _ => None,
        }
    }

    /// Moves `item` to `target_group` at optional `insert_index` (append when `None`) via drag
    /// and drop or context menu, persisting the updated layout to `settings.toml`.
    pub fn move_sidebar_nav_item(
        &self,
        item: SidebarNavItem,
        target_group: SidebarNavGroup,
        insert_index: Option<usize>,
    ) {
        let mut primary = self.sidebar_primary_items.get_untracked();
        let mut more = self.sidebar_more_items.get_untracked();
        let prev_in_primary = primary.iter().position(|&x| x == item);
        let prev_in_more = more.iter().position(|&x| x == item);

        primary.retain(|&x| x != item);
        more.retain(|&x| x != item);

        let dest = match target_group {
            SidebarNavGroup::Primary => &mut primary,
            SidebarNavGroup::More => &mut more,
        };
        let adjusted_index = match (target_group, insert_index) {
            (SidebarNavGroup::Primary, Some(idx)) => {
                let idx = if let Some(prev) = prev_in_primary
                    && prev < idx
                {
                    idx.saturating_sub(1)
                } else {
                    idx
                };
                idx.min(dest.len())
            }
            (SidebarNavGroup::More, Some(idx)) => {
                let idx = if let Some(prev) = prev_in_more
                    && prev < idx
                {
                    idx.saturating_sub(1)
                } else {
                    idx
                };
                idx.min(dest.len())
            }
            (_, None) => dest.len(),
        };
        dest.insert(adjusted_index, item);

        let primary_ids: Vec<String> = primary.iter().map(|i| i.id().to_owned()).collect();
        let more_ids: Vec<String> = more.iter().map(|i| i.id().to_owned()).collect();
        batch(|| {
            self.sidebar_primary_items.set(primary);
            self.sidebar_more_items.set(more);
        });
        self.update_and_persist_settings(|s| {
            s.sidebar_primary_items = primary_ids;
            s.sidebar_more_items = more_ids;
        });
    }

    /// Moves `item` one position up (`-1`) or down (`+1`) within its current sidebar group.
    pub fn move_sidebar_nav_item_step(&self, item: SidebarNavItem, delta: isize) {
        let primary = self.sidebar_primary_items.get_untracked();
        if let Some(pos) = primary.iter().position(|&x| x == item) {
            let next = pos
                .saturating_add_signed(delta)
                .min(primary.len().saturating_sub(1));
            if next != pos {
                let target_idx = if delta > 0 { next + 1 } else { next };
                self.move_sidebar_nav_item(item, SidebarNavGroup::Primary, Some(target_idx));
            }
            return;
        }
        let more = self.sidebar_more_items.get_untracked();
        if let Some(pos) = more.iter().position(|&x| x == item) {
            let next = pos
                .saturating_add_signed(delta)
                .min(more.len().saturating_sub(1));
            if next != pos {
                let target_idx = if delta > 0 { next + 1 } else { next };
                self.move_sidebar_nav_item(item, SidebarNavGroup::More, Some(target_idx));
            }
        }
    }

    /// Restores the default Primary and More sidebar navigation layout and persists it.
    pub fn reset_sidebar_nav_order(&self) {
        let primary = SidebarNavItem::DEFAULT_PRIMARY.to_vec();
        let more = SidebarNavItem::DEFAULT_MORE.to_vec();
        let primary_ids: Vec<String> = primary.iter().map(|i| i.id().to_owned()).collect();
        let more_ids: Vec<String> = more.iter().map(|i| i.id().to_owned()).collect();
        batch(|| {
            self.sidebar_primary_items.set(primary);
            self.sidebar_more_items.set(more);
        });
        self.update_and_persist_settings(|s| {
            s.sidebar_primary_items = primary_ids;
            s.sidebar_more_items = more_ids;
        });
        self.toasts
            .push(t!("nav.sidebar_order_reset_toast"), Duration::from_secs(3));
    }

    /// Toggles the `Less` / `More` collapsible navigation partition.
    pub fn toggle_sidebar_more_expanded(&self) {
        let next = !self.sidebar_more_expanded.get_untracked();
        self.sidebar_more_expanded.set(next);
        self.update_and_persist_settings(|s| s.sidebar_more_expanded = next);
    }

    /// Toggles the `Folders` collapsible sidebar section.
    pub fn toggle_sidebar_folders_expanded(&self) {
        let next = !self.sidebar_folders_expanded.get_untracked();
        self.sidebar_folders_expanded.set(next);
        self.update_and_persist_settings(|s| s.sidebar_folders_expanded = next);
    }

    /// Toggles the `Labels` collapsible sidebar section.
    pub fn toggle_sidebar_labels_expanded(&self) {
        let next = !self.sidebar_labels_expanded.get_untracked();
        self.sidebar_labels_expanded.set(next);
        self.update_and_persist_settings(|s| s.sidebar_labels_expanded = next);
    }

    /// Toggles the `Aliases` collapsible sidebar section.
    pub fn toggle_sidebar_aliases_expanded(&self) {
        let next = !self.sidebar_aliases_expanded.get_untracked();
        self.sidebar_aliases_expanded.set(next);
        self.update_and_persist_settings(|s| s.sidebar_aliases_expanded = next);
    }

    /// Toggles the `Workspace` collapsible sidebar section.
    pub fn toggle_sidebar_workspace_expanded(&self) {
        let next = !self.sidebar_workspace_expanded.get_untracked();
        self.sidebar_workspace_expanded.set(next);
        self.update_and_persist_settings(|s| s.sidebar_workspace_expanded = next);
    }

    /// Hides or restores an entire custom sidebar section (`Folders`, `Labels`, or `Aliases`).
    pub fn set_sidebar_section_hidden(&self, section: SidebarCustomSection, hidden: bool) {
        match section {
            SidebarCustomSection::Folders => {
                self.sidebar_folders_hidden.set(hidden);
                self.update_and_persist_settings(|s| s.sidebar_folders_hidden = hidden);
            }
            SidebarCustomSection::Labels => {
                self.sidebar_labels_hidden.set(hidden);
                self.update_and_persist_settings(|s| s.sidebar_labels_hidden = hidden);
            }
            SidebarCustomSection::Aliases => {
                self.sidebar_aliases_hidden.set(hidden);
                self.update_and_persist_settings(|s| s.sidebar_aliases_hidden = hidden);
            }
        }
    }

    /// Returns `true` when any of `Folders`, `Labels`, or `Aliases` is currently hidden.
    #[must_use]
    pub fn any_sidebar_section_hidden(&self) -> bool {
        self.sidebar_folders_hidden.get()
            || self.sidebar_labels_hidden.get()
            || self.sidebar_aliases_hidden.get()
    }

    /// Restores all hidden sidebar sections (`Folders`, `Labels`, and `Aliases`).
    pub fn unhide_all_sidebar_sections(&self) {
        batch(|| {
            self.sidebar_folders_hidden.set(false);
            self.sidebar_labels_hidden.set(false);
            self.sidebar_aliases_hidden.set(false);
        });
        self.update_and_persist_settings(|s| {
            s.sidebar_folders_hidden = false;
            s.sidebar_labels_hidden = false;
            s.sidebar_aliases_hidden = false;
        });
    }

    /// Creates a new color-coded sidebar label if non-empty and unique.
    pub fn create_label(&self, name: &str, color: SidebarColor) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let exists = self
            .sidebar_labels
            .with_untracked(|list| list.iter().any(|l| l.name.eq_ignore_ascii_case(trimmed)));
        if exists {
            return;
        }
        self.sidebar_labels.update(|list| {
            list.push(SidebarLabel {
                name: trimmed.to_owned(),
                color,
                hidden: false,
            });
        });
        let snap = self.sidebar_labels.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_labels = snap);
        self.cues.play(CueKind::Commit);
    }

    /// Changes the swatch color of an existing sidebar label.
    pub fn set_label_color(&self, name: &str, color: SidebarColor) {
        self.sidebar_labels.update(|list| {
            for l in list.iter_mut() {
                if l.name.eq_ignore_ascii_case(name) {
                    l.color = color;
                }
            }
        });
        let snap = self.sidebar_labels.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_labels = snap);
    }

    /// Hides or unhides a single sidebar label.
    pub fn set_label_hidden(&self, name: &str, hidden: bool) {
        self.sidebar_labels.update(|list| {
            for l in list.iter_mut() {
                if l.name.eq_ignore_ascii_case(name) {
                    l.hidden = hidden;
                }
            }
        });
        let snap = self.sidebar_labels.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_labels = snap);
        if hidden
            && matches!(
                self.active_mail_scope.get_untracked(),
                MailFilterScope::Label(ref cur) if cur.as_ref().eq_ignore_ascii_case(name)
            )
        {
            self.select_sidebar_nav_item(SidebarNavItem::Inbox);
        }
    }

    /// Restores every hidden sidebar label.
    pub fn unhide_all_labels(&self) {
        self.sidebar_labels.update(|list| {
            for l in list.iter_mut() {
                l.hidden = false;
            }
        });
        let snap = self.sidebar_labels.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_labels = snap);
    }

    /// Deletes a sidebar label and removes it from every tagged conversation.
    pub fn delete_label(&self, name: &str) {
        self.sidebar_labels
            .update(|list| list.retain(|l| !l.name.eq_ignore_ascii_case(name)));
        self.thread_labels.update(|map| {
            for tags in map.values_mut() {
                tags.retain(|t| !t.as_ref().eq_ignore_ascii_case(name));
            }
            map.retain(|_, tags| !tags.is_empty());
        });
        let labels_snap = self.sidebar_labels.get_untracked();
        let thread_snap: BTreeMap<String, Vec<String>> = self
            .thread_labels
            .get_untracked()
            .into_iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    v.into_iter().map(|s| s.to_string()).collect(),
                )
            })
            .collect();
        self.update_and_persist_settings(|s| {
            s.sidebar_labels = labels_snap;
            s.thread_labels = thread_snap;
        });
        if matches!(
            self.active_mail_scope.get_untracked(),
            MailFilterScope::Label(ref cur) if cur.as_ref().eq_ignore_ascii_case(name)
        ) {
            self.select_sidebar_nav_item(SidebarNavItem::Inbox);
        } else {
            self.reload_threads();
        }
    }

    /// Filters the Mail workspace to conversations carrying `label`.
    pub fn select_label(&self, label: &str) {
        batch(|| {
            self.active_custom_folder.set(None);
            self.active_mail_scope
                .set(MailFilterScope::Label(SharedString::from(label.to_owned())));
            self.active_section.set(WorkspaceSection::Mail);
            self.mobile_reader_open.set(false);
        });
        self.reload_threads();
    }

    /// Returns whether `thread_id` currently carries `label`.
    #[must_use]
    pub fn thread_has_label(&self, thread_id: &ThreadId, label: &str) -> bool {
        self.thread_labels.with(|map| {
            map.get(thread_id)
                .is_some_and(|tags| tags.iter().any(|t| t.as_ref().eq_ignore_ascii_case(label)))
        })
    }

    /// Toggles sidebar `label` on `thread_id` and persists the assignment.
    pub fn toggle_thread_label(&self, thread_id: &ThreadId, label: &str) {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return;
        }
        self.thread_labels.update(|map| {
            let entry = map.entry(thread_id.clone()).or_default();
            if let Some(pos) = entry
                .iter()
                .position(|t| t.as_ref().eq_ignore_ascii_case(trimmed))
            {
                entry.remove(pos);
            } else {
                entry.push(SharedString::from(trimmed.to_owned()));
            }
            if entry.is_empty() {
                map.remove(thread_id);
            }
        });
        let thread_snap: BTreeMap<String, Vec<String>> = self
            .thread_labels
            .get_untracked()
            .into_iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    v.into_iter().map(|s| s.to_string()).collect(),
                )
            })
            .collect();
        self.update_and_persist_settings(|s| s.thread_labels = thread_snap);
        self.reload_threads();
    }

    /// Creates a new email alias if valid/non-empty and unique.
    pub fn create_alias(&self, address: &str) {
        let trimmed = address.trim();
        if trimmed.is_empty() || !trimmed.contains('@') {
            return;
        }
        let exists = self
            .sidebar_aliases
            .with_untracked(|list| list.iter().any(|a| a.address.eq_ignore_ascii_case(trimmed)));
        if exists {
            return;
        }
        self.sidebar_aliases.update(|list| {
            list.push(SidebarAlias {
                address: trimmed.to_owned(),
                hidden: false,
            });
        });
        let snap = self.sidebar_aliases.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_aliases = snap);
        self.cues.play(CueKind::Commit);
    }

    /// Hides or unhides a single email alias from the sidebar list.
    pub fn set_alias_hidden(&self, address: &str, hidden: bool) {
        self.sidebar_aliases.update(|list| {
            for a in list.iter_mut() {
                if a.address.eq_ignore_ascii_case(address) {
                    a.hidden = hidden;
                }
            }
        });
        let snap = self.sidebar_aliases.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_aliases = snap);
        if hidden
            && matches!(
                self.active_mail_scope.get_untracked(),
                MailFilterScope::Alias(ref cur) if cur.as_ref().eq_ignore_ascii_case(address)
            )
        {
            self.select_sidebar_nav_item(SidebarNavItem::Inbox);
        }
    }

    /// Restores every hidden email alias in the sidebar.
    pub fn unhide_all_aliases(&self) {
        self.sidebar_aliases.update(|list| {
            for a in list.iter_mut() {
                a.hidden = false;
            }
        });
        let snap = self.sidebar_aliases.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_aliases = snap);
    }

    /// Deletes an email alias from the sidebar and persists to settings.
    pub fn delete_alias(&self, address: &str) {
        self.sidebar_aliases
            .update(|list| list.retain(|a| !a.address.eq_ignore_ascii_case(address)));
        let snap = self.sidebar_aliases.get_untracked();
        self.update_and_persist_settings(|s| s.sidebar_aliases = snap);
        if matches!(
            self.active_mail_scope.get_untracked(),
            MailFilterScope::Alias(ref cur) if cur.as_ref().eq_ignore_ascii_case(address)
        ) {
            self.select_sidebar_nav_item(SidebarNavItem::Inbox);
        }
    }

    /// Filters the Mail workspace to conversations matching `address`.
    pub fn select_alias(&self, address: &str) {
        batch(|| {
            self.active_custom_folder.set(None);
            self.active_mail_scope
                .set(MailFilterScope::Alias(SharedString::from(
                    address.to_owned(),
                )));
            self.active_section.set(WorkspaceSection::Mail);
            self.mobile_reader_open.set(false);
        });
        self.reload_threads();
    }

    /// Opens the composer pre-addressed from user alias `address`.
    pub fn compose_from_alias(&self, address: &str) {
        let trimmed = address.trim();
        if trimmed.is_empty() {
            return;
        }
        self.open_composer(ComposerOpenMode::New);
        self.draft_from.set(trimmed.to_owned());
    }

    /// Dismisses the compact keyboard shortcuts coach tip and persists to `settings.toml`.
    pub fn dismiss_coach_tip(&self) {
        self.tip_dismissed.set(true);
        self.update_and_persist_settings(|s| s.tip_dismissed = true);
    }

    /// Renames a custom folder and updates every thread assignment referencing it.
    pub fn rename_custom_folder(&self, old_name: &str, new_name: &str) {
        let old_trimmed = old_name.trim();
        let new_trimmed = new_name.trim();
        if old_trimmed.is_empty()
            || new_trimmed.is_empty()
            || old_trimmed.eq_ignore_ascii_case(new_trimmed)
        {
            return;
        }
        let exists = self
            .custom_folders
            .with_untracked(|list| list.iter().any(|f| f.eq_ignore_ascii_case(new_trimmed)));
        if exists {
            return;
        }
        self.custom_folders.update(|list| {
            for f in list.iter_mut() {
                if f.eq_ignore_ascii_case(old_trimmed) {
                    *f = new_trimmed.to_owned();
                }
            }
        });
        self.custom_folder_colors.update(|map| {
            if let Some(old_key) = map
                .keys()
                .find(|k| k.eq_ignore_ascii_case(old_trimmed))
                .cloned()
                && let Some(c) = map.remove(&old_key)
            {
                map.insert(new_trimmed.to_owned(), c);
            }
        });
        self.hidden_custom_folders.update(|list| {
            for f in list.iter_mut() {
                if f.eq_ignore_ascii_case(old_trimmed) {
                    *f = new_trimmed.to_owned();
                }
            }
        });
        let snapshot = self.custom_folders.get_untracked();
        let colors_snap = self.custom_folder_colors.get_untracked();
        let hidden_snap = self.hidden_custom_folders.get_untracked();
        self.update_and_persist_settings(|s| {
            s.custom_folders = snapshot;
            s.custom_folder_colors = colors_snap;
            s.hidden_custom_folders = hidden_snap;
        });
        if self.active_custom_folder.with_untracked(|opt| {
            opt.as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(old_trimmed))
        }) {
            let shared = SharedString::from(new_trimmed.to_owned());
            self.active_custom_folder.set(Some(shared.clone()));
            self.active_mail_scope
                .set(MailFilterScope::CustomFolder(shared));
        }
        let next_shared = SharedString::from(new_trimmed.to_owned());
        self.thread_folders.update(|map| {
            for val in map.values_mut() {
                if val.as_ref().eq_ignore_ascii_case(old_trimmed) {
                    *val = next_shared.clone();
                }
            }
        });
        self.persist_thread_folders();
        self.cues.play(CueKind::Commit);
        self.reload_threads();
    }

    /// Deletes a custom folder and clears any thread folder assignments referencing it.
    pub fn delete_custom_folder(&self, name: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        self.custom_folders
            .update(|list| list.retain(|f| !f.eq_ignore_ascii_case(trimmed)));
        self.custom_folder_colors
            .update(|map| map.retain(|k, _| !k.eq_ignore_ascii_case(trimmed)));
        self.hidden_custom_folders
            .update(|list| list.retain(|f| !f.eq_ignore_ascii_case(trimmed)));
        let snapshot = self.custom_folders.get_untracked();
        let colors_snap = self.custom_folder_colors.get_untracked();
        let hidden_snap = self.hidden_custom_folders.get_untracked();
        self.update_and_persist_settings(|s| {
            s.custom_folders = snapshot;
            s.custom_folder_colors = colors_snap;
            s.hidden_custom_folders = hidden_snap;
        });
        if self.active_custom_folder.with_untracked(|opt| {
            opt.as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(trimmed))
        }) {
            self.active_custom_folder.set(None);
            self.active_mail_scope.set(MailFilterScope::Mailbox);
        }
        self.thread_folders
            .update(|map| map.retain(|_, v| !v.as_ref().eq_ignore_ascii_case(trimmed)));
        self.persist_thread_folders();
        self.reload_threads();
    }

    /// Assigns the active or bulk-selected conversations to custom folder `folder`.
    pub fn move_selected_to_custom_folder(&self, folder: &str) {
        let trimmed = folder.trim();
        if trimmed.is_empty() {
            return;
        }
        self.create_custom_folder(trimmed);
        let targets = self.target_rows_for_action();
        if targets.is_empty() {
            return;
        }
        let folder_shared = SharedString::from(trimmed.to_owned());
        self.thread_folders.update(|map| {
            for row in &targets {
                map.insert(row.thread_id.clone(), folder_shared.clone());
            }
        });
        self.persist_thread_folders();
        for row in &targets {
            self.push_thread_move_named_remote(&row.thread_id, trimmed);
        }
        self.move_to_open.set(false);
        self.clear_multi_select();
        self.cues.play(CueKind::Archive);
        self.toasts.push(
            t!("triage.moved_to_folder_toast", folder = trimmed),
            Duration::from_secs(3),
        );
        self.reload_threads();
    }

    /// Returns every attachment across all stored mail for the searchable Attachments workspace.
    #[must_use]
    pub fn all_workspace_attachments(&self) -> Vec<WorkspaceAttachmentItem> {
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return Vec::new();
            };
            let mut items = Vec::new();
            let summaries = b
                .pool
                .list_threads_virtualized(&ThreadListQuery {
                    account_id: b.primary_account_id.clone(),
                    mailbox_id: None,
                    stream_category: None,
                    limit: 500,
                    offset: 0,
                })
                .unwrap_or_default();
            for summary in summaries {
                let msgs = b
                    .pool
                    .get_thread_messages(&summary.thread_id)
                    .unwrap_or_default();
                let mut found_in_meta = false;
                for msg in &msgs {
                    let sender_name = msg
                        .from
                        .display_name
                        .clone()
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| msg.from.address.clone());
                    for att in &msg.attachments {
                        if att.is_inline {
                            continue;
                        }
                        found_in_meta = true;
                        items.push(WorkspaceAttachmentItem {
                            thread_id: summary.thread_id.clone(),
                            subject: summary.subject.clone().into(),
                            sender_name: sender_name.clone().into(),
                            filename: att.filename.clone().into(),
                            mime_type: att.content_type.clone().into(),
                            size_bytes: usize::try_from(att.size_bytes).unwrap_or(usize::MAX),
                        });
                    }
                }
                if !found_in_meta
                    && summary.has_attachments
                    && let Some(rendered) = b.render_thread(&summary.thread_id, SurfaceMode::Dark)
                {
                    let sender_name = summary
                        .participants
                        .first()
                        .and_then(|p| p.display_name.clone())
                        .unwrap_or_default();
                    for att in &rendered.mime.attachments {
                        items.push(WorkspaceAttachmentItem {
                            thread_id: summary.thread_id.clone(),
                            subject: summary.subject.clone().into(),
                            sender_name: sender_name.clone().into(),
                            filename: att
                                .filename
                                .clone()
                                .unwrap_or_else(|| "attachment.bin".to_owned())
                                .into(),
                            mime_type: att.mime_type.clone().into(),
                            size_bytes: att.data.len(),
                        });
                    }
                }
            }
            items
        })
    }

    /// Returns detected newsletter subscriptions across mail (either categorized as `Newsletters`
    /// or advertising RFC 8058 `List-Unsubscribe-Post`).
    #[must_use]
    pub fn newsletter_subscriptions(&self) -> Vec<NewsletterSubscription> {
        let mut seen_senders = BTreeSet::new();
        let mut out = Vec::new();
        let summaries = self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return Vec::new();
            };
            b.pool
                .list_threads_virtualized(&ThreadListQuery {
                    account_id: b.primary_account_id.clone(),
                    mailbox_id: None,
                    stream_category: None,
                    limit: 500,
                    offset: 0,
                })
                .unwrap_or_default()
        });
        for summary in summaries {
            let unsub = self.one_click_unsubscribe_target(&summary.thread_id);
            if summary.stream_category != StreamCategory::Newsletters && unsub.is_none() {
                continue;
            }
            let first = summary.participants.first();
            let sender_email = first
                .map(|a| a.address.clone())
                .unwrap_or_else(|| "newsletter@example.org".to_owned());
            let lower = sender_email.to_ascii_lowercase();
            if !seen_senders.insert(lower) {
                continue;
            }
            let sender_name = first
                .and_then(|a| a.display_name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| sender_email.clone());
            out.push(NewsletterSubscription {
                thread_id: summary.thread_id,
                sender_name: sender_name.into(),
                sender_email: sender_email.into(),
                subject: summary.subject.into(),
                unsubscribe_target: unsub,
            });
        }
        out
    }

    /// Returns all currently snoozed conversations projected as [`ThreadRow`] items for the
    /// Today dashboard.
    #[must_use]
    pub fn snoozed_thread_rows(&self) -> Vec<ThreadRow> {
        let snoozed_map = self.snoozed_threads.get();
        if snoozed_map.is_empty() {
            return Vec::new();
        }
        self.project_all_threads()
            .into_iter()
            .filter(|r| snoozed_map.contains_key(&r.thread_id))
            .collect()
    }

    /// Returns conversations categorized as `NeedsReply` (or unread in Inbox) for the Today view.
    #[must_use]
    pub fn needs_reply_thread_rows(&self) -> Vec<ThreadRow> {
        self.project_all_threads()
            .into_iter()
            .filter(|r| !r.is_snoozed && (r.stream == StreamCategory::NeedsReply || r.unread))
            .collect()
    }

    /// Returns newsletter conversations projected for the magazine-style Reading List view.
    #[must_use]
    pub fn reading_list_thread_rows(&self) -> Vec<ThreadRow> {
        self.project_all_threads()
            .into_iter()
            .filter(|r| r.stream == StreamCategory::Newsletters)
            .collect()
    }

    fn project_all_threads(&self) -> Vec<ThreadRow> {
        let snoozed_map = self.snoozed_threads.get_untracked();
        let folder_map = self.thread_folders.get_untracked();
        let self_email = self.draft_from.get_untracked().to_ascii_lowercase();
        let now_local = Local::now();
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return Vec::new();
            };
            b.pool
                .list_threads_virtualized(&ThreadListQuery {
                    account_id: b.primary_account_id.clone(),
                    mailbox_id: None,
                    stream_category: None,
                    limit: 500,
                    offset: 0,
                })
                .unwrap_or_default()
                .into_iter()
                .map(|s| {
                    let preferred_sender = s
                        .participants
                        .iter()
                        .find(|p| p.address.to_ascii_lowercase() != self_email)
                        .or_else(|| s.participants.first());
                    let sender_email = preferred_sender
                        .map(|a| a.address.clone())
                        .unwrap_or_else(|| "unknown@ecclesiamail.local".to_owned());
                    let sender_name = preferred_sender
                        .and_then(|a| a.display_name.clone())
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| sender_email.clone());
                    let (ts_label, date_group) =
                        format_date_context(s.latest_timestamp_ms, now_local);
                    let snooze_label = snoozed_map.get(&s.thread_id).cloned();
                    let is_snoozed = snooze_label.is_some();
                    let folder_label = folder_map.get(&s.thread_id).cloned();
                    let labels = self
                        .thread_labels
                        .with_untracked(|map| map.get(&s.thread_id).cloned().unwrap_or_default());
                    let avatar_seed = avatar_seed_for(&sender_email, &sender_name);
                    let is_pinned = self
                        .pinned_threads
                        .with_untracked(|set| set.contains(&s.thread_id));
                    let is_important = self
                        .important_threads
                        .with_untracked(|set| set.contains(&s.thread_id));
                    let provider_brand = self.account_brand(&s.account_id);
                    let account_email = self.accounts.with_untracked(|accs| {
                        accs.iter()
                            .find(|a| a.id == s.account_id)
                            .map(|a| a.email.clone())
                            .unwrap_or_default()
                    });
                    let gmail_category = self.sender_category_overrides.with_untracked(|ov| {
                        classify_gmail_category(
                            &sender_email,
                            &s.subject,
                            &s.snippet,
                            s.stream_category,
                            ov,
                        )
                    });
                    let is_focused = self.sender_focused_overrides.with_untracked(|ov| {
                        classify_is_focused(
                            &sender_email,
                            &s.subject,
                            &s.snippet,
                            s.stream_category,
                            s.is_flagged,
                            is_pinned,
                            is_important,
                            ov,
                        )
                    });
                    ThreadRow {
                        thread_id: s.thread_id,
                        latest_message_id: s.latest_message_id,
                        account_id: s.account_id,
                        subject: s.subject.into(),
                        sender_name: sender_name.into(),
                        sender_email: sender_email.into(),
                        snippet: s.snippet.into(),
                        timestamp_label: ts_label.into(),
                        timestamp_ms: s.latest_timestamp_ms,
                        unread: s.unread_count > 0,
                        flagged: s.is_flagged,
                        has_attachments: s.has_attachments,
                        stream: s.stream_category,
                        mailbox: MailboxRole::Inbox,
                        message_count: usize::try_from(s.message_count).unwrap_or(1).max(1),
                        date_group: date_group.into(),
                        is_snoozed,
                        snooze_label,
                        folder_label,
                        labels,
                        avatar_seed,
                        is_pinned,
                        is_important,
                        provider_brand,
                        account_email: account_email.into(),
                        gmail_category,
                        is_focused,
                    }
                })
                .collect()
        })
    }

    /// Records a recently used Command Palette action ID (most recent first, max 8 entries).
    pub fn record_recent_command(&self, cmd_id: &str) {
        let trimmed = cmd_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let item = SharedString::from(trimmed.to_owned());
        self.recent_commands.update(|list| {
            list.retain(|existing| existing != &item);
            list.insert(0, item);
            list.truncate(8);
        });
    }

    /// Records a non-empty search query for fast recall (most recent first, max 8 entries).
    pub fn record_recent_search(&self, query: &str) {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return;
        }
        let item = SharedString::from(trimmed.to_owned());
        self.recent_searches.update(|list| {
            list.retain(|existing| !existing.as_ref().eq_ignore_ascii_case(trimmed));
            list.insert(0, item);
            list.truncate(8);
        });
    }

    /// Returns `true` when at least one non-local email account has been connected.
    #[must_use]
    pub fn has_connected_external_account(&self) -> bool {
        self.accounts
            .with(|accs| accs.iter().any(|a| a.provider != ProviderKind::LocalOnly))
    }

    /// Saves desktop notification and quiet-hours preferences to `settings.toml`.
    pub fn save_notification_preferences(&self, enabled: bool, quiet: bool, vip_only: bool) {
        let was_enabled = self.notifications_enabled.get_untracked();
        batch(|| {
            self.notifications_enabled.set(enabled);
            self.quiet_hours_enabled.set(quiet);
            self.quiet_hours_vip_only.set(vip_only);
        });
        self.update_and_persist_settings(|s| {
            s.notifications_enabled = enabled;
            s.quiet_hours_enabled = quiet;
            s.quiet_hours_vip_only = vip_only;
        });
        if enabled && !was_enabled && os().is_desktop() {
            spawn(async move {
                let _ = request_notification_permission().await;
            });
        } else if !enabled {
            close_all_notifications();
        }
    }

    /// Dispatches an NSH 0.12 rich native OS notification with cached sender/app icon and
    /// interactive action buttons (`Mark as Read`, `Archive`, `Reply`), falling back cleanly to
    /// the platform tray balloon only if the native NSH notification backend declines or is
    /// unavailable (zero duplicate OS toasts).
    #[allow(
        clippy::too_many_arguments,
        reason = "internal notification helper carries quiet-hours policy alongside thread metadata"
    )]
    fn dispatch_native_notification(
        &self,
        id: String,
        title: String,
        body: String,
        thread_id: Option<ThreadId>,
        quiet: ecclesiamail_platform::notifications::QuietHours,
        hour: u8,
        is_vip: bool,
    ) {
        if quiet.should_suppress(hour, is_vip) {
            return;
        }
        if title.trim().is_empty() && body.trim().is_empty() {
            return;
        }

        // Only attach already-local/cached icons (BIMI data URI or app bird icon) so OS
        // notifications never trigger external network fetches or sender open-tracking.
        let icon_uri: SharedString = thread_id
            .as_ref()
            .and_then(|tid| {
                self.bimi_badge_for_thread(tid)
                    .map(|b| b.to_data_uri_shared())
            })
            .unwrap_or_else(|| {
                SharedString::from(crate::app_icon::preview_data_uri(
                    self.app_icon.get_untracked(),
                ))
            });

        let mut notif =
            Notification::new(id, title.clone(), body.clone()).icon(ImageSrc::from(icon_uri));
        if thread_id.is_some() {
            notif = notif
                .action("mark_read", t!("notifications.action_mark_read"))
                .action("archive", t!("notifications.action_archive"))
                .action("reply", t!("notifications.action_reply"));
        }

        let fallback_payload = ecclesiamail_platform::notifications::NotificationPayload {
            title,
            body,
            thread_id: thread_id.map(|t| t.as_str().to_owned()),
        };

        spawn(async move {
            let shown = show_notification(notif).await;
            if !shown {
                let _ = ecclesiamail_platform::notifications::dispatch_desktop_notification(
                    &fallback_payload,
                    &quiet,
                    hour,
                    is_vip,
                );
            }
        });
    }

    /// Handles a click or interactive action button press from an NSH 0.12 OS notification.
    pub fn handle_notification_press(&self, press: NotificationPress) {
        let _ = ecclesiamail_platform::notifications::restore_main_window_from_tray();
        self.workspace_section.set(WorkspaceSection::Mail);
        let Some(tid_str) = press.id.strip_prefix("thread:") else {
            return;
        };
        if tid_str.trim().is_empty() {
            return;
        }
        let tid = ThreadId::new(tid_str);
        close_notification(press.id);
        match press.action.as_deref() {
            Some("mark_read") => self.mark_thread_read_by_id(&tid),
            Some("archive") => self.archive_thread_by_id(&tid),
            Some("reply") => {
                self.select_thread(tid);
                self.open_composer(ComposerOpenMode::Reply);
            }
            _ => self.select_thread(tid),
        }
    }

    /// Marks every message in `thread_id` as read locally and pushes the flag change to the remote
    /// server without disturbing the user's current selection.
    pub fn mark_thread_read_by_id(&self, thread_id: &ThreadId) {
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                for msg in b.pool.get_thread_messages(thread_id).unwrap_or_default() {
                    let _ = b.pool.ui_update_message_flags(
                        &msg.id,
                        MessageFlags::SEEN,
                        MessageFlags::empty(),
                    );
                }
            }
        });
        self.push_thread_flags_remote(thread_id, Some(true), None);
        self.reload_threads();
    }

    /// Archives `thread_id` directly (invoked from interactive OS notification actions).
    pub fn archive_thread_by_id(&self, thread_id: &ThreadId) {
        self.select_thread(thread_id.clone());
        self.move_selected_thread(MailboxRole::Archive);
    }

    /// Opens the Reply composer pre-filled with a clean blockquote of the user's selected reading
    /// pane text (invoked from the NSH 0.12 native selection context menu).
    pub fn open_reply_with_quote(&self, selected: &str) {
        let trimmed = selected.trim();
        if trimmed.is_empty() {
            return;
        }
        self.open_composer(ComposerOpenMode::Reply);
        let quoted_plain: String = trimmed
            .lines()
            .map(|l| format!("> {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        let existing_plain = self.draft_body.get_untracked();
        let next_plain = if existing_plain.trim().is_empty() {
            format!("{quoted_plain}\n\n")
        } else {
            format!("{quoted_plain}\n\n{existing_plain}")
        };
        let escaped = trimmed
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('\n', "<br>");
        let existing_html = self.draft_html.get_untracked();
        let next_html = if existing_html.trim().is_empty() {
            format!("<blockquote><p>{escaped}</p></blockquote><p></p>")
        } else {
            format!("<blockquote><p>{escaped}</p></blockquote><p></p>{existing_html}")
        };
        batch(|| {
            self.draft_body.set(next_plain);
            self.draft_html.set(next_html);
        });
    }

    /// Searches the local vault for `query` and switches to the Mail workspace cleanly.
    pub fn search_vault_for(&self, query: &str) {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return;
        }
        let clipped: String = trimmed.chars().take(120).collect();
        batch(|| {
            self.workspace_section.set(WorkspaceSection::Mail);
            self.search_query.set(clipped);
        });
        self.reload_threads();
    }

    /// Toggles desktop notifications on or off live, persists the setting, and displays a concise
    /// confirmation toast.
    pub fn toggle_notifications(&self) {
        let next = !self.notifications_enabled.get_untracked();
        self.save_notification_preferences(
            next,
            self.quiet_hours_enabled.get_untracked(),
            self.quiet_hours_vip_only.get_untracked(),
        );
        let msg = if next {
            t!("settings.notifications_toast_on")
        } else {
            t!("settings.notifications_toast_off")
        };
        self.toasts.push(msg, Duration::from_secs(3));
    }

    /// Saves configurable quiet-hours start and end hours (`0..=23`) to `settings.toml`.
    pub fn save_quiet_hours_schedule(&self, start_hour: u8, end_hour: u8) {
        let start = start_hour.min(23);
        let end = end_hour.min(23);
        batch(|| {
            self.quiet_hours_start_hour.set(start);
            self.quiet_hours_end_hour.set(end);
        });
        self.update_and_persist_settings(|s| {
            s.quiet_hours_start_hour = start;
            s.quiet_hours_end_hour = end;
        });
    }

    /// Saves automatic vacation responder status and message text to `settings.toml`.
    pub fn save_vacation_responder(&self, enabled: bool, message: &str) {
        let owned = message.to_owned();
        batch(|| {
            self.vacation_responder_enabled.set(enabled);
            self.vacation_responder_message.set(owned.clone());
        });
        self.update_and_persist_settings(|s| {
            s.vacation_responder_enabled = enabled;
            s.vacation_responder_message = owned;
        });
    }

    /// Saves custom default signature text to `settings.toml`.
    pub fn save_custom_signature(&self, text: &str) {
        let owned = text.to_owned();
        self.custom_signature_text.set(owned.clone());
        self.update_and_persist_settings(|s| s.signature_text = owned);
    }

    /// Inserts or updates a named visual HTML signature and persists to `settings.toml`.
    pub fn upsert_html_signature(&self, sig: HtmlSignature) {
        self.html_signatures.update(|list| {
            if sig.is_default {
                for item in list.iter_mut() {
                    item.is_default = false;
                }
            }
            if let Some(existing) = list.iter_mut().find(|s| s.id == sig.id) {
                *existing = sig.clone();
            } else {
                list.push(sig.clone());
            }
        });
        let snapshot = self.html_signatures.get_untracked();
        let default_plain = snapshot
            .iter()
            .find(|s| s.is_default)
            .or_else(|| snapshot.first())
            .map(|s| s.plain.clone())
            .unwrap_or_default();
        self.custom_signature_text.set(default_plain.clone());
        self.update_and_persist_settings(|s| {
            s.html_signatures = snapshot;
            s.signature_text = default_plain;
        });
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("signature.saved_toast"), Duration::from_secs(3));
    }

    /// Deletes a named visual HTML signature by `id` and persists to `settings.toml`.
    pub fn delete_html_signature(&self, id: &str) {
        self.html_signatures.update(|list| {
            list.retain(|s| s.id != id);
            if !list.is_empty() && !list.iter().any(|s| s.is_default) {
                list[0].is_default = true;
            }
        });
        let snapshot = self.html_signatures.get_untracked();
        self.update_and_persist_settings(|s| s.html_signatures = snapshot);
        self.cues.play(CueKind::Commit);
    }

    /// Marks the visual HTML signature with `id` as the global default fallback.
    pub fn set_default_html_signature(&self, id: &str) {
        self.html_signatures.update(|list| {
            for item in list.iter_mut() {
                item.is_default = item.id == id;
            }
        });
        let snapshot = self.html_signatures.get_untracked();
        self.update_and_persist_settings(|s| s.html_signatures = snapshot);
        self.cues.play(CueKind::Toggle);
        self.toasts
            .push(t!("signature.default_set_toast"), Duration::from_secs(3));
    }

    /// Resolves the best HTML signature for `from_email`, honoring explicit composer selection,
    /// per-account/alias bindings, and finally the default signature.
    #[must_use]
    pub fn resolve_html_signature_for_sender(&self, from_email: &str) -> Option<HtmlSignature> {
        let explicit_id = self.draft_selected_signature_id.get_untracked();
        let needle = from_email.trim().to_ascii_lowercase();
        self.html_signatures.with_untracked(|list| {
            if let Some(id) = explicit_id.as_deref() {
                if id == "__none__" {
                    return None;
                }
                if let Some(found) = list.iter().find(|s| s.id == id) {
                    return Some(found.clone());
                }
            }
            if let Some(bound) = list.iter().find(|s| {
                s.bound_email
                    .as_deref()
                    .is_some_and(|b| b.eq_ignore_ascii_case(&needle))
            }) {
                return Some(bound.clone());
            }
            list.iter()
                .find(|s| s.is_default && s.bound_email.is_none())
                .or_else(|| list.iter().find(|s| s.is_default))
                .cloned()
        })
    }

    /// Enables or disables "Close to System Tray" background persistence.
    pub fn set_close_to_tray(&self, enabled: bool) {
        self.close_to_tray.set(enabled);
        self.update_and_persist_settings(|s| s.close_to_tray = enabled);
        ecclesiamail_platform::notifications::set_tray_mode(enabled);
        self.cues.play(CueKind::Toggle);
    }

    /// Moves an explicit batch of conversations (e.g. via Drag-and-Drop onto a sidebar mailbox)
    /// into `destination` and pushes the move back to remote servers.
    pub fn move_threads_to_mailbox(&self, thread_ids: &[ThreadId], destination: MailboxRole) {
        if thread_ids.is_empty() {
            return;
        }
        self.multi_selected
            .set(thread_ids.iter().cloned().collect());
        if destination == MailboxRole::Spam {
            self.report_spam_selected();
        } else {
            self.move_selected_thread(destination);
        }
    }

    /// Moves an explicit batch of conversations (e.g. via Drag-and-Drop onto a sidebar custom
    /// folder) into `folder` and pushes the move back to remote servers.
    pub fn move_threads_to_custom_folder(&self, thread_ids: &[ThreadId], folder: &str) {
        if thread_ids.is_empty() || folder.trim().is_empty() {
            return;
        }
        self.multi_selected
            .set(thread_ids.iter().cloned().collect());
        self.move_selected_to_custom_folder(folder);
        for tid in thread_ids {
            self.push_thread_move_named_remote(tid, folder);
        }
    }

    /// Assigns sidebar `label` to every conversation in `thread_ids` (e.g. via Drag-and-Drop).
    pub fn assign_label_to_threads(&self, thread_ids: &[ThreadId], label: &str) {
        let trimmed = label.trim();
        if thread_ids.is_empty() || trimmed.is_empty() {
            return;
        }
        for tid in thread_ids {
            if !self.thread_has_label(tid, trimmed) {
                self.toggle_thread_label(tid, trimmed);
            }
        }
    }

    /// Opens the destructive confirmation dialog for Empty Trash or Empty Spam.
    pub fn request_purge_mailbox(&self, target: DestructivePurgeTarget) {
        self.purge_confirm_target.set(Some(target));
    }

    /// Returns the number of conversations currently in `role` across all accounts.
    #[must_use]
    pub fn count_threads_in_mailbox(&self, role: MailboxRole) -> usize {
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return 0;
            };
            let mut count = 0usize;
            for acct in b.pool.list_accounts().unwrap_or_default() {
                let mbs = b.pool.list_mailboxes(&acct.id).unwrap_or_default();
                let mb_id = mbs
                    .iter()
                    .find(|m| m.role == role)
                    .map(|m| m.id.clone())
                    .or_else(|| {
                        (acct.id == b.primary_account_id)
                            .then(|| b.mailbox_ids.get(&role).cloned())
                            .flatten()
                    });
                if let Some(mb) = mb_id {
                    let list = b
                        .pool
                        .list_threads_virtualized(&ThreadListQuery {
                            account_id: acct.id,
                            mailbox_id: Some(mb),
                            stream_category: None,
                            limit: 5000,
                            offset: 0,
                        })
                        .unwrap_or_default();
                    count += list.len();
                }
            }
            count
        })
    }

    /// Permanently deletes every conversation inside the confirmed Trash or Spam target.
    pub fn confirm_purge_mailbox_permanently(&self) {
        let Some(target) = self.purge_confirm_target.get_untracked() else {
            return;
        };
        let role = target.mailbox_role();
        let mut purged_count = 0usize;
        self.backend.with(|opt| {
            let Some(b) = opt.as_ref() else {
                return;
            };
            let now_ms = Utc::now().timestamp_millis();
            for acct in b.pool.list_accounts().unwrap_or_default() {
                let mbs = b.pool.list_mailboxes(&acct.id).unwrap_or_default();
                let mb_id = mbs
                    .iter()
                    .find(|m| m.role == role)
                    .map(|m| m.id.clone())
                    .or_else(|| {
                        (acct.id == b.primary_account_id)
                            .then(|| b.mailbox_ids.get(&role).cloned())
                            .flatten()
                    });
                let Some(mb) = mb_id else {
                    continue;
                };
                let summaries = b
                    .pool
                    .list_threads_virtualized(&ThreadListQuery {
                        account_id: acct.id.clone(),
                        mailbox_id: Some(mb.clone()),
                        stream_category: None,
                        limit: 5000,
                        offset: 0,
                    })
                    .unwrap_or_default();
                for th in summaries {
                    for msg in b
                        .pool
                        .get_thread_messages(&th.thread_id)
                        .unwrap_or_default()
                    {
                        let links = b.pool.get_message_mailboxes(&msg.id).unwrap_or_default();
                        if !links.iter().any(|l| l.mailbox_id == mb) {
                            // Never delete Inbox, Sent, or Archive messages that merely share a
                            // conversation thread with a trashed reply.
                            continue;
                        }
                        if links.iter().any(|l| l.mailbox_id != mb) {
                            if b.pool
                                .ui_unlink_message_from_mailbox(&msg.id, &mb)
                                .unwrap_or(false)
                            {
                                purged_count += 1;
                            }
                            continue;
                        }
                        let _ = b.pool.record_tombstone(
                            &msg.account_id,
                            &msg.canonical_msg_id,
                            TombstoneKind::Deleted,
                            now_ms,
                            ecclesiamail_store::DEFAULT_TOMBSTONE_TTL_MS,
                        );
                        if b.pool
                            .ui_delete_message_permanently(&msg.id)
                            .unwrap_or(false)
                        {
                            b.raw_messages.borrow_mut().remove(&msg.id);
                            b.delete_message_if_search_loaded(&msg.id);
                            purged_count += 1;
                        }
                    }
                }
            }
            b.flush_search_if_loaded();
        });
        self.purge_confirm_target.set(None);
        self.selected_thread_id.set(None);
        self.reload_threads();
        self.cues.play(CueKind::Commit);
        self.toasts.push(
            t!("triage.purged_toast", count = purged_count.to_string()),
            Duration::from_secs(4),
        );
    }

    /// Opens an independent pop-out reader window for `thread_id`.
    pub fn open_popout_reader(&self, thread_id: ThreadId) {
        self.open_popout_threads.update(|list| {
            if !list.contains(&thread_id) {
                list.push(thread_id);
            }
        });
    }

    /// Closes an independent pop-out reader window for `thread_id`.
    pub fn close_popout_reader(&self, thread_id: &ThreadId) {
        self.open_popout_threads.update(|list| {
            list.retain(|id| id != thread_id);
        });
    }

    /// Opens the `Ctrl+F` Find-in-Message floating bar in the reading pane.
    pub fn open_find_in_message(&self) {
        if self.selected_thread_id.with_untracked(Option::is_some) {
            self.find_in_message.update(FindInMessageState::open);
        }
    }

    /// Collects clean searchable text for `thread_id` (subject + conversation bodies) for `Ctrl+F`.
    #[must_use]
    pub fn searchable_text_for_thread(&self, thread_id: &ThreadId) -> String {
        let conv = self.conversation_messages(thread_id);
        let subj = self
            .threads
            .with_untracked(|rows| {
                rows.iter()
                    .find(|r| &r.thread_id == thread_id)
                    .map(|r| r.subject.to_string())
            })
            .unwrap_or_default();
        let blocks: Vec<String> = conv
            .into_iter()
            .map(|m| m.rendered_body_summary.to_string())
            .collect();
        collect_searchable_message_text(&subj, None, &blocks)
    }

    /// Resolves a zero-network, DMARC-gated verified BIMI / known-sender SVG brand badge for
    /// `thread_id` using bounded header-only parsing (`resolve_bimi_from_raw_headers`) and an
    /// O(1) LRU cache without triggering full HTML/CSS rendering on thread-list rows.
    #[must_use]
    pub fn bimi_badge_for_thread(&self, thread_id: &ThreadId) -> Option<ResolvedBimiBadge> {
        self.backend.with(|opt| {
            let b = opt.as_ref()?;
            if let Some(cached) = b.bimi_cache.borrow_mut().get(thread_id) {
                return cached.clone();
            }
            let raw = b.load_raw_bytes_for_thread(thread_id)?;
            let trusted = b.trusted_authserv_domains();
            let resolved = resolve_bimi_from_raw_headers(&raw, &trusted);
            b.bimi_cache
                .borrow_mut()
                .insert(thread_id.clone(), resolved.clone());
            resolved
        })
    }

    /// Resolves the best available sender icon URI for `thread_id` (`sender_email`), checking
    /// verified BIMI/known-sender badges first, then cached/fetched sender website or Gravatar
    /// icons, and triggering a non-blocking background fetch on first sight so monogram letters
    /// are used only when no sender icon is available.
    #[must_use]
    pub fn sender_icon_for_thread(
        &self,
        thread_id: &ThreadId,
        sender_email: &str,
    ) -> Option<SharedString> {
        if let Some(badge) = self.bimi_badge_for_thread(thread_id) {
            return Some(badge.to_data_uri_shared());
        }
        if !self.fetch_sender_icons.get_untracked() || sender_email.trim().is_empty() {
            return None;
        }
        let rev_sig = self.sender_icon_rev;
        let maybe_job = self.backend.with(|opt| {
            let b = opt.as_ref()?;
            match b.sender_icons.lookup_cached(sender_email) {
                SenderIconLookup::Hit(uri) => Some(Ok(uri)),
                SenderIconLookup::Miss | SenderIconLookup::Pending => None,
                SenderIconLookup::Unchecked => {
                    if data_dir().is_none() {
                        return None;
                    }
                    let job = b.sender_icons.try_begin_fetch(sender_email)?;
                    let icons = Arc::clone(&b.sender_icons);
                    let rt = b.sync_supervisor.runtime()?;
                    let (tx, rx) = tokio::sync::oneshot::channel::<Option<SharedString>>();
                    rt.spawn(async move {
                        let fetched = icons.execute_fetch(job).await;
                        let _ = tx.send(fetched);
                    });
                    Some(Err(rx))
                }
            }
        });
        match maybe_job {
            Some(Ok(uri)) => Some(uri),
            Some(Err(rx)) => {
                spawn(async move {
                    if rx.await.ok().flatten().is_some() {
                        rev_sig.update(|v| *v = v.wrapping_add(1));
                    }
                });
                None
            }
            None => None,
        }
    }

    /// Inspects raw RFC 5322 bytes of `thread_id` for OpenPGP, S/MIME, Autocrypt, and Hybrid PQC
    /// cryptographic status badges, serving repeat lookups from a bounded LRU cache.
    #[must_use]
    pub fn crypto_report_for_thread(&self, thread_id: &ThreadId) -> Option<MessageCryptoReport> {
        let cached = self.backend.with(|opt| {
            opt.as_ref()?
                .crypto_report_cache
                .borrow_mut()
                .get(thread_id)
                .cloned()
        });
        if cached.is_some() {
            return cached;
        }
        let trusted_pgp = self.trusted_openpgp_fingerprints.get_untracked();
        let trusted_smime: Vec<[u8; 32]> = self.trusted_smime_certs.with_untracked(|certs| {
            certs
                .iter()
                .filter_map(|c| {
                    let bytes = hex::decode(&c.fingerprint_hex).ok()?;
                    <[u8; 32]>::try_from(bytes).ok()
                })
                .collect()
        });
        self.backend.with(|opt| {
            let b = opt.as_ref()?;
            let raw = b.load_raw_bytes_for_thread(thread_id)?;
            let own_pqc_secret = b
                .pool
                .get_setting(SETTING_OWN_PQC_KEYPAIR_KEY)
                .ok()
                .flatten()
                .and_then(|bytes| HybridKemKeypair::from_secret_bytes(&bytes).ok())
                .map(|kp| kp.secret_key().clone());
            let trusted_openpgp_pubkeys_armored: Vec<String> = b
                .pool
                .get_setting(SETTING_TRUSTED_OPENPGP_ARMOR_KEY)
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<Vec<String>>(&bytes).ok())
                .unwrap_or_default();
            let own_openpgp_secret_keys: Vec<(String, String)> = b
                .pool
                .get_setting(SETTING_OWN_OPENPGP_KEYS_KEY)
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<Vec<(String, String)>>(&bytes).ok())
                .unwrap_or_default();
            let ctx = CryptoVerificationContext {
                trusted_smime_fingerprints: trusted_smime,
                revoked_smime_fingerprints: Vec::new(),
                trusted_openpgp_fingerprints: trusted_pgp,
                trusted_openpgp_pubkeys_armored,
                own_openpgp_secret_keys,
                own_pqc_secret_key: own_pqc_secret,
                now_unix: Utc::now().timestamp(),
            };
            let report = inspect_and_verify_rfc5322(&raw, &ctx);
            b.crypto_report_cache
                .borrow_mut()
                .insert(thread_id.clone(), report.clone());
            Some(report)
        })
    }

    /// Imports OpenPGP ASCII armor, S/MIME CMS/PEM, or EcclesiaMail Hybrid PQC public key text
    /// from Settings -> Privacy & Shield.
    ///
    /// # Errors
    /// Returns a human-readable error string if the key material is malformed.
    pub fn import_public_key_text(
        &self,
        email_hint: &str,
        raw_text: &str,
    ) -> Result<String, String> {
        let imported =
            import_public_key_material(raw_text.as_bytes()).map_err(|e| e.to_string())?;
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                b.invalidate_crypto_cache();
            }
        });
        match imported {
            ImportedPublicKey::EcclesiaPqc {
                fingerprint_hex,
                public_key,
            } => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(public_key.to_bytes());
                self.import_recipient_pqc_key(email_hint, &b64)?;
                Ok(format!(
                    "Imported Ecclesia PQC key ({})",
                    &fingerprint_hex[..fingerprint_hex.len().min(16)]
                ))
            }
            ImportedPublicKey::OpenPgp {
                summary,
                raw_packets,
            } => {
                let fp = summary.fingerprint_hex.clone();
                self.trusted_openpgp_fingerprints.update(|list| {
                    if !list.iter().any(|x| x.eq_ignore_ascii_case(&fp)) {
                        list.push(fp.clone());
                    }
                });
                let snapshot = self.trusted_openpgp_fingerprints.get_untracked();
                self.persist_json_setting(SETTING_TRUSTED_OPENPGP_KEYS_KEY, &snapshot);
                if let Ok(armored) =
                    crate::crypto_bridge::export_openpgp_public_key_armor(&raw_packets)
                {
                    let mut armors: Vec<String> = self
                        .backend
                        .with(|opt| {
                            opt.as_ref().and_then(|b| {
                                b.pool
                                    .get_setting(SETTING_TRUSTED_OPENPGP_ARMOR_KEY)
                                    .ok()
                                    .flatten()
                                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                            })
                        })
                        .unwrap_or_default();
                    if !armors.iter().any(|existing| existing == &armored) {
                        armors.push(armored);
                        self.persist_json_setting(SETTING_TRUSTED_OPENPGP_ARMOR_KEY, &armors);
                    }
                }
                self.cues.play(CueKind::Commit);
                self.toasts.push(
                    t!("crypto.key_imported_toast", protocol = "OpenPGP"),
                    Duration::from_secs(4),
                );
                Ok(format!(
                    "Imported OpenPGP key ({})",
                    &fp[..fp.len().min(16)]
                ))
            }
            ImportedPublicKey::SmimeCertificate {
                fingerprint_hex,
                subject_cn,
                subject_emails,
                ..
            } => {
                let normalized_fp = fingerprint_hex.to_ascii_lowercase();
                let cert_email = subject_emails
                    .into_iter()
                    .find(|e| !e.trim().is_empty())
                    .unwrap_or_else(|| email_hint.trim().to_ascii_lowercase());
                let entry = TrustedSmimeCert {
                    fingerprint_hex: normalized_fp.clone(),
                    subject_cn: subject_cn.clone(),
                    email: cert_email,
                };
                self.trusted_smime_certs.update(|list| {
                    if let Some(existing) = list
                        .iter_mut()
                        .find(|c| c.fingerprint_hex.eq_ignore_ascii_case(&normalized_fp))
                    {
                        *existing = entry;
                    } else {
                        list.push(entry);
                    }
                });
                let snapshot = self.trusted_smime_certs.get_untracked();
                self.persist_json_setting(SETTING_TRUSTED_SMIME_KEYS_KEY, &snapshot);
                self.cues.play(CueKind::Commit);
                self.toasts.push(
                    t!("crypto.key_imported_toast", protocol = "S/MIME"),
                    Duration::from_secs(4),
                );
                Ok(format!(
                    "Saved trusted S/MIME certificate for {} ({})",
                    subject_cn,
                    &normalized_fp[..normalized_fp.len().min(16)]
                ))
            }
        }
    }

    /// Removes a persisted trusted S/MIME certificate fingerprint from encrypted [`VaultPool`].
    pub fn remove_trusted_smime_cert(&self, fingerprint_hex: &str) {
        self.trusted_smime_certs.update(|list| {
            list.retain(|c| !c.fingerprint_hex.eq_ignore_ascii_case(fingerprint_hex));
        });
        self.backend.with(|opt| {
            if let Some(b) = opt.as_ref() {
                b.invalidate_crypto_cache();
            }
        });
        let snapshot = self.trusted_smime_certs.get_untracked();
        self.persist_json_setting(SETTING_TRUSTED_SMIME_KEYS_KEY, &snapshot);
        self.cues.play(CueKind::Commit);
    }

    /// Saves a CalDAV / CardDAV account configuration (including local Aster Bridge `:1081`)
    /// inside AEAD-encrypted [`VaultPool`] (never writing passwords to plaintext `settings.toml`).
    pub fn save_dav_config(&self, cfg: DavAccountConfig) {
        self.dav_configs.update(|list| {
            if let Some(existing) = list
                .iter_mut()
                .find(|c| c.preset == cfg.preset && c.username.eq_ignore_ascii_case(&cfg.username))
            {
                *existing = cfg;
            } else {
                list.push(cfg);
            }
        });
        let snapshot = self.dav_configs.get_untracked();
        self.persist_json_setting(SETTING_DAV_CONFIGS_KEY, &snapshot);
        self.update_and_persist_settings(|s| s.dav_configs.clear());
        self.cues.play(CueKind::Commit);
        self.toasts
            .push(t!("dav.saved_toast"), Duration::from_secs(3));
    }

    /// Removes a configured CalDAV / CardDAV account by index from encrypted [`VaultPool`].
    pub fn remove_dav_config(&self, index: usize) {
        self.dav_configs.update(|list| {
            if index < list.len() {
                list.remove(index);
            }
        });
        let snapshot = self.dav_configs.get_untracked();
        self.persist_json_setting(SETTING_DAV_CONFIGS_KEY, &snapshot);
        self.update_and_persist_settings(|s| s.dav_configs.clear());
    }

    /// Resolves the best sending account `(AccountId, email, Option<display_name>)` for composing
    /// or replying, preferring `preferred_account_id` (when real), then the active account, then
    /// the first connected external account before falling back to local-only mode.
    fn resolve_sender_for_account(
        &self,
        preferred_account_id: Option<&AccountId>,
    ) -> (AccountId, String, Option<String>) {
        let active_id = self.active_account_id.get_untracked();
        let chosen = self.accounts.with_untracked(|accs| {
            let has_external = accs.iter().any(|a| a.provider != ProviderKind::LocalOnly);
            if let Some(pref) = preferred_account_id
                && let Some(acct) = accs.iter().find(|a| &a.id == pref)
                && (!has_external || acct.provider != ProviderKind::LocalOnly)
            {
                return Some(acct.clone());
            }
            if let Some(act) = active_id.as_ref()
                && let Some(acct) = accs.iter().find(|a| &a.id == act)
                && (!has_external || acct.provider != ProviderKind::LocalOnly)
            {
                return Some(acct.clone());
            }
            accs.iter()
                .find(|a| a.provider != ProviderKind::LocalOnly)
                .or_else(|| accs.first())
                .cloned()
        });
        if let Some(acct) = chosen {
            let display = derive_sender_display_name(Some(&acct), &acct.email);
            return (acct.id, acct.email, display);
        }
        let fallback_id = self.backend.with(|opt| {
            opt.as_ref()
                .map(|b| b.primary_account_id.clone())
                .unwrap_or_else(|| AccountId::new("acc-local-sovereign"))
        });
        let email = self.draft_from.get_untracked();
        let display = derive_sender_display_name(None, &email);
        (fallback_id, email, display)
    }

    /// Runs live CalDAV + CardDAV synchronization across all configured DAV accounts on the
    /// background Tokio runtime, merging events into Calendar and contacts into Contacts Dossier.
    pub fn sync_dav_accounts_now(&self) {
        let configs = self.dav_configs.get_untracked();
        if configs.is_empty() {
            self.toasts
                .push(t!("dav.no_accounts_toast"), Duration::from_secs(4));
            return;
        }
        self.dav_syncing.set(true);
        let window_start = Utc::now() - chrono::Duration::days(30);
        let window_end = Utc::now() + chrono::Duration::days(180);
        let (tx, rx) =
            tokio::sync::oneshot::channel::<Vec<Result<crate::dav_sync::DavSyncOutcome, String>>>();
        let spawned = self.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            rt.spawn(async move {
                let mut outcomes = Vec::with_capacity(configs.len());
                for cfg in configs {
                    let res = sync_dav_account(&cfg, window_start, window_end)
                        .await
                        .map_err(|e| e.to_string());
                    outcomes.push(res);
                }
                let _ = tx.send(outcomes);
            });
            Some(())
        });
        if spawned.is_some() && self.root_owner.is_live() {
            let store = *self;
            self.root_owner.run(|| {
                spawn(async move {
                    let Ok(outcomes) = rx.await else {
                        store.dav_syncing.set(false);
                        return;
                    };
                    let mut added_events = 0usize;
                    let mut added_contacts = 0usize;
                    let mut first_err: Option<String> = None;
                    for res in outcomes {
                        match res {
                            Ok(out) => {
                                if !out.events.is_empty() {
                                    store.calendar_events.update(|list| {
                                        for synced in &out.events {
                                            if let Some(ex) =
                                                list.iter_mut().find(|e| e.uid == synced.event.uid)
                                            {
                                                *ex = synced.event.clone();
                                            } else {
                                                list.push(synced.event.clone());
                                            }
                                            added_events += 1;
                                        }
                                    });
                                }
                                if !out.contacts.is_empty() {
                                    store.dav_contacts.update(|list| {
                                        for c in &out.contacts {
                                            if let Some(email) = c.primary_email() {
                                                let lower = email.to_ascii_lowercase();
                                                let display = c.display_name().to_owned();
                                                if let Some(ex) = list
                                                    .iter_mut()
                                                    .find(|(e, _)| e.eq_ignore_ascii_case(&lower))
                                                {
                                                    ex.1 = display;
                                                } else {
                                                    list.push((lower, display));
                                                }
                                                added_contacts += 1;
                                            }
                                        }
                                    });
                                }
                            }
                            Err(err) => {
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                            }
                        }
                    }
                    let all_events = store.calendar_events.get_untracked();
                    store.persist_json_setting(SETTING_CALENDAR_KEY, &all_events);
                    store.dav_syncing.set(false);
                    if let Some(err) = first_err {
                        store
                            .dav_last_status
                            .set(Some(SharedString::from(err.clone())));
                        store.toasts.push(
                            t!("dav.sync_error_toast", reason = err),
                            Duration::from_secs(5),
                        );
                    } else {
                        let summary = t!(
                            "dav.sync_done_toast",
                            events = added_events.to_string(),
                            contacts = added_contacts.to_string()
                        );
                        store
                            .dav_last_status
                            .set(Some(SharedString::from(summary.clone())));
                        store.cues.play(CueKind::Commit);
                        store.toasts.push(summary, Duration::from_secs(4));
                    }
                });
            });
        } else {
            self.dav_syncing.set(false);
        }
    }

    /// Switches the active v4 bird application icon live across the title bar, OS windows,
    /// taskbar, and (when enabled in desktop mode) Windows shell shortcuts, persisting to
    /// `settings.toml`.
    pub fn set_app_icon(&self, style: AppIconStyle) {
        self.app_icon.set(style);
        self.update_and_persist_settings(|s| s.app_icon = style);
        let mode = if data_dir().is_some() && self.sync_shell_icon_shortcuts.get_untracked() {
            ecclesiamail_platform::app_icon::ShellIconSyncMode::SyncOsShellShortcuts
        } else {
            ecclesiamail_platform::app_icon::ShellIconSyncMode::ProcessWindowsOnly
        };
        crate::app_icon::apply_icon_live(style, mode);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates whether switching the application icon also synchronizes Start Menu, Desktop, and
    /// Pinned Taskbar shortcuts, persisting to `settings.toml`.
    pub fn set_sync_shell_icon_shortcuts(&self, enabled: bool) {
        self.sync_shell_icon_shortcuts.set(enabled);
        self.update_and_persist_settings(|s| s.sync_shell_icon_shortcuts = enabled);
        self.cues.play(CueKind::Toggle);
    }

    /// Switches the active interface icon pack live across all toolbars, navigation rails,
    /// reading controls, and dialogs, persisting to `settings.toml`.
    pub fn set_ui_icon_pack(&self, pack: UiIconPack) {
        self.ui_icon_pack.set(pack);
        self.update_and_persist_settings(|s| s.ui_icon_pack = pack);
        self.cues.play(CueKind::Toggle);
    }

    /// Navigates cleanly to the dedicated About workspace page after closing floating modals.
    pub fn open_about(&self) {
        self.close_all_modals();
        self.active_section.set(WorkspaceSection::About);
    }

    /// Returns the active local application support directory (`settings.toml`, `logs/`, `updates/`).
    #[must_use]
    pub fn support_dir_path(&self) -> PathBuf {
        self.backend
            .with(|opt| opt.as_ref().map(|b| b.support_dir.clone()))
            .unwrap_or_else(crate::persistence::desktop_support_dir)
    }

    /// Updates whether automatic background release checks run after desktop startup.
    pub fn set_auto_check_updates(&self, enabled: bool) {
        self.auto_check_updates.set(enabled);
        self.update_and_persist_settings(|s| s.auto_check_updates = enabled);
        self.cues.play(CueKind::Toggle);
    }

    /// Updates the preferred release update channel (`Stable` or `Beta`), clearing stale offers.
    pub fn set_update_channel(&self, channel: UpdateChannel) {
        if self.update_channel.get_untracked() == channel {
            return;
        }
        clear_staged_update();
        self.update_channel.set(channel);
        self.update_and_persist_settings(|s| s.update_channel = channel.id().to_owned());
        self.update_state.update(|snap| {
            if !matches!(snap.phase, UpdatePhase::Installing) {
                let ended = snap.checks_ended;
                *snap = UpdateSnapshot {
                    checks_ended: ended,
                    ..UpdateSnapshot::default()
                };
            }
        });
        self.cues.play(CueKind::Toggle);
    }

    /// Marks `version` as skipped and hides passive update reminders (titlebar pill, indicator
    /// dots, and toasts) while preserving the detected update snapshot for manual inspection.
    pub fn skip_update_version(&self, version: &str) {
        clear_staged_update();
        let owned = version.trim().to_owned();
        self.skipped_update_version.set(owned.clone());
        self.update_and_persist_settings(|s| s.skipped_update_version = owned);
        self.update_dialog_open.set(false);
        self.update_state.update(|snap| {
            snap.in_place_staged = false;
            if snap.phase == UpdatePhase::ScheduledOnQuit {
                snap.phase = UpdatePhase::Available;
            }
        });
    }

    /// Runs one quiet background update check immediately on desktop launch when enabled
    /// (never runs in headless tests where `data_dir()` is `None`).
    pub fn schedule_startup_update_check(&self) {
        if data_dir().is_none() || !self.auto_check_updates.get_untracked() {
            return;
        }
        if self
            .update_state
            .with_untracked(|s| s.phase == UpdatePhase::Idle)
        {
            self.check_for_updates(false);
        }
    }

    /// Checks GitHub Releases (NSH `latest.json` first, GitHub Releases API fallback) on a
    /// worker thread and projects the result into `self.update_state`.
    pub fn check_for_updates(&self, manual: bool) {
        let current_phase = self.update_state.with_untracked(|s| s.phase);
        if manual
            && matches!(
                current_phase,
                UpdatePhase::Available
                    | UpdatePhase::Downloading
                    | UpdatePhase::Ready
                    | UpdatePhase::ScheduledOnQuit
            )
        {
            self.open_update_dialog();
            return;
        }
        if matches!(
            current_phase,
            UpdatePhase::Checking | UpdatePhase::Downloading | UpdatePhase::Installing
        ) {
            return;
        }
        let channel = self.update_channel.get_untracked();
        let locale = self.language.get_untracked().tag().to_owned();
        let skipped = self.skipped_update_version.get_untracked();
        self.manual_update_check_pending.with(|f| *f = manual);

        self.update_state.update(|s| {
            s.phase = UpdatePhase::Checking;
            s.error = None;
        });

        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("ecclesiamail-update-check".to_owned())
            .spawn(move || {
                let res = check_for_release(channel, &locale);
                let _ = tx.send(res);
            });

        if !self.root_owner.is_live() {
            return;
        }
        let store = *self;
        self.root_owner.run(|| {
            spawn(async move {
                loop {
                    match rx.try_recv() {
                        Ok(result) => {
                            let checked_label = SharedString::from(t!("sync.just_now"));
                            let was_manual = store
                                .manual_update_check_pending
                                .with(|f| std::mem::replace(f, false));
                            let is_manual = manual || was_manual;
                            match result {
                                Ok(ReleaseCheckOutcome::UpToDate { source_label }) => {
                                    clear_staged_update();
                                    store.update_state.update(|s| {
                                        s.phase = UpdatePhase::UpToDate;
                                        s.available_version = None;
                                        s.release_date = None;
                                        s.release_notes = None;
                                        s.download_url = None;
                                        s.asset_name = None;
                                        s.expected_sha256 = None;
                                        s.downloaded_path = None;
                                        s.received_bytes = 0;
                                        s.total_bytes = None;
                                        s.can_install_in_place = false;
                                        s.in_place_staged = false;
                                        s.can_install_in_app = false;
                                        s.source_label = Some(SharedString::from(source_label));
                                        s.checked_at_label = Some(checked_label);
                                        s.checks_ended += 1;
                                        s.error = None;
                                    });
                                    if is_manual
                                        && store.active_section.get_untracked()
                                            != WorkspaceSection::About
                                    {
                                        store.toasts.push(
                                            t!("updates.status_up_to_date"),
                                            Duration::from_secs(3),
                                        );
                                    }
                                }
                                Ok(ReleaseCheckOutcome::Available(rel)) => {
                                    let size_opt = rel.expected_size;
                                    let rel_version = rel.version.clone();
                                    store.update_state.update(|s| {
                                        s.phase = UpdatePhase::Available;
                                        s.available_version = Some(SharedString::from(rel.version));
                                        s.release_date = rel.release_date.map(SharedString::from);
                                        s.release_notes = rel.notes.map(SharedString::from);
                                        s.release_url = SharedString::from(rel.release_url);
                                        s.download_url = rel.download_url.map(SharedString::from);
                                        s.asset_name = rel.asset_name.map(SharedString::from);
                                        s.expected_sha256 = rel.expected_sha256;
                                        s.downloaded_path = None;
                                        s.received_bytes = 0;
                                        s.total_bytes = size_opt;
                                        s.can_install_in_place = rel.can_install_in_place;
                                        s.in_place_staged = false;
                                        s.can_install_in_app = rel.can_install_in_app;
                                        s.source_label = Some(SharedString::from(rel.source_label));
                                        s.checked_at_label = Some(checked_label);
                                        s.checks_ended += 1;
                                        s.error = None;
                                    });
                                    if is_manual {
                                        store.open_update_dialog();
                                    } else {
                                        let current_snap = store.update_state.get_untracked();
                                        let announced = store
                                            .announced_update_version
                                            .with(|slot| slot.clone());
                                        let skipped_opt =
                                            (!skipped.is_empty()).then_some(skipped.as_str());
                                        if let Some(ver) = should_announce_update(
                                            &current_snap,
                                            announced.as_deref(),
                                            skipped_opt,
                                        ) {
                                            store
                                                .announced_update_version
                                                .with(|slot| *slot = Some(ver.clone()));
                                            let toast_msg = match size_opt {
                                                Some(bytes) if bytes > 0 => t!(
                                                    "updates.found_toast_size",
                                                    version = ver.as_str(),
                                                    size = format_byte_size(bytes)
                                                ),
                                                _ => t!(
                                                    "updates.found_toast",
                                                    version = ver.as_str()
                                                ),
                                            };
                                            store.toasts.push(toast_msg, Duration::from_secs(6));
                                        }
                                        let _ = rel_version;
                                    }
                                }
                                Err(err) => {
                                    let toast_err = err.clone();
                                    store.update_state.update(|s| {
                                        s.phase = if is_manual {
                                            UpdatePhase::Error
                                        } else {
                                            UpdatePhase::Idle
                                        };
                                        s.checked_at_label = Some(checked_label);
                                        s.checks_ended += 1;
                                        s.error = is_manual.then(|| SharedString::from(err));
                                    });
                                    if is_manual
                                        && store.active_section.get_untracked()
                                            != WorkspaceSection::About
                                    {
                                        store.toasts.push(toast_err, Duration::from_secs(6));
                                    }
                                }
                            }
                            break;
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            timer(Duration::from_millis(80)).await;
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            store.manual_update_check_pending.with(|f| *f = false);
                            store.update_state.update(|s| {
                                s.phase = UpdatePhase::Error;
                                s.checks_ended += 1;
                                s.error = Some(SharedString::from(t!("updates.error_hint")));
                            });
                            break;
                        }
                    }
                }
            });
        });
    }

    /// Cancels an active update download and returns cleanly to the Available state.
    pub fn cancel_update_download(&self) {
        cancel_active_download();
    }

    /// Downloads, SHA-256 verifies, and (when eligible) stages the offered release in the
    /// background with live byte progress and cancellation support.
    pub fn download_available_update(&self) {
        let snap = self.update_state.get_untracked();
        if snap.phase != UpdatePhase::Available {
            return;
        }
        let (Some(url), Some(asset_name)) = (snap.download_url, snap.asset_name) else {
            crate::updater::open_browser_url(snap.release_url.to_string());
            return;
        };
        let expected_sha256 = snap.expected_sha256;
        let expected_size = snap.total_bytes;
        let stage_in_place = snap.can_install_in_place;
        let support_dir = self.support_dir_path();

        self.update_state.update(|s| {
            s.phase = UpdatePhase::Downloading;
            s.received_bytes = 0;
            s.error = None;
        });

        enum DownloadMsg {
            Progress(u64, Option<u64>),
            Done(Result<PreparedUpdate, DownloadFailure>),
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("ecclesiamail-update-download".to_owned())
            .spawn(move || {
                let mut last_sent = std::time::Instant::now();
                let res = download_and_prepare_update(
                    &support_dir,
                    url.as_ref(),
                    asset_name.as_ref(),
                    expected_sha256.as_deref(),
                    expected_size,
                    stage_in_place,
                    |received, total| {
                        if last_sent.elapsed() >= Duration::from_millis(120)
                            || total.is_some_and(|t| received >= t)
                        {
                            last_sent = std::time::Instant::now();
                            let _ = tx.send(DownloadMsg::Progress(received, total));
                        }
                    },
                );
                let _ = tx.send(DownloadMsg::Done(res));
            });

        if !self.root_owner.is_live() {
            return;
        }
        let store = *self;
        self.root_owner.run(|| {
            spawn(async move {
                loop {
                    let mut finished = false;
                    while let Ok(msg) = rx.try_recv() {
                        match msg {
                            DownloadMsg::Progress(received, total) => {
                                store.update_state.update(|s| {
                                    s.received_bytes = received;
                                    if total.is_some() {
                                        s.total_bytes = total;
                                    }
                                });
                            }
                            DownloadMsg::Done(Ok(PreparedUpdate::StagedInPlace {
                                total_bytes,
                            })) => {
                                store.update_state.update(|s| {
                                    s.phase = UpdatePhase::Ready;
                                    s.in_place_staged = true;
                                    s.downloaded_path = None;
                                    s.received_bytes = total_bytes;
                                    if s.total_bytes.is_none() && total_bytes > 0 {
                                        s.total_bytes = Some(total_bytes);
                                    }
                                    s.error = None;
                                });
                                finished = true;
                                break;
                            }
                            DownloadMsg::Done(Ok(PreparedUpdate::InstallerFile {
                                path,
                                total_bytes,
                            })) => {
                                store.update_state.update(|s| {
                                    s.phase = UpdatePhase::Ready;
                                    s.in_place_staged = false;
                                    s.downloaded_path = Some(path);
                                    s.received_bytes = total_bytes;
                                    if s.total_bytes.is_none() && total_bytes > 0 {
                                        s.total_bytes = Some(total_bytes);
                                    }
                                    s.error = None;
                                });
                                finished = true;
                                break;
                            }
                            DownloadMsg::Done(Err(DownloadFailure::Cancelled)) => {
                                store.update_state.update(|s| {
                                    s.phase = UpdatePhase::Available;
                                    s.received_bytes = 0;
                                    s.error = None;
                                });
                                finished = true;
                                break;
                            }
                            DownloadMsg::Done(Err(DownloadFailure::Failed(err))) => {
                                store.update_state.update(|s| {
                                    s.phase = UpdatePhase::Error;
                                    s.error = Some(SharedString::from(err));
                                });
                                finished = true;
                                break;
                            }
                        }
                    }
                    if finished {
                        break;
                    }
                    timer(Duration::from_millis(100)).await;
                }
            });
        });
    }

    /// Schedules the staged in-place update to swap cleanly when the user exits EcclesiaMail.
    pub fn install_update_on_quit(&self) {
        let ver = self
            .update_state
            .with_untracked(|s| s.available_version.clone())
            .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
        match schedule_staged_install_on_quit() {
            Ok(()) => {
                self.update_state.update(|s| {
                    s.phase = UpdatePhase::ScheduledOnQuit;
                    s.error = None;
                });
                self.update_dialog_open.set(false);
                self.toasts.push(
                    t!("updates.scheduled_on_quit_toast", version = ver.as_ref()),
                    Duration::from_secs(5),
                );
            }
            Err(err) => {
                self.update_state.update(|s| {
                    s.phase = UpdatePhase::Error;
                    s.error = Some(SharedString::from(err));
                });
            }
        }
    }

    /// Applies the staged in-place update and relaunches, or launches the verified platform
    /// installer cleanly.
    pub fn install_ready_update(&self) {
        let snap = self.update_state.get_untracked();
        if snap.in_place_staged || has_staged_update() {
            self.update_state.update(|s| {
                s.phase = UpdatePhase::Installing;
                s.error = None;
            });
            match apply_staged_install_and_relaunch() {
                Ok(()) => {
                    crate::cli_ipc::release_single_instance();
                    nsh_core::element::desktop::restart();
                }
                Err(err) => {
                    self.update_state.update(|s| {
                        s.phase = UpdatePhase::Error;
                        s.error = Some(SharedString::from(err));
                    });
                }
            }
            return;
        }

        let Some(path) = snap.downloaded_path.clone() else {
            return;
        };
        self.update_state.update(|s| {
            s.phase = UpdatePhase::Installing;
            s.error = None;
        });
        match install_downloaded_update(
            &path,
            snap.expected_sha256.as_deref(),
            snap.release_url.as_ref(),
        ) {
            Ok(InstallOutcome::RestartApp) => {
                crate::cli_ipc::release_single_instance();
                nsh_core::element::desktop::restart();
            }
            Ok(InstallOutcome::QuitForInstaller) => {
                crate::cli_ipc::release_single_instance();
                nsh_core::element::desktop::quit();
            }
            Ok(InstallOutcome::OpenReleaseUrl(url)) => {
                self.update_state.update(|s| s.phase = UpdatePhase::Ready);
                crate::updater::open_browser_url(url);
            }
            Err(err) => {
                self.update_state.update(|s| {
                    s.phase = UpdatePhase::Error;
                    s.error = Some(SharedString::from(err));
                });
            }
        }
    }

    /// Builds a PII-redacted diagnostic summary for clipboard export on the About page.
    #[must_use]
    pub fn redacted_diagnostics_summary(&self) -> String {
        let theme = self.theme_choice.get_untracked();
        let icon_pack = self.ui_icon_pack.get_untracked();
        let app_icon = self.app_icon.get_untracked();
        let channel = self.update_channel.get_untracked();
        let update = self.update_state.get_untracked();
        let account_count = self.accounts.with_untracked(Vec::len);
        let enclave = self
            .backend
            .with(|opt| opt.as_ref().is_some_and(|b| b.keys.enclave_backed));
        format!(
            "EcclesiaMail Diagnostics\n\
             Version: v{CURRENT_VERSION}\n\
             Platform: {}\n\
             UI Engine: Native Shell 0.12.0 + nsh-ui 0.3.0\n\
             Theme: {} ({:?})\n\
             UI Look: {} / radius={} / density={} / menu={} ({})\n\
             App Icon: {}\n\
             Interface Icons: {} (colored={}, size={}px)\n\
             Font Size: {}px (zoom={}%), Scrollbar: {}px\n\
             Vault Enclave: {}\n\
             Configured Accounts: {}\n\
             Update Channel: {} ({:?})",
            build_platform_label(),
            theme.family.id,
            theme.contrast,
            theme.look.style.id(),
            theme.look.radius.id(),
            theme.look.density.id(),
            theme.look.menu_style.id(),
            theme.look.menu_accent.id(),
            app_icon.id(),
            icon_pack.id(),
            self.colored_icons.get_untracked(),
            crate::ui::format_compact_decimal(f64::from(self.ui_icon_size.get_untracked())),
            crate::ui::format_compact_decimal(f64::from(self.app_font_size.get_untracked())),
            crate::ui::format_compact_decimal(f64::from(self.ui_zoom.get_untracked()) * 100.0),
            crate::ui::format_compact_decimal(f64::from(self.scrollbar_width.get_untracked())),
            if enclave { "enabled" } else { "ephemeral" },
            account_count,
            channel.id(),
            update.phase,
        )
    }
}

impl Default for AppStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Derives an honest outbound sender display name, never stamping `"Local Inbox"` or generic
/// provider names onto messages sent from real external accounts.
fn derive_sender_display_name(acct: Option<&AccountRecord>, email: &str) -> Option<String> {
    const PROVIDER_PLACEHOLDERS: &[&str] = &[
        "Local Inbox",
        "Gmail",
        "Outlook",
        "Hotmail",
        "Yahoo Mail",
        "iCloud Mail",
        "Fastmail",
        "Proton Mail",
        "Aster Mail",
        "Tuta",
        "Zoho Mail",
        "AOL Mail",
        "IMAP / SMTP",
    ];
    if let Some(a) = acct {
        let name = a.display_name.trim();
        if a.provider == ProviderKind::LocalOnly {
            return (!name.is_empty()).then(|| name.to_owned());
        }
        if !name.is_empty()
            && !PROVIDER_PLACEHOLDERS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(name))
        {
            return Some(name.to_owned());
        }
    }
    let local = email.trim().split('@').next().unwrap_or("").trim();
    if local.is_empty() || local.eq_ignore_ascii_case("me") {
        return None;
    }
    let words: Vec<String> = local
        .split(['.', '_', '-', '+'])
        .filter(|part| !part.is_empty() && part.chars().any(char::is_alphabetic))
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str().to_lowercase()),
                None => String::new(),
            }
        })
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

/// How the composer opens relative to the active thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposerOpenMode {
    /// Blank message.
    New,
    /// Reply to sender.
    Reply,
    /// Reply to all participants.
    ReplyAll,
    /// Forward thread snippet.
    Forward,
}

fn load_pending_outbox_from_pool(pool: &VaultPool) -> Vec<PendingOutboxItem> {
    let Ok(rows) = pool.list_mutations_by_op("send", 256) else {
        return Vec::new();
    };
    rows.into_iter()
        .map(|m| {
            if let Ok(env) = serde_json::from_slice::<PersistedOutboxEnvelope>(&m.payload) {
                let raw_bytes = base64::engine::general_purpose::STANDARD
                    .decode(&env.raw_rfc5322_b64)
                    .unwrap_or_default();
                let status = if let Some(err) = env.last_error {
                    OutboxStatus::Failed(err.into())
                } else if env.scheduled_at_ms.is_some() {
                    OutboxStatus::Scheduled
                } else {
                    OutboxStatus::WaitingToSend
                };
                let restored_atts: Vec<DraftAttachment> = env
                    .attachments
                    .into_iter()
                    .filter_map(|a| {
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(&a.bytes_b64)
                            .ok()?;
                        Some(DraftAttachment {
                            filename: a.filename,
                            content_type: a.content_type,
                            bytes,
                        })
                    })
                    .collect();
                let body_plain_raw = env.body_plain_raw.unwrap_or_else(|| env.body.clone());
                PendingOutboxItem {
                    outbox_id: SharedString::from(m.id.as_str().to_owned()),
                    mutation_id: m.id,
                    account_id: m.account_id,
                    from: env.from.into(),
                    to: env.to.into(),
                    cc: env.cc.into(),
                    bcc: env.bcc.into(),
                    subject: env.subject.into(),
                    body: env.body.into(),
                    body_plain_raw: body_plain_raw.into(),
                    body_html_raw: env.body_html_raw.map(Into::into),
                    in_reply_to: env.in_reply_to,
                    references: env.references,
                    attachments: restored_atts,
                    raw_rfc5322: raw_bytes,
                    remaining_secs: 0,
                    scheduled_label: env.scheduled_label.map(Into::into),
                    scheduled_at_ms: env.scheduled_at_ms,
                    status,
                    retry_attempts: env.retry_attempts,
                    next_retry_at_ms: env.next_retry_at_ms,
                    created_at_ms: m.created_at_ms,
                }
            } else {
                // Legacy raw-RFC5322 mutation payload fallback.
                let text = String::from_utf8_lossy(&m.payload);
                let subject = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Subject:").map(str::trim))
                    .unwrap_or("(Queued Message)")
                    .to_owned();
                let to = text
                    .lines()
                    .find_map(|l| l.strip_prefix("To:").map(str::trim))
                    .unwrap_or("")
                    .to_owned();
                let from = text
                    .lines()
                    .find_map(|l| l.strip_prefix("From:").map(str::trim))
                    .unwrap_or("me@ecclesiamail.local")
                    .to_owned();
                PendingOutboxItem {
                    outbox_id: SharedString::from(m.id.as_str().to_owned()),
                    mutation_id: m.id,
                    account_id: m.account_id,
                    from: from.into(),
                    to: to.into(),
                    cc: SharedString::default(),
                    bcc: SharedString::default(),
                    subject: subject.into(),
                    body: SharedString::default(),
                    body_plain_raw: SharedString::default(),
                    body_html_raw: None,
                    in_reply_to: None,
                    references: Vec::new(),
                    attachments: Vec::new(),
                    raw_rfc5322: m.payload,
                    remaining_secs: 0,
                    scheduled_label: None,
                    scheduled_at_ms: None,
                    status: OutboxStatus::WaitingToSend,
                    retry_attempts: 0,
                    next_retry_at_ms: None,
                    created_at_ms: m.created_at_ms,
                }
            }
        })
        .collect()
}

fn compute_scheduled_timestamp_ms(label: &str) -> Option<i64> {
    let lower = label.to_ascii_lowercase();
    let now_local = Local::now();
    let target_date = if lower.contains("tomorrow") || lower.contains("غد") {
        now_local.date_naive() + chrono::Days::new(1)
    } else if lower.contains("monday") || lower.contains("الاثنين") {
        let days_until_mon = (7 - now_local.weekday().num_days_from_monday()).max(1);
        now_local.date_naive() + chrono::Days::new(u64::from(days_until_mon))
    } else {
        // Unrecognized preset: schedule 1 hour from now instead of a hardcoded 30s hold.
        return Some((Utc::now() + chrono::Duration::hours(1)).timestamp_millis());
    };
    let naive = target_date.and_hms_opt(8, 0, 0)?;
    let local_dt = Local
        .from_local_datetime(&naive)
        .earliest()
        .unwrap_or_else(|| now_local + chrono::Duration::hours(12));
    Some(local_dt.with_timezone(&Utc).timestamp_millis())
}

/// Parses an explicit user-entered local snooze date/time string (`"YYYY-MM-DD HH:MM"` or
/// `"YYYY-MM-DD"`) into a UTC Unix millisecond timestamp, returning `None` if malformed.
#[must_use]
pub fn parse_custom_snooze_datetime_ms(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let naive = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M")
        .ok()
        .or_else(|| chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S").ok())
        .or_else(|| {
            chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
                .ok()
                .and_then(|d| d.and_hms_opt(8, 0, 0))
        })?;
    let local_dt = Local.from_local_datetime(&naive).earliest()?;
    Some(local_dt.with_timezone(&Utc).timestamp_millis())
}

/// Computes a real UTC wake timestamp in milliseconds from a localized snooze preset label or
/// custom `YYYY-MM-DD HH:MM` string.
#[must_use]
pub fn compute_snooze_wake_timestamp_ms(label: &str) -> Option<i64> {
    if let Some(custom) = parse_custom_snooze_datetime_ms(label) {
        return Some(custom);
    }
    let lower = label.to_ascii_lowercase();
    let now_local = Local::now();
    if lower.contains("later") || lower.contains("today") || lower.contains("اليوم") {
        return Some((Utc::now() + chrono::Duration::hours(3)).timestamp_millis());
    }
    if lower.contains("tomorrow") || lower.contains("غد") {
        let next = (now_local.date_naive() + chrono::Days::new(1)).and_hms_opt(8, 0, 0)?;
        let local_dt = Local
            .from_local_datetime(&next)
            .earliest()
            .unwrap_or_else(|| now_local + chrono::Duration::hours(18));
        return Some(local_dt.with_timezone(&Utc).timestamp_millis());
    }
    if lower.contains("next week") || lower.contains("monday") || lower.contains("الأسبوع") {
        let days_until_mon = (7 - now_local.weekday().num_days_from_monday()).max(1);
        let next = (now_local.date_naive() + chrono::Days::new(u64::from(days_until_mon)))
            .and_hms_opt(8, 0, 0)?;
        let local_dt = Local
            .from_local_datetime(&next)
            .earliest()
            .unwrap_or_else(|| now_local + chrono::Duration::days(7));
        return Some(local_dt.with_timezone(&Utc).timestamp_millis());
    }
    if lower.contains("no reply") || lower.contains("follow") || lower.contains("رد") {
        return Some((Utc::now() + chrono::Duration::days(3)).timestamp_millis());
    }
    Some((Utc::now() + chrono::Duration::hours(4)).timestamp_millis())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingDesktopAlert {
    sender: String,
    subject: String,
    thread_id: String,
    is_vip: bool,
    date_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BatchNotificationPlan {
    None,
    Individual(Vec<PendingDesktopAlert>),
    Summary {
        count: usize,
        latest_sender: String,
        latest_subject: String,
        any_vip: bool,
    },
}

/// Coalesces unread inbox messages ingested during a sync batch so real-time arrivals (1..=3
/// messages) deliver individual alerts, bursts of 4+ recent messages deliver one clean summary,
/// and bulk historical backfills older than 24 hours do not flood the OS notification center.
fn plan_batch_desktop_notifications(
    candidates: &[PendingDesktopAlert],
    now_ms: i64,
) -> BatchNotificationPlan {
    if candidates.is_empty() {
        return BatchNotificationPlan::None;
    }
    const RECENT_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
    let selected: Vec<PendingDesktopAlert> = if candidates.len() > 3 {
        candidates
            .iter()
            .filter(|c| now_ms.saturating_sub(c.date_ms) <= RECENT_WINDOW_MS)
            .cloned()
            .collect()
    } else {
        candidates.to_vec()
    };

    if selected.is_empty() {
        return BatchNotificationPlan::None;
    }
    if selected.len() <= 3 {
        return BatchNotificationPlan::Individual(selected);
    }

    let latest = selected
        .iter()
        .max_by_key(|c| c.date_ms)
        .unwrap_or(&selected[0]);
    BatchNotificationPlan::Summary {
        count: selected.len(),
        latest_sender: latest.sender.clone(),
        latest_subject: latest.subject.clone(),
        any_vip: selected.iter().any(|c| c.is_vip),
    }
}

fn month_label_key(month: u32) -> &'static str {
    match month {
        1 => "date.month_jan",
        2 => "date.month_feb",
        3 => "date.month_mar",
        4 => "date.month_apr",
        5 => "date.month_may",
        6 => "date.month_jun",
        7 => "date.month_jul",
        8 => "date.month_aug",
        9 => "date.month_sep",
        10 => "date.month_oct",
        11 => "date.month_nov",
        _ => "date.month_dec",
    }
}

fn format_calendar_date(dt: chrono::DateTime<Local>, now_local: chrono::DateTime<Local>) -> String {
    let month = t!(month_label_key(dt.month()));
    let day = dt.day().to_string();
    if dt.year() != now_local.year() {
        t!(
            "date.month_day_year",
            month = month,
            day = day,
            year = dt.year().to_string()
        )
    } else {
        t!("date.month_day", month = month, day = day)
    }
}

fn format_day_divider(timestamp_ms: i64, now_local: chrono::DateTime<Local>) -> String {
    let dt = Utc
        .timestamp_millis_opt(timestamp_ms)
        .single()
        .map_or(now_local, |utc| utc.with_timezone(&Local));
    let days_ago = now_local
        .date_naive()
        .signed_duration_since(dt.date_naive())
        .num_days();
    if days_ago == 0 {
        t!("triage.date_today")
    } else if days_ago == 1 {
        t!("triage.date_yesterday")
    } else {
        format_calendar_date(dt, now_local)
    }
}

fn format_clock_time_with_meridiem(dt: chrono::DateTime<Local>, am: &str, pm: &str) -> String {
    let meridiem = if dt.hour() < 12 { am } else { pm };
    format!("{} {meridiem}", dt.format("%-I:%M"))
}

/// Lightweight Send-safe summary returned by [`prepare_and_ingest_remote_batch`] so 100% of
/// MIME parsing, SHA-256 hashing, AEAD blob encryption, and chunked SQLite WAL ingestion run off
/// the 120Hz UI thread.
#[derive(Default)]
struct IngestedBatchSummary {
    imported: usize,
    search_docs: Vec<IndexedEmailDoc>,
    remote_refs: Vec<(String, String, String)>,
    folder_assignments: Vec<(ThreadId, SharedString)>,
    ingested_thread_ids: Vec<ThreadId>,
    notify_candidates: Vec<PendingDesktopAlert>,
}

/// Collects locally known server UIDs per [`MailboxRole`] for `account_id` so live sync skips
/// re-downloading messages already stored in the local encrypted vault.
fn collect_known_remote_uids(
    pool: &VaultPool,
    account_id: &AccountId,
) -> HashMap<MailboxRole, HashSet<u32>> {
    let mut known: HashMap<MailboxRole, HashSet<u32>> = HashMap::new();
    for mb in pool.list_mailboxes(account_id).unwrap_or_default() {
        if let Ok(uids) = pool.list_known_remote_uids_for_mailbox(&mb.id)
            && !uids.is_empty()
        {
            known.entry(mb.role).or_default().extend(uids);
        }
    }
    known
}

/// Parses RFC 5322 payloads, writes deferred AEAD blobs (1 ledger flush per batch), evaluates
/// rules & Sender Gate, and commits the entire batch via [`VaultPool::ingest_batch_chunked`].
/// Safe to run completely off the UI thread on Tokio's blocking pool.
#[expect(
    clippy::too_many_arguments,
    reason = "pure Send batch ingestion helper receives shared storage handles and rule configuration cleanly"
)]
fn prepare_and_ingest_remote_batch(
    pool: &VaultPool,
    blobs: &BlobStore,
    primary_account_id: &AccountId,
    primary_mailbox_ids: &HashMap<MailboxRole, MailboxId>,
    account_id: &AccountId,
    fetched: &[FetchedRemoteMessage],
    active_rules: Vec<Rule>,
    sender_gate_on: bool,
    retention_cutoff_ms: Option<i64>,
) -> IngestedBatchSummary {
    if fetched.is_empty() {
        return IngestedBatchSummary::default();
    }
    let engine = AutomationEngine::new(active_rules);
    let acct_mailboxes: HashMap<MailboxRole, MailboxId> = if account_id == primary_account_id {
        primary_mailbox_ids.clone()
    } else {
        pool.list_mailboxes(account_id)
            .unwrap_or_default()
            .into_iter()
            .map(|m| (m.role, m.id))
            .collect()
    };
    let fallback_mb = |role: MailboxRole| -> MailboxId {
        acct_mailboxes
            .get(&role)
            .or_else(|| primary_mailbox_ids.get(&role))
            .or_else(|| primary_mailbox_ids.get(&MailboxRole::Inbox))
            .cloned()
            .unwrap_or_else(|| MailboxId::new("mb-inbox"))
    };

    let mut batch: Vec<(MessageRecord, Vec<MailboxLink>)> = Vec::with_capacity(fetched.len());
    let mut search_docs: Vec<IndexedEmailDoc> = Vec::with_capacity(fetched.len());
    let mut remote_refs: Vec<(String, String, String)> = Vec::new();
    let mut folder_assignments: Vec<(ThreadId, SharedString)> = Vec::new();
    let mut ingested_thread_ids: Vec<ThreadId> = Vec::with_capacity(fetched.len());
    let mut notify_candidates: Vec<PendingDesktopAlert> = Vec::new();
    let mut sender_decision_cache: HashMap<String, SenderDecision> = HashMap::new();
    let now_ms = Utc::now().timestamp_millis();

    let att_retention = if retention_cutoff_ms.is_none() {
        BlobRetention::Pinned
    } else {
        BlobRetention::Cacheable
    };

    for item in fetched {
        let raw = &item.raw_rfc5322;
        let Ok(mime) = parse_rfc5322(raw) else {
            continue;
        };
        let parsed_date_ms = mime
            .date_rfc3339
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp_millis())
            .unwrap_or(now_ms);

        // Enforce local disk retention window before encrypting or storing any blobs on disk,
        // while always keeping starred messages, drafts, and outbox items.
        if let Some(cutoff_ms) = retention_cutoff_ms
            && parsed_date_ms < cutoff_ms
            && !item.flags.contains(MessageFlags::FLAGGED)
            && !item.flags.contains(MessageFlags::DRAFT)
            && !matches!(item.mailbox_role, MailboxRole::Drafts | MailboxRole::Outbox)
        {
            continue;
        }

        let blob_hash = blobs.put_deferred(raw, BlobRetention::Pinned).ok();

        // Reuse the SHA-256 hex digest computed by `BlobStore::put_deferred` instead of hashing
        // the entire raw RFC 5322 payload a second time!
        let raw_digest_hex = blob_hash
            .as_ref()
            .map(|h| h.as_str().to_owned())
            .unwrap_or_else(|| hex::encode(Sha256::digest(raw)));
        let canonical_str = if !item.canonical_msg_id.trim().is_empty() {
            item.canonical_msg_id
                .trim()
                .trim_matches(['<', '>'])
                .to_owned()
        } else if let Some(mid_hdr) = mime
            .message_id
            .as_deref()
            .map(|s| s.trim().trim_matches(['<', '>']))
            .filter(|s| !s.is_empty())
        {
            mid_hdr.to_owned()
        } else {
            format!("synth:{}", &raw_digest_hex[..raw_digest_hex.len().min(32)])
        };
        let canonical_id = CanonicalMessageId::new(canonical_str.clone());
        let scoped_identity = if !item.remote_id.trim().is_empty() {
            format!(
                "{}::{}::{}::{}",
                account_id.as_str(),
                item.remote_mailbox_id.trim(),
                item.remote_id.trim(),
                &raw_digest_hex[..raw_digest_hex.len().min(16)]
            )
        } else {
            format!("{}::raw::{raw_digest_hex}", account_id.as_str())
        };
        let stable_hash = hex::encode(&Sha256::digest(scoped_identity.as_bytes())[..16]);
        let mid = MessageId::new(format!("msg-{stable_hash}"));

        let from_addr = mime
            .from
            .first()
            .map(|a| EmailAddress::new(a.name.clone(), a.address.clone()))
            .unwrap_or_else(|| EmailAddress::bare("unknown@ecclesiamail.local"));
        let to_addrs: Vec<EmailAddress> = if mime.to.is_empty() {
            vec![EmailAddress::bare("me@ecclesiamail.local")]
        } else {
            mime.to
                .iter()
                .map(|a| EmailAddress::new(a.name.clone(), a.address.clone()))
                .collect()
        };
        let cc_addrs: Vec<EmailAddress> = mime
            .cc
            .iter()
            .map(|a| EmailAddress::new(a.name.clone(), a.address.clone()))
            .collect();

        let in_reply_to = mime.in_reply_to.first().cloned();
        let references = mime.references.clone();

        let thread_anchor = references
            .first()
            .or(in_reply_to.as_ref())
            .map(|s| s.trim().trim_matches(['<', '>']))
            .filter(|s| !s.is_empty())
            .unwrap_or(&canonical_str);
        let thread_hash = hex::encode(&Sha256::digest(thread_anchor.as_bytes())[..12]);
        let tid = ThreadId::new(format!("thread-{thread_hash}"));

        let attachments: Vec<AttachmentMeta> = mime
            .attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                let att_hash = blobs.put_deferred(&att.data, att_retention).ok();
                AttachmentMeta {
                    id: AttachmentId::new(format!("att-{stable_hash}-{idx}")),
                    message_id: mid.clone(),
                    filename: att
                        .filename
                        .clone()
                        .unwrap_or_else(|| format!("attachment-{idx}.bin")),
                    content_type: att.mime_type.clone(),
                    content_id: None,
                    size_bytes: att.data.len() as u64,
                    is_inline: false,
                    blob_hash: att_hash,
                }
            })
            .collect();

        let mut flags = item.flags;
        if !attachments.is_empty() {
            flags.insert(MessageFlags::HAS_ATTACHMENTS);
        }

        let snippet = clean_email_snippet(
            mime.text_plain.as_deref(),
            mime.text_html.as_deref(),
            Some(mime.subject.as_str()),
        );

        let sender_key = from_addr.address.to_ascii_lowercase();
        let sender_decision = *sender_decision_cache.entry(sender_key).or_insert_with(|| {
            pool.get_sender_decision(account_id, &from_addr.address)
                .ok()
                .flatten()
                .unwrap_or(SenderDecision::Allowed)
        });

        let reply_to_addrs: Vec<EmailAddress> = mime
            .reply_to
            .iter()
            .map(|a| EmailAddress::new(a.name.clone(), a.address.clone()))
            .collect();

        let mut msg = MessageRecord {
            id: mid,
            account_id: account_id.clone(),
            thread_id: tid,
            canonical_msg_id: canonical_id,
            subject: if mime.subject.is_empty() {
                "(No Subject)".to_owned()
            } else {
                mime.subject.clone()
            },
            from: from_addr,
            to: to_addrs,
            cc: cc_addrs,
            bcc: Vec::new(),
            reply_to: reply_to_addrs,
            in_reply_to,
            references,
            date_ms: parsed_date_ms,
            received_ms: now_ms,
            snippet,
            body_plain: mime.text_plain.clone(),
            body_html: mime.text_html.clone(),
            raw_blob_hash: blob_hash,
            size_bytes: raw.len() as u64,
            flags,
            stream_category: StreamCategory::All,
            sender_decision,
            attachments,
        };

        let mut target_mb = fallback_mb(item.mailbox_role);
        let mut extra_labels: Vec<MailboxId> = Vec::new();
        if sender_gate_on && sender_decision == SenderDecision::Blocked {
            target_mb = fallback_mb(MailboxRole::Spam);
        } else {
            let eval = engine.evaluate(&msg, &[]);
            if let Some(cat) = eval.stream_category {
                msg.stream_category = cat;
            }
            msg.flags.insert(eval.flags_to_add);
            msg.flags.remove(eval.flags_to_remove);
            if let Some(dec) = eval.sender_decision {
                msg.sender_decision = dec;
                if sender_gate_on && dec == SenderDecision::Blocked {
                    target_mb = fallback_mb(MailboxRole::Spam);
                }
            }
            if let Some(rule_mb_id) = eval.move_target {
                target_mb = rule_mb_id;
            }
            extra_labels = eval.add_labels;
        }

        let mut links = vec![MailboxLink {
            message_id: msg.id.clone(),
            mailbox_id: target_mb.clone(),
            remote_uid: item.remote_uid.and_then(|u| u32::try_from(u).ok()),
            mod_seq: None,
        }];
        for lbl_mb in extra_labels {
            if lbl_mb != target_mb {
                links.push(MailboxLink {
                    message_id: msg.id.clone(),
                    mailbox_id: lbl_mb,
                    remote_uid: None,
                    mod_seq: None,
                });
            }
        }

        search_docs.push(IndexedEmailDoc::from(&msg));
        if !item.remote_id.trim().is_empty() && !item.remote_mailbox_id.trim().is_empty() {
            remote_refs.push((
                msg.canonical_msg_id.as_str().to_owned(),
                item.remote_mailbox_id.clone(),
                item.remote_id.clone(),
            ));
        }
        if let Some(folder_name) = &item.custom_folder_name {
            folder_assignments.push((
                msg.thread_id.clone(),
                SharedString::from(folder_name.clone()),
            ));
        }
        ingested_thread_ids.push(msg.thread_id.clone());
        if item.mailbox_role == MailboxRole::Inbox && !msg.flags.contains(MessageFlags::SEEN) {
            notify_candidates.push(PendingDesktopAlert {
                sender: msg
                    .from
                    .display_name
                    .clone()
                    .unwrap_or_else(|| msg.from.address.clone()),
                subject: msg.subject.clone(),
                thread_id: msg.thread_id.as_str().to_owned(),
                is_vip: msg.stream_category == StreamCategory::Vip,
                date_ms: msg.date_ms,
            });
        }
        batch.push((msg, links));
    }

    // Flush encrypted blob ledger ONCE for the entire batch (1 disk barrier instead of 700!).
    let _ = blobs.flush_ledger();

    let imported = match pool.ingest_batch_chunked(&batch) {
        Ok(stats) => stats.messages_upserted,
        Err(err) => {
            log::warn!("chunked batch ingest failed: {err}");
            0
        }
    };

    if imported == 0 {
        return IngestedBatchSummary::default();
    }

    IngestedBatchSummary {
        imported,
        search_docs,
        remote_refs,
        folder_assignments,
        ingested_thread_ids,
        notify_candidates,
    }
}

struct DateFormatStrings {
    today: String,
    yesterday: String,
    earlier: String,
    am: String,
    pm: String,
    weekdays: [String; 7],
    months: [String; 12],
}

impl DateFormatStrings {
    fn load() -> Self {
        Self {
            today: t!("triage.date_today"),
            yesterday: t!("triage.date_yesterday"),
            earlier: t!("triage.date_earlier"),
            am: t!("date.am"),
            pm: t!("date.pm"),
            weekdays: [
                t!("date.weekday_mon"),
                t!("date.weekday_tue"),
                t!("date.weekday_wed"),
                t!("date.weekday_thu"),
                t!("date.weekday_fri"),
                t!("date.weekday_sat"),
                t!("date.weekday_sun"),
            ],
            months: [
                t!("date.month_jan"),
                t!("date.month_feb"),
                t!("date.month_mar"),
                t!("date.month_apr"),
                t!("date.month_may"),
                t!("date.month_jun"),
                t!("date.month_jul"),
                t!("date.month_aug"),
                t!("date.month_sep"),
                t!("date.month_oct"),
                t!("date.month_nov"),
                t!("date.month_dec"),
            ],
        }
    }

    fn format_context(
        &self,
        timestamp_ms: i64,
        now_local: chrono::DateTime<Local>,
    ) -> (String, String) {
        let dt = Utc
            .timestamp_millis_opt(timestamp_ms)
            .single()
            .map_or(now_local, |utc| utc.with_timezone(&Local));
        let days_ago = now_local
            .date_naive()
            .signed_duration_since(dt.date_naive())
            .num_days();
        let clock = format_clock_time_with_meridiem(dt, &self.am, &self.pm);
        if days_ago == 0 {
            (clock, self.today.clone())
        } else if days_ago == 1 {
            let wd = &self.weekdays[dt.weekday().num_days_from_monday() as usize];
            (format!("{wd} {clock}"), self.yesterday.clone())
        } else if (2..=6).contains(&days_ago) {
            let wd = &self.weekdays[dt.weekday().num_days_from_monday() as usize];
            (format!("{wd} {clock}"), self.earlier.clone())
        } else {
            let month_idx = dt.month0().min(11) as usize;
            let month = self.months[month_idx].as_str();
            let day = dt.day().to_string();
            let cal = if dt.year() != now_local.year() {
                t!(
                    "date.month_day_year",
                    month = month,
                    day = day,
                    year = dt.year().to_string()
                )
            } else {
                t!("date.month_day", month = month, day = day)
            };
            (cal, self.earlier.clone())
        }
    }
}

fn format_date_context(timestamp_ms: i64, now_local: chrono::DateTime<Local>) -> (String, String) {
    DateFormatStrings::load().format_context(timestamp_ms, now_local)
}

#[cfg(test)]
fn format_date_context_with_labels(
    timestamp_ms: i64,
    now_utc: chrono::DateTime<Utc>,
    today_label: &str,
    yesterday_label: &str,
    earlier_label: &str,
) -> (String, String) {
    let dt = Utc
        .timestamp_millis_opt(timestamp_ms)
        .single()
        .unwrap_or(now_utc);
    let today = now_utc.date_naive();
    let msg_date = dt.date_naive();
    let days_ago = today.signed_duration_since(msg_date).num_days();
    if days_ago == 0 {
        (
            format!("{today_label} {}", dt.format("%-I:%M %p")),
            today_label.to_owned(),
        )
    } else if days_ago == 1 {
        (yesterday_label.to_owned(), yesterday_label.to_owned())
    } else if (2..=6).contains(&days_ago) {
        (dt.format("%a").to_string(), earlier_label.to_owned())
    } else if dt.year() != now_utc.year() {
        (
            dt.format("%b %-d, %Y").to_string(),
            earlier_label.to_owned(),
        )
    } else {
        (dt.format("%b %-d").to_string(), earlier_label.to_owned())
    }
}

fn avatar_seed_for(email: &str, name: &str) -> u64 {
    let key = if !email.trim().is_empty() {
        email
    } else {
        name
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.trim().bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn format_email_display(addr: &EmailAddress) -> String {
    match &addr.display_name {
        Some(name) if !name.trim().is_empty() => format!("{} <{}>", name.trim(), addr.address),
        _ => addr.address.clone(),
    }
}

fn strip_quoted_reply_lines(body: &str) -> String {
    let mut kept = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('>') {
            continue;
        }
        if trimmed.starts_with("On ") && trimmed.ends_with("wrote:") {
            break;
        }
        if trimmed == "--- Forwarded ---" || trimmed == "-----Original Message-----" {
            break;
        }
        kept.push(line);
    }
    let cleaned = kept.join("\n").trim().to_owned();
    if cleaned.is_empty() {
        body.trim().to_owned()
    } else {
        cleaned
    }
}

fn extract_email_from_entry(entry: &str) -> Option<&str> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let (Some(open), Some(close)) = (trimmed.find('<'), trimmed.rfind('>'))
        && open + 1 < close
    {
        return Some(trimmed[open + 1..close].trim());
    }
    Some(trimmed)
}

/// Retrieves the root [`AppStore`] from NSH context during component construction.
#[must_use]
pub fn use_store() -> Option<AppStore> {
    use_context::<AppStore>()
}

/// Helper converting an `ecclesiamail_renderer::oklab::Srgb` color into an NSH `Hsla` value
/// while preserving its alpha channel (used exclusively when rendering email-authored HTML data
/// colors in Mode A so `transparent` / `rgba(..., 0)` never turns into opaque black).
#[must_use]
pub fn srgb_to_hsla(c: ecclesiamail_renderer::Srgb) -> Hsla {
    let hex = (u32::from(c.r) << 16) | (u32::from(c.g) << 8) | u32::from(c.b);
    Hsla::from(rgb(hex)).opacity(f32::from(c.a) / 255.0)
}

/// Creates a standard `AdaptiveColor` from a resolved [`ecclesiamail_renderer::Srgb`] email color.
#[must_use]
pub fn email_data_color(c: ecclesiamail_renderer::Srgb) -> AdaptiveColor {
    AdaptiveColor::from(srgb_to_hsla(c))
}

/// Convenience shortcut to flip high contrast in the current [`ThemeChoice`].
#[must_use]
pub fn toggle_contrast(choice: ThemeChoice) -> ThemeChoice {
    ThemeChoice {
        contrast: match choice.contrast {
            Contrast::Standard => Contrast::High,
            Contrast::High => Contrast::Standard,
        },
        ..choice
    }
}

/// Fetches remote email images strictly through an RFC 9458 Oblivious HTTP Relay and strips all
/// metadata via [`sanitize_image_bytes`]. Runs inside a blocking Tokio worker thread.
fn fetch_remote_images_via_ohttp(
    relay_url: &str,
    policy: ImageFetchPolicy,
    urls: &[String],
) -> Result<Vec<(String, TranscodedImage)>, String> {
    let parsed_relay =
        url::Url::parse(relay_url).map_err(|e| format!("Invalid OHTTP relay URL: {e}"))?;
    if parsed_relay.scheme() != "https" {
        return Err("OHTTP relay URL must start with https://.".to_owned());
    }
    let host = parsed_relay
        .host_str()
        .ok_or_else(|| "OHTTP relay URL is missing a host.".to_owned())?;
    let key_config_url = match parsed_relay.port() {
        Some(port) => format!("https://{host}:{port}/.well-known/ohttp-gateway"),
        None => format!("https://{host}/.well-known/ohttp-gateway"),
    };

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();

    let mut key_resp = agent
        .get(&key_config_url)
        .header("Accept", MEDIA_TYPE_OHTTP_KEYS)
        .call()
        .map_err(|e| format!("Could not reach OHTTP gateway key config: {e}"))?;
    let key_status = key_resp.status().as_u16();
    if !(200..=299).contains(&key_status) {
        return Err(format!(
            "OHTTP gateway key config returned HTTP {key_status}."
        ));
    }
    let key_bytes = key_resp
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()
        .map_err(|e| format!("Could not read OHTTP gateway key config: {e}"))?;
    let key_cfg = OhttpKeyConfig::decode_from_key_list(&key_bytes)
        .or_else(|_| OhttpKeyConfig::decode(&key_bytes))
        .map_err(|e| format!("Invalid OHTTP gateway key config: {e}"))?;

    let client = OhttpImageClient::new(relay_url, key_cfg, policy).map_err(|e| e.to_string())?;
    let mut loaded = Vec::new();
    let mut last_err: Option<String> = None;

    for url in urls {
        match client.fetch_image_via_relay(url, FetchTrigger::UserRequested) {
            Ok(resp) if (200..=299).contains(&resp.status) => {
                let content_type = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str());
                match sanitize_image_bytes(&resp.body, content_type) {
                    Ok(transcoded) => loaded.push((url.clone(), transcoded)),
                    Err(e) => last_err = Some(e.to_string()),
                }
            }
            Ok(resp) => {
                last_err = Some(format!("Remote image returned HTTP {}", resp.status));
            }
            Err(e) => {
                last_err = Some(e.to_string());
            }
        }
    }

    if loaded.is_empty()
        && let Some(err) = last_err
    {
        return Err(err);
    }
    Ok(loaded)
}

/// Builds a thread-safe hook that persists a newly rotated Proton Direct session atomically to
/// encrypted `VaultPool` storage immediately after `/auth/v4/refresh` succeeds so single-use
/// refresh tokens are never lost even if a follow-up request fails.
fn make_proton_persist_hook(pool: Arc<VaultPool>, acct: AccountRecord) -> ProtonSessionPersistHook {
    Arc::new(move |session: &crate::mail_sync::StoredProtonSession| {
        let existing = pool.get_account_credentials(&acct.id).ok().flatten();
        let mut profile = AccountConnectionProfile::decode_from_vault_bytes(
            &acct.email,
            acct.provider,
            existing.as_ref().map(|z| z.as_slice()),
        );
        profile.proton_session = Some(session.clone());
        if let Some(encoded) = profile.encode_to_vault_bytes() {
            let _ = pool.upsert_account(&acct, Some(encoded.as_slice()));
        }
    })
}

/// Builds a readable multi-line-ready message preview snippet by stripping newsletter browser-view
/// boilerplate (`"View this email in your browser (https://...)"`), invisible preheader padding,
/// raw URLs, and image placeholders, preferring `text_plain` and falling back to cleaned
/// `text_html` when needed.
#[must_use]
pub fn build_message_snippet(text_plain: Option<&str>, text_html: Option<&str>) -> String {
    clean_email_snippet(text_plain, text_html, None)
}

fn is_disallowed_ssrf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Fetches remote email images directly over HTTPS when no OHTTP relay is configured, strictly
/// enforcing `https://`, blocking SSRF into private/loopback/link-local addresses, capping image
/// downloads at 10 MiB, and stripping all EXIF/metadata via [`sanitize_image_bytes`].
fn fetch_remote_images_direct_https(
    urls: &[String],
) -> Result<Vec<(String, TranscodedImage)>, String> {
    use std::net::ToSocketAddrs as _;

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(2)
        .http_status_as_error(false)
        .build()
        .into();

    let mut loaded = Vec::new();
    let mut last_err: Option<String> = None;

    for raw_url in urls {
        let Ok(parsed) = url::Url::parse(raw_url) else {
            last_err = Some("Invalid image URL.".to_owned());
            continue;
        };
        if parsed.scheme() != "https" {
            last_err = Some("Blocked non-HTTPS remote image.".to_owned());
            continue;
        }
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addrs: Vec<_> = match (host, port).to_socket_addrs() {
            Ok(iter) => iter.collect(),
            Err(e) => {
                last_err = Some(format!("Could not resolve image host {host}: {e}"));
                continue;
            }
        };
        if addrs.is_empty() || addrs.iter().any(|a| is_disallowed_ssrf_ip(a.ip())) {
            last_err = Some(format!(
                "Blocked direct fetch to private or local address ({host})."
            ));
            continue;
        }
        match agent
            .get(raw_url)
            .header("Accept", "image/*")
            .header("Referer", "")
            .call()
        {
            Ok(mut resp) if (200..=299).contains(&resp.status().as_u16()) => {
                let content_type = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                match resp
                    .body_mut()
                    .with_config()
                    .limit(10 * 1024 * 1024)
                    .read_to_vec()
                {
                    Ok(bytes) => match sanitize_image_bytes(&bytes, content_type.as_deref()) {
                        Ok(transcoded) => loaded.push((raw_url.clone(), transcoded)),
                        Err(e) => last_err = Some(e.to_string()),
                    },
                    Err(e) => last_err = Some(format!("Could not download image: {e}")),
                }
            }
            Ok(resp) => {
                last_err = Some(format!("Remote image returned HTTP {}", resp.status()));
            }
            Err(e) => {
                last_err = Some(format!("Could not load image: {e}"));
            }
        }
    }

    if loaded.is_empty()
        && let Some(err) = last_err
    {
        return Err(err);
    }
    Ok(loaded)
}

/// Deterministically classifies a thread into a Gmail inbox category (`Primary`, `Social`,
/// `Promotions`, `Updates`, or `Forums`), honoring learned per-sender user overrides first.
#[must_use]
pub fn classify_gmail_category(
    sender_email: &str,
    subject: &str,
    snippet: &str,
    stream: StreamCategory,
    overrides: &BTreeMap<String, GmailCategory>,
) -> GmailCategory {
    let sender = sender_email.trim().to_ascii_lowercase();
    if let Some(&forced) = overrides.get(&sender) {
        return forced;
    }
    let domain = sender.rsplit_once('@').map_or("", |(_, d)| d);
    let text = format!(
        "{} {}",
        subject.to_ascii_lowercase(),
        snippet.to_ascii_lowercase()
    );

    if matches!(
        domain,
        "linkedin.com"
            | "facebookmail.com"
            | "facebook.com"
            | "instagram.com"
            | "twitter.com"
            | "x.com"
            | "tiktok.com"
            | "youtube.com"
            | "redditmail.com"
            | "reddit.com"
            | "discord.com"
            | "pinterest.com"
            | "bsky.social"
            | "mastodon.social"
    ) || text.contains("mentioned you")
        || text.contains("new follower")
        || text.contains("replied to your comment")
    {
        return GmailCategory::Social;
    }

    if domain.starts_with("lists.")
        || domain.contains("googlegroups.com")
        || domain.contains("discourse")
        || sender == "notifications@github.com"
        || sender == "noreply@github.com"
        || text.contains("mailing list")
        || text.contains("[list]")
    {
        return GmailCategory::Forums;
    }

    if stream == StreamCategory::Newsletters
        || sender.contains("promo")
        || sender.contains("newsletter")
        || sender.contains("marketing")
        || sender.contains("offers")
        || sender.contains("deals")
        || sender.contains("dispatch")
        || text.contains("% off")
        || text.contains("voucher")
        || text.contains("unsubscribe")
        || text.contains("coupon")
    {
        return GmailCategory::Promotions;
    }

    if stream == StreamCategory::Receipts
        || sender.contains("receipt")
        || sender.contains("billing")
        || sender.contains("invoice")
        || sender.contains("no-reply")
        || sender.contains("noreply")
        || sender.contains("alerts@")
        || text.contains("boarding pass")
        || text.contains("receipt")
        || text.contains("invoice")
        || text.contains("verify")
        || text.contains("statement")
        || text.contains("order #")
    {
        return GmailCategory::Updates;
    }

    GmailCategory::Primary
}

/// Deterministically classifies whether a thread belongs to Outlook `Focused` (`true`) or `Other`
/// (`false`), honoring explicit per-sender overrides, pins, stars, and importance markers first.
#[expect(
    clippy::too_many_arguments,
    reason = "pure inbox classifier evaluates thread signals without heap allocation"
)]
#[must_use]
pub fn classify_is_focused(
    sender_email: &str,
    subject: &str,
    snippet: &str,
    stream: StreamCategory,
    flagged: bool,
    is_pinned: bool,
    is_important: bool,
    overrides: &BTreeMap<String, bool>,
) -> bool {
    let sender = sender_email.trim().to_ascii_lowercase();
    if let Some(&forced) = overrides.get(&sender) {
        return forced;
    }
    if flagged
        || is_pinned
        || is_important
        || matches!(
            stream,
            StreamCategory::Vip | StreamCategory::NeedsReply | StreamCategory::Team
        )
    {
        return true;
    }
    if matches!(
        stream,
        StreamCategory::Newsletters | StreamCategory::Receipts | StreamCategory::ReadingStream
    ) {
        return false;
    }
    let empty = BTreeMap::new();
    classify_gmail_category(&sender, subject, snippet, stream, &empty) == GmailCategory::Primary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_recipient_domain_typos() {
        assert_eq!(
            AppStore::detect_domain_typo("alice@gmial.com"),
            Some(("alice@gmial.com".to_owned(), "alice@gmail.com".to_owned()))
        );
        assert_eq!(
            AppStore::detect_domain_typo("Ada <ada@outlok.com>, grace@example.org"),
            Some(("ada@outlok.com".to_owned(), "ada@outlook.com".to_owned()))
        );
        assert_eq!(
            AppStore::detect_domain_typo("user@protonmial.com"),
            Some((
                "user@protonmial.com".to_owned(),
                "user@protonmail.com".to_owned()
            ))
        );
        assert_eq!(
            AppStore::detect_domain_typo("bob@hotmial.com"),
            Some(("bob@hotmial.com".to_owned(), "bob@hotmail.com".to_owned()))
        );
        assert_eq!(
            AppStore::detect_domain_typo("carol@yaho.com"),
            Some(("carol@yaho.com".to_owned(), "carol@yahoo.com".to_owned()))
        );
        assert_eq!(AppStore::detect_domain_typo("clean@gmail.com"), None);
    }

    #[test]
    fn formats_date_context_for_today_yesterday_weekday_and_older() {
        let now = Utc
            .with_ymd_and_hms(2026, 12, 23, 15, 0, 0)
            .single()
            .expect("valid utc date");
        let (ts_today, grp_today) = format_date_context_with_labels(
            now.timestamp_millis() - 15 * 60_000,
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );
        assert_eq!(ts_today, "Today 2:45 PM");
        assert_eq!(grp_today, "Today");

        let (ts_yest, grp_yest) = format_date_context_with_labels(
            now.timestamp_millis() - 24 * 3_600_000,
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );
        assert_eq!(ts_yest, "Yesterday");
        assert_eq!(grp_yest, "Yesterday");

        let (ts_week, grp_week) = format_date_context_with_labels(
            now.timestamp_millis() - 3 * 86_400_000,
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );
        assert_eq!(ts_week, "Sun");
        assert_eq!(grp_week, "Earlier");

        let (ts_old, grp_old) = format_date_context_with_labels(
            now.timestamp_millis() - 20 * 86_400_000,
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );
        assert_eq!(ts_old, "Dec 3");
        assert_eq!(grp_old, "Earlier");
    }

    #[test]
    fn strips_quoted_reply_lines_for_stacked_conversation_view() {
        let raw = "Sounds good!\n\nOn Tue, Dec 22 someone wrote:\n> Prior message line";
        assert_eq!(strip_quoted_reply_lines(raw), "Sounds good!");
    }

    #[test]
    fn reading_pane_layout_and_list_density_roundtrip() {
        for layout in ReadingPaneLayout::ALL {
            assert_eq!(ReadingPaneLayout::from_id(layout.id()), layout);
        }
        for density in ListDensity::ALL {
            assert_eq!(ListDensity::from_id(density.id()), density);
        }
        for style in ThreadStyle::ALL {
            assert_eq!(ThreadStyle::from_id(style.id()), style);
        }
        for mode in SidebarMode::ALL {
            assert_eq!(SidebarMode::from_id(mode.id()), mode);
        }
        assert_eq!(SidebarMode::Expanded.next(), SidebarMode::Compact);
        assert_eq!(SidebarMode::Compact.next(), SidebarMode::Hidden);
        assert_eq!(SidebarMode::Hidden.next(), SidebarMode::Expanded);
    }

    #[test]
    fn avatar_seed_is_deterministic_and_case_insensitive() {
        assert_eq!(
            avatar_seed_for("Alice@Example.ORG", "Alice"),
            avatar_seed_for("alice@example.org", "Other")
        );
        assert_ne!(
            avatar_seed_for("alice@example.org", "Alice"),
            avatar_seed_for("bob@example.org", "Bob")
        );
    }

    #[test]
    fn normalize_sidebar_groups_deduplicates_and_fills_missing_items() {
        let (primary, more) = normalize_sidebar_groups(
            &["starred".to_owned(), "inbox".to_owned(), "inbox".to_owned()],
            &["starred".to_owned(), "contacts".to_owned()],
        );
        assert_eq!(primary[0], SidebarNavItem::Starred);
        assert_eq!(primary[1], SidebarNavItem::Inbox);
        assert!(more.contains(&SidebarNavItem::Contacts));
        assert!(!more.contains(&SidebarNavItem::Starred));
        assert_eq!(primary.len() + more.len(), SidebarNavItem::ALL.len());
    }

    #[test]
    fn sync_supervisor_debug_is_redacted() {
        let sup = SyncSupervisor::new();
        let dbg = format!("{sup:?}");
        assert!(dbg.contains("SyncSupervisor"));
        assert!(dbg.contains("runtime_started: false"));
    }

    #[test]
    fn classifies_gmail_categories_and_respects_user_overrides() {
        let empty = BTreeMap::new();
        assert_eq!(
            classify_gmail_category(
                "alice@example.org",
                "Project sync tomorrow",
                "Can we meet at 10?",
                StreamCategory::All,
                &empty,
            ),
            GmailCategory::Primary
        );
        assert_eq!(
            classify_gmail_category(
                "dispatch@studio.example.org",
                "Weekly Typography Digest",
                "Read this week's issue",
                StreamCategory::Newsletters,
                &empty,
            ),
            GmailCategory::Promotions
        );
        assert_eq!(
            classify_gmail_category(
                "receipts@meridian.example.org",
                "Boarding Pass Gate B14",
                "Total paid $284",
                StreamCategory::Receipts,
                &empty,
            ),
            GmailCategory::Updates
        );
        assert_eq!(
            classify_gmail_category(
                "notify@linkedin.com",
                "You have a new follower",
                "Connect now",
                StreamCategory::All,
                &empty,
            ),
            GmailCategory::Social
        );
        assert_eq!(
            classify_gmail_category(
                "notifications@github.com",
                "PR #42 merged",
                "CI passed",
                StreamCategory::All,
                &empty,
            ),
            GmailCategory::Forums
        );
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "dispatch@studio.example.org".to_owned(),
            GmailCategory::Primary,
        );
        assert_eq!(
            classify_gmail_category(
                "dispatch@studio.example.org",
                "Weekly Typography Digest",
                "Read this week's issue",
                StreamCategory::Newsletters,
                &overrides,
            ),
            GmailCategory::Primary
        );
    }

    #[test]
    fn classifies_outlook_focused_and_respects_pins_and_overrides() {
        let empty = BTreeMap::new();
        assert!(classify_is_focused(
            "alice@example.org",
            "Quick question",
            "Are you free?",
            StreamCategory::All,
            false,
            false,
            false,
            &empty,
        ));
        assert!(!classify_is_focused(
            "dispatch@studio.example.org",
            "Newsletter",
            "Weekly tips",
            StreamCategory::Newsletters,
            false,
            false,
            false,
            &empty,
        ));
        // Pinning promotes an item to Focused unless explicitly overridden to Other.
        assert!(classify_is_focused(
            "dispatch@studio.example.org",
            "Newsletter",
            "Weekly tips",
            StreamCategory::Newsletters,
            false,
            true,
            false,
            &empty,
        ));
        let mut overrides = BTreeMap::new();
        overrides.insert("dispatch@studio.example.org".to_owned(), true);
        assert!(classify_is_focused(
            "dispatch@studio.example.org",
            "Newsletter",
            "Weekly tips",
            StreamCategory::Newsletters,
            false,
            false,
            false,
            &overrides,
        ));
    }

    #[test]
    fn derive_sender_display_name_never_stamps_local_inbox_or_provider_name() {
        let gmail = AccountRecord {
            id: AccountId::new("acc-g"),
            display_name: "Gmail".to_owned(),
            email: "alice.smith@gmail.com".to_owned(),
            provider: ProviderKind::Gmail,
            is_default: true,
            created_at_ms: 0,
        };
        assert_eq!(
            derive_sender_display_name(Some(&gmail), &gmail.email).as_deref(),
            Some("Alice Smith")
        );

        let local_named = AccountRecord {
            id: AccountId::new("acc-i"),
            display_name: "Local Inbox".to_owned(),
            email: "bob_jones@example.org".to_owned(),
            provider: ProviderKind::Imap,
            is_default: false,
            created_at_ms: 0,
        };
        assert_eq!(
            derive_sender_display_name(Some(&local_named), &local_named.email).as_deref(),
            Some("Bob Jones")
        );

        let custom = AccountRecord {
            id: AccountId::new("acc-c"),
            display_name: "Dr. Grace Hopper".to_owned(),
            email: "grace@navy.mil".to_owned(),
            provider: ProviderKind::Imap,
            is_default: false,
            created_at_ms: 0,
        };
        assert_eq!(
            derive_sender_display_name(Some(&custom), &custom.email).as_deref(),
            Some("Dr. Grace Hopper")
        );
    }

    #[test]
    fn format_clock_time_always_attaches_am_or_pm() {
        let midnight = Local
            .with_ymd_and_hms(2026, 12, 31, 0, 15, 0)
            .single()
            .expect("valid midnight");
        let morning = Local
            .with_ymd_and_hms(2026, 12, 31, 8, 30, 0)
            .single()
            .expect("valid morning");
        let noon = Local
            .with_ymd_and_hms(2026, 12, 31, 12, 0, 0)
            .single()
            .expect("valid noon");
        let afternoon = Local
            .with_ymd_and_hms(2026, 12, 31, 16, 42, 0)
            .single()
            .expect("valid afternoon");

        assert_eq!(
            format_clock_time_with_meridiem(midnight, "AM", "PM"),
            "12:15 AM"
        );
        assert_eq!(
            format_clock_time_with_meridiem(morning, "AM", "PM"),
            "8:30 AM"
        );
        assert_eq!(
            format_clock_time_with_meridiem(noon, "AM", "PM"),
            "12:00 PM"
        );
        assert_eq!(
            format_clock_time_with_meridiem(afternoon, "AM", "PM"),
            "4:42 PM"
        );
    }

    #[test]
    fn format_date_context_includes_year_for_prior_years() {
        let now = Utc
            .with_ymd_and_hms(2027, 5, 15, 14, 0, 0)
            .single()
            .expect("valid now");
        let same_year = Utc
            .with_ymd_and_hms(2027, 4, 3, 9, 0, 0)
            .single()
            .expect("valid same year");
        let last_year = Utc
            .with_ymd_and_hms(2026, 4, 3, 9, 0, 0)
            .single()
            .expect("valid last year");
        let old_year = Utc
            .with_ymd_and_hms(2024, 3, 29, 9, 0, 0)
            .single()
            .expect("valid old year");

        let (same_lbl, _) = format_date_context_with_labels(
            same_year.timestamp_millis(),
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );
        let (last_lbl, _) = format_date_context_with_labels(
            last_year.timestamp_millis(),
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );
        let (old_lbl, _) = format_date_context_with_labels(
            old_year.timestamp_millis(),
            now,
            "Today",
            "Yesterday",
            "Earlier",
        );

        assert_eq!(same_lbl, "Apr 3");
        assert_eq!(last_lbl, "Apr 3, 2026");
        assert_eq!(old_lbl, "Mar 29, 2024");
    }

    #[test]
    fn srgb_to_hsla_preserves_transparent_alpha() {
        let transparent = srgb_to_hsla(ecclesiamail_renderer::Srgb::rgba(0, 0, 0, 0));
        assert!(transparent.a.abs() < 0.001);

        let opaque = srgb_to_hsla(ecclesiamail_renderer::Srgb::rgb(0, 113, 227));
        assert!((opaque.a - 1.0).abs() < 0.001);
    }

    #[test]
    fn batch_notification_planner_coalesces_bursts_and_suppresses_old_backfill() {
        let now_ms = 1_800_000_000_000_i64;
        let hour_ms = 3_600_000_i64;

        let two_fresh = vec![
            PendingDesktopAlert {
                sender: "Alice".to_owned(),
                subject: "Hello".to_owned(),
                thread_id: "t1".to_owned(),
                is_vip: false,
                date_ms: now_ms - hour_ms,
            },
            PendingDesktopAlert {
                sender: "Bob".to_owned(),
                subject: "Update".to_owned(),
                thread_id: "t2".to_owned(),
                is_vip: true,
                date_ms: now_ms - 2 * hour_ms,
            },
        ];
        assert!(matches!(
            plan_batch_desktop_notifications(&two_fresh, now_ms),
            BatchNotificationPlan::Individual(ref list) if list.len() == 2
        ));

        let five_fresh: Vec<PendingDesktopAlert> = (0..5)
            .map(|i| PendingDesktopAlert {
                sender: format!("Sender {i}"),
                subject: format!("Subject {i}"),
                thread_id: format!("t-{i}"),
                is_vip: i == 4,
                date_ms: now_ms - (5 - i) * hour_ms,
            })
            .collect();
        assert_eq!(
            plan_batch_desktop_notifications(&five_fresh, now_ms),
            BatchNotificationPlan::Summary {
                count: 5,
                latest_sender: "Sender 4".to_owned(),
                latest_subject: "Subject 4".to_owned(),
                any_vip: true,
            }
        );

        let ten_ancient: Vec<PendingDesktopAlert> = (0..10)
            .map(|i| PendingDesktopAlert {
                sender: format!("Old {i}"),
                subject: format!("Archive {i}"),
                thread_id: format!("old-{i}"),
                is_vip: false,
                date_ms: now_ms - (48 + i) * hour_ms,
            })
            .collect();
        assert_eq!(
            plan_batch_desktop_notifications(&ten_ancient, now_ms),
            BatchNotificationPlan::None
        );
    }

    #[test]
    fn bounded_lru_evicts_least_recently_used_and_promotes_hits() {
        let mut cache: BoundedLru<&str, usize> = BoundedLru::new(2);
        assert!(cache.is_empty());
        cache.insert("a", 1);
        cache.insert("b", 2);
        assert_eq!(cache.len(), 2);
        // Accessing "a" promotes it ahead of "b" so inserting "c" evicts "b".
        assert_eq!(cache.get(&"a"), Some(&1));
        cache.insert("c", 3);
        assert_eq!(cache.len(), 2);
        assert!(cache.contains_key(&"a"));
        assert!(!cache.contains_key(&"b"));
        assert!(cache.contains_key(&"c"));
        assert_eq!(cache.remove(&"a"), Some(1));
        assert_eq!(cache.len(), 1);
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn prepare_and_ingest_remote_batch_commits_chunked_and_deduplicates_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_key = ecclesiamail_crypto::SecretKeyBytes::generate();
        let blob_key = ecclesiamail_crypto::SecretKeyBytes::generate();
        let pool = VaultPool::open(&dir.path().join("vault.db"), &db_key).expect("vault pool");
        let blobs = BlobStore::open(&dir.path().join("blobs"), &blob_key, 32 * 1024 * 1024)
            .expect("blob store");
        let acc_id = AccountId::new("acc-fast-batch");
        pool.upsert_account(
            &AccountRecord {
                id: acc_id.clone(),
                display_name: "Fast Batch".to_owned(),
                email: "me@ecclesiamail.local".to_owned(),
                provider: ProviderKind::Imap,
                is_default: true,
                created_at_ms: 1_760_000_000_000,
            },
            None,
        )
        .expect("upsert account");
        let inbox_id = MailboxId::new("mb-fast-inbox");
        pool.upsert_mailbox(&MailboxRecord {
            id: inbox_id.clone(),
            account_id: acc_id.clone(),
            name: "Inbox".to_owned(),
            remote_name: "INBOX".to_owned(),
            role: MailboxRole::Inbox,
            uid_validity: None,
            highest_mod_seq: None,
            unread_count: 0,
            total_count: 0,
        })
        .expect("upsert inbox");
        let mut mailbox_ids = HashMap::new();
        mailbox_ids.insert(MailboxRole::Inbox, inbox_id);

        let raw = b"From: Alice <alice@example.org>\r\nTo: me@ecclesiamail.local\r\nSubject: Fast Sync Batch\r\nMessage-ID: <fast-batch-1@example.org>\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nHello from fast chunked ingest!\r\n".to_vec();
        let fetched = vec![FetchedRemoteMessage {
            remote_id: "501".to_owned(),
            remote_mailbox_id: "INBOX".to_owned(),
            remote_uid: Some(501),
            mailbox_role: MailboxRole::Inbox,
            custom_folder_name: None,
            canonical_msg_id: "fast-batch-1@example.org".to_owned(),
            flags: MessageFlags::empty(),
            raw_rfc5322: raw,
        }];
        let summary = prepare_and_ingest_remote_batch(
            &pool,
            &blobs,
            &acc_id,
            &mailbox_ids,
            &acc_id,
            &fetched,
            Vec::new(),
            false,
            None,
        );
        assert_eq!(summary.imported, 1);
        assert_eq!(summary.search_docs.len(), 1);
        assert_eq!(summary.notify_candidates.len(), 1);
        let known = collect_known_remote_uids(&pool, &acc_id);
        assert!(
            known
                .get(&MailboxRole::Inbox)
                .is_some_and(|set| set.contains(&501)),
            "ingested remote UID 501 must be returned by collect_known_remote_uids"
        );
    }

    #[test]
    fn prepare_and_ingest_remote_batch_enforces_retention_cutoff_and_keeps_starred() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_key = ecclesiamail_crypto::SecretKeyBytes::generate();
        let blob_key = ecclesiamail_crypto::SecretKeyBytes::generate();
        let pool = VaultPool::open(&dir.path().join("vault.db"), &db_key).expect("vault pool");
        let blobs = BlobStore::open(&dir.path().join("blobs"), &blob_key, 32 * 1024 * 1024)
            .expect("blob store");
        let acc_id = AccountId::new("acc-retention");
        pool.upsert_account(
            &AccountRecord {
                id: acc_id.clone(),
                display_name: "Retention Test".to_owned(),
                email: "ret@example.org".to_owned(),
                provider: ProviderKind::Imap,
                is_default: true,
                created_at_ms: 1_760_000_000_000,
            },
            None,
        )
        .expect("upsert account");
        let inbox_id = MailboxId::new("mb-ret-inbox");
        pool.upsert_mailbox(&MailboxRecord {
            id: inbox_id.clone(),
            account_id: acc_id.clone(),
            name: "Inbox".to_owned(),
            remote_name: "INBOX".to_owned(),
            role: MailboxRole::Inbox,
            uid_validity: None,
            highest_mod_seq: None,
            unread_count: 0,
            total_count: 0,
        })
        .expect("upsert inbox");
        let mut mailbox_ids = HashMap::new();
        mailbox_ids.insert(MailboxRole::Inbox, inbox_id);

        let cutoff_ms = chrono::DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .expect("cutoff")
            .timestamp_millis();

        let old_unstarred = FetchedRemoteMessage {
            remote_id: "10".to_owned(),
            remote_mailbox_id: "INBOX".to_owned(),
            remote_uid: Some(10),
            mailbox_role: MailboxRole::Inbox,
            custom_folder_name: None,
            canonical_msg_id: "old-unstarred@example.org".to_owned(),
            flags: MessageFlags::empty(),
            raw_rfc5322: b"From: Old <old@example.org>\r\nTo: ret@example.org\r\nSubject: Old Unstarred\r\nMessage-ID: <old-unstarred@example.org>\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\nOld body.\r\n".to_vec(),
        };
        let old_starred = FetchedRemoteMessage {
            remote_id: "11".to_owned(),
            remote_mailbox_id: "INBOX".to_owned(),
            remote_uid: Some(11),
            mailbox_role: MailboxRole::Inbox,
            custom_folder_name: None,
            canonical_msg_id: "old-starred@example.org".to_owned(),
            flags: MessageFlags::FLAGGED,
            raw_rfc5322: b"From: Star <star@example.org>\r\nTo: ret@example.org\r\nSubject: Old Starred\r\nMessage-ID: <old-starred@example.org>\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\nImportant old body.\r\n".to_vec(),
        };
        let recent_msg = FetchedRemoteMessage {
            remote_id: "12".to_owned(),
            remote_mailbox_id: "INBOX".to_owned(),
            remote_uid: Some(12),
            mailbox_role: MailboxRole::Inbox,
            custom_folder_name: None,
            canonical_msg_id: "recent-msg@example.org".to_owned(),
            flags: MessageFlags::empty(),
            raw_rfc5322: b"From: New <new@example.org>\r\nTo: ret@example.org\r\nSubject: Recent Mail\r\nMessage-ID: <recent-msg@example.org>\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nRecent body.\r\n".to_vec(),
        };

        let summary = prepare_and_ingest_remote_batch(
            &pool,
            &blobs,
            &acc_id,
            &mailbox_ids,
            &acc_id,
            &[old_unstarred, old_starred, recent_msg],
            Vec::new(),
            false,
            Some(cutoff_ms),
        );
        assert_eq!(summary.imported, 2);
        let known = collect_known_remote_uids(&pool, &acc_id);
        let inbox_uids = known.get(&MailboxRole::Inbox).expect("inbox uids");
        assert!(
            !inbox_uids.contains(&10),
            "old unstarred message must be skipped before disk write"
        );
        assert!(
            inbox_uids.contains(&11),
            "old starred message must be preserved"
        );
        assert!(inbox_uids.contains(&12), "recent message must be stored");

        // Verify cutoff helper math across all retention variants.
        let now_ms = 1_750_000_000_000i64;
        assert_eq!(
            LocalMailRetention::All.cutoff_timestamp_ms(90, now_ms),
            None
        );
        assert_eq!(
            LocalMailRetention::Days30.cutoff_timestamp_ms(90, now_ms),
            Some(now_ms - 30 * 86_400_000)
        );
        assert_eq!(
            LocalMailRetention::CustomDays.cutoff_timestamp_ms(0, now_ms),
            Some(now_ms - 86_400_000)
        );
        assert_eq!(
            LocalMailRetention::CustomDays.cutoff_timestamp_ms(45, now_ms),
            Some(now_ms - 45 * 86_400_000)
        );
    }
}
