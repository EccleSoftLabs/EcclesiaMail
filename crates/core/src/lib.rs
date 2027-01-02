//! Pure Rust domain core for EcclesiaMail.
//!
//! Contains strongly typed identifiers and domain records ([`models`]),
//! enhanced JWZ threading with Disjoint-Set Union merging ([`threading`]),
//! pre-flight RFC 5322 deliverability linting and message assembly ([`linter`]),
//! and a deterministic loop-free local automation rules engine ([`rules`]).
//!
//! This crate has zero OS, database, network, or UI dependencies.
//!
//! # Examples
//!
//! ```
//! use ecclesiamail_core::{AppIconStyle, ComposedDraft, EmailAddress, build_and_lint_rfc5322};
//!
//! let draft = ComposedDraft {
//!     from: EmailAddress::bare("alice@example.org"),
//!     to: vec![EmailAddress::bare("bob@example.org")],
//!     cc: Vec::new(),
//!     bcc: Vec::new(),
//!     reply_to: None,
//!     subject: "Quarterly update".to_owned(),
//!     body_plain: Some("Everything is on track.".to_owned()),
//!     body_html: None,
//!     in_reply_to: None,
//!     references: Vec::new(),
//!     attachments: Vec::new(),
//!     timestamp_utc: None,
//!     extra_headers: Vec::new(),
//! };
//! let linted = build_and_lint_rfc5322(&draft)?;
//! assert!(linted.raw_rfc5322.contains("Subject: Quarterly update"));
//! assert_eq!(AppIconStyle::default(), AppIconStyle::CarrierDove);
//! # Ok::<(), ecclesiamail_core::LintError>(())
//! ```

pub mod linter;
pub mod models;
pub mod rules;
pub mod threading;

pub use linter::{
    ComposedDraft, DraftAttachment, InlineImagePart, LintCode, LintError, LintSeverity,
    LintWarning, LintedMessage, MAX_REFERENCES_TAIL_IDS, RFC5322_MAX_LINE_OCTETS,
    build_and_lint_rfc5322, build_and_lint_rfc5322_with_inline,
};
pub use models::{
    AccountId, AccountRecord, AccountsBadgeFormat, AccountsHoverCardStyle, AccountsSidebarPosition,
    AdvancedThemeOverrides, AppIconStyle, AttachmentId, AttachmentMeta, BlobHash,
    BridgeTransportMode, CanonicalMessageId, ContactId, DecimalNumber, EmailAddress, EventId,
    FocusedTab, FolderSortOrder, GmailCategory, ICON_VARIANT_COUNT, InboxViewMode,
    LinkInspectorPosition, LinkInspectorStyle, LocalMailRetention, MailboxId, MailboxLink,
    MailboxRecord, MailboxRole, MessageFlags, MessageId, MessageRecord, MutationId, ParseEnumError,
    ProviderBrand, ProviderKind, ReadingWidthMode, RichFormatGlyphStyle, RichToolbarStyle, RuleId,
    SenderDecision, SidebarAlias, SidebarColor, SidebarLabel, StreamCategory, SyncMode, ThreadId,
    ThreadSummary, UiControlHeight, UiDensity, UiIconPack, UiMenuAccent, UiMenuStyle, UiRadius,
    UiStyle,
};
pub use rules::{
    AutomationEngine, MAX_RULES_PER_EVALUATION, Rule, RuleAction, RuleCondition, RuleEvalOutcome,
    RuleMatchMode,
};
pub use threading::{
    DisjointSet, SUBJECT_MERGE_WINDOW_MS, ThreadCluster, ThreadGraph, ThreadNode, ThreadableHeader,
    canonical_message_id, normalize_subject,
};
