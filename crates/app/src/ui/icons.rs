//! Consistent 1.5px-stroke geometric SVG icon library for EcclesiaMail.
//!
//! Every GUI icon across the application renders as a crisp native NSH vector `svg(...)` using
//! `stroke="currentColor"` / `fill="currentColor"` bound to reactive theme tokens (never hardcoded
//! white pixels, never text glyphs like `▾ › ✕ ☰`, never emoji).

use std::sync::OnceLock;

use ecclesiamail_core::{SidebarColor, UiIconPack};
use kubai_icons_nsh::{
    LayeredVariant, LineVariant, duotone, duotone_icon, layered, layered_icon, line, line_icon,
};
use nsh_core::element::{ImageSrc, svg};
use nsh_core::prelude::*;

use crate::state::AppStore;

/// Calibrated Light/Dark semantic color for user-selectable [`SidebarColor`] swatches (used by
/// custom folders, labels, and colored sidebar section `+` / sort buttons).
///
/// Light Mode uses balanced `0.42` lightness so icon edges remain crisp without looking heavy.
#[must_use]
pub fn sidebar_color_adaptive(c: SidebarColor) -> AdaptiveColor {
    let pair = |h_deg: f32, s_light: f32, l_light: f32, s_dark: f32, l_dark: f32| {
        let h = h_deg / 360.0;
        AdaptiveColor::new(hsla(h, s_light, l_light, 1.0), hsla(h, s_dark, l_dark, 1.0))
    };
    match c {
        SidebarColor::Blue => pair(212.0, 0.90, 0.42, 0.90, 0.64),
        SidebarColor::Emerald => pair(152.0, 0.74, 0.38, 0.72, 0.56),
        SidebarColor::Amber => pair(35.0, 0.92, 0.42, 0.92, 0.62),
        SidebarColor::Crimson => pair(354.0, 0.84, 0.44, 0.82, 0.66),
        SidebarColor::Violet => pair(262.0, 0.80, 0.46, 0.80, 0.70),
        SidebarColor::Cyan => pair(188.0, 0.78, 0.38, 0.76, 0.58),
        SidebarColor::Rose => pair(330.0, 0.80, 0.44, 0.78, 0.66),
        SidebarColor::Slate => pair(220.0, 0.28, 0.42, 0.24, 0.66),
    }
}

/// Vibrant semantic category color for each [`UiIcon`] when **Colored icons** is enabled,
/// calibrated around `L = 0.42` in Light Mode for clean edge visibility without heavy rims.
#[must_use]
pub fn semantic_icon_color(kind: UiIcon) -> AdaptiveColor {
    let pair = |h_deg: f32, s_light: f32, l_light: f32, s_dark: f32, l_dark: f32| {
        let h = h_deg / 360.0;
        AdaptiveColor::new(hsla(h, s_light, l_light, 1.0), hsla(h, s_dark, l_dark, 1.0))
    };
    match kind {
        // Primary mail & layout: crisp Azure Blue
        UiIcon::Inbox
        | UiIcon::Mail
        | UiIcon::Layers
        | UiIcon::Columns
        | UiIcon::PanelBottom
        | UiIcon::LayoutGrid => pair(212.0, 0.90, 0.42, 0.90, 0.64),
        // Outbound, verified, security & protection: vivid Emerald Green
        UiIcon::Send
        | UiIcon::AtSign
        | UiIcon::Check
        | UiIcon::CheckSquare
        | UiIcon::ShieldCheck
        | UiIcon::Shield
        | UiIcon::UserCheck
        | UiIcon::Save
        | UiIcon::Lock => pair(152.0, 0.74, 0.38, 0.72, 0.56),
        // Drafts, favorites, daytime & schedule: warm Amber Gold
        UiIcon::Star
        | UiIcon::StarFilled
        | UiIcon::Pin
        | UiIcon::Bookmark
        | UiIcon::Zap
        | UiIcon::Draft
        | UiIcon::Compose
        | UiIcon::Sun
        | UiIcon::Clock
        | UiIcon::Bell => pair(35.0, 0.92, 0.42, 0.92, 0.62),
        // Calendar, AI, shortcuts & crypto keys: vibrant Royal Violet
        UiIcon::Calendar | UiIcon::Sparkles | UiIcon::Command | UiIcon::Moon | UiIcon::Key => {
            pair(262.0, 0.80, 0.46, 0.80, 0.70)
        }
        // Folders, archive & package updates: crisp Teal / Cyan
        UiIcon::Archive
        | UiIcon::Folder
        | UiIcon::FolderOpen
        | UiIcon::FolderPlus
        | UiIcon::Package
        | UiIcon::Download
        | UiIcon::Upload => pair(188.0, 0.78, 0.38, 0.76, 0.58),
        // Trash, spam, alerts & warnings: crisp Crimson Red
        UiIcon::Trash
        | UiIcon::AlertOctagon
        | UiIcon::AlertTriangle
        | UiIcon::ShieldAlert
        | UiIcon::UserX
        | UiIcon::WifiOff
        | UiIcon::BellOff => pair(354.0, 0.84, 0.44, 0.82, 0.66),
        // People, reading, attachments, info & links: bright Cobalt / Sky Blue
        UiIcon::Users
        | UiIcon::BookOpen
        | UiIcon::Info
        | UiIcon::HelpCircle
        | UiIcon::Link
        | UiIcon::ExternalLink
        | UiIcon::Paperclip
        | UiIcon::FileText
        | UiIcon::Copy
        | UiIcon::Reply
        | UiIcon::ReplyAll
        | UiIcon::Forward => pair(201.0, 0.86, 0.41, 0.86, 0.63),
        // Rules, collaboration, newsletters & tags: warm Tangerine / Burnt Orange
        UiIcon::Sliders
        | UiIcon::Filter
        | UiIcon::MessageSquare
        | UiIcon::Tag
        | UiIcon::MailOpen
        | UiIcon::Undo => pair(20.0, 0.88, 0.43, 0.88, 0.64),
        // System utilities, settings & navigation controls: balanced Indigo-Slate
        UiIcon::Settings
        | UiIcon::Search
        | UiIcon::Refresh
        | UiIcon::Printer
        | UiIcon::Code
        | UiIcon::Sidebar
        | UiIcon::Menu
        | UiIcon::Eye
        | UiIcon::EyeOff
        | UiIcon::Sort
        | UiIcon::GitBranch
        | UiIcon::Minimize
        | UiIcon::Maximize
        | UiIcon::Plus
        | UiIcon::Minus
        | UiIcon::Close
        | UiIcon::ChevronUp
        | UiIcon::ChevronDown
        | UiIcon::ChevronRight
        | UiIcon::MoreHorizontal
        | UiIcon::ArrowLeft
        | UiIcon::ArrowRight => pair(224.0, 0.46, 0.42, 0.44, 0.68),
    }
}

/// Every geometric vector icon used across the EcclesiaMail shell and feature surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiIcon {
    /// Primary inbox tray.
    Inbox,
    /// Outbound sent arrow.
    Send,
    /// Draft document.
    Draft,
    /// Archive box.
    Archive,
    /// Delete trash bin.
    Trash,
    /// Shield with alert indicator (Privacy Shield warning).
    ShieldAlert,
    /// Shield with verified check (Privacy Shield clean).
    ShieldCheck,
    /// Sender Gate screening shield.
    Shield,
    /// Unfilled star.
    Star,
    /// Solid star.
    StarFilled,
    /// Unread closed envelope.
    Mail,
    /// Read open envelope.
    MailOpen,
    /// Calendar agenda.
    Calendar,
    /// Contacts & Dossier.
    Users,
    /// Visual Rules sliders.
    Sliders,
    /// Team Notes & Live Shared Drafting bubble.
    MessageSquare,
    /// Settings gear.
    Settings,
    /// Vault search magnifier.
    Search,
    /// Add / Plus.
    Plus,
    /// Decrease / Minus.
    Minus,
    /// Compose pen.
    Compose,
    /// Reply arrow.
    Reply,
    /// Reply-all double arrow.
    ReplyAll,
    /// Forward arrow.
    Forward,
    /// Undo curved arrow.
    Undo,
    /// Light canvas sun.
    Sun,
    /// Dark canvas moon.
    Moon,
    /// Mode B Editorial Reader open book.
    BookOpen,
    /// Mode A Structured Grid layout.
    LayoutGrid,
    /// HTTPS / Encryption padlock.
    Lock,
    /// Warning triangle for HTTP / Homograph / Linter warnings.
    AlertTriangle,
    /// Hyperlink chain.
    Link,
    /// Open external URL arrow.
    ExternalLink,
    /// Copy to clipboard.
    Copy,
    /// Confirmation checkmark.
    Check,
    /// Close cross.
    Close,
    /// Dropdown chevron down.
    ChevronDown,
    /// Submenu / disclosure chevron right.
    ChevronRight,
    /// Application menu bars.
    Menu,
    /// Sidebar rail toggle.
    Sidebar,
    /// Attachment paperclip.
    Paperclip,
    /// Send Later / Schedule clock.
    Clock,
    /// Sovereign Intelligence / Smart Send indicator.
    Sparkles,
    /// Command palette glyph.
    Command,
    /// Import / Download.
    Download,
    /// Export / Upload.
    Upload,
    /// Signed Packs cryptographic key.
    Key,
    /// Sender Gate approve user.
    UserCheck,
    /// Sender Gate block user.
    UserX,
    /// Refresh / Check mail.
    Refresh,
    /// Print document.
    Printer,
    /// Raw RFC 5322 source / headers inspector.
    Code,
    /// Offline / disconnected indicator.
    WifiOff,
    /// Save file to disk.
    Save,
    /// Bulk multi-select checkbox.
    CheckSquare,
    /// Open folder / file picker.
    FolderOpen,
    /// Closed custom folder.
    Folder,
    /// Create new folder.
    FolderPlus,
    /// Horizontal ellipsis overflow menu.
    MoreHorizontal,
    /// Back arrow navigation.
    ArrowLeft,
    /// Forward / transition arrow indicator.
    ArrowRight,
    /// Contextual help circle.
    HelpCircle,
    /// Spam / stop octagon alert.
    AlertOctagon,
    /// Notifications bell enabled.
    Bell,
    /// Notifications bell muted / quiet hours.
    BellOff,
    /// Minimize panel or composer.
    Minimize,
    /// Maximize / pop-out panel or composer.
    Maximize,
    /// Label / folder tag.
    Tag,
    /// Right split reading pane columns.
    Columns,
    /// Bottom split reading pane panel.
    PanelBottom,
    /// Hide reading pane / eye off.
    EyeOff,
    /// Document / attachment file text.
    FileText,
    /// Informational circle (About, version & status info).
    Info,
    /// Source repository branch / releases indicator.
    GitBranch,
    /// Software package / installer release indicator.
    Package,
    /// Upward disclosure chevron (`Less` collapse indicator).
    ChevronUp,
    /// Sort order indicator (manual / A-Z / Z-A).
    Sort,
    /// Email alias `@` glyph.
    AtSign,
    /// Stacked layers (`All mail` aggregate view).
    Layers,
    /// Visible eye (restore hidden sidebar items or sections).
    Eye,
    /// Pin conversation to top of Inbox (Outlook-style pinning).
    Pin,
    /// Important marker / bookmark badge (Gmail-style importance).
    Bookmark,
    /// Inbox mode / rule filter funnel.
    Filter,
    /// Quick Sweep / instant sender automation bolt.
    Zap,
}

impl UiIcon {
    /// Total number of registered icons.
    const COUNT: usize = 84;

    const fn index(self) -> usize {
        match self {
            Self::Inbox => 0,
            Self::Send => 1,
            Self::Draft => 2,
            Self::Archive => 3,
            Self::Trash => 4,
            Self::ShieldAlert => 5,
            Self::ShieldCheck => 6,
            Self::Shield => 7,
            Self::Star => 8,
            Self::StarFilled => 9,
            Self::Mail => 10,
            Self::MailOpen => 11,
            Self::Calendar => 12,
            Self::Users => 13,
            Self::Sliders => 14,
            Self::MessageSquare => 15,
            Self::Settings => 16,
            Self::Search => 17,
            Self::Plus => 18,
            Self::Minus => 19,
            Self::Compose => 20,
            Self::Reply => 21,
            Self::ReplyAll => 22,
            Self::Forward => 23,
            Self::Undo => 24,
            Self::Sun => 25,
            Self::Moon => 26,
            Self::BookOpen => 27,
            Self::LayoutGrid => 28,
            Self::Lock => 29,
            Self::AlertTriangle => 30,
            Self::Link => 31,
            Self::ExternalLink => 32,
            Self::Copy => 33,
            Self::Check => 34,
            Self::Close => 35,
            Self::ChevronDown => 36,
            Self::ChevronRight => 37,
            Self::Menu => 38,
            Self::Sidebar => 39,
            Self::Paperclip => 40,
            Self::Clock => 41,
            Self::Sparkles => 42,
            Self::Command => 43,
            Self::Download => 44,
            Self::Upload => 45,
            Self::Key => 46,
            Self::UserCheck => 47,
            Self::UserX => 48,
            Self::Refresh => 49,
            Self::Printer => 50,
            Self::Code => 51,
            Self::WifiOff => 52,
            Self::Save => 53,
            Self::CheckSquare => 54,
            Self::FolderOpen => 55,
            Self::Folder => 56,
            Self::FolderPlus => 57,
            Self::MoreHorizontal => 58,
            Self::ArrowLeft => 59,
            Self::HelpCircle => 60,
            Self::AlertOctagon => 61,
            Self::Bell => 62,
            Self::BellOff => 63,
            Self::Minimize => 64,
            Self::Maximize => 65,
            Self::Tag => 66,
            Self::Columns => 67,
            Self::PanelBottom => 68,
            Self::EyeOff => 69,
            Self::FileText => 70,
            Self::Info => 71,
            Self::GitBranch => 72,
            Self::Package => 73,
            Self::ArrowRight => 74,
            Self::ChevronUp => 75,
            Self::Sort => 76,
            Self::AtSign => 77,
            Self::Layers => 78,
            Self::Eye => 79,
            Self::Pin => 80,
            Self::Bookmark => 81,
            Self::Filter => 82,
            Self::Zap => 83,
        }
    }

    const fn path_markup(self) -> &'static str {
        match self {
            Self::Inbox => {
                r#"<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>"#
            }
            Self::Send => r#"<path d="M22 2 11 13"/><path d="M22 2 15 22 11 13 2 9 22 2z"/>"#,
            Self::Draft => {
                r#"<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>"#
            }
            Self::Archive => {
                r#"<rect x="2" y="4" width="20" height="5" rx="1"/><path d="M4 9v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9"/><path d="M10 13h4"/>"#
            }
            Self::Trash => {
                r#"<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>"#
            }
            Self::ShieldAlert => {
                r#"<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>"#
            }
            Self::ShieldCheck => {
                r#"<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>"#
            }
            Self::Shield => r#"<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>"#,
            Self::Star => {
                r#"<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>"#
            }
            Self::StarFilled => {
                r#"<polygon fill="currentColor" points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>"#
            }
            Self::Mail => {
                r#"<rect x="2" y="4" width="20" height="16" rx="2"/><polyline points="22 6 12 13 2 6"/>"#
            }
            Self::MailOpen => {
                r#"<path d="M21.2 8.4c.5.38.8.97.8 1.6v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V10a2 2 0 0 1 .8-1.6l8-6a2 2 0 0 1 2.4 0l8 6Z"/><path d="m22 10-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 10"/>"#
            }
            Self::Calendar => {
                r#"<rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>"#
            }
            Self::Users => {
                r#"<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>"#
            }
            Self::Sliders => {
                r#"<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="2" y1="14" x2="6" y2="14"/><line x1="10" y1="8" x2="14" y2="8"/><line x1="18" y1="16" x2="22" y2="16"/>"#
            }
            Self::MessageSquare => {
                r#"<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>"#
            }
            Self::Settings => {
                r#"<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>"#
            }
            Self::Search => {
                r#"<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>"#
            }
            Self::Plus => {
                r#"<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>"#
            }
            Self::Minus => r#"<line x1="5" y1="12" x2="19" y2="12"/>"#,
            Self::Compose => {
                r#"<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>"#
            }
            Self::Reply => {
                r#"<polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/>"#
            }
            Self::ReplyAll => {
                r#"<polyline points="7 17 2 12 7 7"/><polyline points="12 17 7 12 12 7"/><path d="M22 18v-2a4 4 0 0 0-4-4H7"/>"#
            }
            Self::Forward => {
                r#"<polyline points="15 17 20 12 15 7"/><path d="M4 18v-2a4 4 0 0 1 4-4h12"/>"#
            }
            Self::Undo => {
                r#"<path d="M3 7v6h6"/><path d="M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13"/>"#
            }
            Self::Sun => {
                r#"<circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="6.34" y1="17.66" x2="4.93" y2="19.07"/><line x1="19.07" y1="4.93" x2="17.66" y2="6.34"/>"#
            }
            Self::Moon => r#"<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>"#,
            Self::BookOpen => {
                r#"<path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>"#
            }
            Self::LayoutGrid => {
                r#"<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>"#
            }
            Self::Lock => {
                r#"<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#
            }
            Self::AlertTriangle => {
                r#"<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>"#
            }
            Self::Link => {
                r#"<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>"#
            }
            Self::ExternalLink => {
                r#"<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>"#
            }
            Self::Copy => {
                r#"<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>"#
            }
            Self::Check => r#"<polyline points="20 6 9 17 4 12"/>"#,
            Self::Close => {
                r#"<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>"#
            }
            Self::ChevronDown => r#"<polyline points="6 9 12 15 18 9"/>"#,
            Self::ChevronRight => r#"<polyline points="9 18 15 12 9 6"/>"#,
            Self::Menu => {
                r#"<line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/>"#
            }
            Self::Sidebar => {
                r#"<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/>"#
            }
            Self::Paperclip => {
                r#"<path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/>"#
            }
            Self::Clock => {
                r#"<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>"#
            }
            Self::Sparkles => {
                r#"<path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3z"/>"#
            }
            Self::Command => {
                r#"<path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z"/>"#
            }
            Self::Download => {
                r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>"#
            }
            Self::Upload => {
                r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>"#
            }
            Self::Key => {
                r#"<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>"#
            }
            Self::UserCheck => {
                r#"<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><polyline points="16 11 18 13 22 9"/>"#
            }
            Self::UserX => {
                r#"<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="17" y1="8" x2="22" y2="13"/><line x1="22" y1="8" x2="17" y2="13"/>"#
            }
            Self::Refresh => {
                r#"<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>"#
            }
            Self::Printer => {
                r#"<polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/>"#
            }
            Self::Code => {
                r#"<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>"#
            }
            Self::WifiOff => {
                r#"<line x1="2" y1="2" x2="22" y2="22"/><path d="M8.5 16.5a5 5 0 0 1 7 0"/><path d="M2 8.82a15 15 0 0 1 4.17-2.65"/><path d="M10.66 5c4.01-.36 8.14.9 11.34 3.76"/><path d="M16.85 11.25a10 10 0 0 1 2.22 1.68"/><path d="M5 12.859a10 10 0 0 1 5.17-2.69"/><line x1="12" y1="20" x2="12.01" y2="20"/>"#
            }
            Self::Save => {
                r#"<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>"#
            }
            Self::CheckSquare => {
                r#"<polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>"#
            }
            Self::FolderOpen => {
                r#"<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>"#
            }
            Self::Folder => {
                r#"<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2z"/>"#
            }
            Self::FolderPlus => {
                r#"<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2z"/><line x1="12" y1="10" x2="12" y2="16"/><line x1="9" y1="13" x2="15" y2="13"/>"#
            }
            Self::MoreHorizontal => {
                r#"<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>"#
            }
            Self::ArrowLeft => {
                r#"<line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/>"#
            }
            Self::ArrowRight => {
                r#"<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>"#
            }
            Self::HelpCircle => {
                r#"<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>"#
            }
            Self::AlertOctagon => {
                r#"<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>"#
            }
            Self::Bell => {
                r#"<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>"#
            }
            Self::BellOff => {
                r#"<path d="M13.73 21a2 2 0 0 1-3.46 0"/><path d="M18.63 13A17.89 17.89 0 0 1 18 8"/><path d="M6.26 6.26A5.86 5.86 0 0 0 6 8c0 7-3 9-3 9h14"/><path d="M18 8a6 6 0 0 0-9.33-5"/><line x1="1" y1="1" x2="23" y2="23"/>"#
            }
            Self::Minimize => {
                r#"<polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" y1="10" x2="21" y2="3"/><line x1="3" y1="21" x2="10" y2="14"/>"#
            }
            Self::Maximize => {
                r#"<polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/>"#
            }
            Self::Tag => {
                r#"<path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/>"#
            }
            Self::Columns => {
                r#"<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="12" y1="3" x2="12" y2="21"/>"#
            }
            Self::PanelBottom => {
                r#"<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="15" x2="21" y2="15"/>"#
            }
            Self::EyeOff => {
                r#"<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/>"#
            }
            Self::FileText => {
                r#"<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><line x1="10" y1="9" x2="8" y2="9"/>"#
            }
            Self::Info => {
                r#"<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>"#
            }
            Self::GitBranch => {
                r#"<line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>"#
            }
            Self::Package => {
                r#"<path d="M16.5 9.4 7.55 4.24"/><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.29 7 12 12 20.71 7"/><line x1="12" y1="22" x2="12" y2="12"/>"#
            }
            Self::ChevronUp => r#"<polyline points="18 15 12 9 6 15"/>"#,
            Self::Sort => {
                r#"<path d="M3 6h14"/><path d="M3 12h10"/><path d="M3 18h6"/><path d="m17 16 3 3 3-3"/><path d="M20 8v11"/>"#
            }
            Self::AtSign => {
                r#"<circle cx="12" cy="12" r="4"/><path d="M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8"/>"#
            }
            Self::Layers => {
                r#"<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>"#
            }
            Self::Eye => {
                r#"<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>"#
            }
            Self::Pin => {
                r#"<line x1="12" y1="17" x2="12" y2="22"/><path d="M5 17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24Z"/>"#
            }
            Self::Bookmark => r#"<path d="m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z"/>"#,
            Self::Filter => r#"<polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>"#,
            Self::Zap => r#"<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>"#,
        }
    }

    /// Maps this icon to its exact Kubai Line vector icon (`kubai-icons-nsh`).
    #[must_use]
    pub fn kubai_line(self) -> &'static line::Icon {
        match self {
            Self::Inbox => line::inbox(),
            Self::Send => line::send(),
            Self::Draft => line::file_text(),
            Self::Archive => line::archive(),
            Self::Trash => line::trash(),
            Self::ShieldAlert => line::shield_alert(),
            Self::ShieldCheck => line::shield_check(),
            Self::Shield => line::shield(),
            Self::Star | Self::StarFilled => line::star(),
            Self::Mail => line::mail(),
            Self::MailOpen => line::mail_open(),
            Self::Calendar => line::calendar(),
            Self::Users => line::users(),
            Self::Sliders => line::sliders_vertical(),
            Self::MessageSquare => line::message_square(),
            Self::Settings => line::settings(),
            Self::Search => line::search(),
            Self::Plus => line::plus(),
            Self::Minus => line::minus(),
            Self::Compose => line::square_pen(),
            Self::Reply => line::reply(),
            Self::ReplyAll => line::reply_all(),
            Self::Forward => line::forward(),
            Self::Undo => line::undo_2(),
            Self::Sun => line::sun(),
            Self::Moon => line::moon(),
            Self::BookOpen => line::book_open(),
            Self::LayoutGrid => line::layout_grid(),
            Self::Lock => line::lock(),
            Self::AlertTriangle => line::triangle_alert(),
            Self::Link => line::link(),
            Self::ExternalLink => line::external_link(),
            Self::Copy => line::copy(),
            Self::Check => line::check(),
            Self::Close => line::x(),
            Self::ChevronDown => line::chevron_down(),
            Self::ChevronRight => line::chevron_right(),
            Self::Menu => line::menu(),
            Self::Sidebar => line::sidebar(),
            Self::Paperclip => line::paperclip(),
            Self::Clock => line::clock(),
            Self::Sparkles => line::sparkles(),
            Self::Command => line::command(),
            Self::Download => line::download(),
            Self::Upload => line::upload(),
            Self::Key => line::key_round(),
            Self::UserCheck => line::user_check(),
            Self::UserX => line::user_x(),
            Self::Refresh => line::rotate_cw(),
            Self::Printer => line::printer(),
            Self::Code => line::code(),
            Self::WifiOff => line::wifi_off(),
            Self::Save => line::save(),
            Self::CheckSquare => line::list_checks(),
            Self::FolderOpen => line::folder_open(),
            Self::Folder => line::folder(),
            Self::FolderPlus => line::folder_plus(),
            Self::MoreHorizontal => line::more_horizontal(),
            Self::ArrowLeft => line::arrow_left(),
            Self::ArrowRight => line::arrow_right(),
            Self::HelpCircle => line::circle_help(),
            Self::AlertOctagon => line::octagon_alert(),
            Self::Bell => line::bell(),
            Self::BellOff => line::bell_off(),
            Self::Minimize => line::minimize(),
            Self::Maximize => line::maximize(),
            Self::Tag => line::tag(),
            Self::Columns => line::columns_2(),
            Self::PanelBottom => line::panel_bottom(),
            Self::EyeOff => line::eye_off(),
            Self::FileText => line::file_text(),
            Self::Info => line::info(),
            Self::GitBranch => line::git_branch(),
            Self::Package => line::package(),
            Self::ChevronUp => line::chevron_up(),
            Self::Sort => line::sort(),
            Self::AtSign => line::at_sign(),
            Self::Layers => line::layers(),
            Self::Eye => line::eye(),
            Self::Pin => line::pin(),
            Self::Bookmark => line::bookmark(),
            Self::Filter => line::filter(),
            Self::Zap => line::zap(),
        }
    }

    /// Maps this icon to its Kubai Duotone vector icon (`kubai-icons-nsh`).
    #[must_use]
    pub fn kubai_duotone(self) -> &'static duotone::Icon {
        match self {
            Self::Inbox => duotone::inbox(),
            Self::Send => duotone::send(),
            Self::Draft => duotone::file_text(),
            Self::Archive => duotone::archive(),
            Self::Trash => duotone::trash(),
            Self::ShieldAlert => duotone::shield_alert(),
            Self::ShieldCheck | Self::Shield => duotone::shield(),
            Self::Star | Self::StarFilled => duotone::star(),
            Self::Mail | Self::MailOpen => duotone::mail(),
            Self::Calendar => duotone::calendar(),
            Self::Users => duotone::users(),
            Self::Sliders => duotone::sliders_vertical(),
            Self::MessageSquare => duotone::message_square(),
            Self::Settings => duotone::settings(),
            Self::Search => duotone::search(),
            Self::Plus => duotone::circle_plus(),
            Self::Minus => duotone::circle_minus(),
            Self::Compose => duotone::square_pen(),
            Self::Reply | Self::ReplyAll => duotone::reply(),
            Self::Forward => duotone::forward(),
            Self::Undo => duotone::undo(),
            Self::Sun => duotone::sun(),
            Self::Moon => duotone::moon(),
            Self::BookOpen => duotone::book_open(),
            Self::LayoutGrid => duotone::layout_grid(),
            Self::Lock => duotone::lock(),
            Self::AlertTriangle => duotone::triangle_alert(),
            Self::Link => duotone::link(),
            Self::ExternalLink => duotone::external_link(),
            Self::Copy => duotone::copy(),
            Self::Check => duotone::circle_check(),
            Self::Close => duotone::circle_x(),
            Self::ChevronDown => duotone::circle_chevron_down(),
            Self::ChevronRight => duotone::circle_chevron_right(),
            Self::Menu => duotone::menu(),
            Self::Sidebar => duotone::sidebar(),
            Self::Paperclip => duotone::pin(),
            Self::Clock => duotone::clock(),
            Self::Sparkles => duotone::sparkles(),
            Self::Command => duotone::command(),
            Self::Download => duotone::download(),
            Self::Upload => duotone::upload(),
            Self::Key => duotone::key_round(),
            Self::UserCheck => duotone::user_check(),
            Self::UserX => duotone::user_minus(),
            Self::Refresh => duotone::rotate_cw(),
            Self::Printer => duotone::printer(),
            Self::Code => duotone::code(),
            Self::WifiOff => duotone::wifi_off(),
            Self::Save => duotone::save(),
            Self::CheckSquare => duotone::list_checks(),
            Self::FolderOpen => duotone::folder_open(),
            Self::Folder => duotone::folder(),
            Self::FolderPlus => duotone::folder_plus(),
            Self::MoreHorizontal => duotone::more_horizontal(),
            Self::ArrowLeft => duotone::circle_arrow_left(),
            Self::ArrowRight => duotone::circle_arrow_right(),
            Self::HelpCircle => duotone::circle_help(),
            Self::AlertOctagon => duotone::octagon_alert(),
            Self::Bell => duotone::bell(),
            Self::BellOff => duotone::bell_off(),
            Self::Minimize => duotone::minimize(),
            Self::Maximize => duotone::maximize(),
            Self::Tag => duotone::tag(),
            Self::Columns => duotone::panel_right(),
            Self::PanelBottom => duotone::panel_bottom(),
            Self::EyeOff => duotone::eye_off(),
            Self::FileText => duotone::file_text(),
            Self::Info => duotone::info(),
            Self::GitBranch => duotone::git_branch(),
            Self::Package => duotone::package(),
            Self::ChevronUp => duotone::circle_arrow_up(),
            Self::Sort => duotone::sort(),
            Self::AtSign => duotone::at_sign(),
            Self::Layers => duotone::layers(),
            Self::Eye => duotone::eye(),
            Self::Pin => duotone::pin(),
            Self::Bookmark => duotone::bookmark(),
            Self::Filter => duotone::filter(),
            Self::Zap => duotone::zap(),
        }
    }

    /// Maps this icon to its Kubai Layered vector icon (`kubai-icons-nsh`).
    #[must_use]
    pub fn kubai_layered(self) -> &'static layered::Icon {
        match self {
            Self::Inbox => layered::inbox(),
            Self::Send => layered::send(),
            Self::Draft => layered::file_text(),
            Self::Archive => layered::archive(),
            Self::Trash => layered::trash(),
            Self::ShieldAlert => layered::shield_alert(),
            Self::ShieldCheck => layered::shield_check(),
            Self::Shield => layered::shield(),
            Self::Star | Self::StarFilled => layered::star(),
            Self::Mail => layered::mail(),
            Self::MailOpen => layered::mail_open(),
            Self::Calendar => layered::calendar(),
            Self::Users => layered::users(),
            Self::Sliders => layered::sliders(),
            Self::MessageSquare => layered::message_square(),
            Self::Settings => layered::settings(),
            Self::Search => layered::search(),
            Self::Plus => layered::circle_plus(),
            Self::Minus => layered::circle_minus(),
            Self::Compose => layered::pencil(),
            Self::Reply | Self::ReplyAll => layered::reply(),
            Self::Forward => layered::redo(),
            Self::Undo => layered::undo(),
            Self::Sun => layered::sun(),
            Self::Moon => layered::moon(),
            Self::BookOpen => layered::book_open(),
            Self::LayoutGrid => layered::grid(),
            Self::Lock => layered::lock(),
            Self::AlertTriangle => layered::triangle_alert(),
            Self::Link => layered::link(),
            Self::ExternalLink => layered::external_link(),
            Self::Copy => layered::copy(),
            Self::Check => layered::circle_check(),
            Self::Close => layered::circle_x(),
            Self::ChevronDown => layered::chevron_down(),
            Self::ChevronRight => layered::chevron_right(),
            Self::Menu => layered::menu(),
            Self::Sidebar => layered::sidebar(),
            Self::Paperclip => layered::paperclip(),
            Self::Clock => layered::clock(),
            Self::Sparkles => layered::sparkles(),
            Self::Command => layered::command(),
            Self::Download => layered::download(),
            Self::Upload => layered::export(),
            Self::Key => layered::key_round(),
            Self::UserCheck => layered::user_check(),
            Self::UserX => layered::user_x(),
            Self::Refresh => layered::rotate_cw(),
            Self::Printer => layered::printer(),
            Self::Code => layered::code(),
            Self::WifiOff => layered::wifi_off(),
            Self::Save => layered::save(),
            Self::CheckSquare => layered::list_checks(),
            Self::FolderOpen => layered::folder_open(),
            Self::Folder => layered::folder(),
            Self::FolderPlus => layered::folder_plus(),
            Self::MoreHorizontal => layered::more_horizontal(),
            Self::ArrowLeft => layered::arrow_left(),
            Self::ArrowRight => layered::arrow_right(),
            Self::HelpCircle => layered::circle_help(),
            Self::AlertOctagon => layered::shield_alert(),
            Self::Bell => layered::bell(),
            Self::BellOff => layered::bell_off(),
            Self::Minimize => layered::minimize(),
            Self::Maximize => layered::maximize(),
            Self::Tag => layered::tag(),
            Self::Columns => layered::split_view(),
            Self::PanelBottom => layered::panel_bottom(),
            Self::EyeOff => layered::eye_off(),
            Self::FileText => layered::file_text(),
            Self::Info => layered::info(),
            Self::GitBranch => layered::git_branch(),
            Self::Package => layered::package(),
            Self::ChevronUp => layered::chevron_up(),
            Self::Sort => layered::sort(),
            Self::AtSign => layered::at_sign(),
            Self::Layers => layered::layers(),
            Self::Eye => layered::eye(),
            Self::Pin => layered::pin(),
            Self::Bookmark => layered::bookmark(),
            Self::Filter => layered::filter(),
            Self::Zap => layered::zap(),
        }
    }

    /// Returns the cached `ImageSrc` vector markup using `stroke="currentColor"` with balanced
    /// strokes (`1.75 px` in Light Mode and `1.65 px` in Dark Mode).
    #[must_use]
    pub fn svg_source_for_mode(self, light_mode: bool) -> ImageSrc {
        static CACHE_LIGHT: [OnceLock<ImageSrc>; UiIcon::COUNT] =
            [const { OnceLock::new() }; UiIcon::COUNT];
        static CACHE_DARK: [OnceLock<ImageSrc>; UiIcon::COUNT] =
            [const { OnceLock::new() }; UiIcon::COUNT];
        let slot = self.index();
        if light_mode {
            CACHE_LIGHT[slot]
                .get_or_init(|| {
                    let markup = format!(
                        r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">{}</svg>"#,
                        self.path_markup()
                    );
                    ImageSrc::svg_markup(&markup)
                })
                .clone()
        } else {
            CACHE_DARK[slot]
                .get_or_init(|| {
                    let markup = format!(
                        r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">{}</svg>"#,
                        self.path_markup()
                    );
                    ImageSrc::svg_markup(&markup)
                })
                .clone()
        }
    }

    /// Returns the cached `ImageSrc` vector markup using `stroke="currentColor"` (Light-calibrated
    /// stroke by default).
    #[must_use]
    pub fn svg_source(self) -> ImageSrc {
        self.svg_source_for_mode(true)
    }
}

/// Computes the optically normalized icon size for `pack` and `kind`.
///
/// Both **Kubai Duotone** and **Kubai Layered** wrap navigation arrows, disclosure chevrons,
/// `Sort`, `+`, and `-` inside circular or squircle badges, making them read noticeably smaller
/// than open-stroke glyphs at compact sizes. Normalizing BOTH badge packs consistently keeps
/// icon proportions steady when switching between icon styles.
#[must_use]
fn effective_icon_size(pack: UiIconPack, kind: UiIcon, requested_pt: f32) -> f32 {
    let is_compact_nav_glyph = matches!(
        kind,
        UiIcon::ChevronDown
            | UiIcon::ChevronUp
            | UiIcon::ChevronRight
            | UiIcon::ArrowLeft
            | UiIcon::ArrowRight
            | UiIcon::Sort
            | UiIcon::Plus
            | UiIcon::Minus
    );
    if !is_compact_nav_glyph {
        return requested_pt;
    }
    match pack {
        UiIconPack::KubaiDuotone | UiIconPack::KubaiLayered => {
            if requested_pt <= 14.0 {
                (requested_pt * 1.25).min(18.0)
            } else if requested_pt <= 18.5 {
                (requested_pt * 1.62).min(26.0)
            } else {
                requested_pt
            }
        }
        UiIconPack::Classic | UiIconPack::KubaiLine => {
            if requested_pt >= 22.0 {
                // Open-stroke chevrons/plus without a surrounding circle read optically larger
                // than circle-framed badges at identical pixel sizes.
                (requested_pt * 0.84).max(18.0)
            } else {
                requested_pt
            }
        }
    }
}

/// Renders a single [`UiIcon`] using the explicitly requested [`UiIconPack`] and `colored` mode.
pub fn icon_in_pack_styled(
    pack: UiIconPack,
    kind: UiIcon,
    size_pt: f32,
    colored: bool,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> AnyElement {
    icon_in_pack_custom(
        pack,
        kind,
        size_pt,
        colored,
        move || semantic_icon_color(kind),
        tint,
    )
}

/// Renders a single [`UiIcon`] using an explicit `custom_color` when `colored` is enabled, or
/// `fallback_tint` in monochrome mode.
pub fn icon_in_pack_custom(
    pack: UiIconPack,
    kind: UiIcon,
    size_pt: f32,
    colored: bool,
    custom_color: impl Fn() -> AdaptiveColor + Copy + 'static,
    fallback_tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> AnyElement {
    let size_pt = effective_icon_size(pack, kind, size_pt);
    let store_opt = use_context::<AppStore>();
    let is_light = move || store_opt.map_or_else(|| !dark(), |s| !s.is_dark_mode());
    let resolved = move || {
        if colored {
            custom_color()
        } else {
            fallback_tint()
        }
    };
    match pack {
        UiIconPack::Classic => svg(move || kind.svg_source_for_mode(is_light()))
            .w(px(size_pt))
            .h(px(size_pt))
            .flex_shrink(0.0)
            .text_color(resolved)
            .accessibility_elements_hidden(true)
            .into_element(),
        UiIconPack::KubaiLine => {
            let variant = if matches!(kind, UiIcon::StarFilled) {
                LineVariant::Fill
            } else if colored {
                LineVariant::LineDuo
            } else {
                LineVariant::Outline
            };
            line_icon()
                .icon(kind.kubai_line())
                .size(size_pt)
                .stroke_width(move || if is_light() { 1.80_f32 } else { 1.65_f32 })
                .variant(variant)
                .semantic_badge(true)
                .color(move || Some(color(resolved())))
                .into_element()
        }
        UiIconPack::KubaiDuotone => duotone_icon()
            .icon(kind.kubai_duotone())
            .size(size_pt)
            .color(move || Some(color(resolved())))
            .light_color(move || {
                if is_light() {
                    let c = color(resolved());
                    Some(hsla(
                        c.h,
                        (c.s * 0.88).min(1.0),
                        (c.l + 0.30).min(0.82),
                        c.a,
                    ))
                } else {
                    None
                }
            })
            .into_element(),
        UiIconPack::KubaiLayered => layered_icon()
            .icon(kind.kubai_layered())
            .size(size_pt)
            .variant(if colored {
                LayeredVariant::Color
            } else {
                LayeredVariant::Soft
            })
            .semantic_badge(true)
            .active(matches!(kind, UiIcon::StarFilled))
            .color(move || Some(color(resolved())))
            .into_element(),
    }
}

/// Renders a single [`UiIcon`] using the explicitly requested [`UiIconPack`], following the active
/// `store.colored_icons` preference when mounted inside an [`AppStore`] context.
pub fn icon_in_pack(
    pack: UiIconPack,
    kind: UiIcon,
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> AnyElement {
    let colored_sig = use_context::<AppStore>().map(|s| s.colored_icons);
    dynamic(move || {
        let colored = colored_sig.is_none_or(|sig| sig.get());
        icon_in_pack_styled(pack, kind, size_pt, colored, tint)
    })
    .into_element()
}

/// Renders a single [`UiIcon`] using the explicitly requested [`UiIconPack`] at a reactive size.
pub fn sized_icon_in_pack(
    pack: UiIconPack,
    kind: UiIcon,
    size_pt: impl Fn() -> f32 + Copy + 'static,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let colored_sig = use_context::<AppStore>().map(|s| s.colored_icons);
    dynamic(move || {
        let colored = colored_sig.is_none_or(|sig| sig.get());
        icon_in_pack_styled(pack, kind, size_pt(), colored, tint)
    })
}

/// Renders a crisp vector [`UiIcon`] at `size_pt` bound to both the active [`UiIconPack`] and
/// `colored_icons` toggle from [`AppStore`].
pub fn icon(
    kind: UiIcon,
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        let colored = store.is_none_or(|s| s.colored_icons.get());
        icon_in_pack_styled(active, kind, size_pt, colored, tint)
    })
}

/// Renders a vector [`UiIcon`] whose size tracks a reactive closure (for example
/// `store.ui_icon_size`) alongside active [`UiIconPack`] and `colored_icons`.
pub fn sized_icon(
    kind: UiIcon,
    size_pt: impl Fn() -> f32 + Copy + 'static,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        let colored = store.is_none_or(|s| s.colored_icons.get());
        icon_in_pack_styled(active, kind, size_pt(), colored, tint)
    })
}

/// Renders a crisp vector [`UiIcon`] using a custom vivid color when `colored_icons` is enabled,
/// gracefully falling back to `fallback_tint` when monochrome icons are active.
pub fn icon_tinted(
    kind: UiIcon,
    size_pt: f32,
    custom_color: impl Fn() -> AdaptiveColor + Copy + 'static,
    fallback_tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        let colored = store.is_none_or(|s| s.colored_icons.get());
        icon_in_pack_custom(active, kind, size_pt, colored, custom_color, fallback_tint)
    })
}

/// Renders a reactive-size [`UiIcon`] using a custom vivid color when `colored_icons` is enabled,
/// gracefully falling back to `fallback_tint` when monochrome icons are active.
pub fn sized_icon_tinted(
    kind: UiIcon,
    size_pt: impl Fn() -> f32 + Copy + 'static,
    custom_color: impl Fn() -> AdaptiveColor + Copy + 'static,
    fallback_tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        let colored = store.is_none_or(|s| s.colored_icons.get());
        icon_in_pack_custom(
            active,
            kind,
            size_pt(),
            colored,
            custom_color,
            fallback_tint,
        )
    })
}

/// Renders a monochrome [`UiIcon`] strictly in `tint` (ignoring `colored_icons`) for solid-filled
/// buttons where high-contrast foreground polarity is mandatory.
pub fn monochrome_icon(
    kind: UiIcon,
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        icon_in_pack_styled(active, kind, size_pt, false, tint)
    })
}

/// Renders a reactive vector icon whose [`UiIcon`] variant, active [`UiIconPack`], and
/// `colored_icons` toggle all follow signals or closures.
pub fn dynamic_icon(
    kind: impl Fn() -> UiIcon + 'static,
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        let colored = store.is_none_or(|s| s.colored_icons.get());
        icon_in_pack_styled(active, kind(), size_pt, colored, tint)
    })
}

/// Renders a reactive vector icon whose [`UiIcon`] variant, size, active [`UiIconPack`], and
/// `colored_icons` toggle all track signals cleanly.
pub fn sized_dynamic_icon(
    kind: impl Fn() -> UiIcon + 'static,
    size_pt: impl Fn() -> f32 + Copy + 'static,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    let store = use_context::<AppStore>();
    dynamic(move || {
        let active = store.map_or_else(UiIconPack::default, |s| s.ui_icon_pack.get());
        let colored = store.is_none_or(|s| s.colored_icons.get());
        icon_in_pack_styled(active, kind(), size_pt(), colored, tint)
    })
}

/// Embedded brand mark (`assets/ecclesiamail-mark.svg`) cached as native SVG source.
#[must_use]
pub fn brand_mark_source() -> ImageSrc {
    static MARK: OnceLock<ImageSrc> = OnceLock::new();
    MARK.get_or_init(|| ImageSrc::svg_markup(include_str!("../../assets/ecclesiamail-mark.svg")))
        .clone()
}

/// Renders the EcclesiaMail geometric emblem at `size_pt`.
pub fn brand_mark(size_pt: f32) -> impl IntoElement {
    svg(brand_mark_source())
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .accessibility_elements_hidden(true)
}

fn inline_arrow_source(rtl: bool) -> ImageSrc {
    static LTR: OnceLock<ImageSrc> = OnceLock::new();
    static RTL: OnceLock<ImageSrc> = OnceLock::new();
    if rtl {
        RTL.get_or_init(|| {
            ImageSrc::svg_markup(
                r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5"/><path d="m11 6-6 6 6 6"/></svg>"#,
            )
        })
        .clone()
    } else {
        LTR.get_or_init(|| {
            ImageSrc::svg_markup(
                r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>"#,
            )
        })
        .clone()
    }
}

/// Renders the crisp circle-free inline transition vector arrow (`->`) used across version
/// upgrades, workflow cycles, and navigation paths, automatically mirroring in RTL locales.
pub fn ui_inline_arrow(
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    dynamic(move || {
        let rtl = crate::i18n::current_direction() == LayoutDirection::Rtl;
        svg(inline_arrow_source(rtl))
            .w(px(size_pt))
            .h(px(size_pt))
            .flex_shrink(0.0)
            .text_color(tint)
            .accessibility_elements_hidden(true)
            .into_element()
    })
}

fn step_tick_source() -> ImageSrc {
    static TICK: OnceLock<ImageSrc> = OnceLock::new();
    TICK.get_or_init(|| {
        ImageSrc::svg_markup(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M18.65 2.05C16.35 4.65 13.65 8.85 11.30 13.60C10.65 14.92 10.08 16.20 9.68 17.10C8.48 15.62 6.95 14.08 5.20 13.02C4.35 12.50 3.22 12.78 2.78 13.65C2.45 14.30 2.60 15.08 3.12 15.58C5.08 17.46 6.75 19.55 8.05 21.72C8.48 22.42 9.40 22.58 10.12 22.42C10.80 22.28 11.25 21.82 11.55 21.08C13.78 15.65 16.95 9.15 21.15 3.35C21.62 2.70 21.35 1.78 20.60 1.55C19.90 1.34 19.15 1.50 18.65 2.05Z"/></svg>"#,
        )
    })
    .clone()
}

/// Renders the custom organic filled checkmark tick SVG used on onboarding progress pills,
/// tinted reactively from `tint`.
pub fn ui_step_tick(
    size_pt: f32,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> impl IntoElement {
    svg(step_tick_source())
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .text_color(tint)
        .accessibility_elements_hidden(true)
}
