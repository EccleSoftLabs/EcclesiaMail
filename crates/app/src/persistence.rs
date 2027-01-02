//! Real encrypted vault key derivation (OS hardware enclave + HKDF subkeys + Vault Recovery Key),
//! atomic `settings.toml` persistence across restarts, orphaned `.noindex` temp cleanup, and
//! PII-redacted diagnostic logging.
//!
//! Zero hardcoded encryption keys exist anywhere in production code: desktop launches seal and
//! unseal a 256-bit CSPRNG master key via [`ecclesiamail_crypto::enclave::KeyStore`] (Windows
//! DPAPI / macOS Keychain / Linux Secret Service) and expand domain-separated subkeys via
//! [`ecclesiamail_crypto::kdf::derive_vault_subkeys`]. Ephemeral headless test environments
//! generate a fresh random CSPRNG master key per isolated temp directory.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ecclesiamail_ai::AiPrivacyMode;
use ecclesiamail_core::{
    AccountsBadgeFormat, AccountsHoverCardStyle, AccountsSidebarPosition, AdvancedThemeOverrides,
    AppIconStyle, FolderSortOrder, GmailCategory, InboxViewMode, LinkInspectorPosition,
    LinkInspectorStyle, LocalMailRetention, ReadingWidthMode, RichFormatGlyphStyle,
    RichToolbarStyle, SidebarAlias, SidebarColor, SidebarLabel, SyncMode, UiControlHeight,
    UiDensity, UiIconPack, UiMenuAccent, UiMenuStyle, UiRadius, UiStyle,
};
use ecclesiamail_crypto::enclave::{
    VaultRecoveryKey, generate_recovery_key, unwrap_master_key_with_recovery,
    wrap_master_key_with_recovery,
};
use ecclesiamail_crypto::{
    Argon2Params, KeyStore, SecretKeyBytes, VaultSubkeys, derive_vault_subkeys,
};
use ecclesiamail_renderer::ImageFetchPolicy;
use nsh_core::desktop::WindowPlacement;
use nsh_core::platform::Appearance;
use serde::{Deserialize, Serialize};

use crate::composer::rich_html::HtmlSignature;
use crate::dav_sync::DavAccountConfig;
use crate::i18n::AppLanguage;
use crate::theme::{Contrast, LookConfig, ReadingFont, ThemeChoice, find_family};

const SETTINGS_FILENAME: &str = "settings.toml";
const MASTER_KEY_NAME: &str = "vault-master";
const RECOVERY_WRAP_FILENAME: &str = "recovery.wrap";

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_sibling_tmp(dir: &Path, stem: &str) -> PathBuf {
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{stem}.{}.{seq}.tmp", std::process::id()))
}

/// Persistent user preferences stored atomically in `<support_dir>/settings.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// Active studio theme identifier (`"silver_blue"`, `"obsidian_midnight"`, etc.).
    pub theme_id: String,
    /// Contrast tier (`"standard"` or `"high"`).
    pub contrast: String,
    /// Preferred light/dark appearance (`"system"`, `"light"`, or `"dark"`).
    pub appearance: String,
    /// Official `nsh-ui` visual style preset (`Showcase` by default).
    pub ui_style: UiStyle,
    /// Corner radius override (`Large` / `16px` by default).
    pub ui_radius: UiRadius,
    /// Control spacing & height density (`Default` or `Compact`).
    pub ui_density: UiDensity,
    /// Optional explicit base control height (`StyleDefault` = `32px` for Showcase).
    pub ui_control_height: UiControlHeight,
    /// Floating menu & popover surface treatment (`Solid`, `Inverted`, `Translucent`, etc.).
    pub ui_menu_style: UiMenuStyle,
    /// Menu focus/hover accent strength (`Subtle` or `Bold`).
    pub ui_menu_accent: UiMenuAccent,
    /// Active BCP-47 locale tag (`"en"` or `"ar"`).
    pub language: String,
    /// Interface zoom scale (`0.85..=1.35`).
    pub ui_zoom: f32,
    /// Editorial Reader typeface id.
    pub reading_font: String,
    /// Editorial Reader font size in points (`14.0..=24.0`).
    pub reading_font_size: f32,
    /// Remote image OHTTP fetch policy.
    pub ohttp_policy: ImageFetchPolicy,
    /// Optional OHTTP relay endpoint URL for blind remote image fetching.
    pub ohttp_relay_url: String,
    /// Whether unknown first-contact senders route to Sender Gate.
    pub sender_gate_enabled: bool,
    /// Sovereign AI privacy mode (`AirGapped` by default).
    pub ai_privacy_mode: AiPrivacyMode,
    /// Whether Follow-Up Guard alerts are active.
    pub followup_guard_enabled: bool,
    /// Configured BYOK endpoint URL (used strictly when explicit BYOK consent is active).
    pub byok_endpoint: String,
    /// Default-silent Studio Mechanical Cues enabled flag (`false` by default).
    pub cues_enabled: bool,
    /// User-customized command shortcut overrides (`command_id -> keystroke`).
    pub custom_shortcuts: BTreeMap<String, String>,
    /// Last saved main window placement (size, position, maximized state).
    pub window_placement: Option<WindowPlacement>,
    /// Persisted width of the conversation list pane in logical points (`260.0..=520.0`).
    pub list_pane_width: f32,
    /// Reading pane placement (`"right"`, `"bottom"`, or `"hidden"`).
    pub reading_pane_layout: String,
    /// Thread conversation presentation style (`"stacked"` or `"conversational"`).
    pub thread_style: String,
    /// Desktop left navigation sidebar presentation mode (`"expanded"`, `"compact"`, or `"hidden"`).
    pub sidebar_mode: String,
    /// Advanced `theme.json` token and sidebar geometry overrides.
    pub advanced_theme: AdvancedThemeOverrides,
    /// Thread list spacing density (`"comfortable"` or `"compact"`).
    pub list_density: String,
    /// Focus mode flag hiding navigation and thread list while reading.
    pub focus_mode: bool,
    /// Whether the user dismissed the initial welcome sample emails.
    pub welcome_dismissed: bool,
    /// User-created custom folder names.
    pub custom_folders: Vec<String>,
    /// Ordered sidebar navigation item IDs pinned above the `Less`/`More` toggle.
    pub sidebar_primary_items: Vec<String>,
    /// Ordered sidebar navigation item IDs grouped inside the collapsible `Less`/`More` area.
    pub sidebar_more_items: Vec<String>,
    /// Whether the collapsible `Less`/`More` navigation group is expanded (`true` by default).
    pub sidebar_more_expanded: bool,
    /// Whether the `Folders` sidebar section is expanded.
    pub sidebar_folders_expanded: bool,
    /// Whether the entire `Folders` sidebar section is hidden by the user.
    pub sidebar_folders_hidden: bool,
    /// Sort order applied to custom folders in the sidebar.
    pub sidebar_folder_sort: FolderSortOrder,
    /// Optional color swatch per custom folder name.
    pub custom_folder_colors: BTreeMap<String, SidebarColor>,
    /// Custom folder names hidden from the sidebar via right-click.
    pub hidden_custom_folders: Vec<String>,
    /// User-created colored sidebar labels.
    pub sidebar_labels: Vec<SidebarLabel>,
    /// Whether the `Labels` sidebar section is expanded.
    pub sidebar_labels_expanded: bool,
    /// Whether the entire `Labels` sidebar section is hidden by the user.
    pub sidebar_labels_hidden: bool,
    /// Assigned sidebar label names per conversation (`thread_id -> label names`).
    pub thread_labels: BTreeMap<String, Vec<String>>,
    /// User-created email aliases displayed in the sidebar and composer From picker.
    pub sidebar_aliases: Vec<SidebarAlias>,
    /// Whether the `Aliases` sidebar section is expanded.
    pub sidebar_aliases_expanded: bool,
    /// Whether the entire `Aliases` sidebar section is hidden by the user.
    pub sidebar_aliases_hidden: bool,
    /// Whether the `Workspace` sidebar section is expanded (`true` by default).
    pub sidebar_workspace_expanded: bool,
    /// Conversation IDs pinned to the top of Inbox (Outlook-style pinning).
    pub pinned_threads: Vec<String>,
    /// Conversation IDs marked important (Gmail-style importance).
    pub important_threads: Vec<String>,
    /// Preferred inbox tab view mode (`Streams`, `OutlookFocused`, or `GmailCategories`).
    pub inbox_view_mode: InboxViewMode,
    /// Learned per-sender Gmail category overrides (`lowercase email -> GmailCategory`).
    pub sender_category_overrides: BTreeMap<String, GmailCategory>,
    /// Learned per-sender Outlook Focused Inbox overrides (`lowercase email -> is_focused`).
    pub sender_focused_overrides: BTreeMap<String, bool>,
    /// Snoozed conversation entries (`thread_id -> snooze preset/until label`).
    pub snoozed_threads: BTreeMap<String, String>,
    /// Real UTC wake timestamps in milliseconds for snoozed threads (`thread_id -> wake_utc_ms`).
    pub snoozed_until_ms: BTreeMap<String, i64>,
    /// Custom default outbound signature text (legacy plain-text fallback).
    pub signature_text: String,
    /// Named visual HTML signatures bound globally or per-account/alias.
    pub html_signatures: Vec<HtmlSignature>,
    /// Legacy plaintext CalDAV / CardDAV configs migrated automatically into encrypted `VaultPool`
    /// on startup and never serialized back to `settings.toml`.
    #[serde(default, skip_serializing)]
    pub dav_configs: Vec<DavAccountConfig>,
    /// Whether closing the main window hides EcclesiaMail to the system tray instead of exiting.
    pub close_to_tray: bool,
    /// Whether the automatic vacation responder is enabled.
    pub vacation_responder_enabled: bool,
    /// Automatic reply body sent when vacation responder is active.
    pub vacation_responder_message: String,
    /// Whether the user has confirmed backing up their Recovery Key offline.
    pub recovery_key_backed_up: bool,
    /// Whether desktop notifications are enabled.
    pub notifications_enabled: bool,
    /// Whether quiet hours suppress non-urgent notifications.
    pub quiet_hours_enabled: bool,
    /// Start hour (`0..=23`) for quiet hours suppression (`22` = 10:00 PM by default).
    pub quiet_hours_start_hour: u8,
    /// End hour (`0..=23`) for quiet hours suppression (`7` = 7:00 AM by default).
    pub quiet_hours_end_hour: u8,
    /// Whether quiet hours still allow VIP sender notifications.
    pub quiet_hours_vip_only: bool,
    /// Selected v4 bird application icon (Carrier Dove by default).
    pub app_icon: AppIconStyle,
    /// Selected interface UI icon pack (Kubai Line by default; Classic, Duotone, and Layered optional).
    pub ui_icon_pack: UiIconPack,
    /// Whether UI icons render with vivid semantic category colors (`true` by default).
    pub colored_icons: bool,
    /// Preferred icon size in logical points for the left navigation rail, title bar, and Settings (`26.0` default).
    pub ui_icon_size: f32,
    /// Overall application base font size in logical points (`14.0` default, `11.0..=22.0`).
    pub app_font_size: f32,
    /// Desktop scrollbar thickness in logical points (`12.0` default, `6.0..=24.0`).
    pub scrollbar_width: f32,
    /// Horizontal inter-column gap between logo-only account tiles (`8.0` default, `2.0..=24.0`).
    pub accounts_grid_col_gap: f32,
    /// Unread badge display format for sidebar account tiles (`CompactK` default, `Cap99Plus` optional).
    pub accounts_badge_format: AccountsBadgeFormat,
    /// Hover card style for sidebar account tiles (`TopCallout` default, `FloatingGlass` / `RichSplit` optional).
    pub accounts_hover_style: AccountsHoverCardStyle,
    /// Vertical placement of the sidebar Accounts grid (`Bottom` default, `Top` right above Inbox optional).
    pub accounts_sidebar_position: AccountsSidebarPosition,
    /// Whether changing the application icon also refreshes Start Menu, Desktop, and Taskbar shortcuts.
    pub sync_shell_icon_shortcuts: bool,
    /// Whether the user dismissed the compact keyboard shortcuts coach tip in the triage list.
    pub tip_dismissed: bool,
    /// Whether EcclesiaMail automatically checks for new releases in the background on desktop.
    pub auto_check_updates: bool,
    /// Preferred release channel (`"stable"` or `"beta"`).
    pub update_channel: String,
    /// Optional semver release tag explicitly skipped by the user.
    pub skipped_update_version: String,
    /// Email synchronization mode (`Auto` push + background by default, or `Manual` on demand).
    pub sync_mode: SyncMode,
    /// Local disk retention policy for synchronized external-account mail (`All` by default).
    pub local_mail_retention: LocalMailRetention,
    /// Custom retention period in days when `local_mail_retention == LocalMailRetention::CustomDays`.
    pub local_mail_retention_days: u32,
    /// Number of visible preview lines per conversation row in the thread list (`1..=3`, default `2`).
    pub thread_preview_lines: u8,
    /// Whether EcclesiaMail fetches sender domain/website icons (falling back to monogram letters
    /// only when unavailable, `true` by default).
    pub fetch_sender_icons: bool,
    /// Reading-pane width mode (`Standard`, `Wide`, `Full`, or `Custom`).
    pub reading_width: ReadingWidthMode,
    /// Custom maximum reading-pane content width in logical points when `reading_width == Custom`.
    pub reading_width_custom_px: f32,
    /// Rich-text formatting glyph style (`ModernSans` default, `PrecisionVector`, `EditorialSerif`).
    pub rich_format_glyph_style: RichFormatGlyphStyle,
    /// Rich-text formatting toolbar layout (`UnifiedBar` default, `OutlinePills`, `AttachedCard`).
    pub rich_toolbar_style: RichToolbarStyle,
    /// Whether the floating contextual Selection Bubble Menu appears when highlighting text.
    pub rich_bubble_menu_enabled: bool,
    /// Link Inspector visual style (`MinimalMicroChip` default, `CompactCapsule` optional).
    pub link_inspector_style: LinkInspectorStyle,
    /// Link Inspector placement (`NearLink` default, `Bottom` of reading pane optional).
    pub link_inspector_position: LinkInspectorPosition,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme_id: "silver_blue".to_owned(),
            contrast: "standard".to_owned(),
            appearance: "system".to_owned(),
            ui_style: UiStyle::Showcase,
            ui_radius: UiRadius::Large,
            ui_density: UiDensity::Default,
            ui_control_height: UiControlHeight::StyleDefault,
            ui_menu_style: UiMenuStyle::Solid,
            ui_menu_accent: UiMenuAccent::Subtle,
            language: "en".to_owned(),
            ui_zoom: 1.0,
            reading_font: ReadingFont::Newsreader.id().to_owned(),
            reading_font_size: 16.0,
            ohttp_policy: ImageFetchPolicy::AskViaBlindRelay,
            ohttp_relay_url: String::new(),
            sender_gate_enabled: true,
            ai_privacy_mode: AiPrivacyMode::AirGapped,
            followup_guard_enabled: true,
            byok_endpoint: "http://127.0.0.1:11434".to_owned(),
            cues_enabled: false,
            custom_shortcuts: BTreeMap::new(),
            window_placement: None,
            list_pane_width: 340.0,
            reading_pane_layout: "right".to_owned(),
            thread_style: "stacked".to_owned(),
            sidebar_mode: "expanded".to_owned(),
            advanced_theme: AdvancedThemeOverrides::default(),
            list_density: "comfortable".to_owned(),
            focus_mode: false,
            welcome_dismissed: false,
            custom_folders: Vec::new(),
            sidebar_primary_items: vec![
                "inbox".to_owned(),
                "sent".to_owned(),
                "scheduled".to_owned(),
                "snoozed".to_owned(),
                "drafts".to_owned(),
                "contacts".to_owned(),
            ],
            sidebar_more_items: vec![
                "starred".to_owned(),
                "all_mail".to_owned(),
                "archive".to_owned(),
                "spam".to_owned(),
                "trash".to_owned(),
                "subscriptions".to_owned(),
            ],
            sidebar_more_expanded: true,
            sidebar_folders_expanded: true,
            sidebar_folders_hidden: false,
            sidebar_folder_sort: FolderSortOrder::Manual,
            custom_folder_colors: BTreeMap::new(),
            hidden_custom_folders: Vec::new(),
            sidebar_labels: Vec::new(),
            sidebar_labels_expanded: true,
            sidebar_labels_hidden: false,
            thread_labels: BTreeMap::new(),
            sidebar_aliases: Vec::new(),
            sidebar_aliases_expanded: true,
            sidebar_aliases_hidden: false,
            sidebar_workspace_expanded: true,
            pinned_threads: Vec::new(),
            important_threads: Vec::new(),
            inbox_view_mode: InboxViewMode::Streams,
            sender_category_overrides: BTreeMap::new(),
            sender_focused_overrides: BTreeMap::new(),
            snoozed_threads: BTreeMap::new(),
            snoozed_until_ms: BTreeMap::new(),
            signature_text: String::new(),
            html_signatures: Vec::new(),
            dav_configs: Vec::new(),
            close_to_tray: false,
            vacation_responder_enabled: false,
            vacation_responder_message: String::new(),
            recovery_key_backed_up: false,
            notifications_enabled: true,
            quiet_hours_enabled: false,
            quiet_hours_start_hour: 22,
            quiet_hours_end_hour: 7,
            quiet_hours_vip_only: false,
            app_icon: AppIconStyle::CarrierDove,
            ui_icon_pack: UiIconPack::KubaiLine,
            colored_icons: true,
            ui_icon_size: 26.0,
            app_font_size: 14.0,
            scrollbar_width: 12.0,
            accounts_grid_col_gap: 8.0,
            accounts_badge_format: AccountsBadgeFormat::CompactK,
            accounts_hover_style: AccountsHoverCardStyle::TopCallout,
            accounts_sidebar_position: AccountsSidebarPosition::Bottom,
            sync_shell_icon_shortcuts: true,
            tip_dismissed: false,
            auto_check_updates: true,
            update_channel: "stable".to_owned(),
            skipped_update_version: String::new(),
            sync_mode: SyncMode::Auto,
            local_mail_retention: LocalMailRetention::All,
            local_mail_retention_days: LocalMailRetention::DEFAULT_CUSTOM_DAYS,
            thread_preview_lines: 2,
            fetch_sender_icons: true,
            reading_width: ReadingWidthMode::Standard,
            reading_width_custom_px: ReadingWidthMode::DEFAULT_CUSTOM_PX,
            rich_format_glyph_style: RichFormatGlyphStyle::ModernSans,
            rich_toolbar_style: RichToolbarStyle::UnifiedBar,
            rich_bubble_menu_enabled: true,
            link_inspector_style: LinkInspectorStyle::MinimalMicroChip,
            link_inspector_position: LinkInspectorPosition::NearLink,
        }
    }
}

impl AppSettings {
    /// Resolves the saved [`ThemeChoice`] cleanly with safe defaults if an id is unrecognized.
    #[must_use]
    pub fn theme_choice(&self) -> ThemeChoice {
        let family = find_family(&self.theme_id).unwrap_or(ThemeChoice::default().family);
        let contrast = if self.contrast.eq_ignore_ascii_case("high") {
            Contrast::High
        } else {
            Contrast::Standard
        };
        let appearance = match self.appearance.to_ascii_lowercase().as_str() {
            "light" => Appearance::Light,
            "dark" => Appearance::Dark,
            "system" => Appearance::System,
            _ => family.preferred_appearance.unwrap_or(Appearance::System),
        };
        ThemeChoice {
            family,
            contrast,
            appearance,
            look: LookConfig {
                style: self.ui_style,
                radius: self.ui_radius,
                density: self.ui_density,
                control_height: self.ui_control_height,
                menu_style: self.ui_menu_style,
                menu_accent: self.ui_menu_accent,
                advanced: self.advanced_theme,
            },
        }
    }

    /// Updates theme fields from `choice`.
    pub fn apply_theme_choice(&mut self, choice: ThemeChoice) {
        self.theme_id = choice.family.id.to_owned();
        self.contrast = match choice.contrast {
            Contrast::Standard => "standard".to_owned(),
            Contrast::High => "high".to_owned(),
        };
        self.appearance = match choice.appearance {
            Appearance::Light => "light".to_owned(),
            Appearance::Dark => "dark".to_owned(),
            _ => "system".to_owned(),
        };
        self.ui_style = choice.look.style;
        self.ui_radius = choice.look.radius;
        self.ui_density = choice.look.density;
        self.ui_control_height = choice.look.control_height;
        self.ui_menu_style = choice.look.menu_style;
        self.ui_menu_accent = choice.look.menu_accent;
        self.advanced_theme = choice.look.advanced;
    }

    /// Resolves the saved [`AppLanguage`].
    #[must_use]
    pub fn app_language(&self) -> AppLanguage {
        AppLanguage::from_tag(&self.language)
    }

    /// Resolves the saved [`ReadingFont`].
    #[must_use]
    pub fn font(&self) -> ReadingFont {
        ReadingFont::from_id(&self.reading_font)
    }

    /// Loads `settings.toml` from `dir`, returning [`Default`] if missing or unreadable.
    ///
    /// When a single entry inside `settings.toml` is malformed, all other valid settings are
    /// preserved and the original file is copied to `settings.toml.bak`.
    #[must_use]
    pub fn load_from_dir(dir: &Path) -> Self {
        Self::load_from_dir_with_report(dir).0
    }

    /// Loads `settings.toml` from `dir` with per-field fault tolerance, returning the recovered
    /// settings alongside an optional warning description when a corrupt entry was repaired.
    #[must_use]
    pub fn load_from_dir_with_report(dir: &Path) -> (Self, Option<String>) {
        let path = dir.join(SETTINGS_FILENAME);
        let Ok(raw) = fs::read_to_string(&path) else {
            return (Self::default(), None);
        };
        match toml::from_str::<Self>(&raw) {
            Ok(parsed) => (parsed, None),
            Err(parse_err) => {
                // Keep an untouched backup copy before repairing invalid keys.
                let backup_path = dir.join("settings.toml.bak");
                if let Err(err) = fs::write(&backup_path, raw.as_bytes()) {
                    log::warn!("failed writing settings.toml.bak backup: {err}");
                }

                // Recover every individually valid top-level key so a single bad value never
                // resets theme, language, signature, or custom shortcuts.
                let mut recovered = Self::default();
                let mut skipped_keys = Vec::new();
                if let Ok(user_table) = raw.parse::<toml::Table>()
                    && let Ok(toml::Value::Table(base_table)) = toml::Value::try_from(&recovered)
                {
                    let mut merged = base_table.clone();
                    for (k, v) in user_table {
                        let mut probe = base_table.clone();
                        probe.insert(k.clone(), v.clone());
                        if toml::Value::Table(probe).try_into::<Self>().is_ok() {
                            merged.insert(k, v);
                        } else {
                            skipped_keys.push(k);
                        }
                    }
                    if let Ok(partial) = toml::Value::Table(merged).try_into::<Self>() {
                        recovered = partial;
                    }
                }

                let detail = if skipped_keys.is_empty() {
                    format!(
                        "invalid settings.toml ({parse_err}); backup saved to settings.toml.bak"
                    )
                } else {
                    format!(
                        "reset invalid setting(s) [{}]; kept all other settings (backup: settings.toml.bak)",
                        skipped_keys.join(", ")
                    )
                };
                log::warn!("settings recovery: {detail}");
                (recovered, Some(detail))
            }
        }
    }

    /// Atomically persists `settings.toml` into `dir` (`tmp` write + `sync_all` + atomic replace).
    ///
    /// # Errors
    /// Returns an error if the directory cannot be created, TOML serialization fails, or writing,
    /// syncing, or atomically replacing `settings.toml` fails.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| format!("create settings dir failed: {e}"))?;
        let text = toml::to_string_pretty(self)
            .map_err(|e| format!("serialize settings.toml failed: {e}"))?;
        let target = dir.join(SETTINGS_FILENAME);
        let tmp = unique_sibling_tmp(dir, SETTINGS_FILENAME);
        let write_result = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("open temp settings failed: {e}"))?;
            f.write_all(text.as_bytes())
                .map_err(|e| format!("write temp settings failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync temp settings failed: {e}"))?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = atomic_replace_file(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    }
}

/// Resolves the per-user application support directory (`%LOCALAPPDATA%\EcclesiaMail` on Windows,
/// `~/Library/Application Support/com.ecclesiamail.app` on macOS, `~/.local/share/ecclesiamail` on
/// Linux).
#[must_use]
pub fn desktop_support_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("EcclesiaMail");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("com.ecclesiamail.app");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("ecclesiamail");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("ecclesiamail");
        }
    }
    std::env::temp_dir().join("ecclesiamail-support")
}

/// Safely migrates known EcclesiaMail-owned files (`settings.toml` and `vault/*`) from earlier
/// builds that stored data inside `%APPDATA%\default` into `target_dir` (`%LOCALAPPDATA%\EcclesiaMail`)
/// without touching any unrelated files that may live in the shared folder.
///
/// Only copies items that do not already exist in `target_dir` so existing data at the canonical
/// location is never overwritten.
pub fn migrate_legacy_default_dir(target_dir: &Path) -> usize {
    #[cfg(windows)]
    let legacy_dir = std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("default"));
    #[cfg(not(windows))]
    let legacy_dir: Option<PathBuf> = None;

    let Some(src_root) = legacy_dir else {
        return 0;
    };
    if !src_root.is_dir() || src_root == target_dir {
        return 0;
    }

    // Only migrate if the legacy folder actually contains an EcclesiaMail vault or settings file.
    let src_vault = src_root.join("vault");
    let src_settings = src_root.join(SETTINGS_FILENAME);
    if !src_vault.join("vault.db").exists() && !src_settings.exists() {
        return 0;
    }
    // If target already has an initialized vault.db, never overwrite it.
    if target_dir.join("vault").join("vault.db").exists() {
        return 0;
    }

    let mut copied = 0usize;
    let _ = fs::create_dir_all(target_dir);

    if src_settings.is_file()
        && !target_dir.join(SETTINGS_FILENAME).exists()
        && fs::copy(&src_settings, target_dir.join(SETTINGS_FILENAME)).is_ok()
    {
        copied += 1;
    }

    // Copy strictly known EcclesiaMail vault files and subdirectories.
    let dst_vault = target_dir.join("vault");
    if src_vault.is_dir() {
        let _ = fs::create_dir_all(&dst_vault);
        for file_name in ["vault.db", "vault.db-wal", "vault.db-shm"] {
            let from = src_vault.join(file_name);
            let to = dst_vault.join(file_name);
            if from.is_file() && !to.exists() && fs::copy(&from, &to).is_ok() {
                copied += 1;
            }
        }
        for subdir in ["enclave", "blobs", "search_enc"] {
            copied += copy_dir_missing(&src_vault.join(subdir), &dst_vault.join(subdir));
        }
    }

    if copied > 0 {
        log::info!(
            "migrated {copied} legacy EcclesiaMail file(s) from {} to {}",
            src_root.display(),
            target_dir.display()
        );
    }
    copied
}

fn copy_dir_missing(src: &Path, dst: &Path) -> usize {
    if !src.is_dir() {
        return 0;
    }
    let _ = fs::create_dir_all(dst);
    let Ok(entries) = fs::read_dir(src) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            count += copy_dir_missing(&from, &to);
        } else if from.is_file() && !to.exists() && fs::copy(&from, &to).is_ok() {
            count += 1;
        }
    }
    count
}

/// Active vault cryptographic material (256-bit master key + HKDF-expanded domain subkeys).
pub struct VaultKeyMaterial {
    /// Root 256-bit vault master key (sealed in OS enclave on desktop).
    pub master_key: SecretKeyBytes,
    /// Domain-separated subkeys (`sqlcipher`, `search_index`, `search_mac`, `blob_store`, `meta`).
    pub subkeys: VaultSubkeys,
    /// True when backed by the persistent OS hardware enclave rather than ephemeral test memory.
    pub enclave_backed: bool,
}

impl std::fmt::Debug for VaultKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKeyMaterial")
            .field("enclave_backed", &self.enclave_backed)
            .finish_non_exhaustive()
    }
}

impl VaultKeyMaterial {
    /// Opens or creates vault keys for `vault_dir`.
    ///
    /// When `use_os_enclave` is `true` (persistent desktop directory), the master key is sealed
    /// and unsealed through [`ecclesiamail_crypto::enclave::KeyStore`]. If `vault.db` already
    /// exists on disk, this refuses to silently generate a fresh replacement master key when the
    /// sealed enclave key is missing or unreadable, returning an error so the UI can present the
    /// Vault Recovery Key screen instead of losing access to existing mail.
    ///
    /// When `use_os_enclave` is `false` (isolated ephemeral headless test vault), a fresh CSPRNG
    /// master key is generated in memory without touching user OS keychains or using any
    /// hardcoded constant.
    ///
    /// # Errors
    /// Returns an error if the OS enclave key store cannot be opened, an existing vault's master
    /// key is missing or cannot be unsealed, loading or sealing a new master key fails, or HKDF
    /// subkey derivation fails.
    pub fn open_or_create(vault_dir: &Path, use_os_enclave: bool) -> Result<Self, String> {
        let (master_key, enclave_backed) = if use_os_enclave {
            let enclave_dir = vault_dir.join("enclave");
            let ks = KeyStore::open(&enclave_dir)
                .map_err(|e| format!("failed opening OS enclave key store: {e}"))?;
            let existing_vault = vault_dir.join("vault.db").exists();
            let result = if existing_vault {
                ks.load_master_key(MASTER_KEY_NAME)
            } else {
                ks.load_or_create_master_key(MASTER_KEY_NAME)
            };
            match result {
                Ok(key) => (key, true),
                Err(err) => {
                    log::warn!(
                        "OS enclave unavailable or master key missing ({err}); refusing replacement key"
                    );
                    return Err(format!("OS enclave key error: {err}"));
                }
            }
        } else {
            (SecretKeyBytes::generate(), false)
        };

        let subkeys = derive_vault_subkeys(&master_key, "ecclesiamail-vault-v1")
            .map_err(|e| format!("HKDF vault subkey derivation failed: {e}"))?;
        Ok(Self {
            master_key,
            subkeys,
            enclave_backed,
        })
    }

    /// Returns `true` when an Argon2id-wrapped `recovery.wrap` envelope exists inside `vault_dir`.
    #[must_use]
    pub fn has_recovery_wrap(vault_dir: &Path) -> bool {
        vault_dir
            .join("enclave")
            .join(RECOVERY_WRAP_FILENAME)
            .is_file()
    }

    /// Generates a fresh checksummed [`VaultRecoveryKey`], wraps the active 256-bit master key
    /// with Argon2id + XChaCha20-Poly1305 into `<vault_dir>/enclave/recovery.wrap`, and returns
    /// the formatted `EMRK-...` string for offline backup.
    ///
    /// # Errors
    /// Returns an error if key wrapping fails, the enclave directory cannot be created, or
    /// atomically writing `recovery.wrap` fails.
    pub fn generate_and_persist_recovery_key(&self, vault_dir: &Path) -> Result<String, String> {
        let rk = generate_recovery_key();
        let params = if cfg!(debug_assertions) {
            Argon2Params::LOW_MEMORY
        } else {
            Argon2Params::STANDARD
        };
        let wrapped = wrap_master_key_with_recovery(&self.master_key, &rk, params)
            .map_err(|e| format!("wrap master key with recovery key failed: {e}"))?;
        let enclave_dir = vault_dir.join("enclave");
        fs::create_dir_all(&enclave_dir)
            .map_err(|e| format!("create enclave recovery dir failed: {e}"))?;
        let tmp = unique_sibling_tmp(&enclave_dir, RECOVERY_WRAP_FILENAME);
        let target = enclave_dir.join(RECOVERY_WRAP_FILENAME);
        let write_result = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("open temp recovery wrap failed: {e}"))?;
            f.write_all(&wrapped)
                .map_err(|e| format!("write temp recovery wrap failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync temp recovery wrap failed: {e}"))?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = atomic_replace_file(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(rk.as_str().to_owned())
    }

    /// Unwraps and re-seals the vault master key from `<vault_dir>/enclave/recovery.wrap` using
    /// a user-supplied `EMRK-...` [`VaultRecoveryKey`].
    ///
    /// # Errors
    /// Returns an error if `recovery_key` fails validation, `recovery.wrap` cannot be read or
    /// unwrapped, sealing into the OS enclave fails, or HKDF subkey derivation fails.
    pub fn restore_from_recovery_key(
        vault_dir: &Path,
        recovery_key: &str,
        use_os_enclave: bool,
    ) -> Result<Self, String> {
        let parsed = VaultRecoveryKey::parse(recovery_key)
            .map_err(|e| format!("invalid recovery key: {e}"))?;
        let wrapped = fs::read(vault_dir.join("enclave").join(RECOVERY_WRAP_FILENAME))
            .map_err(|e| format!("read recovery wrap envelope failed: {e}"))?;
        let master_key = unwrap_master_key_with_recovery(&wrapped, &parsed)
            .map_err(|e| format!("unwrap master key failed: {e}"))?;
        if use_os_enclave {
            let ks = KeyStore::open(vault_dir.join("enclave"))
                .map_err(|e| format!("open enclave failed: {e}"))?;
            ks.store_master_key(MASTER_KEY_NAME, &master_key)
                .map_err(|e| format!("seal restored master key failed: {e}"))?;
        }
        let subkeys = derive_vault_subkeys(&master_key, "ecclesiamail-vault-v1")
            .map_err(|e| format!("derive subkeys failed: {e}"))?;
        Ok(Self {
            master_key,
            subkeys,
            enclave_backed: use_os_enclave,
        })
    }
}

/// Validates a checksummed `EMRK-...` recovery key string using [`VaultRecoveryKey::parse`].
#[must_use]
pub fn verify_recovery_key_format(formatted: &str) -> bool {
    VaultRecoveryKey::verify_check_digits(formatted)
}

/// Scrubs and removes any orphaned ephemeral files left under `<vault_dir>/blobs/ephemeral.noindex`
/// after an unexpected power loss or forced termination.
pub fn scrub_orphaned_ephemeral_files(vault_dir: &Path) -> usize {
    let dir = vault_dir.join("blobs").join("ephemeral.noindex");
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Ok(meta) = fs::metadata(&path) {
            let mut left = meta.len();
            if left > 0
                && let Ok(mut f) = OpenOptions::new().write(true).open(&path)
            {
                let chunk_len = usize::try_from(left.min(65_536)).unwrap_or(65_536);
                let zeros = vec![0u8; chunk_len];
                while left > 0 {
                    let n = usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    left -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Appends one PII-redacted diagnostic event line to `<support_dir>/logs/diagnostics.log`
/// (rotating cleanly when exceeding 512 KiB).
pub fn append_redacted_diagnostic(support_dir: &Path, event: &str) {
    let log_dir = support_dir.join("logs");
    if fs::create_dir_all(&log_dir).is_err() {
        return;
    }
    let path = log_dir.join("diagnostics.log");
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() > 512 * 1024
    {
        let _ = fs::remove_file(&path);
    }
    let safe = redact_email_addresses(event);
    let ts = chrono::Utc::now().to_rfc3339();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{ts}] {safe}");
    }
}

/// Redacts email-shaped tokens (`user@domain`) before writing local diagnostic logs.
#[must_use]
pub fn redact_email_addresses(input: &str) -> String {
    input
        .split_whitespace()
        .map(|token| {
            if token.contains('@') && token.len() > 3 {
                "[REDACTED_ADDR]"
            } else {
                token
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        use windows::core::PCWSTR;
        let s: Vec<u16> = src
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let d: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Valid null-terminated UTF-16 paths for crash-safe atomic replacement.
        unsafe {
            MoveFileExW(
                PCWSTR(s.as_ptr()),
                PCWSTR(d.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(|e| format!("atomic replace failed: {e}"))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst).map_err(|e| format!("atomic rename failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_roundtrips_and_rejects_corruption() {
        let dir = tempfile::tempdir().expect("temp dir");
        let keys = VaultKeyMaterial::open_or_create(dir.path(), false).expect("open keys");
        let encoded = keys
            .generate_and_persist_recovery_key(dir.path())
            .expect("wrap recovery key");
        assert!(encoded.starts_with("EMRK-"));
        assert!(verify_recovery_key_format(&encoded));

        let restored = VaultKeyMaterial::restore_from_recovery_key(dir.path(), &encoded, false)
            .expect("restore master key");
        assert_eq!(restored.master_key, keys.master_key);

        let mut tampered = encoded.clone();
        tampered.pop();
        tampered.push(if encoded.ends_with('A') { 'B' } else { 'A' });
        assert!(!verify_recovery_key_format(&tampered));
        assert!(VaultKeyMaterial::restore_from_recovery_key(dir.path(), &tampered, false).is_err());
    }

    #[test]
    fn settings_toml_roundtrips_cleanly() {
        use ecclesiamail_core::DecimalNumber;
        let dir = tempfile::tempdir().expect("temp dir");
        let mut settings = AppSettings {
            theme_id: "warm_linen".to_owned(),
            ui_style: UiStyle::Sharp,
            ui_radius: UiRadius::None,
            ui_density: UiDensity::Compact,
            ui_menu_style: UiMenuStyle::Inverted,
            ui_menu_accent: UiMenuAccent::Bold,
            language: "ar".to_owned(),
            cues_enabled: true,
            list_pane_width: 410.0,
            reading_pane_layout: "bottom".to_owned(),
            thread_style: "conversational".to_owned(),
            sidebar_mode: "compact".to_owned(),
            advanced_theme: AdvancedThemeOverrides {
                sidebar_width_px: Some(DecimalNumber::from_f64(268.5)),
                sidebar_item_gap_px: Some(DecimalNumber::from_f64(8.2)),
                card_padding_px: Some(DecimalNumber::from(18u16)),
                ..Default::default()
            },
            list_density: "compact".to_owned(),
            focus_mode: true,
            welcome_dismissed: true,
            custom_folders: vec!["Projects".to_owned(), "Travel".to_owned()],
            signature_text: "Best,\nAlex".to_owned(),
            vacation_responder_enabled: true,
            vacation_responder_message: "Away until Monday.".to_owned(),
            recovery_key_backed_up: true,
            notifications_enabled: false,
            quiet_hours_enabled: true,
            quiet_hours_start_hour: 21,
            quiet_hours_end_hour: 8,
            quiet_hours_vip_only: true,
            app_icon: AppIconStyle::BarnSwallow,
            ui_icon_pack: UiIconPack::Classic,
            colored_icons: false,
            ui_icon_size: 26.1,
            app_font_size: 15.5,
            scrollbar_width: 12.5,
            accounts_grid_col_gap: 10.5,
            accounts_badge_format: AccountsBadgeFormat::Cap99Plus,
            accounts_hover_style: AccountsHoverCardStyle::RichSplit,
            accounts_sidebar_position: AccountsSidebarPosition::Top,
            thread_preview_lines: 3,
            fetch_sender_icons: false,
            reading_width: ReadingWidthMode::Wide,
            reading_width_custom_px: 920.0,
            rich_format_glyph_style: RichFormatGlyphStyle::EditorialSerif,
            rich_toolbar_style: RichToolbarStyle::AttachedCard,
            rich_bubble_menu_enabled: false,
            link_inspector_style: LinkInspectorStyle::CompactCapsule,
            link_inspector_position: LinkInspectorPosition::Bottom,
            sync_shell_icon_shortcuts: false,
            auto_check_updates: false,
            update_channel: "beta".to_owned(),
            skipped_update_version: "0.2.0".to_owned(),
            sync_mode: SyncMode::Manual,
            local_mail_retention: LocalMailRetention::CustomDays,
            local_mail_retention_days: 45,
            ..Default::default()
        };
        settings
            .custom_shortcuts
            .insert("archive".to_owned(), "shift+e".to_owned());
        settings
            .snoozed_threads
            .insert("thread-welcome".to_owned(), "Tomorrow (9:00 AM)".to_owned());
        settings.save_to_dir(dir.path()).expect("save settings");

        let loaded = AppSettings::load_from_dir(dir.path());
        assert_eq!(loaded.theme_id, "warm_linen");
        assert_eq!(loaded.ui_style, UiStyle::Sharp);
        assert_eq!(loaded.ui_radius, UiRadius::None);
        assert_eq!(loaded.ui_density, UiDensity::Compact);
        assert_eq!(loaded.ui_menu_style, UiMenuStyle::Inverted);
        assert_eq!(loaded.ui_menu_accent, UiMenuAccent::Bold);
        assert_eq!(loaded.language, "ar");
        assert!(loaded.cues_enabled);
        assert!((loaded.list_pane_width - 410.0).abs() < f32::EPSILON);
        assert_eq!(loaded.reading_pane_layout, "bottom");
        assert_eq!(loaded.thread_style, "conversational");
        assert_eq!(loaded.sidebar_mode, "compact");
        assert_eq!(
            loaded.advanced_theme.sidebar_width_px,
            Some(DecimalNumber::from_f64(268.5))
        );
        assert_eq!(
            loaded.advanced_theme.sidebar_item_gap_px,
            Some(DecimalNumber::from_f64(8.2))
        );
        assert_eq!(
            loaded.advanced_theme.card_padding_px,
            Some(DecimalNumber::from(18u16))
        );
        assert!((loaded.ui_icon_size - 26.1).abs() < 0.001);
        assert!((loaded.app_font_size - 15.5).abs() < 0.001);
        assert!((loaded.scrollbar_width - 12.5).abs() < 0.001);
        assert!((loaded.accounts_grid_col_gap - 10.5).abs() < 0.001);
        assert_eq!(loaded.accounts_badge_format, AccountsBadgeFormat::Cap99Plus);
        assert_eq!(
            loaded.accounts_hover_style,
            AccountsHoverCardStyle::RichSplit
        );
        assert_eq!(
            loaded.accounts_sidebar_position,
            AccountsSidebarPosition::Top
        );
        assert_eq!(loaded.thread_preview_lines, 3);
        assert!(!loaded.fetch_sender_icons);
        assert_eq!(loaded.reading_width, ReadingWidthMode::Wide);
        assert!((loaded.reading_width_custom_px - 920.0).abs() < 0.001);
        assert_eq!(
            loaded.rich_format_glyph_style,
            RichFormatGlyphStyle::EditorialSerif
        );
        assert_eq!(loaded.rich_toolbar_style, RichToolbarStyle::AttachedCard);
        assert!(!loaded.rich_bubble_menu_enabled);
        assert_eq!(
            loaded.link_inspector_style,
            LinkInspectorStyle::CompactCapsule
        );
        assert_eq!(
            loaded.link_inspector_position,
            LinkInspectorPosition::Bottom
        );
        assert_eq!(loaded.list_density, "compact");
        assert!(loaded.focus_mode);
        assert!(loaded.welcome_dismissed);
        assert_eq!(loaded.custom_folders, vec!["Projects", "Travel"]);
        assert_eq!(
            loaded
                .snoozed_threads
                .get("thread-welcome")
                .map(String::as_str),
            Some("Tomorrow (9:00 AM)")
        );
        assert_eq!(loaded.signature_text, "Best,\nAlex");
        assert!(loaded.vacation_responder_enabled);
        assert_eq!(loaded.vacation_responder_message, "Away until Monday.");
        assert!(loaded.recovery_key_backed_up);
        assert!(!loaded.notifications_enabled);
        assert!(loaded.quiet_hours_enabled);
        assert_eq!(loaded.quiet_hours_start_hour, 21);
        assert_eq!(loaded.quiet_hours_end_hour, 8);
        assert!(loaded.quiet_hours_vip_only);
        assert_eq!(loaded.app_icon, AppIconStyle::BarnSwallow);
        assert_eq!(loaded.ui_icon_pack, UiIconPack::Classic);
        assert!(!loaded.colored_icons);
        assert!(!loaded.sync_shell_icon_shortcuts);
        assert!(!loaded.auto_check_updates);
        assert_eq!(loaded.update_channel, "beta");
        assert_eq!(loaded.skipped_update_version, "0.2.0");
        assert_eq!(loaded.sync_mode, SyncMode::Manual);
        assert_eq!(loaded.local_mail_retention, LocalMailRetention::CustomDays);
        assert_eq!(loaded.local_mail_retention_days, 45);
        assert_eq!(
            loaded.custom_shortcuts.get("archive").map(String::as_str),
            Some("shift+e")
        );
    }

    #[test]
    fn vault_key_material_debug_is_redacted() {
        let dir = tempfile::tempdir().expect("temp dir");
        let keys = VaultKeyMaterial::open_or_create(dir.path(), false).expect("open keys");
        let debug_str = format!("{keys:?}");
        assert!(debug_str.contains("VaultKeyMaterial"));
        assert!(debug_str.contains("enclave_backed"));
        assert!(debug_str.contains(".."));
    }

    #[test]
    fn dav_passwords_are_never_written_to_plaintext_settings_toml() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut settings = AppSettings::default();
        settings
            .dav_configs
            .push(DavAccountConfig::for_aster_bridge(
                "alice@example.org",
                "SUPER-SECRET-DAV-PASS-8841",
            ));
        settings.save_to_dir(dir.path()).expect("save settings");
        let raw_toml =
            std::fs::read_to_string(dir.path().join("settings.toml")).expect("read settings.toml");
        assert!(
            !raw_toml.contains("SUPER-SECRET-DAV-PASS-8841"),
            "DAV credentials must never be written to plaintext settings.toml"
        );
    }
}
