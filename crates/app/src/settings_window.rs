//! Movable standalone Settings OS window (`WindowKind::Normal` peer window on desktops with no
//! forced owner Z-order lock so clicking either the main window or Settings brings that window
//! cleanly to the forefront, with a centered modal fallback on headless/mobile) covering
//! Appearance (17 OKLCH themes with miniature 3-pane previews, High Contrast, Layout & Density,
//! Control Height, Focus mode, fonts, zoom, EN/AR), Accounts (connected accounts, default
//! signature, auto-reply vacation responder), Privacy (remote image loading, notifications &
//! quiet hours, Recovery Key & backup confirmation, Default Apps), Keyboard Shortcuts (all
//! commands + live recorder), Add-ons (`.expack` verification), Import & Export
//! (`.mbox`/`.eml`/`.pst`), Smart Features (Offline default, custom endpoint, Follow-Up Guard),
//! and Sound & Haptics.

use std::time::Duration;

use ecclesiamail_core::{
    AccountsBadgeFormat, AccountsHoverCardStyle, AccountsSidebarPosition, AppIconStyle,
    DecimalNumber, InboxViewMode, LinkInspectorPosition, LinkInspectorStyle, LocalMailRetention,
    ProviderBrand, ReadingWidthMode, RichFormatGlyphStyle, RichToolbarStyle, SyncMode,
    UiControlHeight, UiDensity, UiIconPack, UiMenuAccent, UiMenuStyle, UiRadius, UiStyle,
};
use ecclesiamail_packs::verify::{PACKS_VERIFYING_KEY, PackVerifier};
use ecclesiamail_renderer::ImageFetchPolicy;
use nsh_base::{SelectItem, theme};
use nsh_core::desktop::{WindowAttributes, WindowKind, WindowPosition};
use nsh_core::element::ImageSrc;
use nsh_core::element::desktop::{
    OpenChange, current_window, title_bar as desktop_title_bar_insets,
};
use nsh_core::file_dialog::FileFilter;
use nsh_core::keymap::When;
use nsh_core::platform::Appearance;
use nsh_core::prelude::*;

use crate::app_icon::{preview_data_uri, refresh_open_window_icons};
use crate::composer::signature_builder::html_signature_builder_card;
use crate::dav_sync::{DavAccountConfig, DavAuth, DavProviderPreset};
use crate::i18n::{AppLanguage, current_direction};
use crate::state::{
    AppStore, ListDensity, ReadingPaneLayout, SidebarMode, SyncStatus, ThreadStyle, toggle_contrast,
};
use crate::theme::{
    Contrast, FAMILIES, LookConfig, ReadingFont, ThemeChoice, export_theme_json, find_family,
};
use crate::triage::keymap::ALL_COMMANDS;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, CueKind, DialogPlacement, UiIcon, clean_f32_to_f64,
    dialog_card, dialog_close_button, dismissible_dialog, format_compact_decimal, provider_logo,
    sized_icon, ui_app_icon_tile, ui_badge, ui_button, ui_card, ui_icon_button, ui_icon_pack_tile,
    ui_inline_arrow, ui_input, ui_nav_row, ui_number_input, ui_optional_number_input, ui_progress,
    ui_section_header, ui_select, ui_separator, ui_spinner, ui_switch, ui_textarea,
    ui_theme_family_preview,
};
use crate::updater::{
    CURRENT_RELEASE_DATE, CURRENT_VERSION, GITHUB_REPO, UpdateChannel, UpdatePhase,
    build_platform_label, format_byte_size, format_release_date, open_browser_url,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SettingsTab {
    #[default]
    Appearance,
    Advanced,
    Accounts,
    Notifications,
    Privacy,
    Shortcuts,
    Packs,
    Portability,
    Intelligence,
    Feedback,
    Updates,
}

impl SettingsTab {
    const ALL: [Self; 11] = [
        Self::Appearance,
        Self::Advanced,
        Self::Accounts,
        Self::Notifications,
        Self::Privacy,
        Self::Shortcuts,
        Self::Packs,
        Self::Portability,
        Self::Intelligence,
        Self::Feedback,
        Self::Updates,
    ];

    const fn label_key(self) -> &'static str {
        match self {
            Self::Appearance => "settings.appearance",
            Self::Advanced => "settings.advanced",
            Self::Accounts => "settings.accounts",
            Self::Notifications => "settings.notifications_tab",
            Self::Privacy => "settings.privacy",
            Self::Shortcuts => "settings.shortcuts",
            Self::Packs => "settings.packs",
            Self::Portability => "settings.portability",
            Self::Intelligence => "settings.intelligence",
            Self::Feedback => "settings.feedback",
            Self::Updates => "settings.updates",
        }
    }

    const fn test_id(self) -> &'static str {
        match self {
            Self::Appearance => "settings-tab-appearance",
            Self::Advanced => "settings-tab-advanced",
            Self::Accounts => "settings-tab-accounts",
            Self::Notifications => "settings-tab-notifications",
            Self::Privacy => "settings-tab-privacy",
            Self::Shortcuts => "settings-tab-shortcuts",
            Self::Packs => "settings-tab-packs",
            Self::Portability => "settings-tab-portability",
            Self::Intelligence => "settings-tab-intelligence",
            Self::Feedback => "settings-tab-feedback",
            Self::Updates => "settings-tab-updates",
        }
    }

    const fn search_keywords(self) -> &'static str {
        match self {
            Self::Appearance => {
                "look style showcase classic nsh market soft crisp sharp editorial shadcn console radius corner control height menu accent icon icons color colored size scrollbar kubai line duotone layered animated bird dove swallow bluebird oriole badge theme contrast dark light system language arabic font fontsize zoom scale layout density focus pane conversational chat bubble stacked thread sidebar accounts position placement top bottom toolbar rich editor glyph sans serif vector selection link inspector hover capsule micro chip"
            }
            Self::Advanced => {
                "advanced theme json tokens spacing sidebar width gap padding row card dialog menu button tabs border shadow elevation ring stroke motion duration scale tooltip delay toast placement conventions"
            }
            Self::Accounts => {
                "account email imap jmap gmail proton alias oauth signature caldav carddav sync auto manual disk storage retention period days offline local"
            }
            Self::Notifications => {
                "notification notifications alert alerts bell mute unmute desktop quiet hours schedule vip tray sound cues"
            }
            Self::Privacy => {
                "ohttp relay image shield sender gate recovery key backup default apps mailto e2ee pqc quantum encrypt key"
            }
            Self::Shortcuts => "keyboard keymap shortcut binding record hotkeys",
            Self::Packs => "expack signed ed25519 transport verify plugin add-ons",
            Self::Portability => "mbox eml import export archive backup",
            Self::Intelligence => "ai air-gapped offline byok slm followup guard local model smart",
            Self::Feedback => "sound audio haptic tactile studio cues mechanical",
            Self::Updates => {
                "update updates release github version channel stable beta download install about"
            }
        }
    }

    const fn icon(self) -> UiIcon {
        match self {
            Self::Appearance => UiIcon::Sun,
            Self::Advanced => UiIcon::Sliders,
            Self::Accounts => UiIcon::Users,
            Self::Notifications => UiIcon::Bell,
            Self::Privacy => UiIcon::ShieldCheck,
            Self::Shortcuts => UiIcon::Command,
            Self::Packs => UiIcon::Key,
            Self::Portability => UiIcon::Download,
            Self::Intelligence => UiIcon::Sparkles,
            Self::Feedback => UiIcon::Sliders,
            Self::Updates => UiIcon::Package,
        }
    }
}

/// Hosts Settings in an independent peer top-level OS window on desktop platforms (no owner
/// Z-order lock, so clicking either the main window or Settings activates and brings that window
/// to the forefront) or a centered modal fallback on mobile/terminal surfaces.
pub fn settings_window_host(store: AppStore) -> impl IntoElement {
    let close = move || {
        store.shortcut_recording.set(false);
        store.recording_command_id.set(None);
        store.clear_settings_window();
        store.settings_open.set(false);
    };

    if os().is_desktop() && idiom() != nsh_core::platform::Idiom::Terminal {
        nsh_core::element::desktop::window()
            .id("settings")
            .kind(WindowKind::Normal)
            .modal(false)
            .title(t!("settings.title"))
            .default_size(size(px(900.0), px(640.0)))
            .default_position(WindowPosition::Center)
            .attributes(move || {
                let mut attrs = WindowAttributes::default();
                attrs.title_bar = Some(crate::ui::app_title_bar_options());
                attrs.resizable = Some(true);
                attrs.movable = Some(true);
                attrs.minimizable = Some(true);
                attrs.maximizable = Some(true);
                attrs.taskbar = Some(true);
                attrs.min_size = Some(Some(size(px(680.0), px(480.0))));
                attrs.close_on_escape = Some(!store.shortcut_recording.get());
                attrs
            })
            .on_open_change(move |ev: &OpenChange| {
                if !ev.open {
                    close();
                }
            })
            .content(move || {
                provide_context(store);
                store.register_settings_window(current_window());
                refresh_open_window_icons();
                effect(move || {
                    if current_window().state().is_some() {
                        refresh_open_window_icons();
                    }
                });
                view()
                    .flex_1()
                    .min_h(px(0.0))
                    .bg(move || theme().background)
                    .direction(current_direction)
                    .child(settings_custom_title_bar(store))
                    .child(ui_separator())
                    .child(settings_content(store, close, false))
            })
            .into_element()
    } else {
        dismissible_dialog(
            t!("settings.title"),
            DialogPlacement::Centered { top: px(32.0) },
            close,
            dialog_card(
                view()
                    .w(px(860.0))
                    .h(px(600.0))
                    .min_h(px(0.0))
                    .child(settings_content(store, close, true))
                    .child(dialog_close_button(close)),
            ),
        )
    }
}

fn settings_custom_title_bar(store: AppStore) -> impl IntoElement {
    let insets = move || desktop_title_bar_insets();

    view()
        .test_id("settings-title-bar")
        .w_full()
        .min_h(move || {
            let h = insets().top.0;
            px(if h > 34.0 { h } else { 38.0 })
        })
        .pl(move || px(10.0 + insets().left.0))
        .pr(move || px(6.0 + insets().right.0))
        .py_1()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .bg(move || theme().sidebar)
        .window_drag(true)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    image(move || {
                        ImageSrc::from(SharedString::from(preview_data_uri(store.app_icon.get())))
                    })
                    .w(px(20.0))
                    .h(px(20.0))
                    .rounded_sm()
                    .border_1()
                    .border_color(move || theme().border.opacity(0.65))
                    .flex_shrink(0.0)
                    .object_fit(ResizeMode::Contain)
                    .accessibility_elements_hidden(true),
                )
                .child(
                    text(move || t!("settings.title"))
                        .role(AccessibilityRole::Header)
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().sidebar_foreground),
                ),
        )
        .child(crate::ui::ui_window_controls(false))
}

fn settings_content(
    store: AppStore,
    close: impl Fn() + Copy + 'static,
    show_sidebar_title: bool,
) -> View {
    let active_tab = signal(SettingsTab::Appearance);
    let filter = signal(String::new());
    let detail_scroll = element_ref();

    effect(move || {
        let _ = active_tab.get();
        detail_scroll.scroll_to(point(px(0.0), px(0.0)), false);
    });

    // Live filter selects the first matching tab when the current tab no longer matches.
    let visible_tabs = computed(move || {
        let needle = filter.get().trim().to_ascii_lowercase();
        if needle.is_empty() {
            return SettingsTab::ALL.to_vec();
        }
        SettingsTab::ALL
            .iter()
            .copied()
            .filter(|tab| {
                t!(tab.label_key()).to_ascii_lowercase().contains(&needle)
                    || tab.search_keywords().contains(&needle)
            })
            .collect::<Vec<_>>()
    });

    effect(move || {
        let tabs = visible_tabs.get();
        if let Some(&first) = tabs.first()
            && !tabs.contains(&active_tab.get_untracked())
        {
            active_tab.set(first);
        }
    });

    let always_opts = KeyOptions {
        when: When::Always,
        ..KeyOptions::default()
    };

    // Escape cancels shortcut recording if active; otherwise closes Settings cleanly.
    on_key_with("escape", always_opts, move |_| {
        if store.shortcut_recording.get_untracked() {
            store.shortcut_recording.set(false);
            store.recording_command_id.set(None);
        } else {
            close();
        }
    });

    // Capture a recorded shortcut keystroke whenever `store.shortcut_recording` is active.
    for candidate in [
        "mod+shift+a",
        "mod+shift+e",
        "mod+shift+k",
        "mod+shift+p",
        "shift+e",
        "shift+s",
        "g",
        "m",
        "v",
        "y",
    ] {
        on_key_with(candidate, always_opts, move |_| {
            if store.shortcut_recording.get_untracked()
                && let Some(cmd_id) = store.recording_command_id.get_untracked()
            {
                store.set_custom_shortcut(cmd_id.as_ref(), candidate);
                store.shortcut_recording.set(false);
                store.recording_command_id.set(None);
            }
        });
    }

    view()
        .test_id("settings-window")
        .flex_1()
        .min_h(px(0.0))
        .flex_row()
        .bg(move || theme().background)
        .child(
            view()
                .w(px(244.0))
                .h_full()
                .min_h(px(0.0))
                .px_2()
                .py_3()
                .gap_2()
                .bg(move || theme().sidebar)
                .border_e(px(1.0))
                .border_e_color(move || theme().sidebar_border)
                .children(show_sidebar_title.then(|| {
                    text(move || t!("settings.title"))
                        .role(AccessibilityRole::Header)
                        .ps(px(6.0))
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().sidebar_foreground)
                }))
                .child(
                    ui_input(
                        filter,
                        move || SharedString::from(t!("settings.search_placeholder")),
                        ControlSize::Md,
                    )
                    .test_id("settings-search-input"),
                )
                .child(
                    scroll()
                        .flex_1()
                        .min_h(px(0.0))
                        .child(view().gap_1().child(each(
                            visible_tabs,
                            |tab| tab.label_key().to_owned(),
                            move |tab_sig, _| {
                                let tab = tab_sig.get_untracked();
                                ui_nav_row(
                                    tab.icon(),
                                    move || SharedString::from(t!(tab.label_key())),
                                    move || active_tab.get() == tab,
                                    || None,
                                    move || {
                                        store.shortcut_recording.set(false);
                                        store.recording_command_id.set(None);
                                        active_tab.set(tab);
                                    },
                                )
                                .test_id(tab.test_id())
                            },
                        ))),
                ),
        )
        .child(
            scroll()
                .flex_1()
                .min_h(px(0.0))
                .element_ref(&detail_scroll)
                .child(
                    view().w_full().items_center().px_6().py_6().child(
                        view()
                            .w_full()
                            .max_w(px(760.0))
                            .min_w(px(0.0))
                            .gap(px(10.0))
                            .child(dynamic(move || match active_tab.get() {
                                SettingsTab::Appearance => appearance_tab(store).into_element(),
                                SettingsTab::Advanced => advanced_tab(store).into_element(),
                                SettingsTab::Accounts => accounts_tab(store).into_element(),
                                SettingsTab::Notifications => {
                                    notifications_tab(store).into_element()
                                }
                                SettingsTab::Privacy => privacy_tab(store).into_element(),
                                SettingsTab::Shortcuts => shortcuts_tab(store).into_element(),
                                SettingsTab::Packs => packs_tab(store).into_element(),
                                SettingsTab::Portability => portability_tab(store).into_element(),
                                SettingsTab::Intelligence => intelligence_tab(store).into_element(),
                                SettingsTab::Feedback => feedback_tab(store).into_element(),
                                SettingsTab::Updates => updates_tab(store, close).into_element(),
                            })),
                    ),
                ),
        )
}

fn appearance_tab(store: AppStore) -> View {
    let style_items: Vec<SelectItem> = UiStyle::ALL
        .iter()
        .map(|s| SelectItem::new(s.id(), t!(s.label_key())))
        .collect();
    let family_items: Vec<SelectItem> = FAMILIES
        .iter()
        .map(|f| SelectItem::new(f.id, t!(f.name_key)))
        .collect();
    let appearance_items = vec![
        SelectItem::new("system", t!("look.appearance_system")),
        SelectItem::new("light", t!("look.appearance_light")),
        SelectItem::new("dark", t!("look.appearance_dark")),
    ];
    let radius_items: Vec<SelectItem> = UiRadius::ALL
        .iter()
        .map(|r| SelectItem::new(r.id(), t!(r.label_key())))
        .collect();
    let density_items: Vec<SelectItem> = UiDensity::ALL
        .iter()
        .map(|d| SelectItem::new(d.id(), t!(d.label_key())))
        .collect();
    let control_height_items: Vec<SelectItem> = UiControlHeight::ALL
        .iter()
        .map(|h| SelectItem::new(h.id(), t!(h.label_key())))
        .collect();
    let menu_style_items: Vec<SelectItem> = UiMenuStyle::ALL
        .iter()
        .map(|m| SelectItem::new(m.id(), t!(m.label_key())))
        .collect();
    let menu_accent_items: Vec<SelectItem> = UiMenuAccent::ALL
        .iter()
        .map(|a| SelectItem::new(a.id(), t!(a.label_key())))
        .collect();
    let app_icon_items: Vec<SelectItem> = AppIconStyle::ALL
        .iter()
        .map(|ic| SelectItem::new(ic.id(), t!(ic.short_label_key())))
        .collect();
    let icon_pack_items: Vec<SelectItem> = UiIconPack::ALL
        .iter()
        .map(|p| SelectItem::new(p.id(), t!(p.label_key())))
        .collect();
    let pane_items = vec![
        SelectItem::new(
            ReadingPaneLayout::Right.id(),
            t!("settings.reading_pane_right"),
        ),
        SelectItem::new(
            ReadingPaneLayout::Bottom.id(),
            t!("settings.reading_pane_bottom"),
        ),
        SelectItem::new(
            ReadingPaneLayout::Hidden.id(),
            t!("settings.reading_pane_hidden"),
        ),
    ];
    let list_density_items = vec![
        SelectItem::new(
            ListDensity::Comfortable.id(),
            t!("settings.density_comfortable"),
        ),
        SelectItem::new(ListDensity::Compact.id(), t!("settings.density_compact")),
    ];
    let thread_style_items = vec![
        SelectItem::new(
            ThreadStyle::Stacked.id(),
            t!("settings.thread_style_stacked"),
        ),
        SelectItem::new(
            ThreadStyle::Conversational.id(),
            t!("settings.thread_style_conversational"),
        ),
    ];
    let sidebar_mode_items = vec![
        SelectItem::new(
            SidebarMode::Expanded.id(),
            t!("settings.sidebar_mode_expanded"),
        ),
        SelectItem::new(
            SidebarMode::Compact.id(),
            t!("settings.sidebar_mode_compact"),
        ),
        SelectItem::new(SidebarMode::Hidden.id(), t!("settings.sidebar_mode_hidden")),
    ];
    let accounts_badge_items: Vec<SelectItem> = AccountsBadgeFormat::ALL
        .iter()
        .map(|f| SelectItem::new(f.id(), t!(f.label_key())))
        .collect();
    let accounts_hover_items: Vec<SelectItem> = AccountsHoverCardStyle::ALL
        .iter()
        .map(|s| SelectItem::new(s.id(), t!(s.label_key())))
        .collect();
    let accounts_position_items: Vec<SelectItem> = AccountsSidebarPosition::ALL
        .iter()
        .map(|p| SelectItem::new(p.id(), t!(p.label_key())))
        .collect();
    let preview_lines_items = vec![
        SelectItem::new("1", t!("settings.preview_lines_1")),
        SelectItem::new("2", t!("settings.preview_lines_2")),
        SelectItem::new("3", t!("settings.preview_lines_3")),
    ];
    let reading_width_items: Vec<SelectItem> = ReadingWidthMode::ALL
        .iter()
        .map(|w| SelectItem::new(w.id(), t!(w.label_key())))
        .collect();
    let rich_toolbar_items: Vec<SelectItem> = RichToolbarStyle::ALL
        .iter()
        .map(|s| SelectItem::new(s.id(), t!(s.label_key())))
        .collect();
    let rich_glyph_items: Vec<SelectItem> = RichFormatGlyphStyle::ALL
        .iter()
        .map(|g| SelectItem::new(g.id(), t!(g.label_key())))
        .collect();
    let link_inspector_style_items: Vec<SelectItem> = LinkInspectorStyle::ALL
        .iter()
        .map(|s| SelectItem::new(s.id(), t!(s.label_key())))
        .collect();
    let link_inspector_pos_items: Vec<SelectItem> = LinkInspectorPosition::ALL
        .iter()
        .map(|p| SelectItem::new(p.id(), t!(p.label_key())))
        .collect();
    let font_items: Vec<SelectItem> = ReadingFont::ALL
        .iter()
        .map(|f| SelectItem::new(f.id(), f.display_name()))
        .collect();
    let lang_items: Vec<SelectItem> = AppLanguage::ALL
        .iter()
        .map(|l| SelectItem::new(l.tag(), l.native_label()))
        .collect();
    let inbox_mode_items = vec![
        SelectItem::new(InboxViewMode::Streams.id(), t!("triage.mode_streams")),
        SelectItem::new(
            InboxViewMode::OutlookFocused.id(),
            t!("triage.mode_outlook_focused"),
        ),
        SelectItem::new(
            InboxViewMode::GmailCategories.id(),
            t!("triage.mode_gmail_categories"),
        ),
    ];

    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.appearance"))
        }))
        .child(
            ui_card()
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(200.0))
                                .gap_0p5()
                                .child(
                                    text(move || t!("settings.look_title"))
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(
                                    text(move || t!("settings.theme_hint"))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .child(
                            ui_button(
                                move || SharedString::from(t!("look.reset_defaults")),
                                ButtonVariant::Ghost,
                                ControlSize::Md,
                                Some(UiIcon::Undo),
                                move || store.set_theme_choice(ThemeChoice::default()),
                            )
                            .test_id("settings-look-reset-btn"),
                        ),
                )
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.style_label")),
                    move || SharedString::from(t!(store.theme_choice.get().look.style.desc_key())),
                    ui_select(
                        style_items,
                        move || Some(SharedString::from(store.theme_choice.get().look.style.id())),
                        move || {
                            SharedString::from(t!(store.theme_choice.get().look.style.label_key()))
                        },
                        move || Some(SharedString::from(t!("look.style_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(style) = UiStyle::from_id(id.as_ref())
                            {
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice {
                                    look: LookConfig { style, ..now.look },
                                    ..now
                                });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-ui-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.theme")),
                    move || SharedString::from(t!("look.color_theme_desc")),
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(dynamic(move || {
                            let choice = store.theme_choice.get();
                            ui_theme_family_preview(choice.family, move || {
                                store.theme_choice.get().contrast
                            })
                            .into_element()
                        }))
                        .child(
                            ui_select(
                                family_items,
                                move || {
                                    Some(SharedString::from(store.theme_choice.get().family.id))
                                },
                                move || {
                                    SharedString::from(t!(store.theme_choice.get().family.name_key))
                                },
                                move || Some(SharedString::from(t!("settings.theme"))),
                                move |next: &Option<SharedString>| {
                                    if let Some(id) = next
                                        && let Some(family) = find_family(id.as_ref())
                                    {
                                        let now = store.theme_choice.get_untracked();
                                        store.set_theme_choice(ThemeChoice { family, ..now });
                                    }
                                },
                            )
                            .min_w(px(184.0))
                            .test_id("settings-color-theme-select"),
                        ),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.appearance_label")),
                    move || SharedString::from(t!("look.appearance_desc")),
                    ui_select(
                        appearance_items,
                        move || {
                            Some(SharedString::from(
                                match store.theme_choice.get().appearance {
                                    Appearance::Light => "light",
                                    Appearance::Dark => "dark",
                                    _ => "system",
                                },
                            ))
                        },
                        move || {
                            SharedString::from(match store.theme_choice.get().appearance {
                                Appearance::Light => t!("look.appearance_light"),
                                Appearance::Dark => t!("look.appearance_dark"),
                                _ => t!("look.appearance_system"),
                            })
                        },
                        move || Some(SharedString::from(t!("look.appearance_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let appearance = match id.as_ref() {
                                    "light" => Appearance::Light,
                                    "dark" => Appearance::Dark,
                                    _ => Appearance::System,
                                };
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice { appearance, ..now });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-appearance-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.radius_label")),
                    move || SharedString::from(t!("look.radius_desc")),
                    ui_select(
                        radius_items,
                        move || {
                            Some(SharedString::from(
                                store.theme_choice.get().look.radius.id(),
                            ))
                        },
                        move || {
                            SharedString::from(t!(store.theme_choice.get().look.radius.label_key()))
                        },
                        move || Some(SharedString::from(t!("look.radius_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(radius) = UiRadius::from_id(id.as_ref())
                            {
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice {
                                    look: LookConfig { radius, ..now.look },
                                    ..now
                                });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-radius-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.density_label")),
                    move || SharedString::from(t!("look.density_desc")),
                    ui_select(
                        density_items,
                        move || {
                            Some(SharedString::from(
                                store.theme_choice.get().look.density.id(),
                            ))
                        },
                        move || {
                            SharedString::from(t!(store
                                .theme_choice
                                .get()
                                .look
                                .density
                                .label_key()))
                        },
                        move || Some(SharedString::from(t!("look.density_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(density) = UiDensity::from_id(id.as_ref())
                            {
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice {
                                    look: LookConfig {
                                        density,
                                        ..now.look
                                    },
                                    ..now
                                });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-density-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.control_height_label")),
                    move || SharedString::from(t!("look.control_height_desc")),
                    ui_select(
                        control_height_items,
                        move || {
                            Some(SharedString::from(
                                store.theme_choice.get().look.control_height.id(),
                            ))
                        },
                        move || {
                            SharedString::from(t!(store
                                .theme_choice
                                .get()
                                .look
                                .control_height
                                .label_key()))
                        },
                        move || Some(SharedString::from(t!("look.control_height_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(control_height) = UiControlHeight::from_id(id.as_ref())
                            {
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice {
                                    look: LookConfig {
                                        control_height,
                                        ..now.look
                                    },
                                    ..now
                                });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-control-height-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.menu_style_label")),
                    move || SharedString::from(t!("look.menu_style_desc")),
                    ui_select(
                        menu_style_items,
                        move || {
                            Some(SharedString::from(
                                store.theme_choice.get().look.menu_style.id(),
                            ))
                        },
                        move || {
                            SharedString::from(t!(store
                                .theme_choice
                                .get()
                                .look
                                .menu_style
                                .label_key()))
                        },
                        move || Some(SharedString::from(t!("look.menu_style_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(menu_style) = UiMenuStyle::from_id(id.as_ref())
                            {
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice {
                                    look: LookConfig {
                                        menu_style,
                                        ..now.look
                                    },
                                    ..now
                                });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-menu-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("look.menu_accent_label")),
                    move || SharedString::from(t!("look.menu_accent_desc")),
                    ui_select(
                        menu_accent_items,
                        move || {
                            Some(SharedString::from(
                                store.theme_choice.get().look.menu_accent.id(),
                            ))
                        },
                        move || {
                            SharedString::from(t!(store
                                .theme_choice
                                .get()
                                .look
                                .menu_accent
                                .label_key()))
                        },
                        move || Some(SharedString::from(t!("look.menu_accent_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(menu_accent) = UiMenuAccent::from_id(id.as_ref())
                            {
                                let now = store.theme_choice.get_untracked();
                                store.set_theme_choice(ThemeChoice {
                                    look: LookConfig {
                                        menu_accent,
                                        ..now.look
                                    },
                                    ..now
                                });
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-menu-accent-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.high_contrast")),
                    move || SharedString::from(t!("settings.high_contrast_hint")),
                    ui_switch(
                        move || store.theme_choice.get().contrast == Contrast::High,
                        move || Some(SharedString::from(t!("settings.high_contrast"))),
                        move |_: &bool| {
                            let next = toggle_contrast(store.theme_choice.get_untracked());
                            store.set_theme_choice(next);
                        },
                    ),
                )),
        )
        .child(
            ui_card()
                .child(setting_row(
                    move || SharedString::from(t!("settings.app_icon_title")),
                    move || SharedString::from(t!("settings.app_icon_hint")),
                    ui_select(
                        app_icon_items,
                        move || Some(SharedString::from(store.app_icon.get().id())),
                        move || SharedString::from(t!(store.app_icon.get().short_label_key())),
                        move || Some(SharedString::from(t!("settings.app_icon_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(style) = AppIconStyle::from_id(id.as_ref())
                            {
                                store.set_app_icon(style);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-app-icon-select"),
                ))
                .child(view().flex_row().flex_wrap().gap_3().children(
                    AppIconStyle::ALL.into_iter().map(move |style| {
                        ui_app_icon_tile(
                            preview_data_uri(style),
                            move || SharedString::from(t!(style.short_label_key())),
                            move || Some(SharedString::from(t!(style.label_key()))),
                            move || SharedString::from(t!("settings.app_icon_active")),
                            move || store.app_icon.get() == style,
                            move || store.set_app_icon(style),
                        )
                        .test_id(&format!("app-icon-tile-{}", style.id()))
                    }),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.app_icon_sync_shortcuts")),
                    move || SharedString::from(t!("settings.app_icon_hint")),
                    ui_switch(
                        move || store.sync_shell_icon_shortcuts.get(),
                        move || Some(SharedString::from(t!("settings.app_icon_sync_shortcuts"))),
                        move |on: &bool| store.set_sync_shell_icon_shortcuts(*on),
                    )
                    .test_id("app-icon-sync-shortcuts-switch"),
                )),
        )
        .child(
            ui_card()
                .child(setting_row(
                    move || SharedString::from(t!("settings.ui_icon_pack_title")),
                    move || SharedString::from(t!("settings.ui_icon_pack_hint")),
                    ui_select(
                        icon_pack_items,
                        move || Some(SharedString::from(store.ui_icon_pack.get().id())),
                        move || SharedString::from(t!(store.ui_icon_pack.get().label_key())),
                        move || Some(SharedString::from(t!("settings.ui_icon_pack_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Some(pack) = UiIconPack::from_id(id.as_ref())
                            {
                                store.set_ui_icon_pack(pack);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-ui-icon-pack-select"),
                ))
                .child(view().flex_row().flex_wrap().gap_3().children(
                    UiIconPack::ALL.into_iter().map(move |pack| {
                        ui_icon_pack_tile(
                            pack,
                            move || SharedString::from(t!(pack.label_key())),
                            move || SharedString::from(t!(pack.desc_key())),
                            move || Some(SharedString::from(t!(pack.label_key()))),
                            move || SharedString::from(t!("settings.app_icon_active")),
                            move || store.ui_icon_pack.get() == pack,
                            move || store.set_ui_icon_pack(pack),
                        )
                        .test_id(&format!("ui-icon-pack-tile-{}", pack.id()))
                    }),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.colored_icons_title")),
                    move || SharedString::from(t!("settings.colored_icons_desc")),
                    ui_switch(
                        move || store.colored_icons.get(),
                        move || Some(SharedString::from(t!("settings.colored_icons_title"))),
                        move |on: &bool| store.set_colored_icons(*on),
                    )
                    .test_id("settings-colored-icons-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.icon_size_title")),
                    move || SharedString::from(t!("settings.icon_size_desc")),
                    ui_number_input(
                        move || Some(clean_f32_to_f64(store.ui_icon_size.get())),
                        16.0,
                        36.0,
                        1.0,
                        Some("px"),
                        None,
                        ControlSize::Md,
                        move || Some(SharedString::from(t!("settings.icon_size_title"))),
                        move |val| store.set_ui_icon_size(val as f32),
                    )
                    .w(px(156.0))
                    .test_id("settings-ui-icon-size-select"),
                )),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.layout_title"))
                        .mb_1p5()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(setting_row(
                    move || SharedString::from(t!("settings.inbox_mode_label")),
                    move || SharedString::from(t!("settings.inbox_mode_desc")),
                    ui_select(
                        inbox_mode_items,
                        move || Some(SharedString::from(store.inbox_view_mode.get().id())),
                        move || {
                            SharedString::from(match store.inbox_view_mode.get() {
                                InboxViewMode::Streams => t!("triage.mode_streams"),
                                InboxViewMode::OutlookFocused => {
                                    t!("triage.mode_outlook_focused")
                                }
                                InboxViewMode::GmailCategories => {
                                    t!("triage.mode_gmail_categories")
                                }
                            })
                        },
                        move || Some(SharedString::from(t!("settings.inbox_mode_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_inbox_view_mode(InboxViewMode::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-inbox-mode-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.reading_pane_label")),
                    move || SharedString::from(t!("settings.layout_title")),
                    ui_select(
                        pane_items,
                        move || Some(SharedString::from(store.reading_pane_layout.get().id())),
                        move || {
                            SharedString::from(match store.reading_pane_layout.get() {
                                ReadingPaneLayout::Right => t!("settings.reading_pane_right"),
                                ReadingPaneLayout::Bottom => t!("settings.reading_pane_bottom"),
                                ReadingPaneLayout::Hidden => t!("settings.reading_pane_hidden"),
                            })
                        },
                        move || Some(SharedString::from(t!("settings.reading_pane_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_reading_pane_layout(ReadingPaneLayout::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-reading-pane-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.thread_style_label")),
                    move || SharedString::from(t!("settings.thread_style_desc")),
                    ui_select(
                        thread_style_items,
                        move || Some(SharedString::from(store.thread_style.get().id())),
                        move || {
                            SharedString::from(match store.thread_style.get() {
                                ThreadStyle::Stacked => t!("settings.thread_style_stacked"),
                                ThreadStyle::Conversational => {
                                    t!("settings.thread_style_conversational")
                                }
                            })
                        },
                        move || Some(SharedString::from(t!("settings.thread_style_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_thread_style(ThreadStyle::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-thread-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.sidebar_mode_label")),
                    move || SharedString::from(t!("settings.sidebar_mode_desc")),
                    ui_select(
                        sidebar_mode_items,
                        move || Some(SharedString::from(store.sidebar_mode.get().id())),
                        move || {
                            SharedString::from(match store.sidebar_mode.get() {
                                SidebarMode::Expanded => t!("settings.sidebar_mode_expanded"),
                                SidebarMode::Compact => t!("settings.sidebar_mode_compact"),
                                SidebarMode::Hidden => t!("settings.sidebar_mode_hidden"),
                            })
                        },
                        move || Some(SharedString::from(t!("settings.sidebar_mode_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_sidebar_mode(SidebarMode::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-sidebar-mode-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.density_label")),
                    move || SharedString::from(t!("settings.layout_title")),
                    ui_select(
                        list_density_items,
                        move || Some(SharedString::from(store.list_density.get().id())),
                        move || {
                            SharedString::from(match store.list_density.get() {
                                ListDensity::Comfortable => t!("settings.density_comfortable"),
                                ListDensity::Compact => t!("settings.density_compact"),
                            })
                        },
                        move || Some(SharedString::from(t!("settings.density_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_list_density(ListDensity::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-list-density-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.preview_lines_title")),
                    move || SharedString::from(t!("settings.preview_lines_desc")),
                    ui_select(
                        preview_lines_items,
                        move || {
                            Some(SharedString::from(
                                store.thread_preview_lines.get().to_string(),
                            ))
                        },
                        move || {
                            SharedString::from(match store.thread_preview_lines.get() {
                                1 => t!("settings.preview_lines_1"),
                                3 => t!("settings.preview_lines_3"),
                                _ => t!("settings.preview_lines_2"),
                            })
                        },
                        move || Some(SharedString::from(t!("settings.preview_lines_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next
                                && let Ok(n) = id.as_ref().parse::<u8>()
                            {
                                store.set_thread_preview_lines(n);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-preview-lines-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.fetch_sender_icons_title")),
                    move || SharedString::from(t!("settings.fetch_sender_icons_desc")),
                    ui_switch(
                        move || store.fetch_sender_icons.get(),
                        move || Some(SharedString::from(t!("settings.fetch_sender_icons_title"))),
                        move |on: &bool| {
                            if *on != store.fetch_sender_icons.get_untracked() {
                                store.set_fetch_sender_icons(*on);
                            }
                        },
                    )
                    .test_id("settings-fetch-sender-icons-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.reading_width_title")),
                    move || SharedString::from(t!("settings.reading_width_desc")),
                    ui_select(
                        reading_width_items,
                        move || Some(SharedString::from(store.reading_width.get().id())),
                        move || SharedString::from(t!(store.reading_width.get().label_key())),
                        move || Some(SharedString::from(t!("settings.reading_width_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_reading_width(ReadingWidthMode::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-reading-width-select"),
                ))
                .child(when(
                    move || store.reading_width.get() == ReadingWidthMode::Custom,
                    move || {
                        view().gap_2().child(ui_separator()).child(setting_row(
                            move || SharedString::from(t!("settings.reading_width_custom_title")),
                            move || SharedString::from(t!("settings.reading_width_custom_desc")),
                            ui_number_input(
                                move || Some(clean_f32_to_f64(store.reading_width_custom_px.get())),
                                f64::from(ReadingWidthMode::MIN_CUSTOM_PX),
                                f64::from(ReadingWidthMode::MAX_CUSTOM_PX),
                                20.0,
                                Some("px"),
                                None,
                                ControlSize::Md,
                                move || {
                                    Some(SharedString::from(t!(
                                        "settings.reading_width_custom_title"
                                    )))
                                },
                                move |val| store.set_reading_width_custom_px(val as f32),
                            )
                            .w(px(156.0))
                            .test_id("settings-reading-width-custom-input"),
                        ))
                    },
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.rich_toolbar_style_title")),
                    move || SharedString::from(t!("settings.rich_toolbar_style_desc")),
                    ui_select(
                        rich_toolbar_items,
                        move || Some(SharedString::from(store.rich_toolbar_style.get().id())),
                        move || SharedString::from(t!(store.rich_toolbar_style.get().label_key())),
                        move || Some(SharedString::from(t!("settings.rich_toolbar_style_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store
                                    .set_rich_toolbar_style(RichToolbarStyle::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-rich-toolbar-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.rich_glyph_style_title")),
                    move || SharedString::from(t!("settings.rich_glyph_style_desc")),
                    ui_select(
                        rich_glyph_items,
                        move || Some(SharedString::from(store.rich_format_glyph_style.get().id())),
                        move || {
                            SharedString::from(t!(store.rich_format_glyph_style.get().label_key()))
                        },
                        move || Some(SharedString::from(t!("settings.rich_glyph_style_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_rich_format_glyph_style(RichFormatGlyphStyle::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-rich-glyph-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.rich_bubble_menu_title")),
                    move || SharedString::from(t!("settings.rich_bubble_menu_desc")),
                    ui_switch(
                        move || store.rich_bubble_menu_enabled.get(),
                        move || Some(SharedString::from(t!("settings.rich_bubble_menu_title"))),
                        move |on: &bool| store.set_rich_bubble_menu_enabled(*on),
                    )
                    .test_id("settings-rich-bubble-menu-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.link_inspector_style_title")),
                    move || SharedString::from(t!("settings.link_inspector_style_desc")),
                    ui_select(
                        link_inspector_style_items,
                        move || Some(SharedString::from(store.link_inspector_style.get().id())),
                        move || {
                            SharedString::from(t!(store.link_inspector_style.get().label_key()))
                        },
                        move || {
                            Some(SharedString::from(t!(
                                "settings.link_inspector_style_title"
                            )))
                        },
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_link_inspector_style(LinkInspectorStyle::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-link-inspector-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.link_inspector_pos_title")),
                    move || SharedString::from(t!("settings.link_inspector_pos_desc")),
                    ui_select(
                        link_inspector_pos_items,
                        move || Some(SharedString::from(store.link_inspector_position.get().id())),
                        move || {
                            SharedString::from(t!(store.link_inspector_position.get().label_key()))
                        },
                        move || Some(SharedString::from(t!("settings.link_inspector_pos_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_link_inspector_position(LinkInspectorPosition::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-link-inspector-pos-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.accounts_col_gap_title")),
                    move || SharedString::from(t!("settings.accounts_col_gap_desc")),
                    ui_number_input(
                        move || Some(clean_f32_to_f64(store.accounts_grid_col_gap.get())),
                        2.0,
                        24.0,
                        1.0,
                        Some("px"),
                        None,
                        ControlSize::Md,
                        move || Some(SharedString::from(t!("settings.accounts_col_gap_title"))),
                        move |val| store.set_accounts_grid_col_gap(val as f32),
                    )
                    .w(px(156.0))
                    .test_id("settings-accounts-col-gap-input"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.accounts_badge_format_title")),
                    move || SharedString::from(t!("settings.accounts_badge_format_desc")),
                    ui_select(
                        accounts_badge_items,
                        move || Some(SharedString::from(store.accounts_badge_format.get().id())),
                        move || {
                            SharedString::from(t!(store.accounts_badge_format.get().label_key()))
                        },
                        move || {
                            Some(SharedString::from(t!(
                                "settings.accounts_badge_format_title"
                            )))
                        },
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_accounts_badge_format(AccountsBadgeFormat::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-accounts-badge-format-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.accounts_hover_style_title")),
                    move || SharedString::from(t!("settings.accounts_hover_style_desc")),
                    ui_select(
                        accounts_hover_items,
                        move || Some(SharedString::from(store.accounts_hover_style.get().id())),
                        move || {
                            SharedString::from(t!(store.accounts_hover_style.get().label_key()))
                        },
                        move || {
                            Some(SharedString::from(t!(
                                "settings.accounts_hover_style_title"
                            )))
                        },
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_accounts_hover_style(AccountsHoverCardStyle::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-accounts-hover-style-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.accounts_position_title")),
                    move || SharedString::from(t!("settings.accounts_position_desc")),
                    ui_select(
                        accounts_position_items,
                        move || {
                            Some(SharedString::from(
                                store.accounts_sidebar_position.get().id(),
                            ))
                        },
                        move || {
                            SharedString::from(t!(store
                                .accounts_sidebar_position
                                .get()
                                .label_key()))
                        },
                        move || Some(SharedString::from(t!("settings.accounts_position_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_accounts_sidebar_position(
                                    AccountsSidebarPosition::from_id(id.as_ref()),
                                );
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("settings-accounts-position-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.scrollbar_width_title")),
                    move || SharedString::from(t!("settings.scrollbar_width_desc")),
                    ui_number_input(
                        move || Some(clean_f32_to_f64(store.scrollbar_width.get())),
                        6.0,
                        24.0,
                        1.0,
                        Some("px"),
                        None,
                        ControlSize::Md,
                        move || Some(SharedString::from(t!("settings.scrollbar_width_title"))),
                        move |val| store.set_scrollbar_width(val as f32),
                    )
                    .w(px(156.0))
                    .test_id("settings-scrollbar-width-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("viewport.focus_mode")),
                    move || SharedString::from(t!("nav.collapse_sidebar")),
                    ui_switch(
                        move || store.focus_mode.get(),
                        move || Some(SharedString::from(t!("viewport.focus_mode"))),
                        move |on: &bool| {
                            if *on != store.focus_mode.get_untracked() {
                                store.toggle_focus_mode();
                            }
                        },
                    ),
                )),
        )
        .child(
            ui_card()
                .child(setting_row(
                    move || SharedString::from(t!("settings.language")),
                    move || SharedString::from(t!("settings.language_hint")),
                    ui_select(
                        lang_items,
                        move || Some(SharedString::from(store.language.get().tag())),
                        move || SharedString::from(store.language.get().native_label()),
                        move || Some(SharedString::from(t!("settings.language"))),
                        move |next: &Option<SharedString>| {
                            if let Some(tag) = next {
                                store.set_language(AppLanguage::from_tag(tag.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0)),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.app_font_size_title")),
                    move || SharedString::from(t!("settings.app_font_size_desc")),
                    ui_number_input(
                        move || Some(clean_f32_to_f64(store.app_font_size.get())),
                        11.0,
                        22.0,
                        0.5,
                        Some("px"),
                        None,
                        ControlSize::Md,
                        move || Some(SharedString::from(t!("settings.app_font_size_title"))),
                        move |val| store.set_app_font_size(val as f32),
                    )
                    .w(px(156.0))
                    .test_id("settings-app-font-size-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.reading_font")),
                    move || SharedString::from(t!("viewport.mode_editorial")),
                    ui_select(
                        font_items,
                        move || Some(SharedString::from(store.reading_font.get().id())),
                        move || SharedString::from(store.reading_font.get().display_name()),
                        move || Some(SharedString::from(t!("settings.reading_font"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_reading_font(ReadingFont::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(184.0)),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.reading_font_size")),
                    move || SharedString::from(t!("settings.reading_font_size_desc")),
                    ui_number_input(
                        move || Some(clean_f32_to_f64(store.reading_font_size.get())),
                        14.0,
                        24.0,
                        0.5,
                        Some("pt"),
                        None,
                        ControlSize::Md,
                        move || Some(SharedString::from(t!("settings.reading_font_size"))),
                        move |val| store.set_reading_font_size(val as f32),
                    )
                    .w(px(156.0))
                    .test_id("settings-reading-font-size-input"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || {
                        SharedString::from(t!(
                            "settings.ui_zoom",
                            percent =
                                format_compact_decimal(f64::from(store.ui_zoom.get()) * 100.0)
                        ))
                    },
                    move || SharedString::from(t!("look.zoom_desc")),
                    ui_number_input(
                        move || Some(clean_f32_to_f64(store.ui_zoom.get() * 100.0)),
                        85.0,
                        150.0,
                        5.0,
                        Some("%"),
                        None,
                        ControlSize::Md,
                        move || Some(SharedString::from(t!("look.zoom_desc"))),
                        move |val| store.set_ui_zoom((val / 100.0) as f32),
                    )
                    .w(px(156.0))
                    .test_id("settings-ui-zoom-select"),
                )),
        )
}

fn accounts_tab(store: AppStore) -> View {
    let dav_preset = signal(DavProviderPreset::AsterBridge);
    let dav_user = signal(String::new());
    let dav_secret = signal(String::new());
    let dav_custom_url = signal(String::new());
    let dav_preset_items: Vec<SelectItem> = DavProviderPreset::ALL
        .iter()
        .map(|p| SelectItem::new(p.id(), t!(p.label_key())))
        .collect();
    let sync_mode_items: Vec<SelectItem> = SyncMode::ALL
        .iter()
        .map(|m| SelectItem::new(m.id(), t!(m.label_key())))
        .collect();
    let retention_items: Vec<SelectItem> = LocalMailRetention::ALL
        .iter()
        .map(|r| SelectItem::new(r.id(), t!(r.label_key())))
        .collect();

    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.accounts"))
        }))
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.accounts_hint"))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(each(
                    store.accounts,
                    |a| a.id.as_str().to_owned(),
                    move |acc, _| {
                        let acc_snap = acc.get_untracked();
                        let acc_id_test = acc_snap.id.clone();
                        let acc_id_edit = acc_snap.id.clone();
                        let acc_id_rm = acc_snap.id.clone();
                        let acc_id_rename = acc_snap.id.clone();
                        let acc_id_rename_btn = acc_snap.id.clone();
                        let acc_id_err = acc_snap.id.clone();
                        let acc_id_dot = acc_snap.id;
                        let renaming = signal(false);
                        let rename_draft = signal(String::new());
                        let is_external = move || {
                            acc.with(|a| a.provider != ecclesiamail_core::ProviderKind::LocalOnly)
                        };
                        let status_dot_col = move || {
                            if !is_external() {
                                crate::theme::success()
                            } else if store
                                .account_sync_errors
                                .with(|m| m.contains_key(&acc_id_dot))
                            {
                                theme().destructive
                            } else if store.account_sync_ok.with(|set| set.contains(&acc_id_dot)) {
                                crate::theme::success()
                            } else {
                                crate::theme::warning()
                            }
                        };
                        let err_msg = computed(move || {
                            store
                                .account_sync_errors
                                .with(|m| m.get(&acc_id_err).cloned())
                        });

                        view()
                            .w_full()
                            .gap_1()
                            .py_1()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        view()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex_row()
                                            .items_center()
                                            .gap_2p5()
                                            .child(
                                                // Spanning 32px brand logo matching both lines + live status dot.
                                                view()
                                                    .relative()
                                                    .w(px(32.0))
                                                    .h(px(32.0))
                                                    .flex_shrink(0.0)
                                                    .items_center()
                                                    .justify_center()
                                                    .child(dynamic(move || {
                                                        let a = acc.get();
                                                        let brand = ProviderBrand::detect(
                                                            &a.email,
                                                            a.provider,
                                                        );
                                                        provider_logo(brand, 32.0).into_element()
                                                    }))
                                                    .child(
                                                        view()
                                                            .absolute()
                                                            .bottom(px(-1.0))
                                                            .end(px(-1.0))
                                                            .w(px(9.5))
                                                            .h(px(9.5))
                                                            .rounded_full()
                                                            .bg(status_dot_col)
                                                            .border(px(1.5))
                                                            .border_color(move || theme().card)
                                                            .accessibility_elements_hidden(true),
                                                    ),
                                            )
                                            .child(dynamic(move || {
                                                if renaming.get() {
                                                    let id_submit = acc_id_rename.clone();
                                                    let id_btn = acc_id_rename_btn.clone();
                                                    view()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .gap_1()
                                                        .child(
                                                            view()
                                                                .flex_row()
                                                                .items_center()
                                                                .gap_1p5()
                                                                .child(
                                                                    ui_input(
                                                                        rename_draft,
                                                                        move || {
                                                                            SharedString::from(t!(
                                                                                "nav.account_name_placeholder"
                                                                            ))
                                                                        },
                                                                        ControlSize::Sm,
                                                                    )
                                                                    .on_submit(move |val: &String| {
                                                                        if !val.trim().is_empty() {
                                                                            store.rename_account(
                                                                                &id_submit, val,
                                                                            );
                                                                        }
                                                                        renaming.set(false);
                                                                    })
                                                                    .flex_1()
                                                                    .min_w(px(120.0)),
                                                                )
                                                                .child(ui_icon_button(
                                                                    UiIcon::Check,
                                                                    move || {
                                                                        Some(SharedString::from(t!(
                                                                            "nav.save_name"
                                                                        )))
                                                                    },
                                                                    ControlSize::Sm,
                                                                    || false,
                                                                    move || {
                                                                        let val = rename_draft
                                                                            .get_untracked();
                                                                        if !val.trim().is_empty() {
                                                                            store.rename_account(
                                                                                &id_btn, &val,
                                                                            );
                                                                        }
                                                                        renaming.set(false);
                                                                    },
                                                                ))
                                                                .child(ui_icon_button(
                                                                    UiIcon::Close,
                                                                    move || {
                                                                        Some(SharedString::from(t!(
                                                                            "viewport.close"
                                                                        )))
                                                                    },
                                                                    ControlSize::Sm,
                                                                    || false,
                                                                    move || renaming.set(false),
                                                                )),
                                                        )
                                                        .child(
                                                            text(move || acc.get().email)
                                                                .text_xs()
                                                                .line_height(px(15.0))
                                                                .text_color(move || {
                                                                    theme().muted_foreground
                                                                }),
                                                        )
                                                        .into_element()
                                                } else {
                                                    view()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .child(
                                                            text(move || acc.get().display_name)
                                                                .text_sm()
                                                                .line_height(px(17.0))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .truncate()
                                                                .text_color(move || {
                                                                    theme().card_foreground
                                                                }),
                                                        )
                                                        .child(
                                                            text(move || acc.get().email)
                                                                .text_xs()
                                                                .line_height(px(15.0))
                                                                .truncate()
                                                                .text_color(move || {
                                                                    theme().muted_foreground
                                                                }),
                                                        )
                                                        .into_element()
                                                }
                                            })),
                                    )
                                    .child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .child(ui_badge(
                                                move || {
                                                    SharedString::from(
                                                        crate::mail_sync::provider_display_label(
                                                            acc.get().provider,
                                                        ),
                                                    )
                                                },
                                                BadgeTone::Neutral,
                                                Some(UiIcon::Lock),
                                            ))
                                            .child(ui_icon_button(
                                                UiIcon::Compose,
                                                move || {
                                                    Some(SharedString::from(t!(
                                                        "nav.rename_account"
                                                    )))
                                                },
                                                ControlSize::Md,
                                                move || renaming.get(),
                                                move || {
                                                    rename_draft.set(acc.get_untracked().display_name);
                                                    renaming.update(|v| *v = !*v);
                                                },
                                            ))
                                            .child(when(is_external, move || {
                                                let id_edit = acc_id_edit.clone();
                                                let id_test = acc_id_test.clone();
                                                let id_rm = acc_id_rm.clone();
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_1()
                                                    .child(ui_button(
                                                        move || {
                                                            SharedString::from(t!(
                                                                "settings.account_edit"
                                                            ))
                                                        },
                                                        ButtonVariant::Outline,
                                                        ControlSize::Md,
                                                        Some(UiIcon::Settings),
                                                        move || {
                                                            store.open_edit_account(id_edit.clone())
                                                        },
                                                    ))
                                                    .child(ui_button(
                                                        move || {
                                                            SharedString::from(t!(
                                                                "settings.account_test"
                                                            ))
                                                        },
                                                        ButtonVariant::Outline,
                                                        ControlSize::Md,
                                                        Some(UiIcon::Refresh),
                                                        move || {
                                                            store.test_account_connection_live(
                                                                &id_test,
                                                            )
                                                        },
                                                    ))
                                                    .child(ui_button(
                                                        move || {
                                                            SharedString::from(t!(
                                                                "settings.account_remove"
                                                            ))
                                                        },
                                                        ButtonVariant::Ghost,
                                                        ControlSize::Md,
                                                        Some(UiIcon::Trash),
                                                        move || store.remove_account(&id_rm),
                                                    ))
                                            })),
                                    ),
                            )
                            .child(when(
                                move || err_msg.with(Option::is_some),
                                move || {
                                    text(move || err_msg.get().unwrap_or_default())
                                        .ps(px(42.0))
                                        .text_xs()
                                        .text_color(move || theme().destructive)
                                },
                            ))
                    },
                ))
                .child(ui_button(
                    move || SharedString::from(t!("onboarding.add_account")),
                    ButtonVariant::Primary,
                    ControlSize::Md,
                    Some(UiIcon::Plus),
                    move || store.open_onboarding(),
                )),
        )
        .child(
            ui_card()
                .test_id("sync-storage-settings-card")
                .gap_2p5()
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(200.0))
                                .gap_0p5()
                                .child(
                                    text(move || t!("settings.sync_storage_title"))
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(
                                    text(move || t!("settings.sync_storage_desc"))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(
                                        if matches!(store.sync_status.get(), SyncStatus::Syncing) {
                                            t!("sync.syncing")
                                        } else {
                                            t!("settings.sync_now_btn")
                                        },
                                    )
                                },
                                ButtonVariant::Secondary,
                                ControlSize::Md,
                                Some(UiIcon::Refresh),
                                move || store.check_mail(),
                            )
                            .disabled(move || matches!(store.sync_status.get(), SyncStatus::Syncing))
                            .test_id("settings-sync-now-btn"),
                        ),
                )
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.sync_mode_title")),
                    move || SharedString::from(t!("settings.sync_mode_desc")),
                    ui_select(
                        sync_mode_items,
                        move || Some(SharedString::from(store.sync_mode.get().id())),
                        move || SharedString::from(t!(store.sync_mode.get().label_key())),
                        move || Some(SharedString::from(t!("settings.sync_mode_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_sync_mode(SyncMode::from_id(id.as_ref()));
                            }
                        },
                    )
                    .min_w(px(210.0))
                    .test_id("settings-sync-mode-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.retention_title")),
                    move || SharedString::from(t!("settings.retention_desc")),
                    ui_select(
                        retention_items,
                        move || Some(SharedString::from(store.local_mail_retention.get().id())),
                        move || {
                            SharedString::from(t!(store.local_mail_retention.get().label_key()))
                        },
                        move || Some(SharedString::from(t!("settings.retention_title"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_local_mail_retention(LocalMailRetention::from_id(
                                    id.as_ref(),
                                ));
                            }
                        },
                    )
                    .min_w(px(210.0))
                    .test_id("settings-retention-mode-select"),
                ))
                .child(when(
                    move || store.local_mail_retention.get() == LocalMailRetention::CustomDays,
                    move || {
                        view()
                            .gap_2p5()
                            .child(ui_separator())
                            .child(setting_row(
                                move || {
                                    SharedString::from(t!("settings.retention_custom_days_title"))
                                },
                                move || {
                                    SharedString::from(t!("settings.retention_custom_days_desc"))
                                },
                                ui_number_input(
                                    move || Some(f64::from(store.local_mail_retention_days.get())),
                                    f64::from(LocalMailRetention::MIN_CUSTOM_DAYS),
                                    f64::from(LocalMailRetention::MAX_CUSTOM_DAYS),
                                    1.0,
                                    Some("days"),
                                    None,
                                    ControlSize::Md,
                                    move || {
                                        Some(SharedString::from(t!(
                                            "settings.retention_custom_days_title"
                                        )))
                                    },
                                    move |val| {
                                        let rounded = val.round().clamp(
                                            f64::from(LocalMailRetention::MIN_CUSTOM_DAYS),
                                            f64::from(LocalMailRetention::MAX_CUSTOM_DAYS),
                                        ) as u32;
                                        store.set_local_mail_retention_days(rounded);
                                    },
                                )
                                .w(px(164.0))
                                .test_id("settings-retention-days-input"),
                            ))
                    },
                ))
                .child(ui_separator())
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(220.0))
                                .gap_0p5()
                                .child(
                                    text(move || {
                                        t!(
                                            "settings.retention_disk_usage",
                                            size = format_byte_size(store.local_storage_bytes.get())
                                        )
                                    })
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().card_foreground),
                                )
                                .child(when(
                                    move || {
                                        store.local_mail_retention.get() != LocalMailRetention::All
                                    },
                                    move || {
                                        text(move || t!("settings.retention_server_safe_note"))
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground)
                                    },
                                )),
                        )
                        .child(when(
                            move || store.local_mail_retention.get() != LocalMailRetention::All,
                            move || {
                                ui_button(
                                    move || SharedString::from(t!("settings.retention_apply_btn")),
                                    ButtonVariant::Outline,
                                    ControlSize::Md,
                                    Some(UiIcon::Trash),
                                    move || {
                                        let _ = store.apply_local_mail_retention(true);
                                    },
                                )
                                .test_id("settings-retention-clean-btn")
                            },
                        )),
                ),
        )
        .child(html_signature_builder_card(store))
        .child(
            ui_card()
                .test_id("dav-sync-settings-card")
                .gap_2p5()
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(200.0))
                                .gap_0p5()
                                .child(
                                    text(move || t!("dav.settings_title"))
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(
                                    text(move || t!("dav.settings_desc"))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(if store.dav_syncing.get() {
                                        t!("dav.syncing_btn")
                                    } else {
                                        t!("dav.sync_now_btn")
                                    })
                                },
                                ButtonVariant::Secondary,
                                ControlSize::Md,
                                Some(UiIcon::Refresh),
                                move || store.sync_dav_accounts_now(),
                            )
                            .disabled(move || store.dav_syncing.get())
                            .test_id("dav-sync-now-btn"),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            ui_select(
                                dav_preset_items,
                                move || Some(SharedString::from(dav_preset.get().id())),
                                move || SharedString::from(t!(dav_preset.get().label_key())),
                                move || Some(SharedString::from(t!("dav.preset_label"))),
                                move |next: &Option<SharedString>| {
                                    if let Some(id) = next {
                                        dav_preset.set(DavProviderPreset::from_id(id.as_ref()));
                                    }
                                },
                            )
                            .min_w(px(184.0))
                            .test_id("dav-preset-select"),
                        )
                        .child(
                            ui_input(
                                dav_user,
                                move || SharedString::from(t!("dav.username_placeholder")),
                                ControlSize::Md,
                            )
                            .flex_1()
                            .min_w(px(160.0)),
                        )
                        .child(
                            ui_input(
                                dav_secret,
                                move || SharedString::from(t!("dav.password_placeholder")),
                                ControlSize::Md,
                            )
                            .masked(true)
                            .flex_1()
                            .min_w(px(160.0)),
                        ),
                )
                .child(when(
                    move || {
                        matches!(
                            dav_preset.get(),
                            DavProviderPreset::Nextcloud | DavProviderPreset::Custom
                        )
                    },
                    move || {
                        ui_input(
                            dav_custom_url,
                            move || SharedString::from(t!("dav.custom_url_placeholder")),
                            ControlSize::Md,
                        )
                    },
                ))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(when(
                            move || store.dav_last_status.with(Option::is_some),
                            move || {
                                text(move || store.dav_last_status.get().unwrap_or_default())
                                    .flex_1()
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground)
                            },
                        ))
                        .child(
                            ui_button(
                                move || SharedString::from(t!("dav.add_account_btn")),
                                ButtonVariant::Primary,
                                ControlSize::Md,
                                Some(UiIcon::Plus),
                                move || {
                                    let preset = dav_preset.get_untracked();
                                    let user = dav_user.get_untracked();
                                    let secret = dav_secret.get_untracked();
                                    if user.trim().is_empty()
                                        && preset != DavProviderPreset::AsterBridge
                                    {
                                        return;
                                    }
                                    let mut cfg = if preset == DavProviderPreset::AsterBridge {
                                        DavAccountConfig::for_aster_bridge(
                                            user.trim().to_owned(),
                                            secret,
                                        )
                                    } else {
                                        DavAccountConfig::for_preset(
                                            preset,
                                            user.trim().to_owned(),
                                            DavAuth::Basic {
                                                username: user.trim().to_owned(),
                                                password: secret,
                                            },
                                        )
                                    };
                                    let custom = dav_custom_url.get_untracked();
                                    if !custom.trim().is_empty() {
                                        cfg.caldav_url = Some(custom.trim().to_owned());
                                        cfg.carddav_url = Some(custom.trim().to_owned());
                                    }
                                    store.save_dav_config(cfg);
                                    dav_secret.set(String::new());
                                },
                            )
                            .test_id("dav-add-btn"),
                        ),
                )
                .child(dynamic(move || {
                    let cfgs = store.dav_configs.get();
                    if cfgs.is_empty() {
                        return view().into_element();
                    }
                    let mut list = view().gap_1p5();
                    for (idx, cfg) in cfgs.into_iter().enumerate() {
                        let label = format!(
                            "{} ({})",
                            t!(cfg.preset.label_key()),
                            if cfg.username.is_empty() {
                                "127.0.0.1:1081"
                            } else {
                                cfg.username.as_str()
                            }
                        );
                        list = list.child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    text(label)
                                        .text_xs()
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(ui_button(
                                    move || SharedString::from(t!("settings.account_remove")),
                                    ButtonVariant::Ghost,
                                    ControlSize::Md,
                                    Some(UiIcon::Trash),
                                    move || store.remove_dav_config(idx),
                                )),
                        );
                    }
                    list.into_element()
                })),
        )
}

fn privacy_tab(store: AppStore) -> View {
    let reveal_recovery = signal(false);
    let e2ee_email = signal(String::new());
    let e2ee_pubkey = signal(String::new());
    let e2ee_error = signal(None::<String>);
    let ensure_recovery_key = move || -> Option<String> { store.ensure_session_recovery_key() };
    let policy_items = vec![
        SelectItem::new("block_all", t!("settings.ohttp_block")),
        SelectItem::new("ask_blind", t!("settings.ohttp_ask")),
        SelectItem::new("precache", t!("settings.ohttp_precache")),
    ];

    effect(move || {
        let relay = store.ohttp_relay_url.get();
        store.update_and_persist_settings(|s| s.ohttp_relay_url = relay);
    });

    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.privacy"))
        }))
        .child(
            ui_card()
                .child(setting_row(
                    move || SharedString::from(t!("settings.ohttp_policy")),
                    move || SharedString::from(t!("shield.title")),
                    ui_select(
                        policy_items,
                        move || {
                            Some(SharedString::from(match store.ohttp_policy.get() {
                                ImageFetchPolicy::BlockAll => "block_all",
                                ImageFetchPolicy::AskViaBlindRelay => "ask_blind",
                                ImageFetchPolicy::DecoupledBlindPreCache => "precache",
                            }))
                        },
                        move || {
                            SharedString::from(match store.ohttp_policy.get() {
                                ImageFetchPolicy::BlockAll => t!("settings.ohttp_block"),
                                ImageFetchPolicy::AskViaBlindRelay => t!("settings.ohttp_ask"),
                                ImageFetchPolicy::DecoupledBlindPreCache => {
                                    t!("settings.ohttp_precache")
                                }
                            })
                        },
                        move || Some(SharedString::from(t!("settings.ohttp_policy"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let policy = match id.as_ref() {
                                    "block_all" => ImageFetchPolicy::BlockAll,
                                    "precache" => ImageFetchPolicy::DecoupledBlindPreCache,
                                    _ => ImageFetchPolicy::AskViaBlindRelay,
                                };
                                store.set_ohttp_policy(policy);
                            }
                        },
                    ),
                ))
                .child(ui_separator())
                .child(
                    view()
                        .gap_1()
                        .child(
                            text(move || t!("settings.ohttp_relay_label"))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || theme().card_foreground),
                        )
                        .child(ui_input(
                            store.ohttp_relay_url,
                            move || SharedString::from(t!("settings.ohttp_relay_placeholder")),
                            ControlSize::Md,
                        )),
                )
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.sender_gate_enabled")),
                    move || SharedString::from(t!("sender_gate.subtitle")),
                    ui_switch(
                        move || store.sender_gate_enabled.get(),
                        move || Some(SharedString::from(t!("settings.sender_gate_enabled"))),
                        move |v: &bool| {
                            store.sender_gate_enabled.set(*v);
                            store.update_and_persist_settings(|s| s.sender_gate_enabled = *v);
                        },
                    ),
                )),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.recovery_key_title"))
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(
                    text(move || t!("settings.recovery_key_hint"))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(if reveal_recovery.get() {
                                        t!("settings.recovery_key_hide")
                                    } else {
                                        t!("settings.recovery_key_reveal")
                                    })
                                },
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(UiIcon::Key),
                                move || {
                                    let next = !reveal_recovery.get_untracked();
                                    if next {
                                        let _ = ensure_recovery_key();
                                    }
                                    reveal_recovery.set(next);
                                },
                            )
                            .test_id("recovery-key-reveal-btn"),
                        )
                        .child(ui_button(
                            move || SharedString::from(t!("settings.recovery_key_copy")),
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Copy),
                            move || {
                                if let Some(key) = ensure_recovery_key() {
                                    spawn(async move {
                                        let _ = set_clipboard_text(key).await;
                                    });
                                    store
                                        .toasts
                                        .push(t!("url_hover.copied"), Duration::from_secs(3));
                                }
                            },
                        ))
                        .child(
                            ui_button(
                                move || SharedString::from(t!("settings.backup_mark_saved")),
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(UiIcon::Check),
                                move || store.mark_recovery_key_backed_up(),
                            )
                            .disabled(move || !store.recovery_key_revealed.get())
                            .test_id("recovery-key-saved-btn"),
                        )
                        .child(when(
                            move || store.recovery_key_revealed.get(),
                            move || {
                                ui_button(
                                    move || {
                                        SharedString::from(t!("settings.recovery_key_regenerate"))
                                    },
                                    ButtonVariant::Ghost,
                                    ControlSize::Md,
                                    Some(UiIcon::Refresh),
                                    move || {
                                        let _ = store.regenerate_recovery_key();
                                        reveal_recovery.set(true);
                                    },
                                )
                                .test_id("recovery-key-regenerate-btn")
                            },
                        )),
                )
                .child(when(reveal_recovery, move || {
                    text(move || store.session_recovery_key.get().unwrap_or_default())
                        .test_id("recovery-key-value")
                        .selectable(true)
                        .font_family("JetBrains Mono, Consolas, monospace")
                        .text_xs()
                        .text_color(move || theme().primary)
                })),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.e2ee_title"))
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(
                    text(move || t!("settings.e2ee_desc"))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(view().flex_row().flex_wrap().gap_2().child(ui_button(
                    move || SharedString::from(t!("settings.e2ee_copy_own_key")),
                    ButtonVariant::Secondary,
                    ControlSize::Md,
                    Some(UiIcon::Copy),
                    move || {
                        if let Some(pk) = store.own_pqc_public_key_b64() {
                            spawn(async move {
                                let _ = set_clipboard_text(pk).await;
                            });
                            store
                                .toasts
                                .push(t!("url_hover.copied"), Duration::from_secs(3));
                        }
                    },
                )))
                .child(ui_separator())
                .child(
                    view()
                        .gap_2()
                        .child(ui_input(
                            e2ee_email,
                            move || SharedString::from(t!("settings.e2ee_contact_email")),
                            ControlSize::Md,
                        ))
                        .child(ui_textarea(
                            e2ee_pubkey,
                            move || SharedString::from(t!("settings.e2ee_contact_pubkey")),
                            64.0,
                        ))
                        .child(when(
                            move || e2ee_error.with(Option::is_some),
                            move || {
                                text(move || e2ee_error.get().unwrap_or_default())
                                    .text_xs()
                                    .text_color(move || theme().destructive)
                            },
                        ))
                        .child(view().flex_row().justify_end().child(ui_button(
                            move || SharedString::from(t!("settings.e2ee_import_btn")),
                            ButtonVariant::Outline,
                            ControlSize::Md,
                            Some(UiIcon::Key),
                            move || {
                                let em = e2ee_email.get_untracked();
                                let pk = e2ee_pubkey.get_untracked();
                                match store.import_public_key_text(&em, &pk) {
                                    Ok(_) => {
                                        e2ee_error.set(None);
                                        e2ee_email.set(String::new());
                                        e2ee_pubkey.set(String::new());
                                    }
                                    Err(err) => e2ee_error.set(Some(err)),
                                }
                            },
                        ))),
                )
                .child(dynamic(move || {
                    let entries: Vec<String> = store
                        .recipient_pqc_keys
                        .with(|m| m.keys().cloned().collect());
                    let smime_entries = store.trusted_smime_certs.get();
                    if entries.is_empty() && smime_entries.is_empty() {
                        return view().into_element();
                    }
                    let mut list = view().gap_1p5();
                    for email_addr in entries {
                        let rm_addr = email_addr.clone();
                        list = list.child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    text(email_addr)
                                        .text_xs()
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(ui_button(
                                    move || SharedString::from(t!("settings.account_remove")),
                                    ButtonVariant::Ghost,
                                    ControlSize::Md,
                                    Some(UiIcon::Trash),
                                    move || store.remove_recipient_pqc_key(&rm_addr),
                                )),
                        );
                    }
                    if !smime_entries.is_empty() {
                        list = list.child(
                            text(move || t!("settings.smime_trusted_heading"))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || theme().muted_foreground),
                        );
                        for cert in smime_entries {
                            let rm_fp = cert.fingerprint_hex.clone();
                            let short_fp =
                                &cert.fingerprint_hex[..cert.fingerprint_hex.len().min(12)];
                            let label = if cert.email.is_empty() {
                                format!("{} ({short_fp})", cert.subject_cn)
                            } else {
                                format!("{} <{}> ({short_fp})", cert.subject_cn, cert.email)
                            };
                            list = list.child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        text(label)
                                            .text_xs()
                                            .text_color(move || theme().card_foreground),
                                    )
                                    .child(ui_button(
                                        move || SharedString::from(t!("settings.account_remove")),
                                        ButtonVariant::Ghost,
                                        ControlSize::Md,
                                        Some(UiIcon::Trash),
                                        move || store.remove_trusted_smime_cert(&rm_fp),
                                    )),
                            );
                        }
                    }
                    list.into_element()
                })),
        )
        .child(
            ui_card().child(
                view()
                    .flex_row()
                    .flex_wrap()
                    .gap_2()
                    .child(ui_button(
                        move || SharedString::from(t!("settings.default_apps_register")),
                        ButtonVariant::Secondary,
                        ControlSize::Md,
                        Some(UiIcon::Check),
                        move || {
                            if let Ok(exe) = std::env::current_exe() {
                                let _ = ecclesiamail_platform::associations::register_current_user(
                                    &exe,
                                );
                                ecclesiamail_platform::associations::notify_shell_associations();
                            }
                        },
                    ))
                    .child(ui_button(
                        move || SharedString::from(t!("settings.default_apps_open")),
                        ButtonVariant::Outline,
                        ControlSize::Md,
                        Some(UiIcon::ExternalLink),
                        move || {
                            let _ = ecclesiamail_platform::associations::open_default_apps();
                        },
                    )),
            ),
        )
}

fn shortcuts_tab(store: AppStore) -> View {
    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.shortcuts"))
        }))
        .child(
            ui_card()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text(move || t!("settings.shortcuts_hint"))
                                .flex_1()
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(ui_button(
                            move || SharedString::from(t!("settings.shortcuts_reset")),
                            ButtonVariant::Ghost,
                            ControlSize::Md,
                            Some(UiIcon::Undo),
                            move || store.reset_custom_shortcuts(),
                        )),
                )
                .child(ui_separator())
                .children(ALL_COMMANDS.iter().map(|&cmd| {
                    let cmd_id = SharedString::from(cmd.id());
                    let cmd_id_check = cmd_id.clone();
                    let cmd_id_press = cmd_id;
                    let is_recording_this = computed(move || {
                        store.shortcut_recording.get()
                            && store
                                .recording_command_id
                                .with(|opt| opt.as_ref() == Some(&cmd_id_check))
                    });
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .py_1()
                        .gap_2()
                        .child(
                            text(move || t!(cmd.label_key()))
                                .flex_1()
                                .text_sm()
                                .text_color(move || theme().card_foreground),
                        )
                        .child(ui_button(
                            move || {
                                if is_recording_this.get() {
                                    SharedString::from(t!("settings.shortcuts_listening"))
                                } else {
                                    let sc = cmd.display_shortcut(store);
                                    if sc.is_empty() {
                                        SharedString::from(t!("settings.shortcuts_record"))
                                    } else {
                                        SharedString::from(sc)
                                    }
                                }
                            },
                            ButtonVariant::Outline,
                            ControlSize::Md,
                            None,
                            move || {
                                if is_recording_this.get_untracked() {
                                    store.shortcut_recording.set(false);
                                    store.recording_command_id.set(None);
                                } else {
                                    store.recording_command_id.set(Some(cmd_id_press.clone()));
                                    store.shortcut_recording.set(true);
                                }
                            },
                        ))
                })),
        )
}

fn packs_tab(store: AppStore) -> View {
    let key_present = PACKS_VERIFYING_KEY.is_some();
    let verify_result = signal(None::<SharedString>);

    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.packs"))
        }))
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.packs_hint"))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(sized_icon(
                                    UiIcon::Key,
                                    move || store.ui_icon_size.get(),
                                    move || theme().primary,
                                ))
                                .child(ui_badge(
                                    move || {
                                        SharedString::from(if key_present {
                                            t!("settings.packs_verified_badge")
                                        } else {
                                            t!("settings.packs_key_missing_badge")
                                        })
                                    },
                                    if key_present {
                                        BadgeTone::Success
                                    } else {
                                        BadgeTone::Warning
                                    },
                                    Some(UiIcon::ShieldAlert),
                                )),
                        )
                        .child(ui_button(
                            move || SharedString::from(t!("settings.packs_verify_file")),
                            ButtonVariant::Outline,
                            ControlSize::Md,
                            Some(UiIcon::FolderOpen),
                            move || {
                                spawn(async move {
                                    if let Ok(Some(path)) = file_dialog()
                                        .filter(FileFilter::new("EcclesiaMail Pack", ["expack"]))
                                        .open_file()
                                        .await
                                        && let Ok(bytes) = std::fs::read(&path)
                                    {
                                        let verifier = PackVerifier::new(PACKS_VERIFYING_KEY);
                                        match verifier.verify_expack(&bytes) {
                                            Ok(pack) => {
                                                verify_result.set(Some(SharedString::from(
                                                    format!(
                                                        "{} v{}",
                                                        pack.manifest.id, pack.manifest.version
                                                    ),
                                                )));
                                            }
                                            Err(err) => {
                                                verify_result
                                                    .set(Some(SharedString::from(err.to_string())));
                                            }
                                        }
                                        store.cues.play(CueKind::Commit);
                                    }
                                });
                            },
                        )),
                )
                .child(
                    text(move || t!("settings.packs_key_unavailable"))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(when(
                    move || verify_result.with(Option::is_some),
                    move || {
                        text(move || verify_result.get().unwrap_or_default())
                            .text_xs()
                            .text_color(move || theme().foreground)
                    },
                )),
        )
}

fn portability_tab(store: AppStore) -> View {
    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.portability"))
        }))
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.portability_hint"))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(ui_button(
                            move || SharedString::from(t!("settings.export_mbox")),
                            ButtonVariant::Primary,
                            ControlSize::Md,
                            Some(UiIcon::Upload),
                            move || {
                                if data_dir().is_none() {
                                    let _ = store.export_vault_mbox();
                                } else {
                                    spawn(async move {
                                        if let Ok(Some(path)) = file_dialog()
                                            .file_name("ecclesiamail-export.mbox")
                                            .filter(FileFilter::new("MBOX Archive", ["mbox"]))
                                            .save_file()
                                            .await
                                        {
                                            match store.export_vault_mbox_to_path(&path) {
                                                Ok(count) => {
                                                    store.toasts.push(
                                                        t!(
                                                            "settings.portability_saved_toast",
                                                            count = count.to_string(),
                                                            path = path.display().to_string()
                                                        ),
                                                        Duration::from_secs(5),
                                                    );
                                                }
                                                Err(err) => {
                                                    store.toasts.push(err, Duration::from_secs(5));
                                                }
                                            }
                                        }
                                    });
                                }
                            },
                        ))
                        .child(ui_button(
                            move || SharedString::from(t!("settings.import_mbox")),
                            ButtonVariant::Outline,
                            ControlSize::Md,
                            Some(UiIcon::Download),
                            move || {
                                spawn(async move {
                                    if let Ok(paths) = file_dialog()
                                        .filter(FileFilter::new("Email Archives", ["mbox", "eml"]))
                                        .open_files()
                                        .await
                                    {
                                        for path in paths {
                                            let ext = path
                                                .extension()
                                                .and_then(|e| e.to_str())
                                                .map(str::to_ascii_lowercase);
                                            if ext.as_deref() == Some("eml") {
                                                let _ = store.import_eml_file(&path);
                                            } else {
                                                let _ = store.import_mbox_file(&path);
                                            }
                                        }
                                    }
                                });
                            },
                        )),
                )
                .child(when(
                    move || store.last_export_summary.with(Option::is_some),
                    move || {
                        ui_badge(
                            move || store.last_export_summary.get().unwrap_or_default(),
                            BadgeTone::Success,
                            Some(UiIcon::Check),
                        )
                    },
                )),
        )
}

fn intelligence_tab(_store: AppStore) -> View {
    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.intelligence"))
        }))
        .child(ui_card().child(setting_row(
            move || SharedString::from(t!("settings.intelligence")),
            move || SharedString::from(t!("settings.intelligence_offline_note")),
            ui_badge(
                move || SharedString::from(t!("settings.ai_mode_airgapped")),
                BadgeTone::Encrypted,
                Some(UiIcon::ShieldCheck),
            ),
        )))
}

fn notifications_tab(store: AppStore) -> View {
    let hour_label = |h: u8| -> String {
        let h = h % 24;
        let suffix = if h < 12 { "AM" } else { "PM" };
        let h12 = match h % 12 {
            0 => 12,
            v => v,
        };
        format!("{h12}:00 {suffix}")
    };
    let start_items: Vec<SelectItem> = (0u8..24)
        .map(|h| SelectItem::new(h.to_string(), hour_label(h)))
        .collect();
    let end_items: Vec<SelectItem> = (0u8..24)
        .map(|h| SelectItem::new(h.to_string(), hour_label(h)))
        .collect();

    view()
        .gap(px(10.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(ui_section_header(move || {
                    SharedString::from(t!("settings.notifications_tab"))
                }))
                .child(dynamic(move || {
                    if store.notifications_enabled.get() {
                        ui_badge(
                            move || SharedString::from(t!("settings.notifications_status_on")),
                            BadgeTone::Success,
                            Some(UiIcon::Bell),
                        )
                        .into_element()
                    } else {
                        ui_badge(
                            move || SharedString::from(t!("settings.notifications_status_off")),
                            BadgeTone::Neutral,
                            Some(UiIcon::BellOff),
                        )
                        .into_element()
                    }
                })),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.notifications_title"))
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(setting_row(
                    move || SharedString::from(t!("settings.notifications_enabled")),
                    move || SharedString::from(t!("settings.notifications_enabled_desc")),
                    ui_switch(
                        move || store.notifications_enabled.get(),
                        move || Some(SharedString::from(t!("settings.notifications_enabled"))),
                        move |on: &bool| {
                            store.save_notification_preferences(
                                *on,
                                store.quiet_hours_enabled.get_untracked(),
                                store.quiet_hours_vip_only.get_untracked(),
                            );
                        },
                    )
                    .test_id("settings-notifications-enabled-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.quiet_hours_enabled")),
                    move || SharedString::from(t!("settings.quiet_hours_schedule_desc")),
                    ui_switch(
                        move || store.quiet_hours_enabled.get(),
                        move || Some(SharedString::from(t!("settings.quiet_hours_enabled"))),
                        move |on: &bool| {
                            store.save_notification_preferences(
                                store.notifications_enabled.get_untracked(),
                                *on,
                                store.quiet_hours_vip_only.get_untracked(),
                            );
                        },
                    )
                    .test_id("settings-quiet-hours-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.quiet_hours_schedule")),
                    move || SharedString::from(t!("settings.quiet_hours_schedule_desc")),
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            view().w(px(116.0)).child(
                                ui_select(
                                    start_items,
                                    move || {
                                        Some(SharedString::from(
                                            store.quiet_hours_start_hour.get().to_string(),
                                        ))
                                    },
                                    move || {
                                        SharedString::from(hour_label(
                                            store.quiet_hours_start_hour.get(),
                                        ))
                                    },
                                    move || {
                                        Some(SharedString::from(t!("settings.quiet_hours_start")))
                                    },
                                    move |next: &Option<SharedString>| {
                                        if let Some(id) = next
                                            && let Ok(h) = id.as_ref().parse::<u8>()
                                        {
                                            store.save_quiet_hours_schedule(
                                                h,
                                                store.quiet_hours_end_hour.get_untracked(),
                                            );
                                        }
                                    },
                                )
                                .w_full(),
                            ),
                        )
                        .child(ui_inline_arrow(14.0, move || theme().muted_foreground))
                        .child(
                            view().w(px(116.0)).child(
                                ui_select(
                                    end_items,
                                    move || {
                                        Some(SharedString::from(
                                            store.quiet_hours_end_hour.get().to_string(),
                                        ))
                                    },
                                    move || {
                                        SharedString::from(hour_label(
                                            store.quiet_hours_end_hour.get(),
                                        ))
                                    },
                                    move || {
                                        Some(SharedString::from(t!("settings.quiet_hours_end")))
                                    },
                                    move |next: &Option<SharedString>| {
                                        if let Some(id) = next
                                            && let Ok(h) = id.as_ref().parse::<u8>()
                                        {
                                            store.save_quiet_hours_schedule(
                                                store.quiet_hours_start_hour.get_untracked(),
                                                h,
                                            );
                                        }
                                    },
                                )
                                .w_full(),
                            ),
                        ),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.quiet_hours_vip_only")),
                    move || SharedString::from(t!("settings.quiet_hours_enabled")),
                    ui_switch(
                        move || store.quiet_hours_vip_only.get(),
                        move || Some(SharedString::from(t!("settings.quiet_hours_vip_only"))),
                        move |on: &bool| {
                            store.save_notification_preferences(
                                store.notifications_enabled.get_untracked(),
                                store.quiet_hours_enabled.get_untracked(),
                                *on,
                            );
                        },
                    ),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.close_to_tray")),
                    move || SharedString::from(t!("settings.close_to_tray_desc")),
                    ui_switch(
                        move || store.close_to_tray.get(),
                        move || Some(SharedString::from(t!("settings.close_to_tray"))),
                        move |on: &bool| store.set_close_to_tray(*on),
                    )
                    .test_id("settings-close-to-tray-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.studio_cues")),
                    move || SharedString::from(t!("settings.studio_cues_hint")),
                    ui_switch(
                        move || store.cues.enabled.get(),
                        move || Some(SharedString::from(t!("settings.studio_cues"))),
                        move |on: &bool| store.set_cues_enabled(*on),
                    ),
                )),
        )
}

fn feedback_tab(store: AppStore) -> View {
    view()
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.feedback"))
        }))
        .child(ui_card().child(setting_row(
            move || SharedString::from(t!("settings.studio_cues")),
            move || SharedString::from(t!("settings.studio_cues_hint")),
            ui_switch(
                move || store.cues.enabled.get(),
                move || Some(SharedString::from(t!("settings.studio_cues"))),
                move |on: &bool| store.set_cues_enabled(*on),
            ),
        )))
}

fn updates_tab(store: AppStore, close_settings: impl Fn() + Copy + 'static) -> View {
    let channel_items: Vec<SelectItem> = UpdateChannel::ALL
        .iter()
        .map(|c| SelectItem::new(c.id(), t!(c.label_key())))
        .collect();
    let platform = build_platform_label();
    let released_date = format_release_date(CURRENT_RELEASE_DATE)
        .unwrap_or_else(|| CURRENT_RELEASE_DATE.to_owned());

    view()
        .gap(px(10.0))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(ui_section_header(move || {
                            SharedString::from(t!("settings.updates"))
                        }))
                        .child(ui_badge(
                            move || {
                                SharedString::from(t!(
                                    "about.version_badge",
                                    version = CURRENT_VERSION
                                ))
                            },
                            BadgeTone::Neutral,
                            None,
                        )),
                )
                .child(
                    text(move || t!("updates.source_label", repo = GITHUB_REPO))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(
            ui_card()
                .style_when(
                    move || {
                        store.update_state.with(|s| {
                            matches!(
                                s.phase,
                                UpdatePhase::Available
                                    | UpdatePhase::Ready
                                    | UpdatePhase::ScheduledOnQuit
                            )
                        })
                    },
                    |s| {
                        s.border_1()
                            .border_color(move || theme().primary.opacity(0.42))
                            .bg(move || theme().primary.opacity(0.05))
                    },
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(200.0))
                                .gap_0p5()
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            text(move || {
                                                let snap = store.update_state.get();
                                                match snap.phase {
                                                    UpdatePhase::Idle => t!("updates.status_idle"),
                                                    UpdatePhase::Checking => {
                                                        t!("updates.checking")
                                                    }
                                                    UpdatePhase::UpToDate => {
                                                        t!("updates.status_up_to_date")
                                                    }
                                                    UpdatePhase::Available => {
                                                        let v = snap
                                                            .available_version
                                                            .unwrap_or_else(|| {
                                                                SharedString::from(CURRENT_VERSION)
                                                            });
                                                        t!(
                                                            "updates.available_title",
                                                            version = v.as_ref()
                                                        )
                                                    }
                                                    UpdatePhase::Downloading => {
                                                        t!("updates.downloading")
                                                    }
                                                    UpdatePhase::Ready => {
                                                        t!("updates.ready_detail")
                                                    }
                                                    UpdatePhase::ScheduledOnQuit => {
                                                        let v = snap
                                                            .available_version
                                                            .unwrap_or_else(|| {
                                                                SharedString::from(CURRENT_VERSION)
                                                            });
                                                        t!(
                                                            "updates.scheduled_on_quit_title",
                                                            version = v.as_ref()
                                                        )
                                                    }
                                                    UpdatePhase::Installing => {
                                                        t!("updates.installing")
                                                    }
                                                    UpdatePhase::Error => {
                                                        t!("updates.status_error")
                                                    }
                                                }
                                            })
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(move || theme().card_foreground),
                                        )
                                        .child(when(
                                            move || {
                                                store.update_state.with(|s| {
                                                    s.is_offering() && s.available_version.is_some()
                                                })
                                            },
                                            move || {
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_1()
                                                    .child(
                                                        text(format!("v{CURRENT_VERSION}"))
                                                            .text_xs()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .tabular_nums()
                                                            .text_color(move || theme().primary),
                                                    )
                                                    .child(ui_inline_arrow(14.0, move || {
                                                        theme().primary
                                                    }))
                                                    .child(
                                                        text(move || {
                                                            let v = store
                                                                .update_state
                                                                .get()
                                                                .available_version
                                                                .unwrap_or_default();
                                                            format!("v{}", v.as_ref())
                                                        })
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .tabular_nums()
                                                        .text_color(move || theme().primary),
                                                    )
                                            },
                                        ))
                                        .child(when(
                                            move || {
                                                store
                                                    .update_state
                                                    .with(|s| s.release_date.is_some())
                                            },
                                            move || {
                                                ui_badge(
                                                    move || {
                                                        let date = store
                                                            .update_state
                                                            .get()
                                                            .release_date
                                                            .unwrap_or_default();
                                                        SharedString::from(t!(
                                                            "updates.released_on",
                                                            date = date.as_ref()
                                                        ))
                                                    },
                                                    BadgeTone::Primary,
                                                    None,
                                                )
                                            },
                                        )),
                                )
                                .child(
                                    text(move || {
                                        t!(
                                            "updates.current_version_dated",
                                            version = CURRENT_VERSION,
                                            date = released_date.as_str(),
                                            platform = platform.as_str()
                                        )
                                    })
                                    .text_xs()
                                    .tabular_nums()
                                    .text_color(move || theme().muted_foreground),
                                )
                                .child(
                                    text(move || {
                                        let snap = store.update_state.get();
                                        let ver = snap
                                            .available_version
                                            .clone()
                                            .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                                        let size_opt = snap.total_bytes.filter(|&b| b > 0);
                                        match snap.phase {
                                            UpdatePhase::Available => {
                                                match (
                                                    size_opt.map(format_byte_size),
                                                    snap.asset_name.as_deref(),
                                                ) {
                                                    (Some(sz), Some(file)) => t!(
                                                        "updates.file_size_with_name",
                                                        size = sz,
                                                        file = file
                                                    ),
                                                    (Some(sz), None) => {
                                                        t!("updates.file_size_label", size = sz)
                                                    }
                                                    (None, _) => t!(
                                                        "updates.available_detail",
                                                        version = ver.as_ref()
                                                    ),
                                                }
                                            }
                                            UpdatePhase::Downloading => match size_opt {
                                                Some(total) => {
                                                    let pct =
                                                        snap.progress_percent().unwrap_or(0.0);
                                                    t!(
                                                        "updates.download_progress_pct",
                                                        version = ver.as_ref(),
                                                        received =
                                                            format_byte_size(snap.received_bytes),
                                                        total = format_byte_size(total),
                                                        percent = format!("{pct:.0}")
                                                    )
                                                }
                                                None => t!(
                                                    "updates.download_progress_version",
                                                    version = ver.as_ref(),
                                                    received =
                                                        format_byte_size(snap.received_bytes)
                                                ),
                                            },
                                            UpdatePhase::Ready => match size_opt {
                                                Some(total) => t!(
                                                    "updates.ready_verified_size",
                                                    version = ver.as_ref(),
                                                    size = format_byte_size(total)
                                                ),
                                                None => t!(
                                                    "updates.ready_verified",
                                                    version = ver.as_ref()
                                                ),
                                            },
                                            UpdatePhase::ScheduledOnQuit => t!(
                                                "updates.scheduled_on_quit_detail",
                                                version = ver.as_ref()
                                            ),
                                            UpdatePhase::Error => snap
                                                .error
                                                .map(|e| e.to_string())
                                                .unwrap_or_else(|| t!("updates.error_hint")),
                                            _ => t!("updates.subtitle"),
                                        }
                                    })
                                    .text_xs()
                                    .tabular_nums()
                                    .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .child(dynamic(move || {
                            let snap = store.update_state.get();
                            match snap.phase {
                                UpdatePhase::Checking => view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(ui_spinner(ControlSize::Sm))
                                    .into_element(),
                                UpdatePhase::Available => {
                                    let size_str =
                                        snap.total_bytes.filter(|&b| b > 0).map(format_byte_size);
                                    let dl_label = match size_str.as_deref() {
                                        Some(sz) => t!("updates.download_action_size", size = sz),
                                        None => t!("updates.download_action"),
                                    };
                                    let release_url = snap.release_url.to_string();
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!("updates.review_details"))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            None,
                                            move || {
                                                close_settings();
                                                store.open_update_dialog();
                                            },
                                        ))
                                        .child(
                                            if snap.can_install_in_app
                                                && snap.download_url.is_some()
                                            {
                                                let lbl = dl_label.clone();
                                                ui_button(
                                                    move || SharedString::from(lbl.clone()),
                                                    ButtonVariant::Primary,
                                                    ControlSize::Md,
                                                    Some(UiIcon::Download),
                                                    move || store.download_available_update(),
                                                )
                                                .test_id("settings-update-download-btn")
                                                .into_element()
                                            } else {
                                                ui_button(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "updates.download_github"
                                                        ))
                                                    },
                                                    ButtonVariant::Primary,
                                                    ControlSize::Md,
                                                    Some(UiIcon::ExternalLink),
                                                    move || {
                                                        open_browser_url(release_url.clone());
                                                    },
                                                )
                                                .test_id("settings-update-download-btn")
                                                .into_element()
                                            },
                                        )
                                        .into_element()
                                }
                                UpdatePhase::Downloading => ui_button(
                                    move || SharedString::from(t!("updates.cancel_download")),
                                    ButtonVariant::Outline,
                                    ControlSize::Md,
                                    Some(UiIcon::Close),
                                    move || store.cancel_update_download(),
                                )
                                .test_id("settings-update-cancel-btn")
                                .into_element(),
                                UpdatePhase::Ready => view()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .children(snap.in_place_staged.then(|| {
                                        ui_button(
                                            move || {
                                                SharedString::from(t!("updates.install_on_quit"))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            None,
                                            move || store.install_update_on_quit(),
                                        )
                                        .test_id("settings-update-install-quit-btn")
                                    }))
                                    .child(
                                        ui_button(
                                            move || {
                                                SharedString::from(t!("updates.install_relaunch"))
                                            },
                                            ButtonVariant::Primary,
                                            ControlSize::Md,
                                            Some(UiIcon::Package),
                                            move || store.install_ready_update(),
                                        )
                                        .test_id("settings-update-install-btn"),
                                    )
                                    .into_element(),
                                UpdatePhase::ScheduledOnQuit => ui_button(
                                    move || SharedString::from(t!("updates.install_relaunch_now")),
                                    ButtonVariant::Primary,
                                    ControlSize::Md,
                                    Some(UiIcon::Package),
                                    move || store.install_ready_update(),
                                )
                                .test_id("settings-update-install-btn")
                                .into_element(),
                                _ => ui_button(
                                    move || SharedString::from(t!("updates.check_now")),
                                    ButtonVariant::Outline,
                                    ControlSize::Md,
                                    Some(UiIcon::Refresh),
                                    move || store.check_for_updates(true),
                                )
                                .test_id("settings-update-check-btn")
                                .into_element(),
                            }
                        })),
                )
                .child(when(
                    move || {
                        store.update_state.with(|s| {
                            matches!(s.phase, UpdatePhase::Checking | UpdatePhase::Downloading)
                        })
                    },
                    move || {
                        dynamic(move || {
                            let snap = store.update_state.get();
                            ui_progress(
                                snap.progress_percent().unwrap_or(0.0),
                                snap.phase == UpdatePhase::Checking || snap.total_bytes.is_none(),
                                move || Some(SharedString::from(t!("updates.downloading"))),
                            )
                            .into_element()
                        })
                    },
                )),
        )
        .child(
            ui_card()
                .child(setting_row(
                    move || SharedString::from(t!("updates.auto_check_title")),
                    move || SharedString::from(t!("updates.auto_check_desc")),
                    ui_switch(
                        move || store.auto_check_updates.get(),
                        move || Some(SharedString::from(t!("updates.auto_check_title"))),
                        move |on: &bool| store.set_auto_check_updates(*on),
                    )
                    .test_id("settings-auto-updates-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("updates.channel_label")),
                    move || SharedString::from(t!("updates.channel_desc")),
                    ui_select(
                        channel_items,
                        move || Some(SharedString::from(store.update_channel.get().id())),
                        move || SharedString::from(t!(store.update_channel.get().label_key())),
                        move || Some(SharedString::from(t!("updates.channel_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                store.set_update_channel(UpdateChannel::from_id(id.as_ref()));
                            }
                        },
                    ),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("nav.about")),
                    move || SharedString::from(t!("about.runtime_desc")),
                    ui_button(
                        move || SharedString::from(t!("nav.about")),
                        ButtonVariant::Outline,
                        ControlSize::Md,
                        Some(UiIcon::Info),
                        move || {
                            close_settings();
                            store.open_about();
                        },
                    )
                    .test_id("settings-open-about-btn"),
                )),
        )
}

#[allow(
    clippy::too_many_arguments,
    reason = "optional numeric override binds bounds, step, suffix, getter, and setter"
)]
fn advanced_opt_decimal_input(
    store: AppStore,
    title_key: &'static str,
    desc_key: &'static str,
    min_val: f64,
    max_val: f64,
    step_val: f64,
    suffix: Option<&'static str>,
    test_id: &'static str,
    getter: impl Fn(ecclesiamail_core::AdvancedThemeOverrides) -> Option<DecimalNumber> + Copy + 'static,
    setter: impl Fn(&mut ecclesiamail_core::AdvancedThemeOverrides, Option<DecimalNumber>)
    + Copy
    + 'static,
) -> View {
    setting_row(
        move || SharedString::from(t!(title_key)),
        move || SharedString::from(t!(desc_key)),
        ui_optional_number_input(
            move || getter(store.theme_choice.get().look.advanced).map(DecimalNumber::as_f64),
            min_val,
            max_val,
            step_val,
            suffix,
            SharedString::from(t!("settings.advanced_as_style")),
            move || Some(SharedString::from(t!("look.reset_defaults"))),
            move || Some(SharedString::from(t!(title_key))),
            test_id,
            move |val| {
                store.update_advanced_theme(|adv| {
                    setter(
                        adv,
                        Some(DecimalNumber::from_f64(val.clamp(min_val, max_val))),
                    )
                });
            },
            move || {
                store.update_advanced_theme(|adv| setter(adv, None));
            },
        ),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "sidebar spacing control binds clamp bounds, step, getter, and setter"
)]
fn advanced_sidebar_px_stepper(
    store: AppStore,
    title_key: &'static str,
    desc_key: &'static str,
    min_px: f64,
    max_px: f64,
    step_px: f64,
    test_id: &'static str,
    getter: impl Fn(ecclesiamail_core::AdvancedThemeOverrides) -> f32 + Copy + 'static,
    setter: impl Fn(&mut ecclesiamail_core::AdvancedThemeOverrides, Option<DecimalNumber>)
    + Copy
    + 'static,
) -> View {
    setting_row(
        move || SharedString::from(t!(title_key)),
        move || SharedString::from(t!(desc_key)),
        ui_number_input(
            move || {
                Some(clean_f32_to_f64(getter(
                    store.theme_choice.get().look.advanced,
                )))
            },
            min_px,
            max_px,
            step_px,
            Some("px"),
            None,
            ControlSize::Md,
            move || Some(SharedString::from(t!(title_key))),
            move |val| {
                store.update_advanced_theme(|adv| {
                    setter(
                        adv,
                        Some(DecimalNumber::from_f64(val.clamp(min_px, max_px))),
                    )
                });
            },
        )
        .w(px(156.0))
        .test_id(test_id),
    )
}

fn advanced_tab(store: AppStore) -> View {
    let card_border_items = vec![
        SelectItem::new("auto", t!("settings.advanced_as_style")),
        SelectItem::new("none", t!("settings.advanced_borderless")),
        SelectItem::new("hairline", t!("settings.advanced_hairline")),
    ];
    let shadow_items = || {
        vec![
            SelectItem::new("auto", t!("settings.advanced_as_style")),
            SelectItem::new("0", t!("settings.advanced_shadow_0")),
            SelectItem::new("1", t!("settings.advanced_shadow_1")),
            SelectItem::new("2", t!("settings.advanced_shadow_2")),
            SelectItem::new("3", t!("settings.advanced_shadow_3")),
            SelectItem::new("4", t!("settings.advanced_shadow_4")),
        ]
    };
    let input_shadow_items = vec![
        SelectItem::new("auto", t!("settings.advanced_as_style")),
        SelectItem::new("0", t!("settings.advanced_shadow_0")),
        SelectItem::new("1", t!("settings.advanced_shadow_1")),
    ];
    let button_weight_items = vec![
        SelectItem::new("auto", t!("settings.advanced_as_style")),
        SelectItem::new("400", t!("settings.advanced_weight_400")),
        SelectItem::new("500", t!("settings.advanced_weight_500")),
        SelectItem::new("600", t!("settings.advanced_weight_600")),
    ];
    let toast_placement_items = vec![
        SelectItem::new("auto", t!("settings.advanced_as_style")),
        SelectItem::new("0", t!("settings.advanced_toast_0")),
        SelectItem::new("1", t!("settings.advanced_toast_1")),
        SelectItem::new("2", t!("settings.advanced_toast_2")),
        SelectItem::new("3", t!("settings.advanced_toast_3")),
        SelectItem::new("4", t!("settings.advanced_toast_4")),
        SelectItem::new("5", t!("settings.advanced_toast_5")),
    ];

    let shadow_label = |level: Option<u8>| match level {
        None => t!("settings.advanced_as_style"),
        Some(0) => t!("settings.advanced_shadow_0"),
        Some(1) => t!("settings.advanced_shadow_1"),
        Some(2) => t!("settings.advanced_shadow_2"),
        Some(3) => t!("settings.advanced_shadow_3"),
        Some(_) => t!("settings.advanced_shadow_4"),
    };

    view()
        .test_id("settings-advanced-tab")
        .gap(px(10.0))
        .child(ui_section_header(move || {
            SharedString::from(t!("settings.advanced"))
        }))
        .child(
            ui_card().child(
                view()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(200.0))
                            .gap_0p5()
                            .child(
                                text(move || t!("settings.advanced_title"))
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || theme().card_foreground),
                            )
                            .child(
                                text(move || t!("settings.advanced_hint"))
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            ),
                    )
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .child(
                                ui_button(
                                    move || SharedString::from(t!("settings.advanced_copy_json")),
                                    ButtonVariant::Outline,
                                    ControlSize::Md,
                                    Some(UiIcon::Copy),
                                    move || {
                                        let payload =
                                            export_theme_json(store.theme_choice.get_untracked());
                                        spawn(async move {
                                            let _ = set_clipboard_text(payload).await;
                                        });
                                        store.toasts.push(
                                            t!("settings.advanced_copied_toast"),
                                            Duration::from_secs(3),
                                        );
                                    },
                                )
                                .test_id("settings-advanced-copy-json-btn"),
                            )
                            .child(
                                ui_button(
                                    move || SharedString::from(t!("look.reset_defaults")),
                                    ButtonVariant::Ghost,
                                    ControlSize::Md,
                                    Some(UiIcon::Undo),
                                    move || {
                                        store.reset_advanced_theme();
                                        store.toasts.push(
                                            t!("settings.advanced_reset_toast"),
                                            Duration::from_secs(3),
                                        );
                                    },
                                )
                                .test_id("settings-advanced-reset-btn"),
                            ),
                    ),
            ),
        )
        .child(
            ui_card()
                .test_id("advanced-sidebar-card")
                .child(
                    text(move || t!("settings.advanced_sidebar_card"))
                        .mb_1()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(advanced_sidebar_px_stepper(
                    store,
                    "settings.advanced_sidebar_width",
                    "settings.advanced_sidebar_width_desc",
                    160.0,
                    380.0,
                    8.0,
                    "adv-sidebar-width",
                    |a| a.effective_sidebar_width(),
                    |a, v| a.sidebar_width_px = v,
                ))
                .child(ui_separator())
                .child(advanced_sidebar_px_stepper(
                    store,
                    "settings.advanced_sidebar_item_gap",
                    "settings.advanced_sidebar_item_gap_desc",
                    0.0,
                    16.0,
                    1.0,
                    "adv-sidebar-item-gap",
                    |a| a.effective_sidebar_item_gap(),
                    |a, v| a.sidebar_item_gap_px = v,
                ))
                .child(ui_separator())
                .child(advanced_sidebar_px_stepper(
                    store,
                    "settings.advanced_sidebar_section_gap",
                    "settings.advanced_sidebar_section_gap_desc",
                    4.0,
                    28.0,
                    2.0,
                    "adv-sidebar-section-gap",
                    |a| a.effective_sidebar_section_gap(),
                    |a, v| a.sidebar_section_gap_px = v,
                ))
                .child(ui_separator())
                .child(advanced_sidebar_px_stepper(
                    store,
                    "settings.advanced_sidebar_row_pad",
                    "settings.advanced_sidebar_row_pad_desc",
                    2.0,
                    14.0,
                    1.0,
                    "adv-sidebar-row-pad",
                    |a| a.effective_sidebar_row_pad_y(),
                    |a, v| a.sidebar_row_pad_y_px = v,
                ))
                .child(ui_separator())
                .child(advanced_sidebar_px_stepper(
                    store,
                    "settings.advanced_sidebar_icon_gap",
                    "settings.advanced_sidebar_icon_gap_desc",
                    4.0,
                    20.0,
                    2.0,
                    "adv-sidebar-icon-gap",
                    |a| a.effective_sidebar_icon_gap(),
                    |a, v| a.sidebar_icon_gap_px = v,
                )),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.advanced_surfaces_card"))
                        .mb_1()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_spacing",
                    "settings.advanced_spacing_desc",
                    2.0,
                    8.0,
                    0.5,
                    Some("px"),
                    "adv-spacing-select",
                    |a| a.spacing_px,
                    |a, v| a.spacing_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_card_padding",
                    "settings.advanced_card_padding_desc",
                    6.0,
                    32.0,
                    1.0,
                    Some("px"),
                    "adv-card-padding-select",
                    |a| a.card_padding_px,
                    |a, v| a.card_padding_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_card_gap",
                    "settings.advanced_card_gap_desc",
                    2.0,
                    24.0,
                    1.0,
                    Some("px"),
                    "adv-card-gap-select",
                    |a| a.card_gap_px,
                    |a, v| a.card_gap_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_dialog_padding",
                    "settings.advanced_dialog_padding_desc",
                    12.0,
                    40.0,
                    1.0,
                    Some("px"),
                    "adv-dialog-padding-select",
                    |a| a.dialog_padding_px,
                    |a, v| a.dialog_padding_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_menu_padding",
                    "settings.advanced_menu_padding_desc",
                    2.0,
                    14.0,
                    1.0,
                    Some("px"),
                    "adv-menu-padding-select",
                    |a| a.menu_padding_px,
                    |a, v| a.menu_padding_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_button_pad_x",
                    "settings.advanced_button_pad_x_desc",
                    8.0,
                    28.0,
                    1.0,
                    Some("px"),
                    "adv-button-pad-x-select",
                    |a| a.button_padding_x_px,
                    |a, v| a.button_padding_x_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_tabs_padding",
                    "settings.advanced_tabs_padding_desc",
                    0.0,
                    8.0,
                    1.0,
                    Some("px"),
                    "adv-tabs-padding-select",
                    |a| a.tabs_list_padding_px,
                    |a, v| a.tabs_list_padding_px = v,
                )),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.advanced_elevation_card"))
                        .mb_1()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_border_width")),
                    move || SharedString::from(t!("settings.advanced_border_width_desc")),
                    ui_optional_number_input(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .border_width_tenths
                                .map(|v| f64::from(v) / 10.0)
                        },
                        0.0,
                        3.0,
                        0.5,
                        Some("px"),
                        SharedString::from(t!("settings.advanced_as_style")),
                        move || Some(SharedString::from(t!("look.reset_defaults"))),
                        move || Some(SharedString::from(t!("settings.advanced_border_width"))),
                        "adv-border-width-select",
                        move |val| {
                            let tenths = (val.clamp(0.0, 3.0) * 10.0).round() as u8;
                            store.update_advanced_theme(|a| a.border_width_tenths = Some(tenths));
                        },
                        move || store.update_advanced_theme(|a| a.border_width_tenths = None),
                    ),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_card_border")),
                    move || SharedString::from(t!("settings.advanced_card_border_desc")),
                    ui_select(
                        card_border_items,
                        move || {
                            let cur = store.theme_choice.get().look.advanced.card_border_visible;
                            Some(SharedString::from(match cur {
                                None => "auto",
                                Some(false) => "none",
                                Some(true) => "hairline",
                            }))
                        },
                        move || {
                            let cur = store.theme_choice.get().look.advanced.card_border_visible;
                            SharedString::from(match cur {
                                None => t!("settings.advanced_as_style"),
                                Some(false) => t!("settings.advanced_borderless"),
                                Some(true) => t!("settings.advanced_hairline"),
                            })
                        },
                        move || Some(SharedString::from(t!("settings.advanced_card_border"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let parsed = match id.as_ref() {
                                    "none" => Some(false),
                                    "hairline" => Some(true),
                                    _ => None,
                                };
                                store.update_advanced_theme(|a| a.card_border_visible = parsed);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("adv-card-border-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_card_shadow")),
                    move || SharedString::from(t!("settings.advanced_card_shadow_desc")),
                    ui_select(
                        shadow_items(),
                        move || {
                            let cur = store.theme_choice.get().look.advanced.card_shadow;
                            Some(SharedString::from(
                                cur.map_or_else(|| "auto".to_owned(), |v| v.to_string()),
                            ))
                        },
                        move || {
                            SharedString::from(shadow_label(
                                store.theme_choice.get().look.advanced.card_shadow,
                            ))
                        },
                        move || Some(SharedString::from(t!("settings.advanced_card_shadow"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let parsed = if id.as_ref() == "auto" {
                                    None
                                } else {
                                    id.as_ref().parse::<u8>().ok()
                                };
                                store.update_advanced_theme(|a| a.card_shadow = parsed);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("adv-card-shadow-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_popover_shadow")),
                    move || SharedString::from(t!("settings.advanced_popover_shadow_desc")),
                    ui_select(
                        shadow_items(),
                        move || {
                            let cur = store.theme_choice.get().look.advanced.popover_shadow;
                            Some(SharedString::from(
                                cur.map_or_else(|| "auto".to_owned(), |v| v.to_string()),
                            ))
                        },
                        move || {
                            SharedString::from(shadow_label(
                                store.theme_choice.get().look.advanced.popover_shadow,
                            ))
                        },
                        move || Some(SharedString::from(t!("settings.advanced_popover_shadow"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let parsed = if id.as_ref() == "auto" {
                                    None
                                } else {
                                    id.as_ref().parse::<u8>().ok()
                                };
                                store.update_advanced_theme(|a| a.popover_shadow = parsed);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("adv-popover-shadow-select"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_input_shadow")),
                    move || SharedString::from(t!("settings.advanced_input_shadow_desc")),
                    ui_select(
                        input_shadow_items,
                        move || {
                            let cur = store.theme_choice.get().look.advanced.input_shadow;
                            Some(SharedString::from(
                                cur.map_or_else(|| "auto".to_owned(), |v| v.to_string()),
                            ))
                        },
                        move || {
                            SharedString::from(shadow_label(
                                store.theme_choice.get().look.advanced.input_shadow,
                            ))
                        },
                        move || Some(SharedString::from(t!("settings.advanced_input_shadow"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let parsed = if id.as_ref() == "auto" {
                                    None
                                } else {
                                    id.as_ref().parse::<u8>().ok()
                                };
                                store.update_advanced_theme(|a| a.input_shadow = parsed);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("adv-input-shadow-select"),
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_ring_width",
                    "settings.advanced_ring_width_desc",
                    1.0,
                    4.0,
                    0.5,
                    Some("px"),
                    "adv-ring-width-select",
                    |a| a.ring_width_px,
                    |a, v| a.ring_width_px = v,
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_icon_stroke")),
                    move || SharedString::from(t!("settings.advanced_icon_stroke_desc")),
                    ui_optional_number_input(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .icon_stroke_hundredths
                                .map(|v| f64::from(v) / 100.0)
                        },
                        1.0,
                        3.0,
                        0.1,
                        None,
                        SharedString::from(t!("settings.advanced_as_style")),
                        move || Some(SharedString::from(t!("look.reset_defaults"))),
                        move || Some(SharedString::from(t!("settings.advanced_icon_stroke"))),
                        "adv-icon-stroke-select",
                        move |val| {
                            let h = (val.clamp(1.0, 3.0) * 100.0).round() as u16;
                            store.update_advanced_theme(|a| a.icon_stroke_hundredths = Some(h));
                        },
                        move || store.update_advanced_theme(|a| a.icon_stroke_hundredths = None),
                    ),
                )),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.advanced_motion_card"))
                        .mb_1()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_text_control",
                    "settings.advanced_text_control_desc",
                    11.0,
                    18.0,
                    0.5,
                    Some("px"),
                    "adv-text-control-select",
                    |a| a.text_control_px,
                    |a, v| a.text_control_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_card_title_size",
                    "settings.advanced_card_title_size_desc",
                    13.0,
                    28.0,
                    0.5,
                    Some("px"),
                    "adv-card-title-size-select",
                    |a| a.card_title_font_size_px,
                    |a, v| a.card_title_font_size_px = v,
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_dialog_title_size",
                    "settings.advanced_dialog_title_size_desc",
                    14.0,
                    30.0,
                    0.5,
                    Some("px"),
                    "adv-dialog-title-size-select",
                    |a| a.dialog_title_font_size_px,
                    |a, v| a.dialog_title_font_size_px = v,
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_button_weight")),
                    move || SharedString::from(t!("settings.advanced_button_weight_desc")),
                    ui_select(
                        button_weight_items,
                        move || {
                            let cur = store.theme_choice.get().look.advanced.button_font_weight;
                            Some(SharedString::from(
                                cur.map_or_else(|| "auto".to_owned(), |v| v.to_string()),
                            ))
                        },
                        move || {
                            SharedString::from(
                                match store.theme_choice.get().look.advanced.button_font_weight {
                                    None => t!("settings.advanced_as_style"),
                                    Some(400) => t!("settings.advanced_weight_400"),
                                    Some(500) => t!("settings.advanced_weight_500"),
                                    Some(_) => t!("settings.advanced_weight_600"),
                                },
                            )
                        },
                        move || Some(SharedString::from(t!("settings.advanced_button_weight"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let parsed = if id.as_ref() == "auto" {
                                    None
                                } else {
                                    id.as_ref().parse::<u16>().ok()
                                };
                                store.update_advanced_theme(|a| a.button_font_weight = parsed);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("adv-button-weight-select"),
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_duration",
                    "settings.advanced_duration_desc",
                    0.0,
                    500.0,
                    10.0,
                    Some("ms"),
                    "adv-duration-select",
                    |a| a.duration_ms,
                    |a, v| a.duration_ms = v,
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_scale_active")),
                    move || SharedString::from(t!("settings.advanced_scale_active_desc")),
                    ui_optional_number_input(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .scale_active_hundredths
                                .map(|v| f64::from(v) / 100.0)
                        },
                        0.90,
                        1.00,
                        0.01,
                        None,
                        SharedString::from(t!("settings.advanced_as_style")),
                        move || Some(SharedString::from(t!("look.reset_defaults"))),
                        move || Some(SharedString::from(t!("settings.advanced_scale_active"))),
                        "adv-scale-active-select",
                        move |val| {
                            let h = (val.clamp(0.90, 1.00) * 100.0).round() as u16;
                            store.update_advanced_theme(|a| a.scale_active_hundredths = Some(h));
                        },
                        move || store.update_advanced_theme(|a| a.scale_active_hundredths = None),
                    ),
                ))
                .child(ui_separator())
                .child(advanced_opt_decimal_input(
                    store,
                    "settings.advanced_tooltip_delay",
                    "settings.advanced_tooltip_delay_desc",
                    0.0,
                    1000.0,
                    50.0,
                    Some("ms"),
                    "adv-tooltip-delay-select",
                    |a| a.tooltip_delay_ms,
                    |a, v| a.tooltip_delay_ms = v,
                )),
        )
        .child(
            ui_card()
                .child(
                    text(move || t!("settings.advanced_conventions_card"))
                        .mb_1()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_menu_icons")),
                    move || SharedString::from(t!("settings.advanced_menu_icons_desc")),
                    ui_switch(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .menu_item_icon_visible
                                .unwrap_or(true)
                        },
                        move || Some(SharedString::from(t!("settings.advanced_menu_icons"))),
                        move |on: &bool| {
                            store.update_advanced_theme(|a| a.menu_item_icon_visible = Some(*on));
                        },
                    )
                    .test_id("adv-menu-icons-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_menu_seps")),
                    move || SharedString::from(t!("settings.advanced_menu_seps_desc")),
                    ui_switch(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .menu_group_separator_visible
                                .unwrap_or(true)
                        },
                        move || Some(SharedString::from(t!("settings.advanced_menu_seps"))),
                        move |on: &bool| {
                            store.update_advanced_theme(|a| {
                                a.menu_group_separator_visible = Some(*on);
                            });
                        },
                    )
                    .test_id("adv-menu-seps-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_menu_shortcuts")),
                    move || SharedString::from(t!("settings.advanced_menu_shortcuts_desc")),
                    ui_switch(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .menu_shortcut_visible
                                .unwrap_or(true)
                        },
                        move || Some(SharedString::from(t!("settings.advanced_menu_shortcuts"))),
                        move |on: &bool| {
                            store.update_advanced_theme(|a| a.menu_shortcut_visible = Some(*on));
                        },
                    )
                    .test_id("adv-menu-shortcuts-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_input_clear")),
                    move || SharedString::from(t!("settings.advanced_input_clear_desc")),
                    ui_switch(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .input_clear_button_visible
                                .unwrap_or(false)
                        },
                        move || Some(SharedString::from(t!("settings.advanced_input_clear"))),
                        move |on: &bool| {
                            store.update_advanced_theme(|a| {
                                a.input_clear_button_visible = Some(*on);
                            });
                        },
                    )
                    .test_id("adv-input-clear-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_link_underline")),
                    move || SharedString::from(t!("settings.advanced_link_underline_desc")),
                    ui_switch(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .link_hover_underline
                                .unwrap_or(true)
                        },
                        move || Some(SharedString::from(t!("settings.advanced_link_underline"))),
                        move |on: &bool| {
                            store.update_advanced_theme(|a| a.link_hover_underline = Some(*on));
                        },
                    )
                    .test_id("adv-link-underline-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_table_stripes")),
                    move || SharedString::from(t!("settings.advanced_table_stripes_desc")),
                    ui_switch(
                        move || {
                            store
                                .theme_choice
                                .get()
                                .look
                                .advanced
                                .table_row_stripe_visible
                                .unwrap_or(false)
                        },
                        move || Some(SharedString::from(t!("settings.advanced_table_stripes"))),
                        move |on: &bool| {
                            store.update_advanced_theme(|a| a.table_row_stripe_visible = Some(*on));
                        },
                    )
                    .test_id("adv-table-stripes-switch"),
                ))
                .child(ui_separator())
                .child(setting_row(
                    move || SharedString::from(t!("settings.advanced_toast_placement")),
                    move || SharedString::from(t!("settings.advanced_toast_placement_desc")),
                    ui_select(
                        toast_placement_items,
                        move || {
                            let cur = store.theme_choice.get().look.advanced.toast_placement;
                            Some(SharedString::from(
                                cur.map_or_else(|| "auto".to_owned(), |v| v.to_string()),
                            ))
                        },
                        move || {
                            SharedString::from(
                                match store.theme_choice.get().look.advanced.toast_placement {
                                    None => t!("settings.advanced_as_style"),
                                    Some(0) => t!("settings.advanced_toast_0"),
                                    Some(1) => t!("settings.advanced_toast_1"),
                                    Some(2) => t!("settings.advanced_toast_2"),
                                    Some(3) => t!("settings.advanced_toast_3"),
                                    Some(4) => t!("settings.advanced_toast_4"),
                                    Some(_) => t!("settings.advanced_toast_5"),
                                },
                            )
                        },
                        move || Some(SharedString::from(t!("settings.advanced_toast_placement"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                let parsed = if id.as_ref() == "auto" {
                                    None
                                } else {
                                    id.as_ref().parse::<u8>().ok()
                                };
                                store.update_advanced_theme(|a| a.toast_placement = parsed);
                            }
                        },
                    )
                    .min_w(px(184.0))
                    .test_id("adv-toast-placement-select"),
                )),
        )
}

fn setting_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    control: impl IntoElement,
) -> impl IntoElement {
    nsh_ui::field()
        .orientation(nsh_ui::FieldOrientation::Horizontal)
        .items_center()
        .justify_between()
        .gap_4()
        .child(
            nsh_ui::field_content()
                .flex_1()
                .min_w(px(0.0))
                .gap_0p5()
                .child(
                    nsh_ui::field_title().child(
                        text(title)
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(move || theme().card_foreground),
                    ),
                )
                .child(
                    nsh_ui::field_description().child(
                        text(subtitle)
                            .text_xs()
                            .text_color(move || theme().muted_foreground),
                    ),
                ),
        )
        .child(control)
}
