//! Desktop application menu bar (`set_application_menu`) and compact window title-bar command
//! menu trigger with fully localized menus and platform-native shortcut formatting.
//!
//! While the Settings shortcut recorder is active (`store.shortcut_recording`), native menu
//! shortcuts are temporarily omitted so recorded keys reach the recorder cleanly.

use nsh_base::theme;
use nsh_core::desktop::MenuRole;
use nsh_core::element::ImageSrc;
use nsh_core::element::desktop::{MenuItem, set_application_menu};
use nsh_core::prelude::*;

use crate::app_icon::preview_data_uri;
use crate::state::{AppStore, ComposerOpenMode, WorkspaceSection};
use crate::triage::keymap::{CommandAction, execute_command};
use crate::ui::{UiIcon, icon, ui_menu, ui_menu_item, ui_menu_separator, ui_submenu_with_icon};

/// Installs and reactively keeps the native OS desktop application menu synchronized with active
/// language and shortcut-recording state.
pub fn sync_native_application_menu(store: AppStore) {
    effect(move || {
        let recording = store.shortcut_recording.get();
        let _lang = store.language.get();

        let bind_shortcut =
            |s: &'static str| -> Option<&'static str> { if recording { None } else { Some(s) } };

        let mut app_items = vec![
            MenuItem::new(t!("nav.about")).on_select(move || {
                store.open_about();
            }),
            MenuItem::new(t!("menu.check_updates")).on_select(move || {
                store.open_update_dialog();
                store.check_for_updates(true);
            }),
            MenuItem::separator(),
        ];
        let mut settings_item = MenuItem::new(t!("nav.settings")).on_select(move || {
            store.open_settings();
        });
        if let Some(sc) = bind_shortcut("mod+,") {
            settings_item = settings_item.shortcut(sc);
        }
        app_items.push(settings_item);
        app_items.push(MenuItem::separator());
        app_items.push(MenuItem::role(MenuRole::Hide));
        app_items.push(MenuItem::role(MenuRole::Quit));

        let mut compose_item = MenuItem::new(t!("command.compose")).on_select(move || {
            store.open_composer(ComposerOpenMode::New);
        });
        if let Some(sc) = bind_shortcut("mod+n") {
            compose_item = compose_item.shortcut(sc);
        }

        let mut print_item = MenuItem::new(t!("command.print")).on_select(move || {
            execute_command(store, CommandAction::Print);
        });
        if let Some(sc) = bind_shortcut("mod+p") {
            print_item = print_item.shortcut(sc);
        }

        let mut palette_item = MenuItem::new(t!("command.palette")).on_select(move || {
            store.open_palette();
        });
        if let Some(sc) = bind_shortcut("mod+k") {
            palette_item = palette_item.shortcut(sc);
        }

        let mut source_item = MenuItem::new(t!("command.view_source")).on_select(move || {
            execute_command(store, CommandAction::ViewRawSource);
        });
        if let Some(sc) = bind_shortcut("mod+u") {
            source_item = source_item.shortcut(sc);
        }

        let file_menu = MenuItem::submenu(
            t!("menu.file"),
            vec![
                compose_item,
                MenuItem::new(t!("command.open_onboarding")).on_select(move || {
                    store.open_onboarding();
                }),
                MenuItem::separator(),
                print_item,
                MenuItem::separator(),
                MenuItem::new(t!("command.archive")).on_select(move || {
                    execute_command(store, CommandAction::Archive);
                }),
                MenuItem::new(t!("command.undo")).on_select(move || {
                    execute_command(store, CommandAction::Undo);
                }),
            ],
        );

        let edit_menu = MenuItem::submenu(
            t!("menu.edit"),
            vec![
                MenuItem::role(MenuRole::Undo),
                MenuItem::role(MenuRole::Redo),
                MenuItem::separator(),
                MenuItem::role(MenuRole::Cut),
                MenuItem::role(MenuRole::Copy),
                MenuItem::role(MenuRole::Paste),
                MenuItem::role(MenuRole::SelectAll),
            ],
        );

        let view_menu = MenuItem::submenu(
            t!("menu.view"),
            vec![
                palette_item,
                MenuItem::new(t!("nav.shortcuts_help")).on_select(move || {
                    store.open_shortcuts_help();
                }),
                MenuItem::separator(),
                MenuItem::new(t!("viewport.focus_mode")).on_select(move || {
                    store.toggle_focus_mode();
                }),
                MenuItem::new(t!("command.reader_mode")).on_select(move || {
                    execute_command(store, CommandAction::ToggleReaderMode);
                }),
                MenuItem::new(t!("command.toggle_surface")).on_select(move || {
                    execute_command(store, CommandAction::ToggleSurface);
                }),
                source_item,
                MenuItem::new(t!("command.choose_theme")).on_select(move || {
                    store.open_theme_picker();
                }),
            ],
        );

        let window_menu = MenuItem::submenu(
            t!("menu.window"),
            vec![
                MenuItem::role(MenuRole::Minimize),
                MenuItem::role(MenuRole::Zoom),
                MenuItem::role(MenuRole::Close),
            ],
        );

        set_application_menu(vec![
            MenuItem::submenu(t!("app.name"), app_items),
            file_menu,
            edit_menu,
            view_menu,
            window_menu,
        ]);
    });
}

/// Renders the unified brand application menu trigger (`Carrier Dove icon + EcclesiaMail + chevron`)
/// combining brand identity and the compact command menu into a single calm title-bar control.
pub fn titlebar_app_menu(store: AppStore) -> impl IntoElement {
    ui_menu(
        view()
            .test_id("titlebar-app-menu-btn")
            .h(move || px((store.ui_icon_size.get() + 8.0).max(32.0)))
            .ps(px(4.0))
            .pe_2()
            .flex_row()
            .items_center()
            .gap_2()
            .rounded(px(6.0))
            .label(move || SharedString::from(t!("app.name")))
            .hover(|s| s.bg(move || theme().accent.opacity(0.75)))
            .active(|s| s.bg(move || theme().accent))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(
                image(move || {
                    ImageSrc::from(SharedString::from(preview_data_uri(store.app_icon.get())))
                })
                .w(move || px(store.ui_icon_size.get()))
                .h(move || px(store.ui_icon_size.get()))
                .rounded_sm()
                .border_1()
                .border_color(move || {
                    if !dark() {
                        theme().border
                    } else {
                        theme().border.opacity(0.0)
                    }
                })
                .flex_shrink(0.0)
                .object_fit(ResizeMode::Contain)
                .accessibility_elements_hidden(true),
            )
            .child(
                text(move || t!("app.name"))
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().sidebar_foreground),
            )
            .child(icon(UiIcon::ChevronDown, 20.0, move || {
                theme().muted_foreground
            })),
    )
    .child(ui_menu_item(
        move || SharedString::from(t!("command.compose")),
        Some(UiIcon::Compose),
        Some(SharedString::from(key_label("mod+n"))),
        move || store.open_composer(ComposerOpenMode::New),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("command.palette")),
        Some(UiIcon::Command),
        Some(SharedString::from(key_label("mod+k"))),
        move || store.open_palette(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("nav.shortcuts_help")),
        Some(UiIcon::HelpCircle),
        Some(SharedString::from("?")),
        move || store.open_shortcuts_help(),
    ))
    .child(ui_menu_separator())
    .child(
        ui_submenu_with_icon(
            move || SharedString::from(t!("nav.workspace")),
            Some(UiIcon::Layers),
        )
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.today")),
            Some(UiIcon::Sun),
            None,
            move || store.active_section.set(WorkspaceSection::Today),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.reading_list")),
            Some(UiIcon::BookOpen),
            None,
            move || store.active_section.set(WorkspaceSection::ReadingList),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.attachments")),
            Some(UiIcon::Paperclip),
            None,
            move || store.active_section.set(WorkspaceSection::Attachments),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.unsubscribe")),
            Some(UiIcon::MailOpen),
            None,
            move || store.active_section.set(WorkspaceSection::Unsubscribe),
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.sender_gate")),
            Some(UiIcon::Shield),
            None,
            move || execute_command(store, CommandAction::OpenSenderGate),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.calendar")),
            Some(UiIcon::Calendar),
            None,
            move || execute_command(store, CommandAction::OpenCalendar),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.contacts")),
            Some(UiIcon::Users),
            None,
            move || execute_command(store, CommandAction::OpenContacts),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.rules")),
            Some(UiIcon::Sliders),
            None,
            move || execute_command(store, CommandAction::OpenRules),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.team_notes")),
            Some(UiIcon::MessageSquare),
            None,
            move || execute_command(store, CommandAction::OpenCollab),
        )),
    )
    .child(ui_menu_separator())
    .child(ui_menu_item(
        move || SharedString::from(t!("viewport.focus_mode")),
        Some(UiIcon::EyeOff),
        None,
        move || store.toggle_focus_mode(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("command.print")),
        Some(UiIcon::Printer),
        Some(SharedString::from(key_label("mod+p"))),
        move || execute_command(store, CommandAction::Print),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("command.view_source")),
        Some(UiIcon::Code),
        Some(SharedString::from(key_label("mod+u"))),
        move || execute_command(store, CommandAction::ViewRawSource),
    ))
    .child(ui_menu_separator())
    .child(ui_menu_item(
        move || SharedString::from(t!("command.choose_theme")),
        Some(UiIcon::Sun),
        None,
        move || store.open_theme_picker(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("nav.settings")),
        Some(UiIcon::Settings),
        Some(SharedString::from(key_label("mod+,"))),
        move || store.open_settings(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("menu.check_updates")),
        Some(UiIcon::Refresh),
        None,
        move || {
            store.open_update_dialog();
            store.check_for_updates(true);
        },
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("nav.about")),
        Some(UiIcon::Info),
        None,
        move || store.open_about(),
    ))
}
