//! Canonical Three-Way Action Reachability table and modal keyboard triage bindings.
//!
//! Every product command is defined once in [`CommandAction`] and dispatched identically from
//! (1) the application menu and toolbar, (2) modal keyboard shortcuts (`j/k/e/h/v/!/x/c/r/a/f/s/
//! shift+3/d/u///shift+f/?`, `mod+k`, `mod+n`, `mod+p`, `mod+u`, `mod+,`), and (3) the `Cmd+K` /
//! `Ctrl+K` Command Palette. Single-key triage shortcuts are strictly gated so they NEVER fire
//! behind open modals or secondary workspace views, and `Escape` always dismisses the topmost open
//! modal before touching search or selection state.

use ecclesiamail_core::MailboxRole;
use nsh_core::keymap::When;
use nsh_core::prelude::*;

use crate::state::{AppStore, ComposerOpenMode, WorkspaceSection};
use crate::ui::animate_structural_layout;

/// Every user-invocable application command shared across menus, shortcuts, and the palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandAction {
    /// Open new message composer (`mod+n` / `c`).
    Compose,
    /// Reply to sender (`r`).
    Reply,
    /// Reply to all (`a`).
    ReplyAll,
    /// Forward selected thread (`f`).
    Forward,
    /// Archive selected thread(s) (`e`).
    Archive,
    /// Open Snooze reminder picker for selected thread(s) (`h`).
    Snooze,
    /// Open Move-to-folder picker for selected thread(s) (`v`).
    MoveToFolder,
    /// Report selected thread(s) as spam (`!`).
    ReportSpam,
    /// Move selected thread(s) to trash (`#` / `shift+3`).
    Trash,
    /// Toggle star on selected thread(s) (`s`).
    ToggleStar,
    /// Toggle Outlook-style Pin to Top on selected thread(s) (`p`).
    TogglePin,
    /// Toggle read/unread state on selected thread(s).
    ToggleRead,
    /// Undo last archive, snooze, spam, trash, or active Undo-Send (`u`).
    Undo,
    /// Focus vault search bar (`/`).
    FocusSearch,
    /// Find text inside the open conversation (`mod+f`).
    FindInMessage,
    /// Open the selected conversation in an independent pop-out reader window.
    PopoutReader,
    /// Toggle light vs dark message canvas (`d`).
    ToggleSurface,
    /// Toggle Mode A Structured Grid vs Mode B Editorial Reader.
    ToggleReaderMode,
    /// Toggle distraction-free Focus mode (`shift+f`).
    ToggleFocusMode,
    /// Collapse or expand the navigation rail.
    ToggleSidebar,
    /// Print active conversation to native PDF spool (`mod+p`).
    Print,
    /// Inspect raw decrypted RFC 5322 source and authentication headers (`mod+u`).
    ViewRawSource,
    /// Open or close the Keyboard Shortcuts reference guide (`?`).
    ShowShortcutsHelp,
    /// Open live OKLCH Theme Picker.
    ChooseTheme,
    /// Open standalone Settings window (`mod+,`).
    OpenSettings,
    /// Open 5-tier Account Onboarding wizard.
    OpenOnboarding,
    /// Switch to the Today calm dashboard.
    OpenToday,
    /// Switch to the newsletter Reading List view.
    OpenReadingList,
    /// Switch to the cross-mail Attachments browser.
    OpenAttachments,
    /// Switch to the Subscriptions & Unsubscribe manager.
    OpenUnsubscribe,
    /// Switch to Sender Gate first-contact screening view.
    OpenSenderGate,
    /// Switch to Calendar & Availability view.
    OpenCalendar,
    /// Switch to Contact Dossier view.
    OpenContacts,
    /// Switch to Visual Rules Builder view.
    OpenRules,
    /// Switch to Live Shared Drafting & Team Notes view.
    OpenCollab,
    /// Check for new messages and flush pending outbox mutations.
    CheckMail,
}

/// Complete ordered list of commands exposed in the Command Palette and Shortcuts Settings tab,
/// grouped contiguously by palette section (`Triage`, `Preferences`, `View`, `Workspace`).
pub const ALL_COMMANDS: [CommandAction; 36] = [
    // Triage
    CommandAction::Compose,
    CommandAction::Reply,
    CommandAction::ReplyAll,
    CommandAction::Forward,
    CommandAction::Archive,
    CommandAction::Snooze,
    CommandAction::MoveToFolder,
    CommandAction::ReportSpam,
    CommandAction::Trash,
    CommandAction::TogglePin,
    CommandAction::ToggleStar,
    CommandAction::ToggleRead,
    CommandAction::Undo,
    // Preferences
    CommandAction::ChooseTheme,
    CommandAction::OpenSettings,
    CommandAction::OpenOnboarding,
    // View
    CommandAction::FocusSearch,
    CommandAction::FindInMessage,
    CommandAction::PopoutReader,
    CommandAction::ToggleSurface,
    CommandAction::ToggleReaderMode,
    CommandAction::ToggleFocusMode,
    CommandAction::ToggleSidebar,
    CommandAction::Print,
    CommandAction::ViewRawSource,
    CommandAction::ShowShortcutsHelp,
    // Workspace
    CommandAction::OpenToday,
    CommandAction::OpenReadingList,
    CommandAction::OpenAttachments,
    CommandAction::OpenUnsubscribe,
    CommandAction::OpenSenderGate,
    CommandAction::OpenCalendar,
    CommandAction::OpenContacts,
    CommandAction::OpenRules,
    CommandAction::OpenCollab,
    CommandAction::CheckMail,
];

impl CommandAction {
    /// Stable identifier used in command palette rows, custom shortcut storage, and tests.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Compose => "compose",
            Self::Reply => "reply",
            Self::ReplyAll => "reply_all",
            Self::Forward => "forward",
            Self::Archive => "archive",
            Self::Snooze => "snooze",
            Self::MoveToFolder => "move_to_folder",
            Self::ReportSpam => "report_spam",
            Self::Trash => "trash",
            Self::TogglePin => "pin",
            Self::ToggleStar => "star",
            Self::ToggleRead => "mark_unread",
            Self::Undo => "undo",
            Self::FocusSearch => "search",
            Self::FindInMessage => "find_in_message",
            Self::PopoutReader => "popout_reader",
            Self::ToggleSurface => "toggle_surface",
            Self::ToggleReaderMode => "reader_mode",
            Self::ToggleFocusMode => "toggle_focus_mode",
            Self::ToggleSidebar => "toggle_sidebar",
            Self::Print => "print",
            Self::ViewRawSource => "view_source",
            Self::ShowShortcutsHelp => "shortcuts_help",
            Self::ChooseTheme => "choose_theme",
            Self::OpenSettings => "open_settings",
            Self::OpenOnboarding => "open_onboarding",
            Self::OpenToday => "open_today",
            Self::OpenReadingList => "open_reading_list",
            Self::OpenAttachments => "open_attachments",
            Self::OpenUnsubscribe => "open_unsubscribe",
            Self::OpenCalendar => "open_calendar",
            Self::OpenContacts => "open_contacts",
            Self::OpenRules => "open_rules",
            Self::OpenCollab => "open_collab",
            Self::OpenSenderGate => "open_sender_gate",
            Self::CheckMail => "check_mail",
        }
    }

    /// Parses a stable command identifier back to [`CommandAction`].
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        ALL_COMMANDS.iter().copied().find(|cmd| cmd.id() == id)
    }

    /// Localization key for this command's user-facing label.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Compose => "command.compose",
            Self::Reply => "command.reply",
            Self::ReplyAll => "command.reply_all",
            Self::Forward => "command.forward",
            Self::Archive => "command.archive",
            Self::Snooze => "triage.snooze",
            Self::MoveToFolder => "triage.move_to",
            Self::ReportSpam => "triage.report_spam",
            Self::Trash => "command.delete",
            Self::TogglePin => "command.pin",
            Self::ToggleStar => "command.star",
            Self::ToggleRead => "command.mark_unread",
            Self::Undo => "command.undo",
            Self::FocusSearch => "command.search",
            Self::FindInMessage => "command.find_in_message",
            Self::PopoutReader => "command.popout_reader",
            Self::ToggleSurface => "command.toggle_surface",
            Self::ToggleReaderMode => "command.reader_mode",
            Self::ToggleFocusMode => "viewport.focus_mode",
            Self::ToggleSidebar => "nav.collapse_sidebar",
            Self::Print => "command.print",
            Self::ViewRawSource => "command.view_source",
            Self::ShowShortcutsHelp => "nav.shortcuts_help",
            Self::ChooseTheme => "command.choose_theme",
            Self::OpenSettings => "command.open_settings",
            Self::OpenOnboarding => "command.open_onboarding",
            Self::OpenToday => "nav.today",
            Self::OpenReadingList => "nav.reading_list",
            Self::OpenAttachments => "nav.attachments",
            Self::OpenUnsubscribe => "nav.unsubscribe",
            Self::OpenCalendar => "command.open_calendar",
            Self::OpenContacts => "command.open_contacts",
            Self::OpenRules => "command.open_rules",
            Self::OpenCollab => "command.open_collab",
            Self::OpenSenderGate => "command.open_sender_gate",
            Self::CheckMail => "command.check_mail",
        }
    }

    /// Canonical NSH keystroke string (passed through `key_label` for OS-native display).
    #[must_use]
    pub const fn default_keystroke(self) -> &'static str {
        match self {
            Self::Compose => "mod+n",
            Self::Reply => "r",
            Self::ReplyAll => "a",
            Self::Forward => "f",
            Self::Archive => "e",
            Self::Snooze => "h",
            Self::MoveToFolder => "v",
            Self::ReportSpam => "!",
            Self::Trash => "#",
            Self::TogglePin => "p",
            Self::ToggleStar => "s",
            Self::Undo => "u",
            Self::FocusSearch => "/",
            Self::FindInMessage => "mod+f",
            Self::ToggleSurface => "d",
            Self::ToggleFocusMode => "shift+f",
            Self::Print => "mod+p",
            Self::ViewRawSource => "mod+u",
            Self::ShowShortcutsHelp => "?",
            Self::OpenSettings => "mod+,",
            _ => "",
        }
    }

    /// Platform-formatted shortcut hint (`Cmd+...` on macOS, `Ctrl+...` on Windows/Linux),
    /// honoring any user-recorded override in `store.custom_shortcuts`.
    #[must_use]
    pub fn display_shortcut(self, store: AppStore) -> String {
        let raw = store.custom_shortcuts.with(|map| {
            map.get(self.id())
                .cloned()
                .unwrap_or_else(|| self.default_keystroke().to_owned())
        });
        if raw.is_empty() {
            return String::new();
        }
        if raw.contains("mod+") || raw.contains("shift+") {
            key_label(&raw)
        } else {
            raw
        }
    }

    /// Localization key for this command's palette group heading.
    #[must_use]
    pub const fn group_key(self) -> &'static str {
        match self {
            Self::Compose
            | Self::Reply
            | Self::ReplyAll
            | Self::Forward
            | Self::Archive
            | Self::Snooze
            | Self::MoveToFolder
            | Self::ReportSpam
            | Self::Trash
            | Self::TogglePin
            | Self::ToggleStar
            | Self::ToggleRead
            | Self::Undo => "palette.group_triage",
            Self::FocusSearch
            | Self::FindInMessage
            | Self::PopoutReader
            | Self::ToggleSurface
            | Self::ToggleReaderMode
            | Self::ToggleFocusMode
            | Self::ToggleSidebar
            | Self::Print
            | Self::ViewRawSource
            | Self::ShowShortcutsHelp => "palette.group_view",
            Self::OpenToday
            | Self::OpenReadingList
            | Self::OpenAttachments
            | Self::OpenUnsubscribe
            | Self::OpenSenderGate
            | Self::OpenCalendar
            | Self::OpenContacts
            | Self::OpenRules
            | Self::OpenCollab
            | Self::CheckMail => "palette.group_workspace",
            Self::ChooseTheme | Self::OpenSettings | Self::OpenOnboarding => {
                "palette.group_preferences"
            }
        }
    }
}

/// Executes a canonical [`CommandAction`] against `store`, enforcing single-modal discipline and
/// recording the executed action in `store.recent_commands`.
pub fn execute_command(store: AppStore, action: CommandAction) {
    store.record_recent_command(action.id());
    match action {
        CommandAction::Compose => store.open_composer(ComposerOpenMode::New),
        CommandAction::Reply => store.open_composer(ComposerOpenMode::Reply),
        CommandAction::ReplyAll => store.open_composer(ComposerOpenMode::ReplyAll),
        CommandAction::Forward => store.open_composer(ComposerOpenMode::Forward),
        CommandAction::Archive => store.move_selected_thread(MailboxRole::Archive),
        CommandAction::Snooze => store.open_snooze_picker(),
        CommandAction::MoveToFolder => store.open_move_to(),
        CommandAction::ReportSpam => store.report_spam_selected(),
        CommandAction::Trash => store.move_selected_thread(MailboxRole::Trash),
        CommandAction::TogglePin => store.toggle_pin_selected(),
        CommandAction::ToggleStar => store.toggle_star_selected(),
        CommandAction::ToggleRead => store.toggle_read_selected(),
        CommandAction::Undo => store.undo_last(),
        CommandAction::FocusSearch => store.focus_search_input(),
        CommandAction::FindInMessage => store.open_find_in_message(),
        CommandAction::PopoutReader => {
            if let Some(tid) = store.selected_thread_id.get_untracked() {
                store.open_popout_reader(tid);
            }
        }
        CommandAction::ToggleSurface => store.toggle_message_surface(),
        CommandAction::ToggleReaderMode => store.toggle_reader_mode(),
        CommandAction::ToggleFocusMode => store.toggle_focus_mode(),
        CommandAction::Print => store.print_active_thread(),
        CommandAction::ViewRawSource => {
            if store.raw_source_open.get_untracked() {
                store.raw_source_open.set(false);
            } else {
                store.close_all_modals();
                store.raw_source_open.set(true);
            }
        }
        CommandAction::ShowShortcutsHelp => {
            if store.shortcuts_help_open.get_untracked() {
                store.shortcuts_help_open.set(false);
            } else {
                store.open_shortcuts_help();
            }
        }
        CommandAction::ChooseTheme => store.open_theme_picker(),
        CommandAction::OpenSettings => store.open_settings(),
        CommandAction::OpenOnboarding => store.open_onboarding(),
        CommandAction::OpenToday => store.active_section.set(WorkspaceSection::Today),
        CommandAction::OpenReadingList => store.active_section.set(WorkspaceSection::ReadingList),
        CommandAction::OpenAttachments => store.active_section.set(WorkspaceSection::Attachments),
        CommandAction::OpenUnsubscribe => store.active_section.set(WorkspaceSection::Unsubscribe),
        CommandAction::OpenCalendar => store.active_section.set(WorkspaceSection::Calendar),
        CommandAction::OpenContacts => store.active_section.set(WorkspaceSection::Contacts),
        CommandAction::OpenRules => store.active_section.set(WorkspaceSection::Rules),
        CommandAction::OpenCollab => store.active_section.set(WorkspaceSection::TeamNotes),
        CommandAction::OpenSenderGate => store.active_section.set(WorkspaceSection::SenderGate),
        CommandAction::ToggleSidebar => {
            animate_structural_layout();
            store.cycle_sidebar_mode();
        }
        CommandAction::CheckMail => store.check_mail(),
    }
}

/// Registers modal keyboard triage shortcuts and global palette bindings on the current component
/// owner, strictly suspending single-key triage keys behind open modals, secondary views, text
/// inputs, and the Settings shortcut recorder.
pub fn bind_workspace_shortcuts(store: AppStore, search_ref: ComponentRef<nsh_ui::Input>) {
    let always = KeyOptions {
        when: When::Always,
        ..KeyOptions::default()
    };
    let not_editing = KeyOptions {
        when: When::NotEditing,
        ..KeyOptions::default()
    };

    let not_recording = move || !store.shortcut_recording.get_untracked();
    let can_triage = move || {
        not_recording()
            && !store.any_modal_open()
            && store.active_section.get_untracked() == WorkspaceSection::Mail
    };

    on_key_with("mod+k", always, move |_| {
        if not_recording() {
            if store.palette_open.get_untracked() {
                store.palette_open.set(false);
            } else {
                store.open_palette();
            }
        }
    });
    on_key_with("mod+n", always, move |_| {
        if not_recording() {
            execute_command(store, CommandAction::Compose);
        }
    });
    on_key_with("mod+p", always, move |_| {
        if not_recording() && !store.any_modal_open() {
            execute_command(store, CommandAction::Print);
        }
    });
    on_key_with("mod+u", always, move |_| {
        if not_recording() && store.active_section.get_untracked() == WorkspaceSection::Mail {
            execute_command(store, CommandAction::ViewRawSource);
        }
    });
    on_key_with("mod+f", always, move |_| {
        if not_recording()
            && !store.any_modal_open()
            && store.active_section.get_untracked() == WorkspaceSection::Mail
        {
            execute_command(store, CommandAction::FindInMessage);
        }
    });
    on_key_with("mod+,", always, move |_| {
        if not_recording() {
            execute_command(store, CommandAction::OpenSettings);
        }
    });
    on_key_with("escape", always, move |_| {
        if not_recording() && store.close_top_modal() {
            return;
        }
        if not_recording() && !store.search_query.with_untracked(String::is_empty) {
            store.search_query.set(String::new());
        } else if not_recording() && !store.multi_selected.with_untracked(|s| s.is_empty()) {
            store.clear_multi_select();
        }
    });

    // Global keyboard shortcut help overlay (`?`, i.e. `shift+/` on US layouts).
    on_key_with("shift+/", not_editing, move |_| {
        if not_recording() {
            execute_command(store, CommandAction::ShowShortcutsHelp);
        }
    });

    // Modal single-key triage bindings (strictly suppressed when typing or behind any modal).
    on_key_with("j", not_editing, move |_| {
        if can_triage() {
            store.step_selection(1);
        }
    });
    on_key_with("k", not_editing, move |_| {
        if can_triage() {
            store.step_selection(-1);
        }
    });
    on_key_with("e", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Archive);
        }
    });
    on_key_with("h", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Snooze);
        }
    });
    on_key_with("v", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::MoveToFolder);
        }
    });
    // `!` on US layout is `shift+1`.
    on_key_with("shift+1", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::ReportSpam);
        }
    });
    on_key_with("shift+f", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::ToggleFocusMode);
        }
    });
    on_key_with("x", not_editing, move |_| {
        if can_triage() {
            store.toggle_multi_select_current();
        }
    });
    on_key_with("c", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Compose);
        }
    });
    on_key_with("r", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Reply);
        }
    });
    on_key_with("a", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::ReplyAll);
        }
    });
    on_key_with("f", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Forward);
        }
    });
    on_key_with("s", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::ToggleStar);
        }
    });
    on_key_with("p", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::TogglePin);
        }
    });
    // `#` on US layout is `shift+3`.
    on_key_with("shift+3", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Trash);
        }
    });
    on_key_with("d", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::ToggleSurface);
        }
    });
    on_key_with("u", not_editing, move |_| {
        if can_triage() {
            execute_command(store, CommandAction::Undo);
        }
    });
    on_key_with("/", not_editing, move |_| {
        if can_triage() {
            store.active_section.set(WorkspaceSection::Mail);
            if let Some(api) = search_ref.api::<nsh_ui::InputApi>() {
                api.focus();
            }
        }
    });
}
