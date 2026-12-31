//! Reusable pure-Rust NSH **Find-in-Message (`Ctrl+F` / `Cmd+F`)** search engine, styled
//! floating overlay bar, and Phase 2 reader/workspace integration specifications.
//!
//! # Architecture Notes for Phase 2 Wiring
//!
//! 1. **Independent Multi-Window Pop-Out Reader ([`PopoutReaderSpec`])**:
//!    - Add `open_popout_threads: Signal<Vec<ThreadId>>` to `AppStore`.
//!    - Mount each active pop-out thread inside `workspace_shell` via `each(...)` using
//!      `nsh_core::element::desktop::window()` with `WindowKind::Normal`, `.modal(false)`,
//!      `.id(spec.window_id)`, `.title(spec.title)`, `.default_size(...)`, and
//!      `.attributes(move || spec.window_attributes())` (`TitleBarStyle::Hidden`, matching
//!      `settings_window_host` so main and pop-out windows focus independently on click).
//!    - Reuse the opaque `email_viewport` reading surface scoped to that `ThreadId`, binding
//!      `mod+f` to a per-window `Signal<FindInMessageState>` and `escape` to close when find is
//!      closed.
//!
//! 2. **Drag-and-Drop Emails onto Sidebar Folders, Labels, and Mailboxes ([`DraggedThreadsPayload`])**:
//!    - Attach `.draggable(DraggedThreadsPayload::from_selection(...))` to each thread row in
//!      `crates/app/src/triage/thread_list.rs` (carrying the multi-selected batch when the dragged
//!      row is part of `store.multi_selected`, or the single row otherwise).
//!    - Extend `.can_drop(...)` / `.on_drop(...)` in `crates/app/src/shell/sidebar.rs` on system
//!      mailbox rows (`Archive`, `Trash`, `Spam`, `Inbox`), custom folder rows, and label rows to
//!      downcast `DraggedThreadsPayload` alongside `SidebarNavItem` so sidebar reordering and
//!      message filing coexist without conflict.
//!
//! 3. **Empty Trash / Empty Spam Confirmation ([`DestructivePurgeTarget`])**:
//!    - Show an inline `Empty Trash` / `Empty Spam` `ButtonVariant::Danger` action in the triage
//!      toolbar whenever `active_mailbox` is `MailboxRole::Trash` or `MailboxRole::Spam` and the
//!      folder is non-empty.
//!    - Gate execution behind `dismissible_dialog` confirming permanent purge count, then execute
//!      vault purge (`VaultPool` message delete + tombstone) and queue remote `EXPUNGE` / delete
//!      mutations before emitting a confirmation toast.
//!
//! 4. **Splitting `crates/app/src/state.rs` into Domain Submodules**:
//!    Convert `crates/app/src/state.rs` into `crates/app/src/state/mod.rs` with private cohesive
//!    submodules re-exported through `AppStore` inherent `impl` blocks (zero breaking changes for
//!    callers):
//!    - `state/mod.rs`: `AppStore` struct definition, constructors, shared row/DTO types.
//!    - `state/backend.rs`: encrypted `VaultPool`, `BlobStore`, `DualTierSearch`, rendering cache.
//!    - `state/mail_actions.rs`: triage, move, snooze, spam, trash, empty trash/spam, undo stack.
//!    - `state/sync_bridge.rs`: background Tokio mail sync, DAV sync (`crate::dav_sync`), outbox.
//!    - `state/composer_state.rs`: draft signals, signatures, PQC/S/MIME (`crate::crypto_bridge`).
//!    - `state/sidebar_state.rs`: custom folders, labels, aliases, drag ordering, visibility.
//!    - `state/workspace.rs`: Calendar, Contact Dossier, Rules Builder, Team Notes, Sender Gate.
//!    - `state/preferences.rs`: OKLCH theme, typography, shortcuts, settings persistence.

use ecclesiamail_core::{MailboxRole, ThreadId};
use nsh_base::theme;
use nsh_core::desktop::{TitleBarOptions, TitleBarStyle, WindowAttributes};
use nsh_core::element::next_frame;
use nsh_core::keymap::When;
use nsh_core::prelude::*;
use nsh_ui::{Input, InputApi};

use crate::ui::{ControlSize, UiIcon, icon, ui_icon_button, ui_input};

/// Upper bound on indexed matches per message to keep interactive `Ctrl+F` instant on large mail.
pub const MAX_FIND_MATCHES: usize = 5_000;

/// Default character radius shown on either side of a match inside [`FindMatch::snippet`].
pub const DEFAULT_SNIPPET_CONTEXT_CHARS: usize = 32;

/// One case-insensitive match located inside a message body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindMatch {
    /// Start UTF-8 byte offset inside the original haystack string.
    pub start: usize,
    /// Exclusive end UTF-8 byte offset inside the original haystack string.
    pub end: usize,
    /// 1-based line number where the match begins.
    pub line_number: usize,
    /// Single-line UTF-8 context excerpt surrounding the match.
    pub snippet: String,
}

/// Pure-Rust state machine for Find-in-Message (`Ctrl+F` / `Cmd+F`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindInMessageState {
    /// Whether the floating find bar is currently visible.
    pub open: bool,
    /// Current search query entered by the user.
    pub query: String,
    /// Ordered non-overlapping case-insensitive matches found in the active message.
    pub matches: Vec<FindMatch>,
    /// Zero-based index of the currently highlighted match inside [`Self::matches`].
    pub active_index: usize,
}

impl FindInMessageState {
    /// Creates a new closed [`FindInMessageState`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the find bar while preserving any existing query.
    pub fn open(&mut self) {
        self.open = true;
    }

    /// Closes the find bar and resets query and match state.
    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.matches.clear();
        self.active_index = 0;
    }

    /// Updates the search query and recomputes all case-insensitive matches against `haystack`.
    ///
    /// Preserves the current match index when the query is unchanged and still within bounds;
    /// otherwise resets selection to the first match (`0`).
    pub fn update_query(&mut self, query: impl Into<String>, haystack: &str) {
        let next_query = query.into();
        let query_changed = next_query != self.query;
        self.query = next_query;
        self.matches = find_matches_case_insensitive(haystack, &self.query);
        if self.matches.is_empty() || query_changed {
            self.active_index = 0;
        } else if self.active_index >= self.matches.len() {
            self.active_index = self.matches.len() - 1;
        }
    }

    /// Recomputes matches for the current [`Self::query`] after the active message changes.
    pub fn reindex(&mut self, haystack: &str) {
        self.matches = find_matches_case_insensitive(haystack, &self.query);
        if self.matches.is_empty() || self.active_index >= self.matches.len() {
            self.active_index = 0;
        }
    }

    /// Total number of matches found for the current query.
    #[must_use]
    pub fn match_count(&self) -> usize {
        self.matches.len()
    }

    /// Returns `true` when at least one match is present.
    #[must_use]
    pub fn has_matches(&self) -> bool {
        !self.matches.is_empty()
    }

    /// Returns the currently focused [`FindMatch`], if any.
    #[must_use]
    pub fn active_match(&self) -> Option<&FindMatch> {
        self.matches.get(self.active_index)
    }

    /// Returns the 1-based `(current, total)` pair for UI counters (`1 / 5`), or `None` when empty.
    #[must_use]
    pub fn display_position(&self) -> Option<(usize, usize)> {
        if self.matches.is_empty() {
            None
        } else {
            Some((self.active_index + 1, self.matches.len()))
        }
    }

    /// Formats the compact match counter string (`"1 / 5"`, `"0 / 0"` for unmatched non-empty
    /// queries, or `""` when the query is blank).
    #[must_use]
    pub fn counter_label(&self) -> String {
        if self.query.trim().is_empty() {
            return String::new();
        }
        match self.display_position() {
            Some((current, total)) => format!("{current} / {total}"),
            None => "0 / 0".to_owned(),
        }
    }

    /// Advances selection to the next match, wrapping from the last match back to the first.
    pub fn next_match(&mut self) -> Option<&FindMatch> {
        if self.matches.is_empty() {
            return None;
        }
        self.active_index = (self.active_index + 1) % self.matches.len();
        self.matches.get(self.active_index)
    }

    /// Moves selection to the previous match, wrapping from the first match back to the last.
    pub fn prev_match(&mut self) -> Option<&FindMatch> {
        if self.matches.is_empty() {
            return None;
        }
        self.active_index = if self.active_index == 0 {
            self.matches.len() - 1
        } else {
            self.active_index - 1
        };
        self.matches.get(self.active_index)
    }
}

/// Concatenates a message's subject, plain text, and optional extracted blocks into one clean
/// searchable haystack string for [`FindInMessageState`].
#[must_use]
pub fn collect_searchable_message_text(
    subject: &str,
    body_plain: Option<&str>,
    extra_blocks: &[String],
) -> String {
    let mut out = String::new();
    let trimmed_subject = subject.trim();
    if !trimmed_subject.is_empty() {
        out.push_str(trimmed_subject);
    }
    if let Some(body) = body_plain
        && !body.trim().is_empty()
    {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(body);
    }
    for block in extra_blocks {
        let trimmed = block.trim();
        if !trimmed.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
    }
    out
}

/// Finds all non-overlapping Unicode-safe case-insensitive matches of `query` in `haystack`.
#[must_use]
pub fn find_matches_case_insensitive(haystack: &str, query: &str) -> Vec<FindMatch> {
    if query.is_empty() || haystack.is_empty() {
        return Vec::new();
    }

    let needle = query.to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }

    // Fast ASCII path avoids per-character mapping allocation for common English/code emails.
    if haystack.is_ascii() && query.is_ascii() {
        let folded = haystack.to_ascii_lowercase();
        let mut results = Vec::new();
        let mut search_from = 0usize;
        while search_from < folded.len() && results.len() < MAX_FIND_MATCHES {
            let Some(rel) = folded[search_from..].find(&needle) else {
                break;
            };
            let start = search_from + rel;
            let end = start + needle.len();
            results.push(FindMatch {
                start,
                end,
                line_number: line_number_at(haystack, start),
                snippet: extract_match_snippet(haystack, start, end, DEFAULT_SNIPPET_CONTEXT_CHARS),
            });
            search_from = end;
        }
        return results;
    }

    // General Unicode path maps every folded UTF-8 byte back to exact char boundaries in `haystack`.
    let mut folded = String::with_capacity(haystack.len());
    let mut byte_to_orig: Vec<(usize, usize)> = Vec::with_capacity(haystack.len());
    for (orig_start, ch) in haystack.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        for lowered in ch.to_lowercase() {
            let mut buf = [0u8; 4];
            let encoded = lowered.encode_utf8(&mut buf);
            folded.push_str(encoded);
            for _ in 0..encoded.len() {
                byte_to_orig.push((orig_start, orig_end));
            }
        }
    }

    let mut results = Vec::new();
    let mut search_from = 0usize;
    while search_from < folded.len() && results.len() < MAX_FIND_MATCHES {
        let Some(rel) = folded[search_from..].find(&needle) else {
            break;
        };
        let match_start = search_from + rel;
        let match_end = match_start + needle.len();
        if let (Some(&(orig_start, _)), Some(&(_, orig_end))) = (
            byte_to_orig.get(match_start),
            byte_to_orig.get(match_end.saturating_sub(1)),
        ) && orig_start < orig_end
            && orig_end <= haystack.len()
            && haystack.is_char_boundary(orig_start)
            && haystack.is_char_boundary(orig_end)
        {
            results.push(FindMatch {
                start: orig_start,
                end: orig_end,
                line_number: line_number_at(haystack, orig_start),
                snippet: extract_match_snippet(
                    haystack,
                    orig_start,
                    orig_end,
                    DEFAULT_SNIPPET_CONTEXT_CHARS,
                ),
            });
        }
        search_from = match_end;
    }
    results
}

/// Extracts a single-line, UTF-8-safe context excerpt around `haystack[start..end]`.
#[must_use]
pub fn extract_match_snippet(
    haystack: &str,
    start: usize,
    end: usize,
    context_chars: usize,
) -> String {
    if haystack.is_empty()
        || start > end
        || end > haystack.len()
        || !haystack.is_char_boundary(start)
        || !haystack.is_char_boundary(end)
    {
        return String::new();
    }

    let prefix_str = &haystack[..start];
    let suffix_str = &haystack[end..];

    let lead_start = prefix_str
        .char_indices()
        .rev()
        .nth(context_chars.saturating_sub(1))
        .map_or(0, |(idx, _)| idx);
    let trail_end = suffix_str
        .char_indices()
        .nth(context_chars)
        .map_or(haystack.len(), |(idx, _)| end + idx);

    let slice = &haystack[lead_start..trail_end];
    let normalized: String = slice.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::with_capacity(normalized.len() + 6);
    if lead_start > 0 {
        out.push_str("...");
    }
    out.push_str(&normalized);
    if trail_end < haystack.len() {
        out.push_str("...");
    }
    out
}

fn line_number_at(haystack: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(haystack.len());
    haystack.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

/// Renders the styled floating Find-in-Message (`Ctrl+F`) overlay bar built on `crate::ui`
/// controls (`ui_input`, `ui_icon_button`, `UiIcon`) with live match counter (`1 / 5`),
/// Previous/Next navigation, `Enter`/`Shift+Enter` stepping, and `Escape` dismissal.
pub fn find_in_message_bar(
    state: Signal<FindInMessageState>,
    haystack: impl Fn() -> String + 'static,
) -> impl IntoElement {
    let haystack = std::sync::Arc::new(haystack);
    let is_open = computed(move || state.with(|s| s.open));

    when(is_open, move || {
        let haystack = std::sync::Arc::clone(&haystack);
        let query_input = signal(state.with_untracked(|s| s.query.clone()));
        let input_handle = component_ref::<Input>();

        // Focus the search field on the next frame whenever the bar opens.
        spawn(async move {
            next_frame().await;
            if let Some(api) = input_handle.api::<InputApi>() {
                api.focus();
            }
        });

        // Keep match index synchronized whenever the query or active message body changes.
        effect(move || {
            let query = query_input.get();
            let text = haystack();
            state.update(|s| s.update_query(query, &text));
        });

        let always = KeyOptions {
            when: When::Always,
            ..KeyOptions::default()
        };
        on_key_with("escape", always, move |_| {
            state.update(FindInMessageState::close);
        });
        on_key_with("shift+enter", always, move |_| {
            state.update(|s| {
                s.prev_match();
            });
        });

        let has_matches = computed(move || state.with(FindInMessageState::has_matches));
        let has_unmatched_query =
            computed(move || state.with(|s| !s.query.trim().is_empty() && !s.has_matches()));
        let active_snippet =
            computed(move || state.with(|s| s.active_match().map(|m| m.snippet.clone())));

        view()
            .test_id("find-in-message-bar")
            .w_full()
            .max_w(px(520.0))
            .px_2p5()
            .py_1p5()
            .gap_1p5()
            .rounded(px(10.0))
            .border_curve(BorderCurve::Continuous)
            .bg(move || theme().popover)
            .border_1()
            .border_color(move || theme().border)
            .child(
                view()
                    .w_full()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .child(icon(UiIcon::Search, 14.0, move || theme().muted_foreground))
                    .child(
                        ui_input(
                            query_input,
                            move || SharedString::from(t!("find.placeholder")),
                            ControlSize::Sm,
                        )
                        .test_id("find-in-message-input")
                        .component_ref(&input_handle)
                        .auto_focus(true)
                        .submit_behavior(SubmitBehavior::Submit)
                        .accessibility_label(move || {
                            Some(SharedString::from(t!("find.input_label")))
                        })
                        .on_submit(move |_: &String| {
                            state.update(|s| {
                                s.next_match();
                            });
                        })
                        .flex_1()
                        .min_w(px(140.0)),
                    )
                    .child(
                        text(move || {
                            state.with(|s| {
                                if s.query.trim().is_empty() {
                                    String::new()
                                } else if let Some((current, total)) = s.display_position() {
                                    t!(
                                        "find.counter",
                                        current = current.to_string(),
                                        total = total.to_string()
                                    )
                                } else {
                                    t!("find.no_matches")
                                }
                            })
                        })
                        .test_id("find-in-message-counter")
                        .px_1p5()
                        .text_xs()
                        .tabular_nums()
                        .text_color(move || {
                            if has_unmatched_query.get() {
                                theme().destructive
                            } else {
                                theme().muted_foreground
                            }
                        }),
                    )
                    .child(
                        ui_icon_button(
                            UiIcon::ChevronUp,
                            move || Some(SharedString::from(t!("find.previous"))),
                            ControlSize::Sm,
                            || false,
                            move || {
                                state.update(|s| {
                                    s.prev_match();
                                });
                            },
                        )
                        .test_id("find-in-message-prev-btn")
                        .disabled(move || !has_matches.get()),
                    )
                    .child(
                        ui_icon_button(
                            UiIcon::ChevronDown,
                            move || Some(SharedString::from(t!("find.next"))),
                            ControlSize::Sm,
                            || false,
                            move || {
                                state.update(|s| {
                                    s.next_match();
                                });
                            },
                        )
                        .test_id("find-in-message-next-btn")
                        .disabled(move || !has_matches.get()),
                    )
                    .child(
                        ui_icon_button(
                            UiIcon::Close,
                            move || Some(SharedString::from(t!("find.close"))),
                            ControlSize::Sm,
                            || false,
                            move || state.update(FindInMessageState::close),
                        )
                        .test_id("find-in-message-close-btn"),
                    ),
            )
            .child(when(
                move || active_snippet.with(Option::is_some),
                move || {
                    text(move || active_snippet.get().unwrap_or_default())
                        .test_id("find-in-message-snippet")
                        .w_full()
                        .number_of_lines(1)
                        .text_xs()
                        .text_color(move || theme().muted_foreground)
                },
            ))
    })
}

/// Window specification for an independent top-level pop-out message reader (`desktop_window()`
/// with `TitleBarStyle::Hidden`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopoutReaderSpec {
    /// Deterministic NSH window identifier (`"reader:<thread_id>"`).
    pub window_id: String,
    /// Conversation thread rendered inside this pop-out window.
    pub thread_id: ThreadId,
    /// Native OS window title (message subject or fallback app name).
    pub title: String,
    /// Initial desktop width in logical points.
    pub default_width_pt: u32,
    /// Initial desktop height in logical points.
    pub default_height_pt: u32,
    /// Minimum allowed desktop width in logical points.
    pub min_width_pt: u32,
    /// Minimum allowed desktop height in logical points.
    pub min_height_pt: u32,
    /// Whether `Escape` closes the pop-out window directly when no child bar is open.
    pub close_on_escape: bool,
}

impl PopoutReaderSpec {
    /// Builds a [`PopoutReaderSpec`] for `thread_id` with sensible desktop reader geometry.
    #[must_use]
    pub fn for_thread(thread_id: ThreadId, subject: &str) -> Self {
        let clean_subject = subject.trim();
        let title = if clean_subject.is_empty() {
            "EcclesiaMail".to_owned()
        } else {
            clean_subject.to_owned()
        };
        Self {
            window_id: format!("reader:{}", thread_id.as_str()),
            thread_id,
            title,
            default_width_pt: 820,
            default_height_pt: 680,
            min_width_pt: 520,
            min_height_pt: 420,
            close_on_escape: true,
        }
    }

    /// Produces [`WindowAttributes`] matching EcclesiaMail's frameless custom-title-bar standard
    /// (`TitleBarStyle::Hidden`, independent peer window with taskbar entry).
    #[must_use]
    pub fn window_attributes(&self, find_bar_open: bool) -> WindowAttributes {
        let mut attrs = WindowAttributes::default();
        let mut title_bar = TitleBarOptions::default();
        title_bar.style = TitleBarStyle::Hidden;
        attrs.title_bar = Some(title_bar);
        attrs.resizable = Some(true);
        attrs.movable = Some(true);
        attrs.minimizable = Some(true);
        attrs.maximizable = Some(true);
        attrs.taskbar = Some(true);
        attrs.min_size = Some(Some(size(
            px(self.min_width_pt as f32),
            px(self.min_height_pt as f32),
        )));
        attrs.close_on_escape = Some(self.close_on_escape && !find_bar_open);
        attrs
    }
}

/// Drag-and-drop payload emitted by conversation rows in `thread_list.rs` and accepted by sidebar
/// folders, labels, and system mailboxes in `sidebar.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraggedThreadsPayload {
    /// One or more thread IDs being dragged as a batch.
    pub thread_ids: Vec<ThreadId>,
}

impl DraggedThreadsPayload {
    /// Creates a payload containing the active multi-selection when `anchor` is already selected,
    /// or just `anchor` alone otherwise.
    #[must_use]
    pub fn from_selection(anchor: ThreadId, multi_selected: &[ThreadId]) -> Self {
        if multi_selected.contains(&anchor) && !multi_selected.is_empty() {
            Self {
                thread_ids: multi_selected.to_vec(),
            }
        } else {
            Self {
                thread_ids: vec![anchor],
            }
        }
    }

    /// Number of threads carried in this drag operation.
    #[must_use]
    pub fn len(&self) -> usize {
        self.thread_ids.len()
    }

    /// Returns `true` if no threads are present in this drag payload.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.thread_ids.is_empty()
    }
}

/// Destructive folder purge target for Empty Trash and Empty Spam confirmation dialogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestructivePurgeTarget {
    /// Permanently purge every message in `MailboxRole::Trash`.
    Trash,
    /// Permanently purge every message in `MailboxRole::Spam`.
    Spam,
}

impl DestructivePurgeTarget {
    /// Maps a [`MailboxRole`] to a purge target when permanent emptying is supported.
    #[must_use]
    pub const fn from_mailbox(role: MailboxRole) -> Option<Self> {
        match role {
            MailboxRole::Trash => Some(Self::Trash),
            MailboxRole::Spam => Some(Self::Spam),
            _ => None,
        }
    }

    /// Underlying mailbox role targeted by this purge action.
    #[must_use]
    pub const fn mailbox_role(self) -> MailboxRole {
        match self {
            Self::Trash => MailboxRole::Trash,
            Self::Spam => MailboxRole::Spam,
        }
    }

    /// Localization key for the toolbar button (`Empty Trash` / `Empty Spam`).
    #[must_use]
    pub const fn button_label_key(self) -> &'static str {
        match self {
            Self::Trash => "triage.empty_trash",
            Self::Spam => "triage.empty_spam",
        }
    }

    /// Localization key for the destructive confirmation dialog title.
    #[must_use]
    pub const fn confirm_title_key(self) -> &'static str {
        match self {
            Self::Trash => "triage.empty_trash_confirm_title",
            Self::Spam => "triage.empty_spam_confirm_title",
        }
    }

    /// Localization key for the destructive confirmation dialog body (`%{count}`).
    #[must_use]
    pub const fn confirm_body_key(self) -> &'static str {
        match self {
            Self::Trash => "triage.empty_trash_confirm_body",
            Self::Spam => "triage.empty_spam_confirm_body",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_case_insensitive_matches_and_wraps_next_prev_navigation() {
        let body = "Hello Alice,\nPlease review the quarterly BUDGET report.\n\
                    Our budget target and Budget notes are attached.";
        let mut state = FindInMessageState::new();
        state.open();
        state.update_query("budget", body);

        assert_eq!(state.match_count(), 3);
        assert_eq!(state.display_position(), Some((1, 3)));
        assert_eq!(state.counter_label(), "1 / 3");
        let first = state.active_match().expect("first match");
        assert_eq!(first.line_number, 2);
        assert_eq!(&body[first.start..first.end], "BUDGET");
        assert!(first.snippet.contains("BUDGET"));

        let second = state.next_match().expect("second match");
        assert_eq!(&body[second.start..second.end], "budget");
        assert_eq!(state.counter_label(), "2 / 3");

        let third = state.next_match().expect("third match");
        assert_eq!(&body[third.start..third.end], "Budget");
        assert_eq!(state.counter_label(), "3 / 3");

        // Wraps around cleanly from last to first and first to last.
        let wrapped_first = state.next_match().expect("wrapped first");
        assert_eq!(&body[wrapped_first.start..wrapped_first.end], "BUDGET");
        assert_eq!(state.counter_label(), "1 / 3");

        let wrapped_last = state.prev_match().expect("wrapped last");
        assert_eq!(&body[wrapped_last.start..wrapped_last.end], "Budget");
        assert_eq!(state.counter_label(), "3 / 3");

        state.close();
        assert!(!state.open);
        assert!(state.query.is_empty());
        assert_eq!(state.match_count(), 0);
        assert_eq!(state.counter_label(), "");
    }

    #[test]
    fn handles_unicode_rtl_and_case_folding_length_changes_without_panicking() {
        // Turkish capital dotted I (`İ`) expands in byte length when lowercased; Arabic RTL text
        // tests multi-byte UTF-8 boundary slicing inside snippets.
        let body = "İstanbul note - مرحبا بكم في البريد الإلكتروني الخاص بك اليوم.\n\
                    Another istanbul reference here.";
        let mut state = FindInMessageState::new();
        state.update_query("البريد", body);
        assert_eq!(state.match_count(), 1);
        let m = state.active_match().expect("arabic match");
        assert_eq!(&body[m.start..m.end], "البريد");
        assert!(m.snippet.contains("البريد"));

        state.update_query("istanbul", body);
        assert_eq!(state.match_count(), 1);
        let m2 = state.active_match().expect("ascii istanbul match");
        assert_eq!(&body[m2.start..m2.end], "istanbul");
        assert_eq!(m2.line_number, 2);
    }

    #[test]
    fn unmatched_query_reports_zero_counter_and_handles_empty_navigation() {
        let mut state = FindInMessageState::new();
        state.update_query("nonexistent", "Short message body.");
        assert_eq!(state.match_count(), 0);
        assert_eq!(state.display_position(), None);
        assert_eq!(state.counter_label(), "0 / 0");
        assert!(state.next_match().is_none());
        assert!(state.prev_match().is_none());
    }

    #[test]
    fn popout_reader_spec_and_drag_payload_and_purge_target_work_cleanly() {
        let tid = ThreadId::new("thread-42");
        let spec = PopoutReaderSpec::for_thread(tid.clone(), "Release Notes");
        assert_eq!(spec.window_id, "reader:thread-42");
        assert_eq!(spec.title, "Release Notes");

        let attrs_normal = spec.window_attributes(false);
        assert_eq!(attrs_normal.close_on_escape, Some(true));
        let attrs_with_find = spec.window_attributes(true);
        assert_eq!(attrs_with_find.close_on_escape, Some(false));

        let batch = DraggedThreadsPayload::from_selection(
            tid.clone(),
            &[ThreadId::new("thread-41"), tid.clone()],
        );
        assert_eq!(batch.len(), 2);

        assert_eq!(
            DestructivePurgeTarget::from_mailbox(MailboxRole::Trash),
            Some(DestructivePurgeTarget::Trash)
        );
        assert_eq!(
            DestructivePurgeTarget::from_mailbox(MailboxRole::Spam),
            Some(DestructivePurgeTarget::Spam)
        );
        assert_eq!(
            DestructivePurgeTarget::from_mailbox(MailboxRole::Inbox),
            None
        );
    }
}
