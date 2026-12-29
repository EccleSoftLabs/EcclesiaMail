//! Styled overlay wrappers over `nsh_base` (`Menu`, `ContextMenu`, `Submenu`, `HoverCard`,
//! `Popover`, `Sheet`, `Tooltip`, and `ToastStack` / `ToastManager`).

use std::time::Duration;

use nsh_base::{
    Anchor, ContextMenuElement, HoverCardElement, MenuElement, MenuItemElement, PopoverElement,
    SheetElement, SheetEvent, SubmenuElement, ToastManager, ToastMotion, ToastOptions,
    ToastStackState, TooltipElement, context_menu, hover_card, menu, menu_item, menu_separator,
    popover, sheet, submenu, theme, toast, toast_stack, tooltip,
};
use nsh_core::LiveRegion;
use nsh_core::prelude::*;
use nsh_core::time::now;

use crate::ui::controls::{ButtonVariant, ControlSize, ui_button};
use crate::ui::glass::floating_popup_style;
use crate::ui::icons::{UiIcon, icon};
use crate::ui::motion::{FAST_MS, with_row_motion};

/// Styled dropdown menu anchored to `trigger` using the unified floating popup surface.
pub fn ui_menu(trigger: impl IntoElement) -> MenuElement {
    menu()
        .offset(px(4.0))
        .popup_style(floating_popup_style)
        .trigger(trigger)
}

/// Styled right-click / Shift+F10 context menu wrapping `nsh_base::context_menu()` with the
/// unified floating popup surface.
pub fn ui_context_menu(trigger: impl IntoElement) -> ContextMenuElement {
    context_menu()
        .offset(px(4.0))
        .popup_style(floating_popup_style)
        .trigger(trigger)
}

/// Styled pointer hover preview card wrapping `nsh_base::hover_card()` with restrained delays
/// and the unified floating popup surface.
pub fn ui_hover_card(trigger: impl IntoElement) -> HoverCardElement {
    hover_card()
        .open_delay(380.0)
        .close_delay(240.0)
        .offset(px(6.0))
        .popup_style(floating_popup_style)
        .trigger(trigger)
}

/// Styled menu action row with optional icon and shortcut hint.
pub fn ui_menu_item(
    label: impl IntoReactive<SharedString>,
    leading_icon: Option<UiIcon>,
    shortcut: Option<SharedString>,
    on_select: impl Fn() + 'static,
) -> MenuItemElement {
    with_row_motion(
        menu_item()
            .on_select(on_select)
            .px_2p5()
            .py_1p5()
            .flex_row()
            .items_center()
            .gap_2()
            .rounded(px(6.0))
            .hover(|s| s.bg(move || theme().accent))
            .active(|s| s.bg(move || theme().accent))
            .child(
                view().w(px(16.0)).items_center().justify_center().children(
                    leading_icon.map(|k| icon(k, 14.0, move || theme().popover_foreground)),
                ),
            )
            .child(
                text(label)
                    .flex_1()
                    .text_sm()
                    .text_color(move || theme().popover_foreground),
            )
            .children(shortcut.map(|sc| {
                text(sc)
                    .text_xs()
                    .text_color(move || theme().muted_foreground)
            })),
    )
}

/// Styled cascading submenu row ending in a crisp geometric right chevron SVG.
pub fn ui_submenu(label: impl IntoReactive<SharedString>) -> SubmenuElement {
    submenu().trigger(
        view()
            .px_2p5()
            .py_1p5()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .rounded(px(6.0))
            .hover(|s| s.bg(move || theme().accent))
            .child(
                text(label)
                    .text_sm()
                    .text_color(move || theme().popover_foreground),
            )
            .child(icon(UiIcon::ChevronRight, 14.0, move || {
                theme().muted_foreground
            })),
    )
}

/// Styled menu hairline separator.
pub fn ui_menu_separator() -> impl IntoElement {
    menu_separator()
        .h(px(1.0))
        .my_1()
        .bg(move || theme().border)
}

/// Styled anchored popover wrapping `nsh_base::popover()`.
pub fn ui_popover(trigger: impl IntoElement) -> PopoverElement {
    popover().offset(px(6.0)).margin(px(8.0)).trigger(trigger)
}

/// Styled edge-sliding sheet wrapping `nsh_base::sheet()`.
pub fn ui_sheet(open: Signal<bool>, content: impl IntoElement) -> SheetElement {
    sheet()
        .open(move || Some(open.get()))
        .on_open_change(move |ev: &SheetEvent| {
            if let SheetEvent::OpenChange(next, _) = ev {
                open.set(*next);
            }
        })
        .child(
            view()
                .p_6()
                .rounded_t(px(14.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().popover)
                .border_t_1()
                .border_color(move || theme().border)
                .shadow_lg()
                .child(content),
        )
}

/// Styled hover tooltip wrapping `nsh_base::tooltip()`, passed to an element's `.tooltip(...)`.
pub fn ui_tooltip(tip: impl IntoReactive<SharedString>) -> TooltipElement {
    tooltip()
        .px_2()
        .py_1()
        .rounded(px(6.0))
        .bg(move || theme().popover)
        .border_1()
        .border_color(move || theme().border)
        .shadow_md()
        .child(
            text(tip)
                .text_xs()
                .text_color(move || theme().popover_foreground),
        )
}

/// Payload displayed inside one toast notification card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastItem {
    /// Human-readable notification text.
    pub message: SharedString,
    /// Optional action button label (for example `Undo` or `Recall (u)`).
    pub action_label: Option<SharedString>,
    /// Optional stable action key dispatched when the toast action button is pressed.
    pub action_id: Option<SharedString>,
}

/// Copyable handle for pushing transient notifications into the app's single `ToastStack`.
///
/// Uses an on-demand self-terminating animation loop so zero background timer ticks occur while
/// idle (`0` wakeups/sec when no toast is active).
#[derive(Clone, Copy)]
pub struct ToastController {
    manager: Stored<ToastManager<u64, ToastItem>>,
    visible: Signal<Vec<(u64, ToastItem, nsh_base::ToastTransitionStatus)>>,
    next_id: Stored<u64>,
    state: Stored<ToastStackState>,
    ticker_active: Stored<bool>,
}

impl ToastController {
    /// Creates a new idle [`ToastController`] with zero background timers running until a toast
    /// is pushed.
    #[must_use]
    pub fn new() -> Self {
        Self {
            manager: stored(ToastManager::new(ToastMotion::sonner())),
            visible: signal(Vec::new()),
            next_id: stored(1),
            state: stored(ToastStackState::new()),
            ticker_active: stored(false),
        }
    }

    /// Returns `true` while the on-demand toast animation ticker is running (`false` when idle).
    #[must_use]
    pub fn is_ticker_active(&self) -> bool {
        self.ticker_active.with(|v| *v)
    }

    fn ensure_ticker_running(&self) {
        let already = self.ticker_active.with(|active| {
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
        let controller = *self;
        spawn(async move {
            loop {
                timer(Duration::from_millis(120)).await;
                let expanded = controller.state.with(|s| s.is_expanded());
                let (changed, remaining) = controller.manager.with(|m| {
                    let adv = m.advance(now(), expanded);
                    let rem = m.visible(8).count();
                    (adv.changed, rem)
                });
                if changed {
                    controller.sync();
                }
                if remaining == 0 {
                    controller.ticker_active.with(|active| *active = false);
                    break;
                }
            }
        });
    }

    /// Pushes a transient informational toast that auto-dismisses after `timeout`.
    pub fn push(&self, message: impl Into<SharedString>, timeout: Duration) -> u64 {
        self.push_with_action(message, None, None, timeout)
    }

    /// Pushes a toast with an optional interactive action button (such as Undo or Recall).
    pub fn push_with_action(
        &self,
        message: impl Into<SharedString>,
        action_label: Option<SharedString>,
        action_id: Option<SharedString>,
        timeout: Duration,
    ) -> u64 {
        let id = self.next_id.with(|n| {
            let current = *n;
            *n = current.wrapping_add(1).max(1);
            current
        });
        let item = ToastItem {
            message: message.into(),
            action_label,
            action_id,
        };
        self.manager
            .with(|m| m.push(id, item, ToastOptions::timeout(Some(timeout)), now()));
        self.sync();
        self.ensure_ticker_running();
        id
    }

    /// Dismisses a toast by identifier immediately.
    pub fn dismiss(&self, id: u64) {
        self.manager.with(|m| m.dismiss(&id, now()));
        self.sync();
        self.ensure_ticker_running();
    }

    fn sync(&self) {
        let rows = self.manager.with(|m| {
            m.visible(3)
                .map(|(id, item, status)| (*id, item.clone(), status))
                .collect::<Vec<_>>()
        });
        self.visible.set(rows);
    }

    /// Renders the mounted app-level [`ToastStack`] anchored at bottom-center.
    pub fn view(&self, on_action: impl Fn(&str) + Copy + 'static) -> impl IntoElement {
        let controller = *self;
        let stack_state = controller.state.with(|s| *s);
        toast_stack()
            .placement(Anchor::BottomCenter)
            .state(stack_state)
            .w(px(380.0))
            .child(each(
                controller.visible,
                |(id, _, _)| *id,
                move |entry, _| {
                    let action_btn_visible = move || entry.with(|e| e.1.action_label.is_some());
                    toast()
                        .transition_status(move || entry.get().2)
                        .accessibility_label(move || Some(entry.get().1.message))
                        .on_dismiss_request(move || {
                            controller.dismiss(entry.get_untracked().0);
                        })
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .px_4()
                        .py_2p5()
                        .rounded(px(10.0))
                        .border_curve(BorderCurve::Continuous)
                        .bg(move || theme().popover)
                        .border_1()
                        .border_color(move || theme().border)
                        .shadow_lg()
                        .when(!reduce_motion(), |t| {
                            t.transition_all()
                                .duration(FAST_MS)
                                .starting_class("opacity-0 translate-y-2")
                                .ending_class("opacity-0 scale-95")
                        })
                        .child(
                            text(move || entry.get().1.message)
                                .accessibility_live_region(|| LiveRegion::Polite)
                                .flex_1()
                                .text_sm()
                                .text_color(move || theme().popover_foreground),
                        )
                        .child(when(action_btn_visible, move || {
                            ui_button(
                                move || entry.get().1.action_label.unwrap_or_default(),
                                ButtonVariant::Secondary,
                                ControlSize::Sm,
                                Some(UiIcon::Undo),
                                move || {
                                    let (id, item, _) = entry.get_untracked();
                                    if let Some(action_id) = item.action_id.as_deref() {
                                        on_action(action_id);
                                    }
                                    controller.dismiss(id);
                                },
                            )
                        }))
                },
            ))
    }
}

impl Default for ToastController {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ToastController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToastController")
            .field("visible_count", &self.visible.with_untracked(Vec::len))
            .field("ticker_active", &self.is_ticker_active())
            .finish_non_exhaustive()
    }
}
