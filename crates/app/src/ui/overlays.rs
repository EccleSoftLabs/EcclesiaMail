//! Styled overlay wrappers over `nsh_base` (`Menu`, `ContextMenu`, `Submenu`, `HoverCard`,
//! `Popover`, `Sheet`, `Tooltip`, and `ToastStack` / `ToastManager`).

use std::time::Duration;

use nsh_base::{
    Anchor, ContextMenuElement, HoverCardElement, MenuElement, MenuItemElement, PopoverElement,
    SheetElement, SheetEvent, SubmenuElement, ToastManager, ToastMotion, ToastOptions,
    ToastStackState, context_menu, hover_card, menu, menu_item, menu_separator, popover, sheet,
    submenu, toast, toast_stack,
};
use nsh_core::LiveRegion;
use nsh_core::prelude::*;
use nsh_core::time::now;
use nsh_ui::components::sheet::{SHEET, SHEET_BORDER, SHEET_SHADOW};
use nsh_ui::components::toast::{
    TOAST, TOAST_BORDER, TOAST_FOREGROUND, TOAST_RADIUS, TOAST_SHADOW,
};
use nsh_ui::foundation::menu::{
    MENU_ITEM_FOCUS, MENU_ITEM_FOCUS_FOREGROUND, MENU_ITEM_GAP, MENU_ITEM_ICON_FOREGROUND,
    MENU_ITEM_PADDING_X, MENU_ITEM_RADIUS, MENU_SEPARATOR,
};
use nsh_ui::foundation::shadow as nsh_shadow;
use nsh_ui::theme::{
    semantic::{BORDER_WIDTH, POPOVER_FOREGROUND},
    theme as nsh_ui_theme,
};
use nsh_ui::{TooltipElement, tooltip as nsh_ui_tooltip};

use crate::ui::controls::{ButtonVariant, ControlSize, ui_button, ui_kbd};
use crate::ui::glass::floating_popup_style;
use crate::ui::icons::{UiIcon, icon, sidebar_color_adaptive, ui_inline_arrow};
use crate::ui::list_dialog::DIALOG_CORNER_RADIUS;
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

/// Styled menu action row driven by `nsh-ui`'s `menu-*` tokens (`menu-item-focus`,
/// `menu-item-radius`, `menu-item-padding-x`) with optional icon and shortcut keycap.
pub fn ui_menu_item(
    label: impl IntoReactive<SharedString>,
    leading_icon: Option<UiIcon>,
    shortcut: Option<SharedString>,
    on_select: impl Fn() + 'static,
) -> MenuItemElement {
    let t = nsh_ui_theme();
    with_row_motion(
        menu_item()
            .on_select(on_select)
            .w_full()
            .px(move || t.length(MENU_ITEM_PADDING_X))
            .py_1p5()
            .flex_row()
            .items_center()
            .gap(move || t.length(MENU_ITEM_GAP))
            .rounded(move || t.length(MENU_ITEM_RADIUS).max(px(0.0)))
            .text_color(move || t.color(POPOVER_FOREGROUND))
            .hover(|s| {
                s.bg(move || t.color(MENU_ITEM_FOCUS))
                    .text_color(move || t.color(MENU_ITEM_FOCUS_FOREGROUND))
            })
            .active(|s| {
                s.bg(move || t.color(MENU_ITEM_FOCUS))
                    .text_color(move || t.color(MENU_ITEM_FOCUS_FOREGROUND))
            })
            .child(
                view()
                    .w(px(22.0))
                    .h(px(22.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .children(
                        leading_icon.map(|k| icon(k, 20.0, move || t.color(POPOVER_FOREGROUND))),
                    ),
            )
            .child(text(label).flex_1().min_w(px(0.0)).text_sm())
            .children(shortcut.map(|s| view().flex_shrink(0.0).child(ui_kbd(s)))),
    )
}

/// Styled menu item with a semantic color swatch dot and optional active checkmark (used in
/// right-click folder/label color submenus).
pub fn ui_color_menu_item(
    color: ecclesiamail_core::SidebarColor,
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    on_select: impl Fn() + 'static,
) -> MenuItemElement {
    let t = nsh_ui_theme();
    with_row_motion(
        menu_item()
            .close_on_select(false)
            .on_select(on_select)
            .w_full()
            .px(move || t.length(MENU_ITEM_PADDING_X))
            .py_1p5()
            .flex_row()
            .items_center()
            .gap(move || t.length(MENU_ITEM_GAP))
            .rounded(move || t.length(MENU_ITEM_RADIUS).max(px(0.0)))
            .text_color(move || t.color(POPOVER_FOREGROUND))
            .hover(|s| {
                s.bg(move || t.color(MENU_ITEM_FOCUS))
                    .text_color(move || t.color(MENU_ITEM_FOCUS_FOREGROUND))
            })
            .active(|s| {
                s.bg(move || t.color(MENU_ITEM_FOCUS))
                    .text_color(move || t.color(MENU_ITEM_FOCUS_FOREGROUND))
            })
            .child(
                view()
                    .w(px(22.0))
                    .h(px(22.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .child(
                        view()
                            .w(px(12.0))
                            .h(px(12.0))
                            .rounded_full()
                            .bg(move || sidebar_color_adaptive(color))
                            .accessibility_elements_hidden(true),
                    ),
            )
            .child(text(label).flex_1().min_w(px(0.0)).text_sm())
            .child(when(selected, move || {
                icon(UiIcon::Check, 16.0, move || t.color(POPOVER_FOREGROUND))
            })),
    )
}

/// Styled cascading submenu row with an optional leading icon aligned with [`ui_menu_item`].
pub fn ui_submenu_with_icon(
    label: impl IntoReactive<SharedString>,
    leading_icon: Option<UiIcon>,
) -> SubmenuElement {
    let t = nsh_ui_theme();
    submenu().trigger(
        view()
            .w_full()
            .px(move || t.length(MENU_ITEM_PADDING_X))
            .py_1p5()
            .flex_row()
            .items_center()
            .gap(move || t.length(MENU_ITEM_GAP))
            .rounded(move || t.length(MENU_ITEM_RADIUS).max(px(0.0)))
            .text_color(move || t.color(POPOVER_FOREGROUND))
            .hover(|s| {
                s.bg(move || t.color(MENU_ITEM_FOCUS))
                    .text_color(move || t.color(MENU_ITEM_FOCUS_FOREGROUND))
            })
            .child(
                view()
                    .w(px(22.0))
                    .h(px(22.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .children(
                        leading_icon.map(|k| icon(k, 20.0, move || t.color(POPOVER_FOREGROUND))),
                    ),
            )
            .child(text(label).flex_1().min_w(px(0.0)).text_sm())
            .child(icon(UiIcon::ChevronRight, 18.0, move || {
                t.color(MENU_ITEM_ICON_FOREGROUND)
            })),
    )
}

/// Styled cascading submenu row driven by `nsh-ui`'s `menu-*` tokens.
pub fn ui_submenu(label: impl IntoReactive<SharedString>) -> SubmenuElement {
    ui_submenu_with_icon(label, None)
}

/// Styled menu hairline separator driven by `nsh-ui`'s `menu-separator` token.
pub fn ui_menu_separator() -> impl IntoElement {
    let t = nsh_ui_theme();
    menu_separator()
        .h(move || t.length(BORDER_WIDTH))
        .my_1()
        .bg(move || t.color(MENU_SEPARATOR))
}

/// Styled anchored popover wrapping `nsh_base::popover()`.
pub fn ui_popover(trigger: impl IntoElement) -> PopoverElement {
    popover().offset(px(6.0)).margin(px(8.0)).trigger(trigger)
}

/// Styled edge-sliding sheet wrapping `nsh_base::sheet()` with `nsh-ui` `sheet-*` tokens.
pub fn ui_sheet(open: Signal<bool>, content: impl IntoElement) -> SheetElement {
    let t = nsh_ui_theme();
    sheet()
        .open(move || Some(open.get()))
        .on_open_change(move |ev: &SheetEvent| {
            if let SheetEvent::OpenChange(next, _) = ev {
                open.set(*next);
            }
        })
        .child(
            view()
                .relative()
                .overflow_hidden()
                .rounded_t(px(DIALOG_CORNER_RADIUS))
                .border_curve(BorderCurve::Circular)
                .bg(move || t.color(SHEET))
                .border_t(move || t.length(BORDER_WIDTH))
                .border_color(move || t.color(SHEET_BORDER))
                .style_with(move |s| {
                    s.shadow(nsh_shadow::box_shadows(
                        t,
                        nsh_shadow::level(t.number(SHEET_SHADOW)),
                    ))
                })
                .child(content),
        )
}

/// Styled hover tooltip backed by `nsh_ui::tooltip()`, passed to an element's `.tooltip(...)`.
pub fn ui_tooltip(tip: impl IntoReactive<SharedString>) -> TooltipElement {
    nsh_ui_tooltip().child(text(tip))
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
/// Uses an on-demand self-terminating animation loop spawned under the root `App` [`Owner`] so
/// closing a modal or dismissing a trigger button can never orphan an active toast ticker while
/// still keeping `0` wakeups/sec at idle.
#[derive(Clone, Copy)]
pub struct ToastController {
    root_owner: Owner,
    manager: Stored<ToastManager<u64, ToastItem>>,
    visible: Signal<Vec<(u64, ToastItem, nsh_base::ToastTransitionStatus)>>,
    next_id: Stored<u64>,
    state: Stored<ToastStackState>,
    ticker_active: Stored<bool>,
}

impl ToastController {
    /// Creates a new idle [`ToastController`] anchored to the current (root) [`Owner`] with
    /// zero background timers running until a toast is pushed.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root_owner: Owner::current(),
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
        if !self.root_owner.is_live() {
            return;
        }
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
        self.root_owner.run(|| {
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

    /// Renders the mounted app-level [`ToastStack`] as a floating bottom-end overlay so notices
    /// never shift workspace layout upward.
    pub fn view(&self, on_action: impl Fn(&str) + Copy + 'static) -> impl IntoElement {
        let controller = *self;
        let stack_state = controller.state.with(|s| *s);
        let t = nsh_ui_theme();
        view()
            .absolute()
            .bottom(px(16.0))
            .end(px(20.0))
            .z_index(60)
            .child(
                toast_stack()
                    .placement(Anchor::BottomRight)
                    .state(stack_state)
                    .w(px(380.0))
                    .child(each(
                        controller.visible,
                        |(id, _, _)| *id,
                        move |entry, _| {
                            let action_btn_visible =
                                move || entry.with(|e| e.1.action_label.is_some());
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
                                .rounded(move || t.length(TOAST_RADIUS))
                                .border_curve(BorderCurve::Continuous)
                                .bg(move || t.color(TOAST))
                                .border(move || t.length(BORDER_WIDTH))
                                .border_color(move || t.color(TOAST_BORDER))
                                .style_with(move |s| {
                                    s.shadow(nsh_shadow::box_shadows(
                                        t,
                                        nsh_shadow::level(t.number(TOAST_SHADOW)),
                                    ))
                                })
                                .when(!reduce_motion(), |el| {
                                    el.transition_all()
                                        .duration(FAST_MS)
                                        .starting_class("opacity-0 translate-y-2")
                                        .ending_class("opacity-0 scale-95")
                                })
                                .child(dynamic(move || {
                                    let msg = entry.get().1.message;
                                    let sep = if msg.contains(" \u{2192} ") {
                                        Some(" \u{2192} ")
                                    } else if msg.contains(" \u{2190} ") {
                                        Some(" \u{2190} ")
                                    } else {
                                        None
                                    };
                                    if let Some(delim) = sep {
                                        let mut row = view()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex_row()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_1();
                                        for (idx, part) in msg.split(delim).enumerate() {
                                            if idx > 0 {
                                                row = row.child(ui_inline_arrow(13.0, move || {
                                                    t.color(TOAST_FOREGROUND)
                                                }));
                                            }
                                            row = row.child(
                                                text(part.to_owned())
                                                    .text_sm()
                                                    .text_color(move || t.color(TOAST_FOREGROUND)),
                                            );
                                        }
                                        row.accessibility_live_region(|| LiveRegion::Polite)
                                            .into_element()
                                    } else {
                                        text(msg)
                                            .accessibility_live_region(|| LiveRegion::Polite)
                                            .flex_1()
                                            .text_sm()
                                            .text_color(move || t.color(TOAST_FOREGROUND))
                                            .into_element()
                                    }
                                }))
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
                    )),
            )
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
