//! Customizable left navigation rail with native NSH drag-and-drop between the primary top area
//! and the collapsible `Less` / `More` section, plus collapsible `Folders` (sortable, color-coded,
//! hideable), `Labels` (color-coded, hideable), `Aliases` (hideable + composer sender wiring),
//! and `Workspace` sections.

use ecclesiamail_core::{
    AccountId, AccountsHoverCardStyle, AccountsSidebarPosition, FolderSortOrder, MailboxRole,
    ProviderBrand, ProviderKind, SidebarColor,
};
use nsh_base::{HoverCardEvent, button, hover_card, theme};
use nsh_core::element::StyleRefinement;
use nsh_core::prelude::*;
use nsh_ui::theme::{semantic::RADIUS_MD, theme as nsh_ui_theme};

use crate::find_in_message::DraggedThreadsPayload;
use crate::state::{
    AppStore, MailFilterScope, SidebarCustomSection, SidebarNavGroup, SidebarNavItem, SyncStatus,
    WorkspaceSection,
};
use crate::theme::{success, warning};
use crate::ui::{
    ButtonVariant, ControlSize, UiIcon, animate_structural_layout, floating_popup_style,
    format_exact_count, format_unread_badge, icon, provider_logo_clipped, shell_rail_surface,
    sidebar_color_adaptive, sized_dynamic_icon, sized_icon_tinted, ui_button, ui_color_menu_item,
    ui_context_menu, ui_icon_button, ui_icon_button_sized, ui_input, ui_menu, ui_menu_item,
    ui_menu_separator, ui_nav_icon_row, ui_nav_row, ui_nav_row_custom_icon, ui_separator,
    ui_submenu, ui_tinted_icon_button_reactive, ui_tooltip, unified_inbox_logo_clipped,
    with_press_motion,
};
use crate::updater::UpdatePhase;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropEdge {
    Before,
    After,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropTarget {
    NavRow {
        group: SidebarNavGroup,
        item: SidebarNavItem,
        edge: DropEdge,
    },
    MoreBoundary,
    EmptyGroup(SidebarNavGroup),
}

fn accepts_nav_item(val: &DragValue) -> bool {
    val.downcast_ref::<SidebarNavItem>().is_some()
}

fn accepts_nav_or_threads(val: &DragValue) -> bool {
    val.downcast_ref::<SidebarNavItem>().is_some()
        || val.downcast_ref::<DraggedThreadsPayload>().is_some()
}

fn accepts_threads(val: &DragValue) -> bool {
    val.downcast_ref::<DraggedThreadsPayload>().is_some()
}

fn sidebar_item_drop_mailbox(item: SidebarNavItem) -> Option<MailboxRole> {
    match item {
        SidebarNavItem::Inbox => Some(MailboxRole::Inbox),
        SidebarNavItem::Archive => Some(MailboxRole::Archive),
        SidebarNavItem::Trash => Some(MailboxRole::Trash),
        SidebarNavItem::Spam => Some(MailboxRole::Spam),
        _ => None,
    }
}

fn nav_drag_preview(item: SidebarNavItem) -> impl IntoElement {
    view()
        .px_3()
        .py_1p5()
        .flex_row()
        .items_center()
        .gap_2()
        .rounded(px(10.0))
        .border_1()
        .border_color(move || theme().primary.opacity(0.65))
        .bg(move || theme().popover)
        .child(icon(item.icon(), 18.0, move || theme().popover_foreground))
        .child(
            text(move || t!(item.label_key()))
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || theme().popover_foreground),
        )
}

fn color_swatch_picker(selected: Signal<SidebarColor>) -> impl IntoElement {
    view()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1p5()
        .pt_1()
        .children(SidebarColor::ALL.into_iter().map(move |swatch| {
            let is_active = move || selected.get() == swatch;
            button()
                .accessibility_label(move || Some(SharedString::from(t!(swatch.label_key()))))
                .tooltip(ui_tooltip(move || {
                    SharedString::from(t!(swatch.label_key()))
                }))
                .selected(is_active)
                .on_press(move || selected.set(swatch))
                .w(px(18.0))
                .h(px(18.0))
                .rounded_full()
                .items_center()
                .justify_center()
                .bg(move || sidebar_color_adaptive(swatch))
                .border_2()
                .border_color(move || {
                    if is_active() {
                        theme().foreground
                    } else {
                        theme().background.opacity(0.0)
                    }
                })
                .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
                .child(when(is_active, || {
                    view()
                        .w(px(6.0))
                        .h(px(6.0))
                        .rounded_full()
                        .bg(move || theme().background)
                        .accessibility_elements_hidden(true)
                }))
        }))
}

fn draggable_nav_row(
    store: AppStore,
    item: SidebarNavItem,
    group: SidebarNavGroup,
    idx_sig: ReadSignal<usize>,
    drop_hint: Signal<Option<DropTarget>>,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let show_before = move || {
        drop_hint.get()
            == Some(DropTarget::NavRow {
                group,
                item,
                edge: DropEdge::Before,
            })
    };
    let show_after = move || {
        drop_hint.get()
            == Some(DropTarget::NavRow {
                group,
                item,
                edge: DropEdge::After,
            })
    };

    let row_surface = view()
        .w_full()
        .relative()
        .drag_value(DragValue::new(item))
        .drag_preview(nav_drag_preview(item))
        .can_drop(CanDrop::new(accepts_nav_or_threads))
        .on_drag_over(move |e: &DragEvent| {
            if e.value.downcast_ref::<DraggedThreadsPayload>().is_some() {
                if sidebar_item_drop_mailbox(item).is_some() {
                    drop_hint.set(Some(DropTarget::NavRow {
                        group,
                        item,
                        edge: DropEdge::Before,
                    }));
                }
                return;
            }
            if e.value.downcast_ref::<SidebarNavItem>() == Some(&item) {
                return;
            }
            let edge = if e.position.y.0 < e.size.height.0 * 0.5 {
                DropEdge::Before
            } else {
                DropEdge::After
            };
            drop_hint.set(Some(DropTarget::NavRow { group, item, edge }));
        })
        .on_drag_leave(move |_: &DragEvent| {
            if matches!(
                drop_hint.get_untracked(),
                Some(DropTarget::NavRow { item: cur, .. }) if cur == item
            ) {
                drop_hint.set(None);
            }
        })
        .on_drop(move |e: &DragEvent| {
            drop_hint.set(None);
            if let Some(payload) = e.value.downcast_ref::<DraggedThreadsPayload>() {
                if let Some(target_mb) = sidebar_item_drop_mailbox(item) {
                    store.move_threads_to_mailbox(&payload.thread_ids, target_mb);
                }
                return;
            }
            let Some(&dragged) = e.value.downcast_ref::<SidebarNavItem>() else {
                return;
            };
            if dragged == item {
                return;
            }
            let idx = idx_sig.get_untracked();
            let insert_idx = if e.position.y.0 < e.size.height.0 * 0.5 {
                idx
            } else {
                idx.saturating_add(1)
            };
            animate_structural_layout();
            store.move_sidebar_nav_item(dragged, group, Some(insert_idx));
        })
        .child(when(show_before, || {
            view()
                .absolute()
                .top(px(-1.0))
                .start(px(6.0))
                .end(px(6.0))
                .h(px(2.5))
                .rounded_full()
                .bg(move || theme().primary)
                .pointer_events(PointerEvents::None)
                .accessibility_elements_hidden(true)
        }))
        .child(
            ui_nav_row(
                item.icon(),
                move || SharedString::from(t!(item.label_key())),
                move || store.is_sidebar_nav_item_selected(item),
                move || store.sidebar_nav_badge_count(item),
                move || {
                    store.select_sidebar_nav_item(item);
                    close_drawer_if_compact();
                },
            )
            .test_id(item.test_id()),
        )
        .child(when(show_after, || {
            view()
                .absolute()
                .bottom(px(-1.0))
                .start(px(6.0))
                .end(px(6.0))
                .h(px(2.5))
                .rounded_full()
                .bg(move || theme().primary)
                .pointer_events(PointerEvents::None)
                .accessibility_elements_hidden(true)
        }));

    ui_context_menu(row_surface)
        .child(ui_menu_item(
            move || {
                SharedString::from(match group {
                    SidebarNavGroup::Primary => t!("nav.move_to_less"),
                    SidebarNavGroup::More => t!("nav.pin_above_less"),
                })
            },
            Some(match group {
                SidebarNavGroup::Primary => UiIcon::ChevronDown,
                SidebarNavGroup::More => UiIcon::ChevronUp,
            }),
            None,
            move || {
                animate_structural_layout();
                match group {
                    SidebarNavGroup::Primary => {
                        store.move_sidebar_nav_item(item, SidebarNavGroup::More, Some(0));
                    }
                    SidebarNavGroup::More => {
                        store.move_sidebar_nav_item(item, SidebarNavGroup::Primary, None);
                    }
                }
            },
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.move_up")),
            Some(UiIcon::ChevronUp),
            None,
            move || {
                animate_structural_layout();
                store.move_sidebar_nav_item_step(item, -1);
            },
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.move_down")),
            Some(UiIcon::ChevronDown),
            None,
            move || {
                animate_structural_layout();
                store.move_sidebar_nav_item_step(item, 1);
            },
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.reset_sidebar_order")),
            Some(UiIcon::Undo),
            None,
            move || {
                animate_structural_layout();
                store.reset_sidebar_nav_order();
            },
        ))
}

fn empty_group_drop_zone(
    store: AppStore,
    group: SidebarNavGroup,
    hint_key: &'static str,
    drop_hint: Signal<Option<DropTarget>>,
) -> impl IntoElement {
    let active = move || drop_hint.get() == Some(DropTarget::EmptyGroup(group));
    view()
        .w_full()
        .px_2p5()
        .py_2()
        .rounded(px(8.0))
        .border_1()
        .border_color(move || {
            if active() {
                theme().primary
            } else {
                theme().sidebar_border
            }
        })
        .bg(move || {
            if active() {
                theme().primary.opacity(0.10)
            } else {
                theme().sidebar.opacity(0.0)
            }
        })
        .can_drop(CanDrop::new(accepts_nav_item))
        .on_drag_over(move |_: &DragEvent| {
            drop_hint.set(Some(DropTarget::EmptyGroup(group)));
        })
        .on_drag_leave(move |_: &DragEvent| {
            if drop_hint.get_untracked() == Some(DropTarget::EmptyGroup(group)) {
                drop_hint.set(None);
            }
        })
        .on_drop(move |e: &DragEvent| {
            drop_hint.set(None);
            if let Some(&dragged) = e.value.downcast_ref::<SidebarNavItem>() {
                animate_structural_layout();
                store.move_sidebar_nav_item(dragged, group, None);
            }
        })
        .child(
            text(move || t!(hint_key))
                .text_xs()
                .text_color(move || theme().muted_foreground),
        )
}

fn less_more_boundary_row(
    store: AppStore,
    drop_hint: Signal<Option<DropTarget>>,
) -> impl IntoElement {
    let boundary_active = move || drop_hint.get() == Some(DropTarget::MoreBoundary);
    let more_count = move || {
        if store.sidebar_more_expanded.get() {
            None
        } else {
            let n = store.sidebar_more_items.with(Vec::len);
            (n > 0).then_some(n)
        }
    };
    view()
        .w_full()
        .rounded(move || nsh_ui_theme().length(RADIUS_MD))
        .style_when(boundary_active, |s| {
            s.bg(move || theme().primary.opacity(0.14))
                .outline(px(1.5))
                .outline_color(move || theme().primary)
        })
        .can_drop(CanDrop::new(accepts_nav_item))
        .on_drag_over(move |_: &DragEvent| {
            drop_hint.set(Some(DropTarget::MoreBoundary));
        })
        .on_drag_leave(move |_: &DragEvent| {
            if drop_hint.get_untracked() == Some(DropTarget::MoreBoundary) {
                drop_hint.set(None);
            }
        })
        .on_drop(move |e: &DragEvent| {
            drop_hint.set(None);
            if let Some(&dragged) = e.value.downcast_ref::<SidebarNavItem>() {
                animate_structural_layout();
                store.move_sidebar_nav_item(dragged, SidebarNavGroup::More, Some(0));
            }
        })
        .child(
            ui_nav_row_custom_icon(
                sized_dynamic_icon(
                    move || {
                        if store.sidebar_more_expanded.get() {
                            UiIcon::ChevronUp
                        } else {
                            UiIcon::ChevronDown
                        }
                    },
                    move || store.ui_icon_size.get().clamp(20.0, 28.0),
                    move || theme().muted_foreground,
                ),
                move || {
                    SharedString::from(if store.sidebar_more_expanded.get() {
                        t!("nav.less")
                    } else {
                        t!("nav.more")
                    })
                },
                || false,
                more_count,
                move || {
                    animate_structural_layout();
                    store.toggle_sidebar_more_expanded();
                },
            )
            .test_id("rail-less-toggle-btn"),
        )
}

fn collapsible_section_toggle(
    store: AppStore,
    title_key: &'static str,
    expanded: impl Fn() -> bool + Copy + 'static,
    on_toggle: impl Fn() + 'static,
    test_id_str: &'static str,
) -> impl IntoElement {
    button()
        .test_id(test_id_str)
        .on_press(on_toggle)
        .flex_1()
        .min_w(px(0.0))
        .px_1p5()
        .py_1()
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(px(6.0))
        .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.55)))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(move || theme().sidebar_ring)
        })
        .child(sized_dynamic_icon(
            move || {
                if expanded() {
                    UiIcon::ChevronDown
                } else {
                    UiIcon::ChevronRight
                }
            },
            move || (store.ui_icon_size.get() * 0.92).clamp(20.0, 26.0),
            move || theme().muted_foreground,
        ))
        .child(
            text(move || t!(title_key))
                .role(AccessibilityRole::Header)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().sidebar_foreground),
        )
}

fn folders_section(
    store: AppStore,
    item_gap: impl Fn() -> Points + Copy + 'static,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let show_new_folder = signal(false);
    let new_folder_draft = signal(String::new());
    let new_folder_color = signal(SidebarColor::Blue);

    let visible_folders = computed(move || store.visible_sorted_custom_folders());
    let hidden_count = computed(move || store.hidden_custom_folder_count());
    let icon_size = move || store.ui_icon_size.get();

    let header_bar = view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_0p5()
        .child(collapsible_section_toggle(
            store,
            "nav.folders",
            move || store.sidebar_folders_expanded.get(),
            move || {
                animate_structural_layout();
                store.toggle_sidebar_folders_expanded();
            },
            "rail-folders-toggle-btn",
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_0p5()
                .child(
                    ui_tinted_icon_button_reactive(
                        UiIcon::Sort,
                        move || (store.ui_icon_size.get() * 0.92).clamp(20.0, 26.0),
                        || sidebar_color_adaptive(SidebarColor::Blue),
                        move || {
                            Some(SharedString::from(t!(store
                                .sidebar_folder_sort
                                .get()
                                .label_key())))
                        },
                        ControlSize::Md,
                        move || store.sidebar_folder_sort.get() != FolderSortOrder::Manual,
                        move || store.cycle_folder_sort(),
                    )
                    .test_id("rail-folders-sort-btn"),
                )
                .child(
                    ui_tinted_icon_button_reactive(
                        UiIcon::Plus,
                        move || (store.ui_icon_size.get() * 0.92).clamp(20.0, 26.0),
                        || sidebar_color_adaptive(SidebarColor::Cyan),
                        move || Some(SharedString::from(t!("nav.new_folder"))),
                        ControlSize::Md,
                        move || show_new_folder.get(),
                        move || {
                            if !store.sidebar_folders_expanded.get_untracked() {
                                store.toggle_sidebar_folders_expanded();
                            }
                            show_new_folder.update(|v| *v = !*v);
                        },
                    )
                    .test_id("rail-new-folder-btn"),
                ),
        );

    let header_with_menu = ui_context_menu(header_bar)
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.new_folder")),
            Some(UiIcon::Plus),
            None,
            move || {
                if !store.sidebar_folders_expanded.get_untracked() {
                    store.toggle_sidebar_folders_expanded();
                }
                show_new_folder.set(true);
            },
        ))
        .child(when(
            move || hidden_count.get() > 0,
            move || {
                ui_menu_item(
                    move || {
                        SharedString::from(t!(
                            "nav.show_hidden_folders",
                            count = hidden_count.get().to_string()
                        ))
                    },
                    Some(UiIcon::Eye),
                    None,
                    move || store.unhide_all_custom_folders(),
                )
            },
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.hide_folders_section")),
            Some(UiIcon::EyeOff),
            None,
            move || store.set_sidebar_section_hidden(SidebarCustomSection::Folders, true),
        ));

    view().gap(item_gap).child(header_with_menu).child(when(
        move || store.sidebar_folders_expanded.get(),
        move || {
            view()
                .gap(item_gap)
                .child(when(
                    move || store.sidebar_folder_sort.get() != FolderSortOrder::Manual,
                    move || {
                        text(move || t!(store.sidebar_folder_sort.get().label_key()))
                            .ps(px(26.0))
                            .text_xs()
                            .text_color(move || theme().muted_foreground)
                    },
                ))
                .child(when(show_new_folder, move || {
                    view()
                        .p_2()
                        .gap_1p5()
                        .rounded(px(10.0))
                        .bg(move || theme().muted.opacity(0.60))
                        .border_1()
                        .border_color(move || theme().sidebar_border)
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    ui_input(
                                        new_folder_draft,
                                        move || SharedString::from(t!("nav.new_folder")),
                                        ControlSize::Sm,
                                    )
                                    .on_submit(move |val: &String| {
                                        if !val.trim().is_empty() {
                                            store.create_custom_folder_with_color(
                                                val,
                                                new_folder_color.get_untracked(),
                                            );
                                            new_folder_draft.set(String::new());
                                            show_new_folder.set(false);
                                        }
                                    })
                                    .flex_1()
                                    .test_id("rail-new-folder-input"),
                                )
                                .child(
                                    ui_icon_button(
                                        UiIcon::Check,
                                        move || Some(SharedString::from(t!("nav.add_item"))),
                                        ControlSize::Sm,
                                        || false,
                                        move || {
                                            let name = new_folder_draft.get_untracked();
                                            if !name.trim().is_empty() {
                                                store.create_custom_folder_with_color(
                                                    &name,
                                                    new_folder_color.get_untracked(),
                                                );
                                                new_folder_draft.set(String::new());
                                                show_new_folder.set(false);
                                            }
                                        },
                                    )
                                    .test_id("rail-new-folder-confirm-btn"),
                                )
                                .child(ui_icon_button(
                                    UiIcon::Close,
                                    move || Some(SharedString::from(t!("viewport.close"))),
                                    ControlSize::Sm,
                                    || false,
                                    move || show_new_folder.set(false),
                                )),
                        )
                        .child(color_swatch_picker(new_folder_color))
                }))
                .child(when(
                    move || visible_folders.with(Vec::is_empty) && !show_new_folder.get(),
                    move || {
                        text(move || t!("nav.no_folders_yet"))
                            .ps(px(26.0))
                            .py_1()
                            .text_xs()
                            .text_color(move || theme().muted_foreground)
                    },
                ))
                .child(each(
                    visible_folders,
                    |name| name.clone(),
                    move |folder_sig, _| {
                        let editing = signal(false);
                        let rename_draft = signal(folder_sig.get_untracked());
                        let is_selected = computed(move || {
                            store.active_section.get() == WorkspaceSection::Mail
                                && folder_sig.with(|name| {
                                    store.active_custom_folder.with(|opt| {
                                        opt.as_deref().is_some_and(|f| f.eq_ignore_ascii_case(name))
                                    })
                                })
                        });
                        when(editing, move || {
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    ui_input(
                                        rename_draft,
                                        move || SharedString::from(t!("nav.rename_folder")),
                                        ControlSize::Sm,
                                    )
                                    .flex_1(),
                                )
                                .child(ui_icon_button(
                                    UiIcon::Check,
                                    move || Some(SharedString::from(t!("nav.rename_folder"))),
                                    ControlSize::Sm,
                                    || false,
                                    move || {
                                        let old = folder_sig.get_untracked();
                                        let next = rename_draft.get_untracked();
                                        store.rename_custom_folder(&old, &next);
                                        editing.set(false);
                                    },
                                ))
                                .child(ui_icon_button(
                                    UiIcon::Close,
                                    move || Some(SharedString::from(t!("viewport.close"))),
                                    ControlSize::Sm,
                                    || false,
                                    move || editing.set(false),
                                ))
                        })
                        .otherwise(move || {
                            let folder_col = move || {
                                folder_sig
                                    .with(|name| sidebar_color_adaptive(store.folder_color(name)))
                            };
                            let folder_fg = move || {
                                if is_selected.get() {
                                    theme().sidebar_accent_foreground
                                } else {
                                    theme().sidebar_foreground
                                }
                            };
                            let drop_hover = signal(false);
                            let row = view()
                                .w_full()
                                .rounded(move || nsh_ui_theme().length(RADIUS_MD))
                                .style_when(drop_hover, |s| {
                                    s.bg(move || theme().primary.opacity(0.14))
                                        .outline(px(1.5))
                                        .outline_color(move || theme().primary)
                                })
                                .can_drop(CanDrop::new(accepts_threads))
                                .on_drag_over(move |_: &DragEvent| drop_hover.set(true))
                                .on_drag_leave(move |_: &DragEvent| drop_hover.set(false))
                                .on_drop(move |e: &DragEvent| {
                                    drop_hover.set(false);
                                    if let Some(payload) =
                                        e.value.downcast_ref::<DraggedThreadsPayload>()
                                    {
                                        let name = folder_sig.get_untracked();
                                        store.move_threads_to_custom_folder(
                                            &payload.thread_ids,
                                            &name,
                                        );
                                    }
                                })
                                .child(ui_nav_row_custom_icon(
                                    sized_icon_tinted(
                                        UiIcon::Folder,
                                        icon_size,
                                        folder_col,
                                        folder_fg,
                                    ),
                                    move || SharedString::from(folder_sig.get()),
                                    move || is_selected.get(),
                                    || None,
                                    move || {
                                        let name = folder_sig.get_untracked();
                                        store.select_custom_folder(&name);
                                        close_drawer_if_compact();
                                    },
                                ));
                            ui_context_menu(row)
                                .child(ui_menu_item(
                                    move || SharedString::from(t!("nav.rename_folder")),
                                    Some(UiIcon::Compose),
                                    None,
                                    move || {
                                        rename_draft.set(folder_sig.get_untracked());
                                        editing.set(true);
                                    },
                                ))
                                .child(
                                    ui_submenu(move || SharedString::from(t!("nav.folder_color")))
                                        .children(SidebarColor::ALL.into_iter().map(move |c| {
                                            ui_color_menu_item(
                                                c,
                                                move || SharedString::from(t!(c.label_key())),
                                                move || {
                                                    folder_sig
                                                        .with(|name| store.folder_color(name) == c)
                                                },
                                                move || {
                                                    let name = folder_sig.get_untracked();
                                                    store.set_custom_folder_color(&name, c);
                                                },
                                            )
                                        })),
                                )
                                .child(ui_menu_item(
                                    move || SharedString::from(t!("nav.hide_folder")),
                                    Some(UiIcon::EyeOff),
                                    None,
                                    move || {
                                        let name = folder_sig.get_untracked();
                                        store.set_custom_folder_hidden(&name, true);
                                    },
                                ))
                                .child(ui_menu_separator())
                                .child(ui_menu_item(
                                    move || SharedString::from(t!("nav.delete_folder")),
                                    Some(UiIcon::Trash),
                                    None,
                                    move || {
                                        let name = folder_sig.get_untracked();
                                        store.delete_custom_folder(&name);
                                    },
                                ))
                        })
                    },
                ))
                .child(when(
                    move || hidden_count.get() > 0,
                    move || {
                        button()
                            .on_press(move || store.unhide_all_custom_folders())
                            .ps(px(26.0))
                            .py_1()
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .rounded(px(6.0))
                            .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.45)))
                            .child(icon(UiIcon::Eye, 17.0, move || theme().muted_foreground))
                            .child(
                                text(move || {
                                    t!(
                                        "nav.show_hidden_folders",
                                        count = hidden_count.get().to_string()
                                    )
                                })
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                            )
                    },
                ))
        },
    ))
}

fn labels_section(
    store: AppStore,
    item_gap: impl Fn() -> Points + Copy + 'static,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let show_new_label = signal(false);
    let new_label_draft = signal(String::new());
    let new_label_color = signal(SidebarColor::Violet);

    let visible_labels = computed(move || {
        store.sidebar_labels.with(|list| {
            list.iter()
                .filter(|l| !l.hidden)
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let hidden_count = computed(move || {
        store
            .sidebar_labels
            .with(|list| list.iter().filter(|l| l.hidden).count())
    });

    let header_bar = view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_0p5()
        .child(collapsible_section_toggle(
            store,
            "nav.labels",
            move || store.sidebar_labels_expanded.get(),
            move || {
                animate_structural_layout();
                store.toggle_sidebar_labels_expanded();
            },
            "rail-labels-toggle-btn",
        ))
        .child(
            ui_tinted_icon_button_reactive(
                UiIcon::Plus,
                move || (store.ui_icon_size.get() * 0.92).clamp(20.0, 26.0),
                || sidebar_color_adaptive(SidebarColor::Violet),
                move || Some(SharedString::from(t!("nav.new_label"))),
                ControlSize::Md,
                move || show_new_label.get(),
                move || {
                    if !store.sidebar_labels_expanded.get_untracked() {
                        store.toggle_sidebar_labels_expanded();
                    }
                    show_new_label.update(|v| *v = !*v);
                },
            )
            .test_id("rail-new-label-btn"),
        );

    let header_with_menu = ui_context_menu(header_bar)
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.new_label")),
            Some(UiIcon::Plus),
            None,
            move || {
                if !store.sidebar_labels_expanded.get_untracked() {
                    store.toggle_sidebar_labels_expanded();
                }
                show_new_label.set(true);
            },
        ))
        .child(when(
            move || hidden_count.get() > 0,
            move || {
                ui_menu_item(
                    move || {
                        SharedString::from(t!(
                            "nav.show_hidden_labels",
                            count = hidden_count.get().to_string()
                        ))
                    },
                    Some(UiIcon::Eye),
                    None,
                    move || store.unhide_all_labels(),
                )
            },
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.hide_labels_section")),
            Some(UiIcon::EyeOff),
            None,
            move || store.set_sidebar_section_hidden(SidebarCustomSection::Labels, true),
        ));

    view().gap(item_gap).child(header_with_menu).child(when(
        move || store.sidebar_labels_expanded.get(),
        move || {
            view()
                .gap(item_gap)
                .child(when(show_new_label, move || {
                    view()
                        .p_2()
                        .gap_1p5()
                        .rounded(px(10.0))
                        .bg(move || theme().muted.opacity(0.60))
                        .border_1()
                        .border_color(move || theme().sidebar_border)
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    ui_input(
                                        new_label_draft,
                                        move || SharedString::from(t!("nav.new_label")),
                                        ControlSize::Sm,
                                    )
                                    .on_submit(move |val: &String| {
                                        if !val.trim().is_empty() {
                                            store
                                                .create_label(val, new_label_color.get_untracked());
                                            new_label_draft.set(String::new());
                                            show_new_label.set(false);
                                        }
                                    })
                                    .flex_1()
                                    .test_id("rail-new-label-input"),
                                )
                                .child(
                                    ui_icon_button(
                                        UiIcon::Check,
                                        move || Some(SharedString::from(t!("nav.add_item"))),
                                        ControlSize::Sm,
                                        || false,
                                        move || {
                                            let name = new_label_draft.get_untracked();
                                            if !name.trim().is_empty() {
                                                store.create_label(
                                                    &name,
                                                    new_label_color.get_untracked(),
                                                );
                                                new_label_draft.set(String::new());
                                                show_new_label.set(false);
                                            }
                                        },
                                    )
                                    .test_id("rail-new-label-confirm-btn"),
                                )
                                .child(ui_icon_button(
                                    UiIcon::Close,
                                    move || Some(SharedString::from(t!("viewport.close"))),
                                    ControlSize::Sm,
                                    || false,
                                    move || show_new_label.set(false),
                                )),
                        )
                        .child(color_swatch_picker(new_label_color))
                }))
                .child(when(
                    move || visible_labels.with(Vec::is_empty) && !show_new_label.get(),
                    move || {
                        text(move || t!("nav.no_labels_yet"))
                            .ps(px(26.0))
                            .py_1()
                            .text_xs()
                            .text_color(move || theme().muted_foreground)
                    },
                ))
                .child(each(
                    visible_labels,
                    |lbl| lbl.name.clone(),
                    move |lbl_sig, _| {
                        let is_selected = computed(move || {
                            store.active_section.get() == WorkspaceSection::Mail
                                && lbl_sig.with(|lbl| {
                                    matches!(
                                        store.active_mail_scope.get(),
                                        MailFilterScope::Label(ref cur)
                                            if cur.as_ref().eq_ignore_ascii_case(&lbl.name)
                                    )
                                })
                        });
                        let dot = view()
                            .w(px(11.0))
                            .h(px(11.0))
                            .rounded_full()
                            .bg(move || sidebar_color_adaptive(lbl_sig.get().color))
                            .accessibility_elements_hidden(true);
                        let drop_hover = signal(false);
                        let row = view()
                            .w_full()
                            .rounded(move || nsh_ui_theme().length(RADIUS_MD))
                            .style_when(drop_hover, |s| {
                                s.bg(move || theme().primary.opacity(0.14))
                                    .outline(px(1.5))
                                    .outline_color(move || theme().primary)
                            })
                            .can_drop(CanDrop::new(accepts_threads))
                            .on_drag_over(move |_: &DragEvent| drop_hover.set(true))
                            .on_drag_leave(move |_: &DragEvent| drop_hover.set(false))
                            .on_drop(move |e: &DragEvent| {
                                drop_hover.set(false);
                                if let Some(payload) =
                                    e.value.downcast_ref::<DraggedThreadsPayload>()
                                {
                                    let name = lbl_sig.get_untracked().name;
                                    store.assign_label_to_threads(&payload.thread_ids, &name);
                                }
                            })
                            .child(ui_nav_row_custom_icon(
                                dot,
                                move || SharedString::from(lbl_sig.get().name),
                                move || is_selected.get(),
                                || None,
                                move || {
                                    let name = lbl_sig.get_untracked().name;
                                    store.select_label(&name);
                                    close_drawer_if_compact();
                                },
                            ));
                        ui_context_menu(row)
                            .child(
                                ui_submenu(move || SharedString::from(t!("nav.label_color")))
                                    .children(SidebarColor::ALL.into_iter().map(move |c| {
                                        ui_color_menu_item(
                                            c,
                                            move || SharedString::from(t!(c.label_key())),
                                            move || lbl_sig.get().color == c,
                                            move || {
                                                let name = lbl_sig.get_untracked().name;
                                                store.set_label_color(&name, c);
                                            },
                                        )
                                    })),
                            )
                            .child(ui_menu_item(
                                move || SharedString::from(t!("nav.hide_label")),
                                Some(UiIcon::EyeOff),
                                None,
                                move || {
                                    let name = lbl_sig.get_untracked().name;
                                    store.set_label_hidden(&name, true);
                                },
                            ))
                            .child(ui_menu_separator())
                            .child(ui_menu_item(
                                move || SharedString::from(t!("nav.delete_label")),
                                Some(UiIcon::Trash),
                                None,
                                move || {
                                    let name = lbl_sig.get_untracked().name;
                                    store.delete_label(&name);
                                },
                            ))
                    },
                ))
                .child(when(
                    move || hidden_count.get() > 0,
                    move || {
                        button()
                            .on_press(move || store.unhide_all_labels())
                            .ps(px(26.0))
                            .py_1()
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .rounded(px(6.0))
                            .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.45)))
                            .child(icon(UiIcon::Eye, 17.0, move || theme().muted_foreground))
                            .child(
                                text(move || {
                                    t!(
                                        "nav.show_hidden_labels",
                                        count = hidden_count.get().to_string()
                                    )
                                })
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                            )
                    },
                ))
        },
    ))
}

fn aliases_section(
    store: AppStore,
    item_gap: impl Fn() -> Points + Copy + 'static,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let show_new_alias = signal(false);
    let new_alias_draft = signal(String::new());

    let visible_aliases = computed(move || {
        store.sidebar_aliases.with(|list| {
            list.iter()
                .filter(|a| !a.hidden)
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let hidden_count = computed(move || {
        store
            .sidebar_aliases
            .with(|list| list.iter().filter(|a| a.hidden).count())
    });

    let header_bar = view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_0p5()
        .child(collapsible_section_toggle(
            store,
            "nav.aliases",
            move || store.sidebar_aliases_expanded.get(),
            move || {
                animate_structural_layout();
                store.toggle_sidebar_aliases_expanded();
            },
            "rail-aliases-toggle-btn",
        ))
        .child(
            ui_tinted_icon_button_reactive(
                UiIcon::Plus,
                move || (store.ui_icon_size.get() * 0.92).clamp(20.0, 26.0),
                || sidebar_color_adaptive(SidebarColor::Emerald),
                move || Some(SharedString::from(t!("nav.new_alias"))),
                ControlSize::Md,
                move || show_new_alias.get(),
                move || {
                    if !store.sidebar_aliases_expanded.get_untracked() {
                        store.toggle_sidebar_aliases_expanded();
                    }
                    show_new_alias.update(|v| *v = !*v);
                },
            )
            .test_id("rail-new-alias-btn"),
        );

    let header_with_menu = ui_context_menu(header_bar)
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.new_alias")),
            Some(UiIcon::Plus),
            None,
            move || {
                if !store.sidebar_aliases_expanded.get_untracked() {
                    store.toggle_sidebar_aliases_expanded();
                }
                show_new_alias.set(true);
            },
        ))
        .child(when(
            move || hidden_count.get() > 0,
            move || {
                ui_menu_item(
                    move || {
                        SharedString::from(t!(
                            "nav.show_hidden_aliases",
                            count = hidden_count.get().to_string()
                        ))
                    },
                    Some(UiIcon::Eye),
                    None,
                    move || store.unhide_all_aliases(),
                )
            },
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.hide_aliases_section")),
            Some(UiIcon::EyeOff),
            None,
            move || store.set_sidebar_section_hidden(SidebarCustomSection::Aliases, true),
        ));

    view().gap(item_gap).child(header_with_menu).child(when(
        move || store.sidebar_aliases_expanded.get(),
        move || {
            view()
                .gap(item_gap)
                .child(when(show_new_alias, move || {
                    view()
                        .p_2()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .rounded(px(10.0))
                        .bg(move || theme().muted.opacity(0.60))
                        .border_1()
                        .border_color(move || theme().sidebar_border)
                        .child(
                            ui_input(
                                new_alias_draft,
                                move || SharedString::from(t!("nav.alias_placeholder")),
                                ControlSize::Sm,
                            )
                            .on_submit(move |val: &String| {
                                if val.contains('@') {
                                    store.create_alias(val);
                                    new_alias_draft.set(String::new());
                                    show_new_alias.set(false);
                                }
                            })
                            .flex_1()
                            .test_id("rail-new-alias-input"),
                        )
                        .child(
                            ui_icon_button(
                                UiIcon::Check,
                                move || Some(SharedString::from(t!("nav.add_item"))),
                                ControlSize::Sm,
                                || false,
                                move || {
                                    let addr = new_alias_draft.get_untracked();
                                    if addr.contains('@') {
                                        store.create_alias(&addr);
                                        new_alias_draft.set(String::new());
                                        show_new_alias.set(false);
                                    }
                                },
                            )
                            .test_id("rail-new-alias-confirm-btn"),
                        )
                        .child(ui_icon_button(
                            UiIcon::Close,
                            move || Some(SharedString::from(t!("viewport.close"))),
                            ControlSize::Sm,
                            || false,
                            move || show_new_alias.set(false),
                        ))
                }))
                .child(when(
                    move || visible_aliases.with(Vec::is_empty) && !show_new_alias.get(),
                    move || {
                        text(move || t!("nav.no_aliases_yet"))
                            .ps(px(26.0))
                            .py_1()
                            .text_xs()
                            .text_color(move || theme().muted_foreground)
                    },
                ))
                .child(each(
                    visible_aliases,
                    |a| a.address.clone(),
                    move |alias_sig, _| {
                        let addr_sel = alias_sig.get_untracked().address;
                        let addr_press = addr_sel.clone();
                        let addr_compose = addr_sel.clone();
                        let addr_hide = addr_sel.clone();
                        let addr_del = addr_sel.clone();
                        let is_selected = computed(move || {
                            store.active_section.get() == WorkspaceSection::Mail
                                && matches!(
                                    store.active_mail_scope.get(),
                                    MailFilterScope::Alias(ref cur)
                                        if cur.as_ref().eq_ignore_ascii_case(&addr_sel)
                                )
                        });
                        let row = ui_nav_row(
                            UiIcon::AtSign,
                            move || SharedString::from(alias_sig.get().address),
                            move || is_selected.get(),
                            || None,
                            move || {
                                store.select_alias(&addr_press);
                                close_drawer_if_compact();
                            },
                        );
                        ui_context_menu(row)
                            .child(ui_menu_item(
                                move || SharedString::from(t!("nav.compose_from_alias")),
                                Some(UiIcon::Compose),
                                None,
                                move || {
                                    close_drawer_if_compact();
                                    store.compose_from_alias(&addr_compose);
                                },
                            ))
                            .child(ui_menu_item(
                                move || SharedString::from(t!("nav.hide_alias")),
                                Some(UiIcon::EyeOff),
                                None,
                                move || store.set_alias_hidden(&addr_hide, true),
                            ))
                            .child(ui_menu_separator())
                            .child(ui_menu_item(
                                move || SharedString::from(t!("nav.delete_alias")),
                                Some(UiIcon::Trash),
                                None,
                                move || store.delete_alias(&addr_del),
                            ))
                    },
                ))
                .child(when(
                    move || hidden_count.get() > 0,
                    move || {
                        button()
                            .on_press(move || store.unhide_all_aliases())
                            .ps(px(26.0))
                            .py_1()
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .rounded(px(6.0))
                            .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.45)))
                            .child(icon(UiIcon::Eye, 17.0, move || theme().muted_foreground))
                            .child(
                                text(move || {
                                    t!(
                                        "nav.show_hidden_aliases",
                                        count = hidden_count.get().to_string()
                                    )
                                })
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                            )
                    },
                ))
        },
    ))
}

fn hidden_sections_restore_menu(store: AppStore) -> impl IntoElement {
    let trigger = view()
        .w_full()
        .px_2()
        .py_1()
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(px(6.0))
        .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.55)))
        .child(icon(UiIcon::Eye, 17.0, move || theme().muted_foreground))
        .child(
            text(move || t!("nav.show_hidden_sections"))
                .text_xs()
                .text_color(move || theme().muted_foreground),
        );

    ui_menu(trigger)
        .child(when(
            move || store.sidebar_folders_hidden.get(),
            move || {
                ui_menu_item(
                    move || SharedString::from(t!("nav.show_folders_section")),
                    Some(UiIcon::Folder),
                    None,
                    move || store.set_sidebar_section_hidden(SidebarCustomSection::Folders, false),
                )
            },
        ))
        .child(when(
            move || store.sidebar_labels_hidden.get(),
            move || {
                ui_menu_item(
                    move || SharedString::from(t!("nav.show_labels_section")),
                    Some(UiIcon::Tag),
                    None,
                    move || store.set_sidebar_section_hidden(SidebarCustomSection::Labels, false),
                )
            },
        ))
        .child(when(
            move || store.sidebar_aliases_hidden.get(),
            move || {
                ui_menu_item(
                    move || SharedString::from(t!("nav.show_aliases_section")),
                    Some(UiIcon::AtSign),
                    None,
                    move || store.set_sidebar_section_hidden(SidebarCustomSection::Aliases, false),
                )
            },
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.show_all_hidden_sections")),
            Some(UiIcon::Eye),
            None,
            move || store.unhide_all_sidebar_sections(),
        ))
}

/// Renders the full expanded left navigation rail with drag-and-drop Primary / `Less` reordering,
/// collapsible `Folders` / `Labels` / `Aliases` / `Workspace`, Accounts, Settings, About, and
/// live sync footer.
pub fn navigation_rail(store: AppStore) -> impl IntoElement {
    let drop_hint: Signal<Option<DropTarget>> = signal(None);

    let close_drawer_if_compact = move || {
        if store.window_width.get_untracked() < 1280.0 {
            store.sidebar_drawer_open.set(false);
        }
    };

    let sidebar_width = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_width())
    };
    let item_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_item_gap())
    };
    let section_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_section_gap())
    };

    shell_rail_surface(
        view()
            .test_id("navigation-rail")
            .w(sidebar_width)
            .min_w(px(180.0))
            .h_full()
            .min_h(px(0.0))
            .border_e(px(1.0))
            .border_e_color(move || theme().sidebar_border),
    )
    .child(
        scroll().flex_1().min_h(px(0.0)).child(
            view()
                .px_2()
                .py_2p5()
                .gap(section_gap)
                // Accounts Logo-Only Grid when configured to appear at the top above Inbox.
                .child(when(
                    move || {
                        store.accounts_sidebar_position.get() == AccountsSidebarPosition::Top
                    },
                    move || {
                        view()
                            .gap(section_gap)
                            .child(accounts_logo_grid_section(store, close_drawer_if_compact))
                            .child(ui_separator())
                    },
                ))
                // Primary top navigation + collapsible Less / More secondary group.
                .child(
                    view()
                        .gap(item_gap)
                        .child(each(
                            store.sidebar_primary_items,
                            |item| item.id().to_owned(),
                            move |item_sig, idx_sig| {
                                let item = item_sig.get_untracked();
                                draggable_nav_row(
                                    store,
                                    item,
                                    SidebarNavGroup::Primary,
                                    idx_sig,
                                    drop_hint,
                                    close_drawer_if_compact,
                                )
                            },
                        ))
                        .child(when(
                            move || store.sidebar_primary_items.with(Vec::is_empty),
                            move || {
                                empty_group_drop_zone(
                                    store,
                                    SidebarNavGroup::Primary,
                                    "nav.drop_here_primary",
                                    drop_hint,
                                )
                            },
                        ))
                        .child(when(
                            move || {
                                !store.pending_outbox.with(Vec::is_empty)
                                    || store.active_mailbox.get() == MailboxRole::Outbox
                            },
                            move || {
                                ui_nav_row(
                                    UiIcon::Clock,
                                    move || SharedString::from(t!("nav.outbox")),
                                    move || {
                                        store.active_section.get() == WorkspaceSection::Mail
                                            && store.active_custom_folder.with(Option::is_none)
                                            && store.active_mail_scope.get()
                                                == MailFilterScope::Mailbox
                                            && store.active_mailbox.get() == MailboxRole::Outbox
                                    },
                                    move || Some(store.pending_outbox.with(Vec::len)),
                                    move || {
                                        batch(|| {
                                            store.active_custom_folder.set(None);
                                            store
                                                .active_mail_scope
                                                .set(MailFilterScope::Mailbox);
                                            store.active_section.set(WorkspaceSection::Mail);
                                            store.active_mailbox.set(MailboxRole::Outbox);
                                            store.mobile_reader_open.set(false);
                                        });
                                        close_drawer_if_compact();
                                    },
                                )
                                .test_id("rail-outbox-btn")
                            },
                        ))
                        .child(less_more_boundary_row(store, drop_hint))
                        .child(when(
                            move || store.sidebar_more_expanded.get(),
                            move || {
                                view()
                                    .gap(item_gap)
                                    .child(each(
                                        store.sidebar_more_items,
                                        |item| item.id().to_owned(),
                                        move |item_sig, idx_sig| {
                                            let item = item_sig.get_untracked();
                                            draggable_nav_row(
                                                store,
                                                item,
                                                SidebarNavGroup::More,
                                                idx_sig,
                                                drop_hint,
                                                close_drawer_if_compact,
                                            )
                                        },
                                    ))
                                    .child(when(
                                        move || store.sidebar_more_items.with(Vec::is_empty),
                                        move || {
                                            empty_group_drop_zone(
                                                store,
                                                SidebarNavGroup::More,
                                                "nav.drop_here_less",
                                                drop_hint,
                                            )
                                        },
                                    ))
                            },
                        )),
                )
                .child(ui_separator())
                // Collapsible Folders, Labels, and Aliases sections (each individually hideable).
                .child(
                    view()
                        .gap(section_gap)
                        .child(when(
                            move || !store.sidebar_folders_hidden.get(),
                            move || folders_section(store, item_gap, close_drawer_if_compact),
                        ))
                        .child(when(
                            move || !store.sidebar_labels_hidden.get(),
                            move || labels_section(store, item_gap, close_drawer_if_compact),
                        ))
                        .child(when(
                            move || !store.sidebar_aliases_hidden.get(),
                            move || aliases_section(store, item_gap, close_drawer_if_compact),
                        ))
                        .child(when(
                            move || store.any_sidebar_section_hidden(),
                            move || hidden_sections_restore_menu(store),
                        )),
                )
                .child(ui_separator())
                // Collapsible Workspace tools section.
                .child(
                    view()
                        .gap(item_gap)
                        .child(collapsible_section_toggle(
                            store,
                            "nav.workspace",
                            move || store.sidebar_workspace_expanded.get(),
                            move || {
                                animate_structural_layout();
                                store.toggle_sidebar_workspace_expanded();
                            },
                            "rail-workspace-toggle-btn",
                        ))
                        .child(when(
                            move || store.sidebar_workspace_expanded.get(),
                            move || {
                                view()
                                    .gap(item_gap)
                                    .child(
                                        ui_nav_row(
                                            UiIcon::Sun,
                                            move || SharedString::from(t!("nav.today")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::Today
                                            },
                                            move || {
                                                let n = store.snoozed_threads.with(|m| m.len());
                                                (n > 0).then_some(n)
                                            },
                                            move || {
                                                store.active_section.set(WorkspaceSection::Today);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-today-btn"),
                                    )
                                    .child(
                                        ui_nav_row(
                                            UiIcon::BookOpen,
                                            move || SharedString::from(t!("nav.reading_list")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::ReadingList
                                            },
                                            || None,
                                            move || {
                                                store
                                                    .active_section
                                                    .set(WorkspaceSection::ReadingList);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-reading-list-btn"),
                                    )
                                    .child(
                                        ui_nav_row(
                                            UiIcon::Paperclip,
                                            move || SharedString::from(t!("nav.attachments")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::Attachments
                                            },
                                            || None,
                                            move || {
                                                store
                                                    .active_section
                                                    .set(WorkspaceSection::Attachments);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-attachments-btn"),
                                    )
                                    .child(
                                        ui_nav_row(
                                            UiIcon::Shield,
                                            move || SharedString::from(t!("nav.sender_gate")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::SenderGate
                                            },
                                            move || Some(store.sender_gate_queue.with(Vec::len)),
                                            move || {
                                                store
                                                    .active_section
                                                    .set(WorkspaceSection::SenderGate);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-sender-gate-btn"),
                                    )
                                    .child(
                                        ui_nav_row(
                                            UiIcon::Calendar,
                                            move || SharedString::from(t!("nav.calendar")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::Calendar
                                            },
                                            || None,
                                            move || {
                                                store
                                                    .active_section
                                                    .set(WorkspaceSection::Calendar);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-calendar-btn"),
                                    )
                                    .child(
                                        ui_nav_row(
                                            UiIcon::Sliders,
                                            move || SharedString::from(t!("nav.rules")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::Rules
                                            },
                                            || None,
                                            move || {
                                                store.active_section.set(WorkspaceSection::Rules);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-rules-btn"),
                                    )
                                    .child(
                                        ui_nav_row(
                                            UiIcon::MessageSquare,
                                            move || SharedString::from(t!("nav.team_notes")),
                                            move || {
                                                store.active_section.get()
                                                    == WorkspaceSection::TeamNotes
                                            },
                                            || None,
                                            move || {
                                                store
                                                    .active_section
                                                    .set(WorkspaceSection::TeamNotes);
                                                close_drawer_if_compact();
                                            },
                                        )
                                        .test_id("rail-team-notes-btn"),
                                    )
                            },
                        )),
                )
                .child(ui_separator())
                // Accounts Logo-Only Grid (when placed at Bottom), Settings, and About footer controls.
                .child(
                    view()
                        .gap(item_gap)
                        .child(when(
                            move || {
                                store.accounts_sidebar_position.get()
                                    == AccountsSidebarPosition::Bottom
                            },
                            move || accounts_logo_grid_section(store, close_drawer_if_compact),
                        ))
                        .child(
                            ui_nav_row(
                                UiIcon::Settings,
                                move || SharedString::from(t!("nav.settings")),
                                move || store.settings_open.get(),
                                || None,
                                move || {
                                    close_drawer_if_compact();
                                    store.open_settings();
                                },
                            )
                            .child(when(
                                move || {
                                    let skipped = store.skipped_update_version.get();
                                    store.update_state.with(|u| {
                                        matches!(
                                            u.phase,
                                            UpdatePhase::Available | UpdatePhase::Ready
                                        ) && u
                                            .available_version
                                            .as_deref()
                                            .is_none_or(|v| skipped.is_empty() || v != skipped)
                                    })
                                },
                                || {
                                    view()
                                        .w(px(7.0))
                                        .h(px(7.0))
                                        .flex_shrink(0.0)
                                        .rounded_full()
                                        .bg(move || theme().primary)
                                        .accessibility_elements_hidden(true)
                                },
                            ))
                            .test_id("rail-settings-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Info,
                                move || SharedString::from(t!("nav.about")),
                                move || store.active_section.get() == WorkspaceSection::About,
                                || None,
                                move || {
                                    close_drawer_if_compact();
                                    store.open_about();
                                },
                            )
                            .child(when(
                                move || {
                                    let skipped = store.skipped_update_version.get();
                                    store.update_state.with(|u| {
                                        u.is_offering()
                                            && u.available_version
                                                .as_deref()
                                                .is_none_or(|v| skipped.is_empty() || v != skipped)
                                    })
                                },
                                || {
                                    view()
                                        .w(px(7.0))
                                        .h(px(7.0))
                                        .flex_shrink(0.0)
                                        .rounded_full()
                                        .bg(move || theme().primary)
                                        .accessibility_elements_hidden(true)
                                },
                            ))
                            .test_id("rail-about-btn"),
                        ),
                ),
        ),
    )
    .child(ui_separator())
    .child(live_sync_status_footer(store))
}

/// Renders the slim icon-only navigation rail (`SidebarMode::Compact`) synchronized to the user's
/// customized Primary navigation order, visible folders, and workspace destinations.
pub fn compact_navigation_rail(store: AppStore) -> impl IntoElement {
    let item_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_item_gap())
    };
    let section_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_section_gap()
            .min(18.0))
    };
    let rail_width = move || px((store.ui_icon_size.get() + 28.0).clamp(52.0, 68.0));
    let visible_folders = computed(move || store.visible_sorted_custom_folders());

    let has_update_dot = move || {
        let skipped = store.skipped_update_version.get();
        store.update_state.with(|u| {
            u.is_offering()
                && u.available_version
                    .as_deref()
                    .is_none_or(|v| skipped.is_empty() || v != skipped)
        })
    };

    shell_rail_surface(
        view()
            .test_id("navigation-rail-compact")
            .w(rail_width)
            .min_w(px(52.0))
            .flex_shrink(0.0)
            .h_full()
            .min_h(px(0.0))
            .border_e(px(1.0))
            .border_e_color(move || theme().sidebar_border),
    )
    .child(
        scroll().flex_1().min_h(px(0.0)).child(
            view()
                .px_1p5()
                .py_2p5()
                .items_center()
                .gap(section_gap)
                .child(
                    view()
                        .w_full()
                        .gap(item_gap)
                        .child(each(
                            store.sidebar_primary_items,
                            |item| item.id().to_owned(),
                            move |item_sig, _| {
                                let item = item_sig.get_untracked();
                                ui_nav_icon_row(
                                    item.icon(),
                                    move || SharedString::from(t!(item.label_key())),
                                    move || store.is_sidebar_nav_item_selected(item),
                                    move || store.sidebar_nav_badge_count(item),
                                    || false,
                                    move || store.select_sidebar_nav_item(item),
                                )
                                .test_id(item.compact_test_id())
                            },
                        ))
                        .child(when(
                            move || {
                                !store.pending_outbox.with(Vec::is_empty)
                                    || store.active_mailbox.get() == MailboxRole::Outbox
                            },
                            move || {
                                ui_nav_icon_row(
                                    UiIcon::Clock,
                                    move || SharedString::from(t!("nav.outbox")),
                                    move || {
                                        store.active_section.get() == WorkspaceSection::Mail
                                            && store.active_custom_folder.with(Option::is_none)
                                            && store.active_mail_scope.get()
                                                == MailFilterScope::Mailbox
                                            && store.active_mailbox.get() == MailboxRole::Outbox
                                    },
                                    move || Some(store.pending_outbox.with(Vec::len)),
                                    || false,
                                    move || {
                                        batch(|| {
                                            store.active_custom_folder.set(None);
                                            store.active_mail_scope.set(MailFilterScope::Mailbox);
                                            store.active_section.set(WorkspaceSection::Mail);
                                            store.active_mailbox.set(MailboxRole::Outbox);
                                            store.mobile_reader_open.set(false);
                                        });
                                    },
                                )
                                .test_id("compact-rail-outbox-btn")
                            },
                        ))
                        .child(each(
                            visible_folders,
                            |name| name.clone(),
                            move |folder_sig, _| {
                                let name_sel = folder_sig.get_untracked();
                                let name_press = name_sel.clone();
                                let is_selected = computed(move || {
                                    store.active_section.get() == WorkspaceSection::Mail
                                        && store.active_custom_folder.with(|opt| {
                                            opt.as_deref()
                                                .is_some_and(|f| f.eq_ignore_ascii_case(&name_sel))
                                        })
                                });
                                ui_nav_icon_row(
                                    UiIcon::Folder,
                                    move || SharedString::from(folder_sig.get()),
                                    move || is_selected.get(),
                                    || None,
                                    || false,
                                    move || store.select_custom_folder(&name_press),
                                )
                            },
                        )),
                )
                .child(ui_separator())
                .child(
                    view()
                        .w_full()
                        .gap(item_gap)
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Sun,
                                move || SharedString::from(t!("nav.today")),
                                move || store.active_section.get() == WorkspaceSection::Today,
                                move || {
                                    let n = store.snoozed_threads.with(|m| m.len());
                                    (n > 0).then_some(n)
                                },
                                || false,
                                move || store.active_section.set(WorkspaceSection::Today),
                            )
                            .test_id("compact-rail-today-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::BookOpen,
                                move || SharedString::from(t!("nav.reading_list")),
                                move || store.active_section.get() == WorkspaceSection::ReadingList,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::ReadingList),
                            )
                            .test_id("compact-rail-reading-list-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Paperclip,
                                move || SharedString::from(t!("nav.attachments")),
                                move || store.active_section.get() == WorkspaceSection::Attachments,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Attachments),
                            )
                            .test_id("compact-rail-attachments-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Shield,
                                move || SharedString::from(t!("nav.sender_gate")),
                                move || store.active_section.get() == WorkspaceSection::SenderGate,
                                move || Some(store.sender_gate_queue.with(Vec::len)),
                                || false,
                                move || store.active_section.set(WorkspaceSection::SenderGate),
                            )
                            .test_id("compact-rail-sender-gate-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Calendar,
                                move || SharedString::from(t!("nav.calendar")),
                                move || store.active_section.get() == WorkspaceSection::Calendar,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Calendar),
                            )
                            .test_id("compact-rail-calendar-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Sliders,
                                move || SharedString::from(t!("nav.rules")),
                                move || store.active_section.get() == WorkspaceSection::Rules,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Rules),
                            )
                            .test_id("compact-rail-rules-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::MessageSquare,
                                move || SharedString::from(t!("nav.team_notes")),
                                move || store.active_section.get() == WorkspaceSection::TeamNotes,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::TeamNotes),
                            )
                            .test_id("compact-rail-team-notes-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Plus,
                                move || SharedString::from(t!("nav.add_account")),
                                move || store.onboarding_open.get(),
                                || None,
                                || false,
                                move || store.open_onboarding(),
                            )
                            .test_id("compact-rail-add-account-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Settings,
                                move || SharedString::from(t!("nav.settings")),
                                move || store.settings_open.get(),
                                || None,
                                has_update_dot,
                                move || store.open_settings(),
                            )
                            .test_id("compact-rail-settings-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Info,
                                move || SharedString::from(t!("nav.about")),
                                move || store.active_section.get() == WorkspaceSection::About,
                                || None,
                                has_update_dot,
                                move || store.open_about(),
                            )
                            .test_id("compact-rail-about-btn"),
                        ),
                ),
        ),
    )
    .child(ui_separator())
    .child(
        view()
            .test_id("compact-sync-status-footer")
            .w_full()
            .py_2p5()
            .items_center()
            .justify_center()
            .tooltip(ui_tooltip(move || {
                SharedString::from(match store.sync_status.get() {
                    SyncStatus::Synced => {
                        let when_str = store.last_synced_label.get();
                        t!("sync.up_to_date_when", when = when_str.as_ref())
                    }
                    SyncStatus::Syncing => t!("sync.syncing"),
                    SyncStatus::Offline { queued } => {
                        t!("sync.offline_queued", count = queued.to_string())
                    }
                    SyncStatus::AuthError(_) => t!("sync.auth_error"),
                })
            }))
            .child(view().w(px(8.0)).h(px(8.0)).rounded_full().bg(move || {
                match store.sync_status.get() {
                    SyncStatus::Synced => success(),
                    SyncStatus::Syncing => theme().primary,
                    SyncStatus::Offline { .. } => warning(),
                    SyncStatus::AuthError(_) => theme().destructive,
                }
            })),
    )
}

const ACCOUNT_TILE_SIZE: f32 = 44.0;
const ACCOUNT_TILE_INSET: f32 = 2.0;
const ACCOUNT_TILE_ICON_SIZE: f32 = ACCOUNT_TILE_SIZE - ACCOUNT_TILE_INSET * 2.0;
const ACCOUNT_TILE_OUTER_RADIUS: f32 = 11.5;
const ACCOUNT_TILE_INNER_RADIUS: f32 = ACCOUNT_TILE_OUTER_RADIUS - ACCOUNT_TILE_INSET;
const ACCOUNT_TILE_ROW_GAP: f32 = 8.0;

#[derive(Clone)]
enum AccountGridTile {
    Unified,
    Account(AccountId),
    Add,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccountTileStatus {
    Connected,
    Syncing,
    Attention,
    Idle,
}

fn account_hover_popup_style(s: StyleRefinement) -> StyleRefinement {
    floating_popup_style(s).p(px(0.0)).overflow_hidden()
}

fn account_hover_placement(store: AppStore) -> Placement {
    match store.accounts_hover_style.get() {
        AccountsHoverCardStyle::TopCallout => {
            if store.accounts_sidebar_position.get() == AccountsSidebarPosition::Top {
                Placement::Bottom
            } else {
                Placement::Top
            }
        }
        AccountsHoverCardStyle::FloatingGlass | AccountsHoverCardStyle::RichSplit => {
            Placement::Right
        }
    }
}

fn account_unread_badge_pill(
    count_fn: impl Fn() -> usize + Copy + 'static,
    store: AppStore,
) -> impl IntoElement {
    when(
        move || count_fn() > 0,
        move || {
            view()
                .absolute()
                .top(px(-4.0))
                .end(px(-4.0))
                .h(px(16.0))
                .min_w(px(16.0))
                .px(px(4.0))
                .rounded_full()
                .bg(move || theme().foreground)
                .border(px(1.5))
                .border_color(move || theme().sidebar)
                .items_center()
                .justify_center()
                .accessibility_elements_hidden(true)
                .child(
                    text(move || {
                        format_unread_badge(count_fn(), store.accounts_badge_format.get())
                    })
                    .text_size(px(9.5))
                    .line_height(px(11.0))
                    .font_weight(FontWeight::BOLD)
                    .tabular_nums()
                    .whitespace_nowrap()
                    .text_color(move || theme().background),
                )
        },
    )
}

fn accounts_logo_grid_section(
    store: AppStore,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let grid_cols = move || {
        let width = store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_width();
        let col_gap = store.accounts_grid_col_gap.get().clamp(2.0, 24.0);
        let avail = (width - 18.0).max(110.0);
        let fit = ((avail + col_gap) / (ACCOUNT_TILE_SIZE + col_gap)).floor() as usize;
        fit.clamp(2, 4)
    };

    let grid_structure = computed(move || {
        let ids: Vec<AccountId> = store.accounts.with(|accs| {
            accs.iter()
                .filter(|a| a.provider != ProviderKind::LocalOnly)
                .map(|a| a.id.clone())
                .collect()
        });
        (ids, grid_cols())
    });

    view()
        .test_id("rail-accounts-grid-section")
        .gap(px(8.0))
        .child(
            view()
                .px(px(6.0))
                .flex_row()
                .items_baseline()
                .justify_between()
                .gap_2()
                .child(
                    text(move || t!("nav.accounts"))
                        .role(AccessibilityRole::Header)
                        .text_size(px(17.0))
                        .line_height(px(22.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().sidebar_foreground),
                )
                .child(
                    text(move || {
                        let (ref ids, cols) = grid_structure.get();
                        if ids.is_empty() {
                            t!("nav.accounts_cols_only", cols = cols.to_string())
                        } else {
                            t!(
                                "nav.accounts_cols_meta",
                                cols = cols.to_string(),
                                count = ids.len().to_string()
                            )
                        }
                    })
                    .text_xs()
                    .tabular_nums()
                    .text_color(move || theme().muted_foreground),
                ),
        )
        .child(dynamic(move || {
            let (ids, cols) = grid_structure.get();
            let mut tiles: Vec<AccountGridTile> = Vec::with_capacity(ids.len() + 2);
            if ids.len() > 1 {
                tiles.push(AccountGridTile::Unified);
            }
            for id in ids {
                tiles.push(AccountGridTile::Account(id));
            }
            tiles.push(AccountGridTile::Add);

            let mut grid = view()
                .test_id("rail-accounts-logo-grid")
                .px(px(4.0))
                .pt(px(2.0))
                .pb(px(2.0))
                .flex_col()
                .gap(px(ACCOUNT_TILE_ROW_GAP));

            for chunk in tiles.chunks(cols.max(1)) {
                let mut row = view()
                    .flex_row()
                    .items_center()
                    .gap(move || px(store.accounts_grid_col_gap.get().clamp(2.0, 24.0)));
                for tile in chunk {
                    match tile {
                        AccountGridTile::Unified => {
                            row =
                                row.child(unified_inbox_logo_tile(store, close_drawer_if_compact));
                        }
                        AccountGridTile::Account(id) => {
                            row = row.child(account_logo_tile(
                                store,
                                id.clone(),
                                close_drawer_if_compact,
                            ));
                        }
                        AccountGridTile::Add => {
                            row = row.child(add_account_logo_tile(store, close_drawer_if_compact));
                        }
                    }
                }
                grid = grid.child(row);
            }

            grid.into_element()
        }))
}

fn unified_inbox_logo_tile(
    store: AppStore,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let is_selected = computed(move || {
        store.active_section.get() == WorkspaceSection::Mail
            && store.active_account_id.with(Option::is_none)
    });
    let total_unread = computed(move || {
        store.accounts.with(|accs| {
            store.account_unread_counts.with(|counts| {
                accs.iter()
                    .filter(|a| a.provider != ProviderKind::LocalOnly)
                    .map(|a| counts.get(&a.id).copied().unwrap_or(0))
                    .sum::<usize>()
            })
        })
    });
    let ext_count = computed(move || {
        store.accounts.with(|accs| {
            accs.iter()
                .filter(|a| a.provider != ProviderKind::LocalOnly)
                .count()
        })
    });

    let trigger = with_press_motion(
        button()
            .test_id("rail-unified-inbox-tile")
            .on_press(move || {
                store.active_account_id.set(None);
                store.active_section.set(WorkspaceSection::Mail);
                close_drawer_if_compact();
            })
            .selected(move || is_selected.get())
            .accessibility_label(move || Some(SharedString::from(t!("nav.unified_inbox"))))
            .relative()
            .w(px(ACCOUNT_TILE_SIZE))
            .h(px(ACCOUNT_TILE_SIZE))
            .p(px(ACCOUNT_TILE_INSET))
            .flex_shrink(0.0)
            .items_center()
            .justify_center()
            .rounded(px(ACCOUNT_TILE_OUTER_RADIUS))
            .border_curve(BorderCurve::Continuous)
            .border_1()
            .border_color(move || theme().border.opacity(0.75))
            .bg(move || theme().card)
            .hover(|s| {
                s.border_color(move || theme().primary.opacity(0.65))
                    .bg(move || theme().accent.opacity(0.45))
            })
            .style_when(
                move || is_selected.get(),
                |s| {
                    s.border(px(1.5))
                        .border_color(move || theme().primary)
                        .bg(move || theme().primary.opacity(0.12))
                },
            )
            .focus_visible(|s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().sidebar_ring)
            })
            .child(unified_inbox_logo_clipped(
                ACCOUNT_TILE_ICON_SIZE,
                ACCOUNT_TILE_INNER_RADIUS,
            ))
            .child(account_unread_badge_pill(move || total_unread.get(), store)),
        true,
    );

    hover_card()
        .open_delay(180.0)
        .close_delay(240.0)
        .placement(move || account_hover_placement(store))
        .align(Align::Center)
        .offset(move || {
            px(
                if store.accounts_hover_style.get() == AccountsHoverCardStyle::TopCallout {
                    6.0
                } else {
                    8.0
                },
            )
        })
        .popup_style(account_hover_popup_style)
        .trigger(trigger)
        .child(dynamic(move || {
            let style = store.accounts_hover_style.get();
            let card_width = match style {
                AccountsHoverCardStyle::TopCallout => 248.0,
                AccountsHoverCardStyle::FloatingGlass => 264.0,
                AccountsHoverCardStyle::RichSplit => 276.0,
            };
            let header = view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(unified_inbox_logo_clipped(28.0, 7.0))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(1.0))
                        .child(
                            text(move || t!("nav.unified_inbox"))
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().popover_foreground),
                        )
                        .child(
                            text(move || {
                                t!(
                                    "nav.unified_accounts_count",
                                    count = ext_count.get().to_string()
                                )
                            })
                            .text_xs()
                            .text_color(move || theme().muted_foreground),
                        ),
                );
            let unread_line = text(move || {
                let n = total_unread.get();
                if n == 0 {
                    t!("nav.account_all_caught_up")
                } else {
                    t!("nav.account_unread_exact", count = format_exact_count(n))
                }
            })
            .text_xs()
            .tabular_nums()
            .font_weight(FontWeight::MEDIUM)
            .text_color(move || theme().popover_foreground);

            let sync_btn = ui_button(
                move || SharedString::from(t!("nav.sync_all_accounts")),
                ButtonVariant::Outline,
                ControlSize::Sm,
                Some(UiIcon::Refresh),
                move || store.sync_all_external_accounts(),
            );

            match style {
                AccountsHoverCardStyle::RichSplit => view()
                    .w(px(card_width))
                    .flex_col()
                    .child(
                        view()
                            .px(px(10.0))
                            .py(px(9.0))
                            .gap_1p5()
                            .bg(move || theme().accent.opacity(0.32))
                            .child(header)
                            .child(unread_line),
                    )
                    .child(ui_separator())
                    .child(
                        view()
                            .px(px(10.0))
                            .py(px(7.0))
                            .flex_row()
                            .items_center()
                            .justify_end()
                            .child(sync_btn),
                    )
                    .into_element(),
                AccountsHoverCardStyle::FloatingGlass => view()
                    .w(px(card_width))
                    .px(px(10.0))
                    .py(px(9.0))
                    .gap_2()
                    .backdrop_blur(px(16.0))
                    .bg(move || theme().popover.opacity(0.92))
                    .child(header)
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(unread_line)
                            .child(sync_btn),
                    )
                    .into_element(),
                AccountsHoverCardStyle::TopCallout => view()
                    .w(px(card_width))
                    .px(px(10.0))
                    .py(px(8.0))
                    .gap_1p5()
                    .child(header)
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(unread_line)
                            .child(sync_btn),
                    )
                    .into_element(),
            }
        }))
}

fn add_account_logo_tile(
    store: AppStore,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    with_press_motion(
        button()
            .test_id("rail-add-account-btn")
            .on_press(move || {
                close_drawer_if_compact();
                store.open_onboarding();
            })
            .selected(move || store.onboarding_open.get())
            .accessibility_label(move || Some(SharedString::from(t!("nav.add_account"))))
            .tooltip(ui_tooltip(move || {
                SharedString::from(t!("nav.add_account"))
            }))
            .w(px(ACCOUNT_TILE_SIZE))
            .h(px(ACCOUNT_TILE_SIZE))
            .flex_shrink(0.0)
            .items_center()
            .justify_center()
            .rounded(px(ACCOUNT_TILE_OUTER_RADIUS))
            .border_curve(BorderCurve::Continuous)
            .border(px(1.5))
            .border_color(move || theme().border.opacity(0.90))
            .bg(move || theme().muted.opacity(0.32))
            .hover(|s| {
                s.border_color(move || theme().primary.opacity(0.75))
                    .bg(move || theme().accent.opacity(0.55))
            })
            .focus_visible(|s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().sidebar_ring)
            })
            .child(icon(UiIcon::Plus, 20.0, move || theme().muted_foreground)),
        true,
    )
}

fn account_logo_tile(
    store: AppStore,
    acc_id: AccountId,
    close_drawer_if_compact: impl Fn() + Copy + 'static,
) -> impl IntoElement {
    let acc_id_sel = acc_id.clone();
    let acc_id_press = acc_id.clone();
    let acc_id_dot = acc_id.clone();
    let acc_id_err = acc_id.clone();
    let acc_id_unread = acc_id.clone();
    let acc_id_lookup = acc_id.clone();
    let acc_id_save_submit = acc_id.clone();
    let acc_id_save_btn = acc_id.clone();
    let acc_id_sync_card = acc_id.clone();
    let acc_id_edit_card = acc_id.clone();
    let acc_id_sync_menu = acc_id.clone();
    let acc_id_edit_menu = acc_id.clone();
    let acc_id_remove = acc_id.clone();
    let row_test_id = format!("rail-account-row-{}", acc_id.as_str());
    let rename_btn_id = format!("rail-account-rename-btn-{}", acc_id.as_str());

    let account_rec = computed(move || {
        store
            .accounts
            .with(|accs| accs.iter().find(|a| a.id == acc_id_lookup).cloned())
    });
    let initial_brand = account_rec
        .get_untracked()
        .map_or(ProviderBrand::CustomImap, |a| {
            ProviderBrand::detect(&a.email, a.provider)
        });

    let card_open = signal(false);
    let renaming = signal(false);
    let rename_draft = signal(String::new());

    let is_selected = computed(move || {
        store.active_section.get() == WorkspaceSection::Mail
            && store
                .active_account_id
                .with(|opt| opt.as_ref() == Some(&acc_id_sel))
    });
    let unread_count = computed(move || {
        store
            .account_unread_counts
            .with(|m| m.get(&acc_id_unread).copied().unwrap_or(0))
    });
    let sync_error = computed(move || {
        store
            .account_sync_errors
            .with(|m| m.get(&acc_id_err).cloned())
    });

    let tile_status = computed(move || {
        if store
            .account_sync_errors
            .with(|m| m.contains_key(&acc_id_dot))
        {
            AccountTileStatus::Attention
        } else if matches!(store.sync_status.get(), SyncStatus::Syncing) {
            AccountTileStatus::Syncing
        } else if store.account_sync_ok.with(|set| set.contains(&acc_id_dot)) {
            AccountTileStatus::Connected
        } else {
            AccountTileStatus::Idle
        }
    });

    let status_dot_color = move || match tile_status.get() {
        AccountTileStatus::Attention => theme().destructive,
        AccountTileStatus::Syncing => theme().primary,
        AccountTileStatus::Connected => success(),
        AccountTileStatus::Idle => warning(),
    };

    let status_label = move || match tile_status.get() {
        AccountTileStatus::Attention => t!("nav.account_status_attention"),
        AccountTileStatus::Syncing => t!("nav.account_status_syncing"),
        AccountTileStatus::Connected => t!("nav.account_status_connected"),
        AccountTileStatus::Idle => t!("nav.account_status_idle"),
    };

    let start_rename = move || {
        let current = account_rec
            .get_untracked()
            .map(|a| a.display_name)
            .unwrap_or_default();
        rename_draft.set(current);
        renaming.set(true);
        card_open.set(true);
    };

    let tile_button = with_press_motion(
        button()
            .test_id(row_test_id.as_str())
            .on_press(move || {
                store.active_account_id.set(Some(acc_id_press.clone()));
                store.active_section.set(WorkspaceSection::Mail);
                close_drawer_if_compact();
            })
            .selected(move || is_selected.get())
            .accessibility_label(move || {
                account_rec
                    .get()
                    .map(|a| SharedString::from(format!("{} ({})", a.display_name, a.email)))
            })
            .relative()
            .w(px(ACCOUNT_TILE_SIZE))
            .h(px(ACCOUNT_TILE_SIZE))
            .p(px(ACCOUNT_TILE_INSET))
            .flex_shrink(0.0)
            .items_center()
            .justify_center()
            .rounded(px(ACCOUNT_TILE_OUTER_RADIUS))
            .border_curve(BorderCurve::Continuous)
            .border_1()
            .border_color(move || theme().border.opacity(0.75))
            .bg(move || theme().card)
            .hover(|s| {
                s.border_color(move || theme().primary.opacity(0.65))
                    .bg(move || theme().accent.opacity(0.45))
            })
            .style_when(
                move || is_selected.get(),
                |s| {
                    s.border(px(1.5))
                        .border_color(move || theme().primary)
                        .bg(move || theme().primary.opacity(0.12))
                },
            )
            .focus_visible(|s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().sidebar_ring)
            })
            .child(provider_logo_clipped(
                initial_brand,
                ACCOUNT_TILE_ICON_SIZE,
                ACCOUNT_TILE_INNER_RADIUS,
            ))
            .child(account_unread_badge_pill(move || unread_count.get(), store))
            .child(
                view()
                    .absolute()
                    .bottom(px(-2.0))
                    .end(px(-2.0))
                    .w(px(10.0))
                    .h(px(10.0))
                    .rounded_full()
                    .bg(status_dot_color)
                    .border(px(1.8))
                    .border_color(move || theme().sidebar)
                    .accessibility_elements_hidden(true),
            ),
        true,
    );

    let tile_with_context_menu = ui_context_menu(tile_button)
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.rename_account")),
            Some(UiIcon::Compose),
            None,
            start_rename,
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.sync_account")),
            Some(UiIcon::Refresh),
            None,
            move || store.sync_single_account(&acc_id_sync_menu),
        ))
        .child(ui_menu_item(
            move || SharedString::from(t!("nav.edit_account")),
            Some(UiIcon::Settings),
            None,
            move || {
                close_drawer_if_compact();
                store.open_edit_account(acc_id_edit_menu.clone());
            },
        ))
        .child(ui_menu_separator())
        .child(ui_menu_item(
            move || SharedString::from(t!("settings.account_remove")),
            Some(UiIcon::Trash),
            None,
            move || store.remove_account(&acc_id_remove),
        ));

    hover_card()
        .open(move || Some(card_open.get() || renaming.get()))
        .on_open_change(move |ev: &HoverCardEvent| {
            if let HoverCardEvent::OpenChange(next, _) = ev {
                if !*next {
                    renaming.set(false);
                }
                card_open.set(*next);
            }
        })
        .open_delay(180.0)
        .close_delay(240.0)
        .placement(move || account_hover_placement(store))
        .align(Align::Center)
        .offset(move || {
            px(
                if store.accounts_hover_style.get() == AccountsHoverCardStyle::TopCallout {
                    6.0
                } else {
                    8.0
                },
            )
        })
        .popup_style(account_hover_popup_style)
        .trigger(tile_with_context_menu)
        .child(dynamic(move || {
            let style = store.accounts_hover_style.get();
            let card_width = match style {
                AccountsHoverCardStyle::TopCallout => 256.0,
                AccountsHoverCardStyle::FloatingGlass => 272.0,
                AccountsHoverCardStyle::RichSplit => 284.0,
            };
            let save_submit_id = acc_id_save_submit.clone();
            let save_btn_id = acc_id_save_btn.clone();
            let sync_id = acc_id_sync_card.clone();
            let edit_id = acc_id_edit_card.clone();
            let rename_test_id = rename_btn_id.clone();

            let identity_block = view()
                .flex_row()
                .items_start()
                .gap_2()
                .child(provider_logo_clipped(initial_brand, 28.0, 7.0))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(dynamic(move || {
                            if renaming.get() {
                                let sub_id = save_submit_id.clone();
                                let btn_id = save_btn_id.clone();
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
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
                                                store.rename_account(&sub_id, val);
                                            }
                                            renaming.set(false);
                                        })
                                        .flex_1()
                                        .min_w(px(0.0))
                                        .test_id("rail-account-rename-input"),
                                    )
                                    .child(
                                        ui_icon_button_sized(
                                            UiIcon::Check,
                                            15.0,
                                            move || Some(SharedString::from(t!("nav.save_name"))),
                                            ControlSize::Sm,
                                            || false,
                                            move || {
                                                let val = rename_draft.get_untracked();
                                                if !val.trim().is_empty() {
                                                    store.rename_account(&btn_id, &val);
                                                }
                                                renaming.set(false);
                                            },
                                        )
                                        .test_id("rail-account-rename-save-btn"),
                                    )
                                    .child(ui_icon_button_sized(
                                        UiIcon::Close,
                                        15.0,
                                        move || Some(SharedString::from(t!("viewport.close"))),
                                        ControlSize::Sm,
                                        || false,
                                        move || renaming.set(false),
                                    ))
                                    .into_element()
                            } else {
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_1p5()
                                    .child(
                                        text(move || {
                                            account_rec
                                                .get()
                                                .map(|a| a.display_name)
                                                .unwrap_or_default()
                                        })
                                        .flex_1()
                                        .min_w(px(0.0))
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().popover_foreground),
                                    )
                                    .child(
                                        view()
                                            .flex_shrink(0.0)
                                            .flex_row()
                                            .items_center()
                                            .gap_1()
                                            .px_1p5()
                                            .py(px(1.5))
                                            .rounded_full()
                                            .bg(move || status_dot_color().opacity(0.14))
                                            .child(
                                                view()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(status_dot_color)
                                                    .accessibility_elements_hidden(true),
                                            )
                                            .child(
                                                text(status_label)
                                                    .text_size(px(10.0))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(status_dot_color),
                                            ),
                                    )
                                    .into_element()
                            }
                        }))
                        .child(
                            text(move || account_rec.get().map(|a| a.email).unwrap_or_default())
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        ),
                );

            let meta_block = view()
                .gap(px(2.0))
                .child(
                    text(move || {
                        let n = unread_count.get();
                        if n == 0 {
                            t!("nav.account_all_caught_up")
                        } else {
                            t!("nav.account_unread_exact", count = format_exact_count(n))
                        }
                    })
                    .text_xs()
                    .tabular_nums()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || theme().popover_foreground),
                )
                .child(when(
                    move || sync_error.with(Option::is_some),
                    move || {
                        text(move || sync_error.get().map(|e| e.to_string()).unwrap_or_default())
                            .text_xs()
                            .number_of_lines(2)
                            .text_color(move || theme().destructive)
                    },
                ));

            let actions_row = view()
                .flex_row()
                .items_center()
                .gap_1()
                .child(
                    ui_button(
                        move || SharedString::from(t!("nav.account_action_rename")),
                        ButtonVariant::Outline,
                        ControlSize::Sm,
                        Some(UiIcon::Compose),
                        start_rename,
                    )
                    .test_id(rename_test_id.as_str()),
                )
                .child(ui_button(
                    move || SharedString::from(t!("nav.account_action_edit")),
                    ButtonVariant::Outline,
                    ControlSize::Sm,
                    Some(UiIcon::Settings),
                    move || {
                        card_open.set(false);
                        close_drawer_if_compact();
                        store.open_edit_account(edit_id.clone());
                    },
                ))
                .child(ui_button(
                    move || SharedString::from(t!("nav.account_action_sync")),
                    ButtonVariant::Ghost,
                    ControlSize::Sm,
                    Some(UiIcon::Refresh),
                    move || store.sync_single_account(&sync_id),
                ));

            match style {
                AccountsHoverCardStyle::RichSplit => view()
                    .w(px(card_width))
                    .flex_col()
                    .child(
                        view()
                            .px(px(10.0))
                            .py(px(9.0))
                            .gap_1p5()
                            .bg(move || theme().accent.opacity(0.32))
                            .child(identity_block)
                            .child(meta_block),
                    )
                    .child(ui_separator())
                    .child(view().px(px(10.0)).py(px(7.0)).child(actions_row))
                    .into_element(),
                AccountsHoverCardStyle::FloatingGlass => view()
                    .w(px(card_width))
                    .px(px(10.0))
                    .py(px(9.0))
                    .gap_2()
                    .backdrop_blur(px(16.0))
                    .bg(move || theme().popover.opacity(0.92))
                    .child(identity_block)
                    .child(meta_block)
                    .child(ui_separator())
                    .child(actions_row)
                    .into_element(),
                AccountsHoverCardStyle::TopCallout => view()
                    .w(px(card_width))
                    .px(px(10.0))
                    .py(px(8.0))
                    .gap_1p5()
                    .child(identity_block)
                    .child(meta_block)
                    .child(ui_separator())
                    .child(actions_row)
                    .into_element(),
            }
        }))
}

fn live_sync_status_footer(store: AppStore) -> impl IntoElement {
    view()
        .test_id("sync-status-footer")
        .px_3()
        .py_2()
        .flex_row()
        .items_center()
        .gap_2()
        .tooltip(ui_tooltip(move || {
            SharedString::from(match store.sync_status.get() {
                SyncStatus::Synced => {
                    let when_str = store.last_synced_label.get();
                    t!("sync.up_to_date_when", when = when_str.as_ref())
                }
                SyncStatus::Syncing => t!("sync.syncing"),
                SyncStatus::Offline { queued } => {
                    t!("sync.offline_queued", count = queued.to_string())
                }
                SyncStatus::AuthError(reason) => reason.to_string(),
            })
        }))
        .child(
            view()
                .w(px(6.0))
                .h(px(6.0))
                .flex_shrink(0.0)
                .rounded_full()
                .bg(move || match store.sync_status.get() {
                    SyncStatus::Synced => success(),
                    SyncStatus::Syncing => theme().primary,
                    SyncStatus::Offline { .. } => warning(),
                    SyncStatus::AuthError(_) => theme().destructive,
                })
                .accessibility_elements_hidden(true),
        )
        .child(
            text(move || match store.sync_status.get() {
                SyncStatus::Synced => {
                    let when_str = store.last_synced_label.get();
                    t!("sync.up_to_date_when", when = when_str.as_ref())
                }
                SyncStatus::Syncing => t!("sync.syncing"),
                SyncStatus::Offline { queued } => {
                    t!("sync.offline_queued", count = queued.to_string())
                }
                SyncStatus::AuthError(reason) => {
                    if reason.trim().is_empty() {
                        t!("sync.auth_error")
                    } else {
                        reason.to_string()
                    }
                }
            })
            .flex_1()
            .min_w(px(0.0))
            .number_of_lines(1)
            .text_xs()
            .text_color(move || match store.sync_status.get() {
                SyncStatus::Synced | SyncStatus::Syncing => theme().muted_foreground,
                SyncStatus::Offline { .. } => warning(),
                SyncStatus::AuthError(_) => theme().destructive,
            }),
        )
        .child(when(
            move || matches!(store.sync_status.get(), SyncStatus::AuthError(_)),
            move || {
                ui_button(
                    move || SharedString::from(t!("sync.reconnect")),
                    ButtonVariant::Outline,
                    ControlSize::Sm,
                    None,
                    move || {
                        if let Some(id) = store.first_failing_account_id() {
                            store.open_edit_account(id);
                        } else {
                            store.open_onboarding();
                        }
                    },
                )
                .test_id("sync-reconnect-btn")
            },
        ))
}
