//! Lazy Visual Rules Builder wired to [`ecclesiamail_core::rules::AutomationEngine`] with
//! condition & action pickers, enable/disable toggle, delete, encrypted `VaultPool` persistence,
//! and localized priority summaries (zero raw `{:?}` enum Debug output).

use ecclesiamail_core::{
    MessageFlags, Rule, RuleAction, RuleCondition, RuleId, RuleMatchMode, StreamCategory,
};
use nsh_base::{SelectItem, theme};
use nsh_core::prelude::*;
use uuid::Uuid;

use crate::state::AppStore;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, icon, ui_badge, ui_button, ui_card,
    ui_icon_button, ui_input, ui_select, ui_separator, ui_switch,
};

fn localized_match_mode(mode: RuleMatchMode) -> String {
    match mode {
        RuleMatchMode::All => t!("rules.match_all"),
        RuleMatchMode::Any => t!("rules.match_any"),
    }
}

/// Renders the lazy-mounted Visual Rules Builder workspace view.
pub fn rules_view(store: AppStore) -> impl IntoElement {
    let rule_name = signal(String::new());
    let match_text = signal(String::new());
    let cond_kind = signal("subject".to_owned());
    let action_kind = signal("vip".to_owned());

    let cond_items = vec![
        SelectItem::new("subject", t!("rules.condition_subject")),
        SelectItem::new("sender", t!("rules.condition_sender")),
        SelectItem::new("domain", t!("rules.condition_domain")),
    ];
    let action_items = vec![
        SelectItem::new("vip", t!("rules.action_vip")),
        SelectItem::new("newsletters", t!("rules.action_newsletters")),
        SelectItem::new("receipts", t!("rules.action_receipts")),
        SelectItem::new("flag", t!("rules.action_flag")),
    ];

    view()
        .test_id("rules-view")
        .flex_1()
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    view()
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::Sliders, 18.0, move || theme().primary))
                                .child(
                                    text(move || t!("rules.title"))
                                        .role(AccessibilityRole::Header)
                                        .text_lg()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().foreground),
                                ),
                        )
                        .child(
                            text(move || t!("rules.subtitle"))
                                .text_sm()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            ui_button(
                                move || SharedString::from(t!("rules.run_now")),
                                ButtonVariant::Secondary,
                                ControlSize::Sm,
                                Some(UiIcon::Refresh),
                                move || {
                                    let _ = store.apply_rules_to_inbox();
                                },
                            )
                            .test_id("rules-run-now-btn"),
                        )
                        .child(ui_badge(
                            move || {
                                let active = store
                                    .rules
                                    .with(|list| list.iter().filter(|r| r.enabled).count());
                                SharedString::from(t!(
                                    "rules.active_count",
                                    count = active.to_string()
                                ))
                            },
                            BadgeTone::Neutral,
                            Some(UiIcon::Sliders),
                        )),
                ),
        )
        .child(ui_separator())
        .child(
            ui_card().child(
                view()
                    .flex_row()
                    .items_center()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        ui_input(
                            rule_name,
                            move || SharedString::from(t!("rules.name_placeholder")),
                            ControlSize::Sm,
                        )
                        .test_id("rule-name-input")
                        .flex_1(),
                    )
                    .child(ui_select(
                        cond_items,
                        move || Some(SharedString::from(cond_kind.get())),
                        move || {
                            SharedString::from(match cond_kind.get().as_str() {
                                "sender" => t!("rules.condition_sender"),
                                "domain" => t!("rules.condition_domain"),
                                _ => t!("rules.condition_subject"),
                            })
                        },
                        move || Some(SharedString::from(t!("rules.condition_subject"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                cond_kind.set(id.to_string());
                            }
                        },
                    ))
                    .child(
                        ui_input(
                            match_text,
                            move || SharedString::from(t!("rules.match_placeholder")),
                            ControlSize::Sm,
                        )
                        .test_id("rule-match-input")
                        .flex_1(),
                    )
                    .child(ui_select(
                        action_items,
                        move || Some(SharedString::from(action_kind.get())),
                        move || {
                            SharedString::from(match action_kind.get().as_str() {
                                "newsletters" => t!("rules.action_newsletters"),
                                "receipts" => t!("rules.action_receipts"),
                                "flag" => t!("rules.action_flag"),
                                _ => t!("rules.action_vip"),
                            })
                        },
                        move || Some(SharedString::from(t!("rules.action_vip"))),
                        move |next: &Option<SharedString>| {
                            if let Some(id) = next {
                                action_kind.set(id.to_string());
                            }
                        },
                    ))
                    .child(
                        ui_button(
                            move || SharedString::from(t!("rules.add_rule")),
                            ButtonVariant::Primary,
                            ControlSize::Sm,
                            Some(UiIcon::Plus),
                            move || {
                                let name = rule_name.get_untracked();
                                let needle = match_text.get_untracked();
                                if name.trim().is_empty() || needle.trim().is_empty() {
                                    return;
                                }
                                let condition = match cond_kind.get_untracked().as_str() {
                                    "sender" => {
                                        RuleCondition::FromContains(needle.trim().to_owned())
                                    }
                                    "domain" => {
                                        RuleCondition::FromDomainEquals(needle.trim().to_owned())
                                    }
                                    _ => RuleCondition::SubjectContains(needle.trim().to_owned()),
                                };
                                let action = match action_kind.get_untracked().as_str() {
                                    "newsletters" => {
                                        RuleAction::SetStreamCategory(StreamCategory::Newsletters)
                                    }
                                    "receipts" => {
                                        RuleAction::SetStreamCategory(StreamCategory::Receipts)
                                    }
                                    "flag" => RuleAction::AddFlags(MessageFlags::FLAGGED),
                                    _ => RuleAction::SetStreamCategory(StreamCategory::Vip),
                                };

                                let mut list = store.rules.get_untracked();
                                let next_priority = (list.len() as i32 + 1) * 10;
                                list.push(Rule {
                                    id: RuleId::new(format!("rule-{}", Uuid::new_v4())),
                                    name: name.trim().to_owned(),
                                    enabled: true,
                                    priority: next_priority,
                                    match_mode: RuleMatchMode::All,
                                    conditions: vec![condition],
                                    actions: vec![action],
                                });
                                store.save_rules(list);
                                rule_name.set(String::new());
                                match_text.set(String::new());
                            },
                        )
                        .test_id("rule-add-btn"),
                    ),
            ),
        )
        .child(scroll().flex_1().child(view().gap_2().child(each(
            store.rules,
            |r| r.id.as_str().to_owned(),
            move |rule, _| {
                let id_toggle = rule.get_untracked().id;
                let id_delete = id_toggle.clone();
                ui_card().child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .child(
                                    text(move || rule.get().name)
                                        .text_sm()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(
                                    text(move || {
                                        let r = rule.get();
                                        t!(
                                            "rules.priority_summary",
                                            priority = r.priority.to_string(),
                                            mode = localized_match_mode(r.match_mode)
                                        )
                                    })
                                    .text_xs()
                                    .tabular_nums()
                                    .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(ui_switch(
                                    move || rule.get().enabled,
                                    move || Some(SharedString::from(rule.get().name)),
                                    move |on: &bool| {
                                        let mut list = store.rules.get_untracked();
                                        if let Some(target) =
                                            list.iter_mut().find(|r| r.id == id_toggle)
                                        {
                                            target.enabled = *on;
                                        }
                                        store.save_rules(list);
                                    },
                                ))
                                .child(ui_icon_button(
                                    UiIcon::Trash,
                                    move || Some(SharedString::from(t!("rules.delete_rule"))),
                                    ControlSize::Sm,
                                    || false,
                                    move || {
                                        let mut list = store.rules.get_untracked();
                                        list.retain(|r| r.id != id_delete);
                                        store.save_rules(list);
                                    },
                                )),
                        ),
                )
            },
        ))))
}
