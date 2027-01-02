//! Visual HTML Signature Builder for Settings -> Accounts.
//!
//! Lets users create, style, bind per-account/per-alias, preview, and manage rich HTML email
//! signatures effortlessly using NSH's pure-Rust ProseMirror/Tiptap WYSIWYG editor, one-click
//! starter templates, inline logo/image picker, and an optional raw HTML source toggle.

use ecclesiamail_core::RichToolbarStyle;
use nsh_base::rich_editor::view::{RichEditorChange, RichEditorSelection, rich_editor};
use nsh_base::{SelectItem, theme};
use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;
use uuid::Uuid;

use crate::composer::rich_html::{
    HtmlSignature, RichHtmlEditorHandle, SignatureTemplate, html_to_clean_plain_text,
    plain_text_to_html_fragment, rich_bubble_menu, rich_formatting_toolbar,
};
use crate::state::AppStore;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, ui_badge, ui_button, ui_card, ui_input,
    ui_select, ui_separator, ui_textarea,
};

fn guess_image_mime(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        _ => "image/png",
    }
}

/// Renders the complete Visual HTML Signature Builder card inside Settings -> Accounts.
pub fn html_signature_builder_card(store: AppStore) -> impl IntoElement {
    let initial_sigs = store.html_signatures.get_untracked();
    let initial_selected_id = initial_sigs
        .iter()
        .find(|s| s.is_default)
        .or_else(|| initial_sigs.first())
        .map(|s| s.id.clone())
        .unwrap_or_else(|| "sig-default".to_owned());

    let initial_sig = initial_sigs
        .iter()
        .find(|s| s.id == initial_selected_id)
        .cloned()
        .unwrap_or_else(|| {
            let legacy_plain = store.custom_signature_text.get_untracked();
            HtmlSignature {
                id: "sig-default".to_owned(),
                name: "Default".to_owned(),
                bound_email: None,
                html: if legacy_plain.trim().is_empty() {
                    SignatureTemplate::ModernMinimal
                        .build_html("EcclesiaMail User", &store.draft_from.get_untracked())
                } else {
                    plain_text_to_html_fragment(&legacy_plain)
                },
                plain: legacy_plain,
                is_default: true,
            }
        });

    let selected_id = signal(initial_sig.id.clone());
    let name_input = signal(initial_sig.name.clone());
    let bound_email_input = signal(initial_sig.bound_email.clone().unwrap_or_default());
    let html_source_input = signal(initial_sig.html.clone());
    let source_mode = signal(false);
    let rev = signal(0u64);

    let editor_handle = RichHtmlEditorHandle::from_html(&initial_sig.html);
    let preview_handle = RichHtmlEditorHandle::from_html(&initial_sig.html);

    let load_signature_into_editor = {
        let ed = editor_handle.clone();
        let prev = preview_handle.clone();
        move |sig: &HtmlSignature| {
            batch(|| {
                selected_id.set(sig.id.clone());
                name_input.set(sig.name.clone());
                bound_email_input.set(sig.bound_email.clone().unwrap_or_default());
                html_source_input.set(sig.html.clone());
            });
            ed.set_html(&sig.html);
            prev.set_html(&sig.html);
            rev.update(|n| *n += 1);
        }
    };

    let save_active_signature = {
        let ed = editor_handle.clone();
        let prev = preview_handle.clone();
        move || {
            let html = if source_mode.get_untracked() {
                let raw = html_source_input.get_untracked();
                ed.set_html(&raw);
                prev.set_html(&raw);
                raw
            } else {
                let serialized = ed.to_html();
                html_source_input.set(serialized.clone());
                prev.set_html(&serialized);
                serialized
            };
            let plain = html_to_clean_plain_text(&html);
            let id = selected_id.get_untracked();
            let clean_name = {
                let n = name_input.get_untracked();
                let trimmed = n.trim();
                if trimmed.is_empty() {
                    "Signature".to_owned()
                } else {
                    trimmed.to_owned()
                }
            };
            let bound = {
                let b = bound_email_input.get_untracked();
                let trimmed = b.trim();
                if trimmed.is_empty() || trimmed == "__all__" {
                    None
                } else {
                    Some(trimmed.to_ascii_lowercase())
                }
            };
            let is_default = store.html_signatures.with_untracked(|list| {
                list.iter()
                    .find(|s| s.id == id)
                    .map_or(list.is_empty(), |s| s.is_default)
            });
            store.upsert_html_signature(HtmlSignature {
                id,
                name: clean_name,
                bound_email: bound,
                html,
                plain,
                is_default,
            });
            rev.update(|n| *n += 1);
        }
    };

    let ed_for_logo = editor_handle.clone();
    let prev_for_logo = preview_handle.clone();

    let account_bind_items = computed(move || {
        let mut items = vec![SelectItem::new(
            "__all__",
            t!("signature.bind_all_accounts"),
        )];
        store.accounts.with(|accs| {
            for acc in accs {
                items.push(SelectItem::new(acc.email.clone(), acc.email.clone()));
            }
        });
        store.sidebar_aliases.with(|aliases| {
            for alias in aliases {
                if !items.iter().any(|it| it.value.as_ref() == alias.address) {
                    items.push(SelectItem::new(
                        alias.address.clone(),
                        alias.address.clone(),
                    ));
                }
            }
        });
        items
    });

    let load_for_chips = load_signature_into_editor.clone();
    let ed_for_new = editor_handle.clone();
    let prev_for_new = preview_handle.clone();
    let ed_for_tpl = editor_handle.clone();
    let prev_for_tpl = preview_handle.clone();
    let ed_for_toggle = editor_handle.clone();
    let prev_for_toggle = preview_handle.clone();
    let ed_for_view = editor_handle.clone();
    let prev_for_change = preview_handle.clone();
    let ed_for_change = editor_handle.clone();
    let ed_for_bubble = editor_handle.clone();

    ui_card()
        .test_id("html-signature-builder")
        .gap_3()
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
                            text(move || t!("signature.builder_title"))
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().card_foreground),
                        )
                        .child(
                            text(move || t!("signature.builder_desc"))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(
                    ui_button(
                        move || SharedString::from(t!("signature.new_btn")),
                        ButtonVariant::Outline,
                        ControlSize::Md,
                        Some(UiIcon::Plus),
                        move || {
                            let new_id = format!("sig-{}", Uuid::new_v4());
                            let from_email = store.draft_from.get_untracked();
                            let html = SignatureTemplate::ModernMinimal
                                .build_html("Your Name", &from_email);
                            let sig = HtmlSignature {
                                id: new_id,
                                name: t!("signature.untitled_name"),
                                bound_email: None,
                                plain: html_to_clean_plain_text(&html),
                                html,
                                is_default: false,
                            };
                            store.upsert_html_signature(sig.clone());
                            batch(|| {
                                selected_id.set(sig.id.clone());
                                name_input.set(sig.name.clone());
                                bound_email_input.set(String::new());
                                html_source_input.set(sig.html.clone());
                                source_mode.set(false);
                            });
                            ed_for_new.set_html(&sig.html);
                            prev_for_new.set_html(&sig.html);
                            rev.update(|n| *n += 1);
                        },
                    )
                    .test_id("signature-new-btn"),
                ),
        )
        // Saved signature selector chips.
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1p5()
                .child(each(
                    store.html_signatures,
                    |s| s.id.clone(),
                    move |sig_sig, _| {
                        let sig_id_check = sig_sig.get_untracked().id;
                        let load_fn = load_for_chips.clone();
                        let is_sel = computed(move || selected_id.get() == sig_id_check);
                        view()
                            .focusable(true)
                            .role(AccessibilityRole::Button)
                            .on_press(move || {
                                let s = sig_sig.get_untracked();
                                load_fn(&s);
                            })
                            .px_2p5()
                            .py_1()
                            .rounded(px(999.0))
                            .border_1()
                            .border_color(move || {
                                if is_sel.get() {
                                    theme().primary
                                } else {
                                    theme().border
                                }
                            })
                            .bg(move || {
                                if is_sel.get() {
                                    theme().primary.opacity(0.12)
                                } else {
                                    theme().muted.opacity(0.45)
                                }
                            })
                            .child(
                                text(move || {
                                    let s = sig_sig.get();
                                    if s.is_default {
                                        format!("{} *", s.name)
                                    } else {
                                        s.name
                                    }
                                })
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || {
                                    if is_sel.get() {
                                        theme().primary
                                    } else {
                                        theme().foreground
                                    }
                                }),
                            )
                    },
                )),
        )
        .child(ui_separator())
        // Signature Name + Account/Alias binding row.
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    ui_input(
                        name_input,
                        move || SharedString::from(t!("signature.name_placeholder")),
                        ControlSize::Md,
                    )
                    .flex_1()
                    .min_w(px(160.0))
                    .test_id("signature-name-input"),
                )
                .child(
                    ui_select(
                        account_bind_items,
                        move || {
                            let cur = bound_email_input.get();
                            if cur.trim().is_empty() {
                                Some(SharedString::from("__all__"))
                            } else {
                                Some(SharedString::from(cur))
                            }
                        },
                        move || {
                            let cur = bound_email_input.get();
                            if cur.trim().is_empty() || cur == "__all__" {
                                SharedString::from(t!("signature.bind_all_accounts"))
                            } else {
                                SharedString::from(cur)
                            }
                        },
                        move || Some(SharedString::from(t!("signature.bind_account_label"))),
                        move |next: &Option<SharedString>| {
                            if let Some(val) = next {
                                if val.as_ref() == "__all__" {
                                    bound_email_input.set(String::new());
                                } else {
                                    bound_email_input.set(val.to_string());
                                }
                            }
                        },
                    )
                    .min_w(px(200.0))
                    .test_id("signature-bind-select"),
                ),
        )
        // One-click starter templates + Visual / Raw HTML source toggle.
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
                        .flex_wrap()
                        .items_center()
                        .gap_1p5()
                        .child(
                            text(move || t!("signature.templates_label"))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                        .children(SignatureTemplate::ALL.into_iter().map(move |tpl| {
                            let ed = ed_for_tpl.clone();
                            let prev = prev_for_tpl.clone();
                            ui_button(
                                move || SharedString::from(t!(tpl.label_key())),
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(UiIcon::Sparkles),
                                move || {
                                    let email = {
                                        let b = bound_email_input.get_untracked();
                                        if b.trim().is_empty() {
                                            store.draft_from.get_untracked()
                                        } else {
                                            b
                                        }
                                    };
                                    let display_name = store.accounts.with_untracked(|accs| {
                                        accs.iter()
                                            .find(|a| a.email.eq_ignore_ascii_case(&email))
                                            .map(|a| a.display_name.clone())
                                            .unwrap_or_else(|| "Your Name".to_owned())
                                    });
                                    let html = tpl.build_html(&display_name, &email);
                                    html_source_input.set(html.clone());
                                    ed.set_html(&html);
                                    prev.set_html(&html);
                                    rev.update(|n| *n += 1);
                                },
                            )
                        })),
                )
                .child(
                    ui_button(
                        move || {
                            SharedString::from(if source_mode.get() {
                                t!("signature.mode_visual")
                            } else {
                                t!("signature.mode_html_source")
                            })
                        },
                        ButtonVariant::Ghost,
                        ControlSize::Md,
                        Some(UiIcon::Code),
                        move || {
                            let next = !source_mode.get_untracked();
                            if next {
                                let html = ed_for_toggle.to_html();
                                html_source_input.set(html);
                            } else {
                                let raw = html_source_input.get_untracked();
                                ed_for_toggle.set_html(&raw);
                                prev_for_toggle.set_html(&raw);
                            }
                            source_mode.set(next);
                            rev.update(|n| *n += 1);
                        },
                    )
                    .test_id("signature-html-source-toggle"),
                ),
        )
        // Visual WYSIWYG HTML editor OR raw HTML source textarea.
        .child(
            when(source_mode, move || {
                ui_textarea(
                    html_source_input,
                    move || SharedString::from(t!("signature.html_source_placeholder")),
                    150.0,
                )
                .test_id("signature-raw-html-input")
            })
            .otherwise(move || {
                let toolbar_ed = ed_for_view.clone();
                let view_session = ed_for_view.session();
                let on_chg_ed = ed_for_change.clone();
                let on_chg_prev = prev_for_change.clone();
                let bubble_ed = ed_for_bubble.clone();
                let logo_ed = ed_for_logo.clone();
                let logo_prev = prev_for_logo.clone();
                let has_selection = signal(false);
                let is_attached = move || {
                    store.rich_toolbar_style.get() == RichToolbarStyle::AttachedCard
                };
                view()
                    .gap(move || if is_attached() { px(0.0) } else { px(8.0) })
                    .rounded(move || if is_attached() { px(9.0) } else { px(0.0) })
                    .border_1()
                    .border_color(move || {
                        if is_attached() {
                            theme().input
                        } else {
                            theme().background.opacity(0.0)
                        }
                    })
                    .bg(move || {
                        if is_attached() {
                            theme().background
                        } else {
                            theme().background.opacity(0.0)
                        }
                    })
                    .child(rich_formatting_toolbar(
                        toolbar_ed,
                        store,
                        rev,
                        true,
                        move || {
                            let ed_bg = logo_ed.clone();
                            let prev_bg = logo_prev.clone();
                            spawn(async move {
                                if let Ok(paths) = file_dialog()
                                    .filter(FileFilter::new(
                                        "Images",
                                        ["png", "jpg", "jpeg", "gif", "webp"],
                                    ))
                                    .open_files()
                                    .await
                                    && let Some(path) = paths.first()
                                    && let Ok(bytes) = std::fs::read(path)
                                {
                                    let fname = path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("logo.png");
                                    let mime = guess_image_mime(fname);
                                    ed_bg.insert_image_bytes(mime, &bytes, fname);
                                    let html = ed_bg.to_html();
                                    html_source_input.set(html.clone());
                                    prev_bg.set_html(&html);
                                    rev.update(|n| *n += 1);
                                }
                            });
                        },
                    ))
                    .child(
                        view()
                            .w_full()
                            .min_w(px(0.0))
                            .h(px(140.0))
                            .rounded(move || if is_attached() { px(0.0) } else { px(8.0) })
                            .rounded_b(px(8.0))
                            .border_1()
                            .border_color(move || {
                                if is_attached() {
                                    theme().background.opacity(0.0)
                                } else {
                                    theme().input
                                }
                            })
                            .bg(move || theme().background)
                            .p_2p5()
                            .child(
                                rich_editor()
                                    .editor(Some(view_session))
                                    .placeholder(Some(SharedString::from(t!(
                                        "signature.visual_placeholder"
                                    ))))
                                    .accessibility_label(Some(SharedString::from(t!(
                                        "signature.builder_title"
                                    ))))
                                    .bubble_menu(rich_bubble_menu(
                                        bubble_ed,
                                        store,
                                        rev,
                                        has_selection,
                                    ))
                                    .on_change(move |_: &RichEditorChange| {
                                        let html = on_chg_ed.to_html();
                                        html_source_input.set(html.clone());
                                        on_chg_prev.set_html(&html);
                                        rev.update(|n| *n += 1);
                                    })
                                    .on_selection_change(move |sel: &RichEditorSelection| {
                                        has_selection.set(!sel.empty);
                                        rev.update(|n| *n += 1);
                                    })
                                    .flex_1(),
                            ),
                    )
            }),
        )
        // Live rendered signature preview card.
        .child(
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            text(move || t!("signature.live_preview_label"))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(ui_badge(
                            move || SharedString::from(t!("signature.html_ready_badge")),
                            BadgeTone::Encrypted,
                            Some(UiIcon::Sparkles),
                        )),
                )
                .child(
                    view()
                        .w_full()
                        .min_h(px(72.0))
                        .max_h(px(140.0))
                        .p_3()
                        .rounded(px(8.0))
                        .bg(move || theme().muted.opacity(0.32))
                        .border_1()
                        .border_color(move || theme().border.opacity(0.65))
                        .child(
                            rich_editor()
                                .editor(Some(preview_handle.session()))
                                .editable(false)
                                .flex_1(),
                        ),
                ),
        )
        // Actions: Set as Default, Delete, Save Signature.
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
                        .gap_1p5()
                        .child(ui_button(
                            move || SharedString::from(t!("signature.set_default_btn")),
                            ButtonVariant::Outline,
                            ControlSize::Md,
                            Some(UiIcon::Star),
                            move || {
                                store.set_default_html_signature(&selected_id.get_untracked());
                            },
                        ))
                        .child(when(
                            move || store.html_signatures.with(|list| list.len() > 1),
                            move || {
                                let load_for_del = load_signature_into_editor.clone();
                                ui_button(
                                    move || SharedString::from(t!("signature.delete_btn")),
                                    ButtonVariant::Ghost,
                                    ControlSize::Md,
                                    Some(UiIcon::Trash),
                                    move || {
                                        let id = selected_id.get_untracked();
                                        store.delete_html_signature(&id);
                                        if let Some(first) =
                                            store.html_signatures.with_untracked(|l| l.first().cloned())
                                        {
                                            load_for_del(&first);
                                        }
                                    },
                                )
                            },
                        )),
                )
                .child(
                    ui_button(
                        move || SharedString::from(t!("signature.save_btn")),
                        ButtonVariant::Primary,
                        ControlSize::Md,
                        Some(UiIcon::Save),
                        save_active_signature,
                    )
                    .test_id("signature-save-btn"),
                ),
        )
}
