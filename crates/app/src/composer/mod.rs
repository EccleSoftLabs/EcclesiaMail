//! Native pure-Rust Markdown/Rich Composer supporting non-blocking docked composition (with
//! minimize/restore and pop-out modal mode), recipient autocomplete, misspelled domain warnings,
//! per-recipient end-to-end encryption indicators, inline missing-attachment warnings,
//! collapsible `Cc`/`Bcc` fields, `/` slash commands, multi-alias From & signature selector,
//! native file attachment picker, draft auto-save, Send Later presets menu, and 5-60s Undo-Send.

pub mod rich_html;
pub mod signature_builder;
pub mod slash;

use std::time::Duration;

use base64::Engine as _;
use ecclesiamail_core::{
    DraftAttachment, LintCode, LintError, ProviderBrand, ProviderKind, RichToolbarStyle,
    build_and_lint_rfc5322,
};
use nsh_base::rich_editor::view::{
    RichEditorChange, RichEditorPastedFiles, RichEditorSelection, rich_editor,
};
use nsh_base::{SelectItem, theme};
use nsh_core::file_dialog::FileFilter;
use nsh_core::picker::PickedStatus;
use nsh_core::prelude::*;

use crate::composer::rich_html::{
    RichHtmlEditorHandle, plain_text_to_html_fragment, rich_bubble_menu, rich_formatting_toolbar,
};
use crate::composer::slash::slash_command_bar;
use crate::state::{AppStore, SignaturePreset};
use crate::theme::warning;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DIALOG_CORNER_RADIUS, DialogPlacement, UiIcon,
    dialog_body, dialog_card, dialog_close_button, dialog_header, dismissible_dialog, icon,
    provider_logo, ui_badge, ui_button, ui_icon_button, ui_input, ui_input_spellcheck, ui_menu,
    ui_menu_item, ui_menu_separator, ui_select, ui_separator, ui_textarea,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveLintStatus {
    has_missing_attachment: bool,
    missing_recipient: bool,
}

/// Renders the lazy-mounted Composer when `store.composer_open` is `true`, either as a
/// non-blocking bottom-right docked panel (with minimized pill state) or as a centered
/// pop-out dialog, auto-saving any non-empty unsent draft into `VaultPool` `Drafts` on close.
pub fn composer_modal(store: AppStore) -> impl IntoElement {
    let close_autosave = move || store.close_composer_autosave();

    dynamic(move || {
        let docked = store.composer_docked.get();
        let minimized = store.composer_minimized.get();

        if docked && minimized {
            return view()
                .test_id("composer-minimized-bar")
                .absolute()
                .bottom(px(16.0))
                .end(px(20.0))
                .z_index(40)
                .w(px(300.0))
                .max_w(relative(1.0))
                .px_3()
                .py_2()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .rounded(px(12.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().popover)
                .border_1()
                .border_color(move || theme().border)
                .shadow_lg()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::Compose, 18.0, move || theme().primary))
                        .child(
                            text(move || {
                                let subj = store.draft_subject.get();
                                if subj.trim().is_empty() {
                                    t!("composer.title")
                                } else {
                                    subj
                                }
                            })
                            .flex_1()
                            .number_of_lines(1)
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(move || theme().popover_foreground),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            ui_icon_button(
                                UiIcon::Maximize,
                                move || Some(SharedString::from(t!("composer.pop_out"))),
                                ControlSize::Sm,
                                || false,
                                move || store.composer_minimized.set(false),
                            )
                            .test_id("composer-restore-btn"),
                        )
                        .child(ui_icon_button(
                            UiIcon::Close,
                            move || Some(SharedString::from(t!("viewport.close"))),
                            ControlSize::Sm,
                            || false,
                            close_autosave,
                        )),
                )
                .into_element();
        }

        if docked {
            return view()
                .absolute()
                .bottom(px(16.0))
                .end(px(20.0))
                .z_index(40)
                .w(px(560.0))
                .max_w(relative(1.0))
                .overflow_hidden()
                .rounded(px(DIALOG_CORNER_RADIUS))
                .border_curve(BorderCurve::Circular)
                .bg(move || theme().popover)
                .border_1()
                .border_color(move || theme().border)
                .shadow_lg()
                .child(composer_surface(store, close_autosave, true))
                .into_element();
        }

        dismissible_dialog(
            t!("composer.title"),
            DialogPlacement::Centered { top: px(32.0) },
            close_autosave,
            dialog_card(composer_surface(store, close_autosave, false)),
        )
    })
}

fn format_lint_error(err: &LintError) -> String {
    if matches!(err, LintError::MissingRecipients) {
        t!("composer.lint_missing_recipient")
    } else if matches!(
        err,
        LintError::InvalidFromAddress(_) | LintError::InvalidRecipientAddress(_)
    ) {
        t!("composer.lint_invalid_address")
    } else if matches!(err, LintError::HeaderInjection(_)) {
        t!("composer.lint_header_injection")
    } else {
        t!("composer.lint_generic", detail = err.to_string())
    }
}

fn classify_recipients_encryption_with_keys(
    to: &str,
    cc: &str,
    bcc: &str,
    has_key: impl Fn(&str) -> bool,
) -> Option<bool> {
    let mut saw_recipient = false;
    for raw in [to, cc, bcc] {
        for entry in raw.split([',', ';']) {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let email = if let (Some(open), Some(close)) = (trimmed.find('<'), trimmed.rfind('>'))
                && open + 1 < close
            {
                trimmed[open + 1..close].trim()
            } else {
                trimmed
            };
            let Some((_, domain)) = email.split_once('@') else {
                continue;
            };
            let domain_lower = domain.trim().to_ascii_lowercase();
            if domain_lower.is_empty() || !domain_lower.contains('.') {
                continue;
            }
            saw_recipient = true;
            if !has_key(email) {
                return Some(false);
            }
        }
    }
    saw_recipient.then_some(true)
}

fn replace_active_recipient_token(current: &str, chosen_email: &str) -> String {
    if let Some(idx) = current.rfind([',', ';']) {
        let prefix = current[..=idx].trim_end();
        format!("{prefix} {chosen_email}")
    } else {
        chosen_email.to_owned()
    }
}

fn split_completed_recipients(raw: &str) -> Vec<String> {
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| s.contains('@') && s.contains('.'))
        .map(str::to_owned)
        .collect()
}

fn remove_recipient_entry(raw: &str, target: &str) -> String {
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(target))
        .collect::<Vec<_>>()
        .join(", ")
}

fn replace_domain_typo(current: &str, typed: &str, suggested: &str) -> String {
    let lower_cur = current.to_ascii_lowercase();
    let lower_typed = typed.to_ascii_lowercase();
    if let Some(pos) = lower_cur.find(&lower_typed)
        && current.is_char_boundary(pos)
        && current.is_char_boundary(pos + typed.len())
    {
        let mut out = String::with_capacity(current.len() + suggested.len());
        out.push_str(&current[..pos]);
        out.push_str(suggested);
        out.push_str(&current[pos + typed.len()..]);
        return out;
    }
    current.replace(typed, suggested)
}

const MAX_DROPPED_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

/// Decodes a `data:image/...;base64,...` or `file://` clipboard image URL into `(filename, mime, bytes)`.
fn decode_clipboard_image_url(raw_url: &str) -> Option<(String, String, Vec<u8>)> {
    let trimmed = raw_url.trim();
    if let Some(rest) = trimmed.strip_prefix("data:")
        && let Some((meta, payload)) = rest.split_once(";base64,")
    {
        let mime = meta.trim().to_ascii_lowercase();
        let ext = match mime.as_str() {
            "image/jpeg" | "image/jpg" => "jpg",
            "image/gif" => "gif",
            "image/webp" => "webp",
            _ => "png",
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(payload.trim())
            .ok()?;
        if !bytes.is_empty() && bytes.len() <= MAX_DROPPED_ATTACHMENT_BYTES {
            return Some((format!("clipboard-image.{ext}"), mime, bytes));
        }
        return None;
    }
    if let Ok(parsed) = url::Url::parse(trimmed)
        && parsed.scheme().eq_ignore_ascii_case("file")
        && let Ok(path) = parsed.to_file_path()
        && let Ok(meta) = std::fs::metadata(&path)
        && meta.is_file()
        && meta.len() > 0
        && meta.len() <= MAX_DROPPED_ATTACHMENT_BYTES as u64
        && let Ok(bytes) = std::fs::read(&path)
    {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("clipboard-image.png")
            .to_owned();
        let mime = guess_mime_from_ext(&fname);
        return Some((fname, mime, bytes));
    }
    None
}

/// Attaches files dragged onto the Composer, supporting both NSH 0.12 Windows OLE promised files
/// (`ev.files`) and standard Explorer/Finder `file://` drops (`ev.uris`, read off the UI thread).
fn attach_dropped_files(store: AppStore, ev: &FileDropEvent) {
    let mut immediate_count = 0usize;
    for promised in &ev.files {
        if promised.status == PickedStatus::Read
            && !promised.data.is_empty()
            && promised.data.len() <= MAX_DROPPED_ATTACHMENT_BYTES
        {
            let filename = if promised.name.trim().is_empty() {
                "attachment.bin".to_owned()
            } else {
                promised.name.clone()
            };
            let content_type = if promised.mime.trim().is_empty() {
                guess_mime_from_ext(&filename)
            } else {
                promised.mime.clone()
            };
            store.draft_attachments.update(|list| {
                list.push(DraftAttachment {
                    filename,
                    content_type,
                    bytes: promised.data.to_vec(),
                });
            });
            immediate_count += 1;
        }
    }
    if immediate_count > 0 {
        store.toasts.push(
            t!(
                "composer.dropped_files_toast",
                count = immediate_count.to_string()
            ),
            Duration::from_secs(3),
        );
    }

    let paths: Vec<std::path::PathBuf> = ev
        .uris
        .iter()
        .filter_map(|raw| url::Url::parse(raw).ok()?.to_file_path().ok())
        .collect();
    if paths.is_empty() {
        return;
    }

    let (tx, rx) = tokio::sync::oneshot::channel::<Vec<DraftAttachment>>();
    let _ = std::thread::Builder::new()
        .name("ecclesiamail-drop-read".to_owned())
        .spawn(move || {
            let mut out = Vec::with_capacity(paths.len());
            for path in paths {
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                if !meta.is_file()
                    || meta.len() == 0
                    || meta.len() > MAX_DROPPED_ATTACHMENT_BYTES as u64
                {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&path) {
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("attachment.bin")
                        .to_owned();
                    let content_type = guess_mime_from_ext(&filename);
                    out.push(DraftAttachment {
                        filename,
                        content_type,
                        bytes,
                    });
                }
            }
            let _ = tx.send(out);
        });

    spawn(async move {
        if let Ok(loaded) = rx.await
            && !loaded.is_empty()
        {
            let count = loaded.len();
            store.draft_attachments.update(|list| list.extend(loaded));
            store.toasts.push(
                t!("composer.dropped_files_toast", count = count.to_string()),
                Duration::from_secs(3),
            );
        }
    });
}

fn attach_files_dialog(store: AppStore) {
    spawn(async move {
        if let Ok(paths) = file_dialog().open_files().await {
            for path in paths {
                if let Ok(bytes) = std::fs::read(&path) {
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("attachment.bin")
                        .to_owned();
                    let content_type = guess_mime_from_ext(&filename);
                    store.draft_attachments.update(|list| {
                        list.push(DraftAttachment {
                            filename,
                            content_type,
                            bytes,
                        });
                    });
                }
            }
        }
    });
}

fn composer_surface(
    store: AppStore,
    close_autosave: impl Fn() + Copy + 'static,
    docked: bool,
) -> View {
    let slash_open = signal(false);
    // Pure-Rust WYSIWYG Rich HTML mode is ON by default on desktop; headless tests keep textarea.
    let rich_mode = signal(data_dir().is_some());
    let rich_rev = signal(0u64);
    let initial_html = {
        let h = store.draft_html.get_untracked();
        if h.trim().is_empty() {
            plain_text_to_html_fragment(&store.draft_body.get_untracked())
        } else {
            h
        }
    };
    let rich_handle = RichHtmlEditorHandle::from_html(&initial_html);
    let show_cc_bcc = signal(
        !store.draft_cc.with_untracked(String::is_empty)
            || !store.draft_bcc.with_untracked(String::is_empty),
    );
    let send_error = signal(None::<SharedString>);

    let rich_handle_for_img = rich_handle.clone();

    let lint_status = computed(move || {
        let _from = store.draft_from.get();
        let _to = store.draft_to.get();
        let _cc = store.draft_cc.get();
        let _bcc = store.draft_bcc.get();
        let _subject = store.draft_subject.get();
        let _body = store.draft_body.get();
        let _atts = store.draft_attachments.get();

        let draft = store.current_composed_draft();
        match build_and_lint_rfc5322(&draft) {
            Ok(linted) => {
                let has_missing_attachment = linted
                    .warnings
                    .iter()
                    .any(|w| w.code == LintCode::ForgottenAttachmentMention);
                LiveLintStatus {
                    has_missing_attachment,
                    missing_recipient: false,
                }
            }
            Err(_) => {
                let body_lower = store.draft_body.with(|b| b.to_ascii_lowercase());
                let mentions_att = store.draft_attachments.with(Vec::is_empty)
                    && (body_lower.contains("attached") || body_lower.contains("attachment"));
                LiveLintStatus {
                    has_missing_attachment: mentions_att,
                    missing_recipient: true,
                }
            }
        }
    });

    let from_items: Vec<SelectItem> = store.accounts.with_untracked(|accs| {
        let mut items: Vec<SelectItem> = accs
            .iter()
            .map(|a| SelectItem::new(a.email.clone(), a.email.clone()))
            .collect();
        if items.is_empty() {
            items.push(SelectItem::new(
                "me@ecclesiamail.local",
                "me@ecclesiamail.local",
            ));
        }
        store.sidebar_aliases.with_untracked(|aliases| {
            for alias in aliases {
                if !items
                    .iter()
                    .any(|it| it.value.eq_ignore_ascii_case(&alias.address))
                {
                    items.push(SelectItem::new(
                        alias.address.clone(),
                        alias.address.clone(),
                    ));
                }
            }
        });
        if !items.iter().any(|it| {
            it.value
                .eq_ignore_ascii_case("alias+work@ecclesiamail.local")
        }) {
            items.push(SelectItem::new(
                "alias+work@ecclesiamail.local",
                "alias+work@ecclesiamail.local",
            ));
        }
        items
    });

    let sig_items = computed(move || {
        let mut items: Vec<SelectItem> = Vec::new();
        store.html_signatures.with(|list| {
            if !list.is_empty() {
                items.push(SelectItem::new("__auto__", t!("signature.composer_auto")));
                for sig in list {
                    items.push(SelectItem::new(
                        format!("html:{}", sig.id),
                        sig.name.clone(),
                    ));
                }
                items.push(SelectItem::new("__none__", t!("composer.signature_none")));
            }
        });
        if items.is_empty() {
            for s in SignaturePreset::ALL {
                items.push(SelectItem::new(s.id(), t!(s.label_key())));
            }
        }
        items
    });

    let rich_handle_for_toggle = rich_handle.clone();
    let rich_handle_for_view = rich_handle.clone();
    let rich_handle_for_change = rich_handle.clone();
    let rich_handle_for_paste = rich_handle.clone();
    let rich_handle_for_clip_btn = rich_handle.clone();
    let rich_handle_for_bubble = rich_handle.clone();
    let rich_handle_for_discard = rich_handle;
    let file_drag_active = signal(false);

    let base = if docked {
        view().w_full().min_w(px(0.0)).relative()
    } else {
        view()
            .w(px(680.0))
            .max_w(relative(1.0))
            .min_w(px(0.0))
            .relative()
    };

    base.test_id("composer-modal")
        .bg(move || theme().popover)
        .outline(px(2.0))
        .outline_color(move || {
            if file_drag_active.get() {
                theme().primary
            } else {
                theme().background.opacity(0.0)
            }
        })
        .on_file_drag_enter(move |_: &FileDragEvent| file_drag_active.set(true))
        .on_file_drag_leave(move |_: &()| file_drag_active.set(false))
        .on_file_drop(move |ev: &FileDropEvent| {
            file_drag_active.set(false);
            attach_dropped_files(store, ev);
        })
        .child(dialog_close_button(close_autosave))
        .child(
            dialog_header(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(icon(UiIcon::Compose, 19.0, move || theme().primary))
                    .child(
                        text(move || t!("composer.title"))
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || theme().popover_foreground),
                    ),
            )
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .child(when(
                        move || {
                            let st = lint_status.get();
                            !st.has_missing_attachment && !st.missing_recipient
                        },
                        move || {
                            ui_badge(
                                move || SharedString::from(t!("composer.lint_clean")),
                                BadgeTone::Success,
                                Some(UiIcon::ShieldCheck),
                            )
                            .test_id("linter-clean-badge")
                        },
                    ))
                    .child(ui_button(
                        move || {
                            SharedString::from(if rich_mode.get() {
                                t!("composer.mode_markdown")
                            } else {
                                t!("composer.mode_rich")
                            })
                        },
                        ButtonVariant::Ghost,
                        ControlSize::Sm,
                        None,
                        move || {
                            let next = !rich_mode.get_untracked();
                            if next {
                                let html = store.draft_html.get_untracked();
                                if html.trim().is_empty() {
                                    rich_handle_for_toggle
                                        .set_plain_text(&store.draft_body.get_untracked());
                                } else {
                                    rich_handle_for_toggle.set_html(&html);
                                }
                            } else {
                                store.draft_html.set(rich_handle_for_toggle.to_html());
                                store.draft_body.set(rich_handle_for_toggle.to_plain_text());
                            }
                            rich_mode.set(next);
                            rich_rev.update(|n| *n += 1);
                        },
                    ))
                    .child(
                        ui_icon_button(
                            UiIcon::Minimize,
                            move || Some(SharedString::from(t!("composer.minimize"))),
                            ControlSize::Sm,
                            || false,
                            move || {
                                batch(|| {
                                    store.composer_docked.set(true);
                                    store.composer_minimized.set(true);
                                });
                            },
                        )
                        .test_id("composer-minimize-btn"),
                    )
                    .child(
                        ui_icon_button(
                            UiIcon::Maximize,
                            move || {
                                Some(SharedString::from(if docked {
                                    t!("composer.pop_out")
                                } else {
                                    t!("composer.dock")
                                }))
                            },
                            ControlSize::Sm,
                            move || !docked,
                            move || {
                                batch(|| {
                                    store.composer_docked.set(!docked);
                                    store.composer_minimized.set(false);
                                });
                            },
                        )
                        .test_id("composer-dock-toggle-btn"),
                    ),
            ),
        )
        .child(ui_separator())
        .child(
            dialog_body()
                .gap_2p5()
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            text(move || t!("composer.from"))
                                .w(px(56.0))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                .child(dynamic(move || {
                    let from_addr = store.draft_from.get();
                    let matched_provider = store.accounts.with(|accs| {
                        accs.iter()
                            .find(|a| a.email.eq_ignore_ascii_case(&from_addr))
                            .map_or(ProviderKind::LocalOnly, |a| a.provider)
                    });
                    let brand = ProviderBrand::detect(&from_addr, matched_provider);
                    provider_logo(brand, 20.0).into_element()
                }))
                .child(ui_select(
                    from_items,
                    move || Some(SharedString::from(store.draft_from.get())),
                    move || SharedString::from(store.draft_from.get()),
                    move || Some(SharedString::from(t!("composer.from"))),
                    move |next: &Option<SharedString>| {
                        if let Some(addr) = next {
                            store.draft_from.set(addr.to_string());
                        }
                    },
                ))
                .child(ui_select(
                    sig_items,
                    move || {
                        if store.html_signatures.with(|l| !l.is_empty()) {
                            match store.draft_selected_signature_id.get() {
                                None => Some(SharedString::from("__auto__")),
                                Some(id) if id == "__none__" => {
                                    Some(SharedString::from("__none__"))
                                }
                                Some(id) => Some(SharedString::from(format!("html:{id}"))),
                            }
                        } else {
                            Some(SharedString::from(store.draft_signature.get().id()))
                        }
                    },
                    move || {
                        if store.html_signatures.with(|l| !l.is_empty()) {
                            match store.draft_selected_signature_id.get() {
                                None => SharedString::from(t!("signature.composer_auto")),
                                Some(ref id) if id == "__none__" => {
                                    SharedString::from(t!("composer.signature_none"))
                                }
                                Some(ref id) => store.html_signatures.with(|list| {
                                    list.iter()
                                        .find(|s| &s.id == id)
                                        .map(|s| SharedString::from(s.name.clone()))
                                        .unwrap_or_else(|| {
                                            SharedString::from(t!("signature.composer_auto"))
                                        })
                                }),
                            }
                        } else {
                            SharedString::from(t!(store.draft_signature.get().label_key()))
                        }
                    },
                    move || Some(SharedString::from(t!("composer.signature_default"))),
                    move |next: &Option<SharedString>| {
                        if let Some(val) = next {
                            let raw = val.as_ref();
                            if raw == "__auto__" {
                                store.draft_selected_signature_id.set(None);
                                store.draft_signature.set(SignaturePreset::Standard);
                            } else if raw == "__none__" {
                                store
                                    .draft_selected_signature_id
                                    .set(Some("__none__".to_owned()));
                                store.draft_signature.set(SignaturePreset::None);
                            } else if let Some(sig_id) = raw.strip_prefix("html:") {
                                store
                                    .draft_selected_signature_id
                                    .set(Some(sig_id.to_owned()));
                                store.draft_signature.set(SignaturePreset::Standard);
                            } else {
                                store.draft_selected_signature_id.set(None);
                                store.draft_signature.set(SignaturePreset::from_id(raw));
                            }
                        }
                    },
                )),
        )
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    text(move || t!("composer.to"))
                        .w(px(56.0))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(
                    ui_input(
                        store.draft_to,
                        move || SharedString::from(t!("composer.to_placeholder")),
                        ControlSize::Md,
                    )
                    .test_id("composer-to-input")
                    .flex_1()
                    .min_w(px(0.0)),
                )
                .child(dynamic(move || {
                    let to = store.draft_to.get();
                    let cc = store.draft_cc.get();
                    let bcc = store.draft_bcc.get();
                    let is_sealed = store.draft_protected_passphrase.with(Option::is_some);
                    match classify_recipients_encryption_with_keys(&to, &cc, &bcc, |addr| {
                        store.has_verified_e2ee_key(addr)
                    }) {
                        Some(true) => ui_badge(
                            move || SharedString::from(t!("composer.encryption_private")),
                            BadgeTone::Encrypted,
                            Some(UiIcon::Lock),
                        )
                        .test_id("composer-encryption-badge")
                        .into_element(),
                        Some(false) => view()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                ui_badge(
                                    move || SharedString::from(t!("composer.encryption_standard")),
                                    BadgeTone::Neutral,
                                    Some(UiIcon::ShieldCheck),
                                )
                                .test_id("composer-encryption-badge"),
                            )
                            .child(
                                ui_button(
                                    move || {
                                        SharedString::from(
                                            if store
                                                .draft_protected_passphrase
                                                .with(Option::is_some)
                                            {
                                                t!("composer.protected_link_active")
                                            } else {
                                                t!("composer.protected_link")
                                            },
                                        )
                                    },
                                    if is_sealed {
                                        ButtonVariant::Secondary
                                    } else {
                                        ButtonVariant::Outline
                                    },
                                    ControlSize::Md,
                                    Some(UiIcon::Lock),
                                    move || {
                                        if let Err(err) = store.seal_draft_with_passphrase() {
                                            send_error.set(Some(SharedString::from(err)));
                                        }
                                    },
                                )
                                .test_id("composer-protected-link-btn"),
                            )
                            .into_element(),
                        None => view().into_element(),
                    }
                }))
                .child(
                    ui_button(
                        move || SharedString::from(t!("composer.cc_bcc_toggle")),
                        ButtonVariant::Ghost,
                        ControlSize::Md,
                        None,
                        move || show_cc_bcc.update(|v| *v = !*v),
                    )
                    .test_id("composer-cc-bcc-toggle"),
                ),
        )
        .child(recipient_chips_row(store))
        .child(recipient_autocomplete_row(store))
        .child(domain_typo_warning_bar(store))
        .child(when(show_cc_bcc, move || {
            view()
                .w_full()
                .min_w(px(0.0))
                .gap_2()
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text(move || t!("composer.cc"))
                                .w(px(56.0))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(
                            ui_input(
                                store.draft_cc,
                                move || SharedString::from(t!("composer.cc_placeholder")),
                                ControlSize::Md,
                            )
                            .test_id("composer-cc-input")
                            .flex_1()
                            .min_w(px(0.0)),
                        ),
                )
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text(move || t!("composer.bcc"))
                                .w(px(56.0))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(
                            ui_input(
                                store.draft_bcc,
                                move || SharedString::from(t!("composer.bcc_placeholder")),
                                ControlSize::Md,
                            )
                            .test_id("composer-bcc-input")
                            .flex_1()
                            .min_w(px(0.0)),
                        ),
                )
        }))
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    text(move || t!("composer.subject"))
                        .w(px(56.0))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(
                    ui_input_spellcheck(
                        store.draft_subject,
                        move || SharedString::from(t!("composer.subject_placeholder")),
                        ControlSize::Md,
                    )
                    .test_id("composer-subject-input")
                    .flex_1()
                    .min_w(px(0.0)),
                ),
        )
        // Display one-time passphrase when the draft has been encrypted with Argon2id + XChaCha20.
        .child(when(
            move || store.draft_protected_passphrase.with(Option::is_some),
            move || {
                view()
                    .test_id("composer-protected-passphrase-bar")
                    .w_full()
                    .min_w(px(0.0))
                    .px_3()
                    .py_2()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .rounded(px(8.0))
                    .bg(move || theme().accent)
                    .border_1()
                    .border_color(move || theme().border)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .gap_0p5()
                            .child(
                                text(move || t!("composer.protected_passphrase_label"))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().foreground),
                            )
                            .child(
                                text(move || {
                                    store
                                        .draft_protected_passphrase
                                        .get()
                                        .unwrap_or_default()
                                })
                                .selectable(true)
                                .font_family("JetBrains Mono, Consolas, monospace")
                                .text_xs()
                                .text_color(move || theme().primary),
                            ),
                    )
                    .child(ui_button(
                        move || SharedString::from(t!("composer.protected_copy_passphrase")),
                        ButtonVariant::Secondary,
                        ControlSize::Sm,
                        Some(UiIcon::Copy),
                        move || {
                            if let Some(pass) = store.draft_protected_passphrase.get_untracked() {
                                let pass_str = pass.to_string();
                                spawn(async move {
                                    let _ = set_clipboard_text(pass_str).await;
                                });
                                store
                                    .toasts
                                    .push(t!("url_hover.copied"), Duration::from_secs(3));
                            }
                        },
                    ))
            },
        ))
        // Inline missing-attachment warning placed directly above the message body where the user types.
        .child(when(
            move || lint_status.get().has_missing_attachment,
            move || {
                view()
                    .test_id("linter-missing-attachment-badge")
                    .w_full()
                    .min_w(px(0.0))
                    .px_3()
                    .py_1p5()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .rounded(px(8.0))
                    .bg(move || warning().opacity(0.14))
                    .border_1()
                    .border_color(warning)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(icon(UiIcon::AlertTriangle, 18.0, warning))
                            .child(
                                text(move || t!("composer.lint_missing_attachment"))
                                    .flex_1()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().foreground),
                            ),
                    )
                    .child(ui_button(
                        move || SharedString::from(t!("composer.attach")),
                        ButtonVariant::Secondary,
                        ControlSize::Sm,
                        Some(UiIcon::Paperclip),
                        move || attach_files_dialog(store),
                    ))
            },
        ))
        .child(
            when(rich_mode, move || {
                let toolbar_ed = rich_handle_for_view.clone();
                let view_session = rich_handle_for_view.session();
                let chg_ed = rich_handle_for_change.clone();
                let paste_ed = rich_handle_for_paste.clone();
                let bubble_ed = rich_handle_for_bubble.clone();
                let img_ed = rich_handle_for_img.clone();
                let has_selection = signal(false);
                let is_attached = move || {
                    store.rich_toolbar_style.get() == RichToolbarStyle::AttachedCard
                };
                view()
                    .w_full()
                    .min_w(px(0.0))
                    .gap(move || if is_attached() { px(0.0) } else { px(8.0) })
                    .rounded(move || if is_attached() { px(10.0) } else { px(0.0) })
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
                        rich_rev,
                        docked,
                        move || {
                            let ed_bg = img_ed.clone();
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
                                        .unwrap_or("image.png");
                                    let mime = guess_mime_from_ext(fname);
                                    ed_bg.insert_image_bytes(&mime, &bytes, fname);
                                    store.draft_html.set(ed_bg.to_html());
                                    store.draft_body.set(ed_bg.to_plain_text());
                                    rich_rev.update(|n| *n += 1);
                                }
                            });
                        },
                    ))
                    .child(
                        view()
                            .w_full()
                            .min_w(px(0.0))
                            .h(px(if docked { 200.0 } else { 260.0 }))
                            .rounded(move || if is_attached() { px(0.0) } else { px(10.0) })
                            .rounded_b(px(10.0))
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
                                    .test_id("composer-body-input")
                                    .editor(Some(view_session))
                                    .placeholder(Some(SharedString::from(t!(
                                        "composer.body_placeholder"
                                    ))))
                                    .accessibility_label(Some(SharedString::from(t!(
                                        "composer.title"
                                    ))))
                                    .auto_correct(true)
                                    .bubble_menu(rich_bubble_menu(
                                        bubble_ed,
                                        store,
                                        rich_rev,
                                        has_selection,
                                    ))
                                    .on_change(move |_: &RichEditorChange| {
                                        store.draft_html.set(chg_ed.to_html());
                                        store.draft_body.set(chg_ed.to_plain_text());
                                        rich_rev.update(|n| *n += 1);
                                    })
                                    .on_selection_change(move |sel: &RichEditorSelection| {
                                        has_selection.set(!sel.empty);
                                        rich_rev.update(|n| *n += 1);
                                    })
                                    .on_paste_files(move |pasted: &RichEditorPastedFiles| {
                                        let mut changed = false;
                                        for file in &pasted.files {
                                            if file.mime.starts_with("image/")
                                                && !file.data.is_empty()
                                            {
                                                paste_ed.insert_image_bytes(
                                                    &file.mime, &file.data, &file.name,
                                                );
                                                changed = true;
                                            } else if !file.data.is_empty() {
                                                store.draft_attachments.update(|list| {
                                                    list.push(DraftAttachment {
                                                        filename: file.name.clone(),
                                                        content_type: file.mime.clone(),
                                                        bytes: file.data.clone(),
                                                    });
                                                });
                                            }
                                        }
                                        if changed {
                                            store.draft_html.set(paste_ed.to_html());
                                            store.draft_body.set(paste_ed.to_plain_text());
                                            rich_rev.update(|n| *n += 1);
                                        }
                                    })
                                    .flex_1(),
                            ),
                    )
            })
            .otherwise(move || {
                ui_textarea(
                    store.draft_body,
                    move || SharedString::from(t!("composer.body_placeholder")),
                    if docked { 200.0 } else { 260.0 },
                )
                .test_id("composer-body-input")
            }),
        )
        .child(attachment_chips_row(store))
        .child(slash_command_bar(store, slash_open))
        .child(when(
            move || {
                !store.draft_attachments.with(Vec::is_empty)
                    || store.draft_send_later.with(Option::is_some)
            },
            move || {
                view()
                    .w_full()
                    .min_w(px(0.0))
                    .flex_row()
                    .items_center()
                    .justify_end()
                    .flex_wrap()
                    .gap_1p5()
                    .child(when(
                        move || !store.draft_attachments.with(Vec::is_empty),
                        move || {
                            ui_badge(
                                move || {
                                    SharedString::from(t!(
                                        "composer.attached_count",
                                        count =
                                            store.draft_attachments.with(Vec::len).to_string()
                                    ))
                                },
                                BadgeTone::Neutral,
                                Some(UiIcon::Paperclip),
                            )
                        },
                    ))
                    .child(when(
                        move || store.draft_send_later.with(Option::is_some),
                        move || {
                            ui_badge(
                                move || store.draft_send_later.get().unwrap_or_default(),
                                BadgeTone::Encrypted,
                                Some(UiIcon::Clock),
                            )
                        },
                    ))
            },
        ))
        .child(when(
            move || send_error.with(Option::is_some),
            move || {
                text(move || send_error.get().unwrap_or_default())
                    .text_xs()
                    .text_color(move || theme().destructive)
            },
        ))
        .child(ui_separator())
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .min_w(px(0.0))
                        .gap_1p5()
                        .child(
                            ui_button(
                                move || SharedString::from(t!("composer.slash_title")),
                                ButtonVariant::Ghost,
                                ControlSize::Md,
                                Some(UiIcon::Sparkles),
                                move || slash_open.update(|v| *v = !*v),
                            )
                            .test_id("composer-slash-toggle"),
                        )
                        .child(ui_button(
                            move || SharedString::from(t!("composer.attach")),
                            ButtonVariant::Ghost,
                            ControlSize::Md,
                            Some(UiIcon::Paperclip),
                            move || attach_files_dialog(store),
                        ))
                        .child(
                            ui_icon_button(
                                UiIcon::Copy,
                                move || Some(SharedString::from(t!("composer.paste_image"))),
                                ControlSize::Md,
                                || false,
                                move || {
                                    let ed = rich_handle_for_clip_btn.clone();
                                    spawn(async move {
                                        if let Some(clip) = clipboard_image().await
                                            && let Some((fname, mime, bytes)) =
                                                decode_clipboard_image_url(&clip.url)
                                        {
                                            if rich_mode.get_untracked() {
                                                ed.insert_image_bytes(&mime, &bytes, &fname);
                                                store.draft_html.set(ed.to_html());
                                                store.draft_body.set(ed.to_plain_text());
                                                rich_rev.update(|n| *n += 1);
                                            } else {
                                                store.draft_attachments.update(|list| {
                                                    list.push(DraftAttachment {
                                                        filename: fname,
                                                        content_type: mime,
                                                        bytes,
                                                    });
                                                });
                                            }
                                        } else {
                                            store.toasts.push(
                                                t!("composer.paste_image_empty"),
                                                Duration::from_secs(3),
                                            );
                                        }
                                    });
                                },
                            )
                            .test_id("composer-paste-image-btn"),
                        )
                        .child(send_later_menu(store))
                        .child(ui_button(
                            move || SharedString::from(t!("composer.discard")),
                            ButtonVariant::Ghost,
                            ControlSize::Md,
                            Some(UiIcon::Trash),
                            move || {
                                batch(|| {
                                    store.draft_to.set(String::new());
                                    store.draft_cc.set(String::new());
                                    store.draft_bcc.set(String::new());
                                    store.draft_body.set(String::new());
                                    store.draft_html.set(String::new());
                                    store.draft_editing_message_id.set(None);
                                    rich_handle_for_discard.set_plain_text("");
                                    store.draft_subject.set(String::new());
                                    store.draft_attachments.set(Vec::new());
                                    store.draft_send_later.set(None);
                                    store.draft_protected_passphrase.set(None);
                                    store.composer_minimized.set(false);
                                    store.composer_open.set(false);
                                });
                            },
                        )),
                )
                .child(
                    ui_button(
                        move || SharedString::from(t!("composer.send")),
                        ButtonVariant::Primary,
                        ControlSize::Md,
                        Some(UiIcon::Send),
                        move || match store.queue_current_draft_with_undo() {
                            Ok(()) => send_error.set(None),
                            Err(err) => {
                                send_error.set(Some(format_lint_error(&err).into()));
                            }
                        },
                    )
                    .test_id("composer-send-btn"),
                ),
        ),
        )
}

fn recipient_chips_row(store: AppStore) -> impl IntoElement {
    dynamic(move || {
        let recipients = split_completed_recipients(&store.draft_to.get());
        if recipients.is_empty() {
            return view().into_element();
        }
        let mut row = view()
            .test_id("composer-recipient-chips")
            .w_full()
            .min_w(px(0.0))
            .ps(px(64.0))
            .flex_row()
            .items_center()
            .flex_wrap()
            .gap_1p5();
        for addr in recipients {
            let remove_addr = addr.clone();
            row = row.child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .ps(px(8.0))
                    .pe(px(4.0))
                    .py_0p5()
                    .rounded_full()
                    .bg(move || theme().muted)
                    .border_1()
                    .border_color(move || theme().border)
                    .child(text(addr).text_xs().text_color(move || theme().foreground))
                    .child(ui_icon_button(
                        UiIcon::Close,
                        move || Some(SharedString::from(t!("composer.remove_recipient"))),
                        ControlSize::Sm,
                        || false,
                        move || {
                            store.draft_to.update(|cur| {
                                *cur = remove_recipient_entry(cur, &remove_addr);
                            });
                        },
                    )),
            );
        }
        row.into_element()
    })
}

fn attachment_chips_row(store: AppStore) -> impl IntoElement {
    dynamic(move || {
        let atts = store.draft_attachments.get();
        if atts.is_empty() {
            return view().into_element();
        }
        let mut row = view()
            .test_id("composer-attachment-chips")
            .w_full()
            .min_w(px(0.0))
            .flex_row()
            .items_center()
            .flex_wrap()
            .gap_1p5();
        for (idx, att) in atts.into_iter().enumerate() {
            let label = format!("{} ({} B)", att.filename, att.bytes.len());
            row = row.child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .ps(px(8.0))
                    .pe(px(4.0))
                    .py_0p5()
                    .rounded(px(6.0))
                    .bg(move || theme().card)
                    .border_1()
                    .border_color(move || theme().border)
                    .child(icon(UiIcon::Paperclip, 16.0, move || {
                        theme().muted_foreground
                    }))
                    .child(
                        text(label)
                            .text_xs()
                            .text_color(move || theme().card_foreground),
                    )
                    .child(ui_icon_button(
                        UiIcon::Close,
                        move || Some(SharedString::from(t!("composer.remove_attachment"))),
                        ControlSize::Sm,
                        || false,
                        move || {
                            store.draft_attachments.update(|list| {
                                if idx < list.len() {
                                    list.remove(idx);
                                }
                            });
                        },
                    )),
            );
        }
        row.into_element()
    })
}

fn recipient_autocomplete_row(store: AppStore) -> impl IntoElement {
    dynamic(move || {
        let current = store.draft_to.get();
        let active_token = current
            .rsplit([',', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if active_token.is_empty() {
            return view().into_element();
        }
        let suggestions: Vec<(SharedString, SharedString)> = store
            .recipient_suggestions(&current)
            .into_iter()
            .filter(|(_, email)| !email.as_ref().eq_ignore_ascii_case(&active_token))
            .take(4)
            .collect();
        if suggestions.is_empty() {
            return view().into_element();
        }
        let mut row = view()
            .test_id("composer-recipient-suggestions")
            .w_full()
            .min_w(px(0.0))
            .ps(px(64.0))
            .flex_row()
            .items_center()
            .flex_wrap()
            .gap_1p5();
        for (name, email) in suggestions {
            let label: SharedString = if name.as_ref().eq_ignore_ascii_case(email.as_ref()) {
                email.clone()
            } else {
                format!("{name} <{email}>").into()
            };
            let chosen_email = email.to_string();
            row = row.child(ui_button(
                label,
                ButtonVariant::Outline,
                ControlSize::Sm,
                None,
                move || {
                    store.draft_to.update(|cur| {
                        *cur = replace_active_recipient_token(cur, &chosen_email);
                    });
                },
            ));
        }
        row.into_element()
    })
}

fn domain_typo_warning_bar(store: AppStore) -> impl IntoElement {
    dynamic(move || {
        let current = store.draft_to.get();
        let Some((typed, suggested)) = AppStore::detect_domain_typo(&current) else {
            return view().into_element();
        };
        let typed_fix = typed.clone();
        let suggested_fix = suggested.clone();
        let msg = t!(
            "composer.domain_typo_warning",
            suggested = suggested.as_str(),
            typed = typed.as_str()
        );
        view()
            .test_id("composer-domain-typo-bar")
            .w_full()
            .min_w(px(0.0))
            .px_3()
            .py_1p5()
            .flex_row()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap_2()
            .rounded(px(8.0))
            .bg(move || warning().opacity(0.14))
            .border_1()
            .border_color(warning)
            .child(
                view()
                    .flex_1()
                    .min_w(px(0.0))
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(icon(UiIcon::AlertTriangle, 18.0, warning))
                    .child(
                        text(msg)
                            .flex_1()
                            .text_xs()
                            .text_color(move || theme().foreground),
                    ),
            )
            .child(
                ui_button(
                    move || SharedString::from(t!("composer.domain_typo_fix")),
                    ButtonVariant::Secondary,
                    ControlSize::Sm,
                    Some(UiIcon::Check),
                    move || {
                        store.draft_to.update(|cur| {
                            *cur = replace_domain_typo(cur, &typed_fix, &suggested_fix);
                        });
                    },
                )
                .test_id("composer-domain-typo-fix-btn"),
            )
            .into_element()
    })
}

fn send_later_menu(store: AppStore) -> impl IntoElement {
    ui_menu(
        view()
            .test_id("composer-send-later-btn")
            .min_h(px(26.0))
            .px_2()
            .flex_row()
            .items_center()
            .gap_1p5()
            .rounded(px(6.0))
            .border_curve(BorderCurve::Continuous)
            .bg(move || theme().background)
            .border_1()
            .border_color(move || theme().border)
            .label(move || SharedString::from(t!("composer.send_later")))
            .hover(|s| s.bg(move || theme().accent))
            .active(|s| s.bg(move || theme().muted))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(icon(UiIcon::Clock, 18.0, move || theme().foreground))
            .child(
                text(move || t!("composer.send_later"))
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || theme().foreground),
            )
            .child(icon(UiIcon::ChevronDown, 16.0, move || {
                theme().muted_foreground
            })),
    )
    .child(ui_menu_item(
        move || SharedString::from(t!("composer.send_later_evening")),
        Some(UiIcon::Clock),
        None,
        move || {
            store
                .draft_send_later
                .set(Some(t!("composer.send_later_evening").into()));
        },
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("composer.send_later_tomorrow")),
        Some(UiIcon::Clock),
        None,
        move || {
            store
                .draft_send_later
                .set(Some(t!("composer.send_later_tomorrow").into()));
        },
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("composer.send_later_monday")),
        Some(UiIcon::Clock),
        None,
        move || {
            store
                .draft_send_later
                .set(Some(t!("composer.send_later_monday").into()));
        },
    ))
    .child(ui_menu_separator())
    .child(ui_menu_item(
        move || SharedString::from(t!("triage.clear_selection")),
        Some(UiIcon::Close),
        None,
        move || store.draft_send_later.set(None),
    ))
}

fn guess_mime_from_ext(filename: &str) -> String {
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "md" => "text/markdown",
        "txt" => "text/plain",
        "ics" => "text/calendar",
        "eml" => "message/rfc822",
        _ => "application/octet-stream",
    }
    .to_owned()
}

/// Renders the live 5-60s Undo-Send countdown banner at the top of the workspace whenever an
/// outbound message is in its recall window.
pub fn undo_send_live_banner(store: AppStore) -> impl IntoElement {
    when(
        move || store.active_undo_send.with(Option::is_some),
        move || {
            view()
                .test_id("undo-send-banner")
                .w_full()
                .px_4()
                .py_2()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .bg(move || theme().accent)
                .border_b_1()
                .border_color(move || theme().border)
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::Clock, 18.0, move || theme().primary))
                        .child(
                            text(move || {
                                let secs =
                                    store.active_undo_send.get().map_or(0, |a| a.remaining_secs);
                                let total = store.pending_outbox.with(Vec::len);
                                if total > 1 {
                                    format!(
                                        "{} ({})",
                                        t!("composer.undo_send_banner", seconds = secs.to_string()),
                                        t!("outbox.queued_count", count = total.to_string())
                                    )
                                } else {
                                    t!("composer.undo_send_banner", seconds = secs.to_string())
                                }
                            })
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .tabular_nums()
                            .text_color(move || theme().accent_foreground),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            ui_button(
                                move || SharedString::from(t!("outbox.view_outbox")),
                                ButtonVariant::Ghost,
                                ControlSize::Sm,
                                Some(UiIcon::Send),
                                move || {
                                    batch(|| {
                                        store.active_custom_folder.set(None);
                                        store
                                            .active_section
                                            .set(crate::state::WorkspaceSection::Mail);
                                        store
                                            .active_mailbox
                                            .set(ecclesiamail_core::MailboxRole::Outbox);
                                    });
                                },
                            )
                            .test_id("undo-send-view-outbox-btn"),
                        )
                        .child(
                            ui_button(
                                move || SharedString::from(t!("composer.undo_send_recall")),
                                ButtonVariant::Primary,
                                ControlSize::Sm,
                                Some(UiIcon::Undo),
                                move || {
                                    if let Some(active) = store.active_undo_send.get_untracked() {
                                        store.recall_active_undo_send(&active.outbox_id);
                                    }
                                },
                            )
                            .test_id("undo-send-recall-btn"),
                        ),
                )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_e2ee_vs_standard_tls_recipients() {
        let verified = |addr: &str| {
            matches!(
                addr.to_ascii_lowercase().as_str(),
                "alice@example.org" | "bob@ecclesiamail.local"
            )
        };
        assert_eq!(
            classify_recipients_encryption_with_keys("", "", "", verified),
            None
        );
        assert_eq!(
            classify_recipients_encryption_with_keys("alice", "", "", verified),
            None
        );
        assert_eq!(
            classify_recipients_encryption_with_keys(
                "alice@example.org, bob@ecclesiamail.local",
                "",
                "",
                verified
            ),
            Some(true)
        );
        assert_eq!(
            classify_recipients_encryption_with_keys("Ada <ada@proton.me>", "", "", verified),
            Some(false)
        );
        assert_eq!(
            classify_recipients_encryption_with_keys(
                "alice@example.org",
                "external@example.org",
                "",
                verified
            ),
            Some(false)
        );
    }

    #[test]
    fn replaces_active_recipient_token_preserving_prior_addresses() {
        assert_eq!(
            replace_active_recipient_token("ali", "alice@example.org"),
            "alice@example.org"
        );
        assert_eq!(
            replace_active_recipient_token("bob@example.org, ali", "alice@example.org"),
            "bob@example.org, alice@example.org"
        );
    }

    #[test]
    fn replaces_domain_typo_preserving_surrounding_text() {
        assert_eq!(
            replace_domain_typo(
                "Ada <ada@gmial.com>, bob@example.org",
                "ada@gmial.com",
                "ada@gmail.com"
            ),
            "Ada <ada@gmail.com>, bob@example.org"
        );
    }
}
