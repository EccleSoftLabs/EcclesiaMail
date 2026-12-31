//! In-memory attachment viewer rendering real transcoded RGBA images via NSH `image()` and
//! UTF-8 text/Markdown previews, native `"Save As…"` export via `pick_save_path` with Windows
//! Mark-of-the-Web (`Zone.Identifier`), executable/script attachment warnings, and exit-scoped
//! `.noindex` external launch backed by [`ecclesiamail_store::EphemeralFileGuard`].

use std::path::Path;
use std::time::Duration;

use ecclesiamail_renderer::{AttachmentPart, sanitize_image_bytes};
use ecclesiamail_store::EphemeralFileGuard;
use nsh_base::theme;
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

use crate::state::{AppStore, AttachmentPreviewItem};
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, dialog_body, dialog_close_button, dialog_header,
    icon, nsh_ui, ui_alert, ui_badge, ui_button, ui_card, ui_separator, ui_sheet,
};

const DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe",
    "msi",
    "msp",
    "msix",
    "msixbundle",
    "appx",
    "appinstaller",
    "bat",
    "cmd",
    "com",
    "pif",
    "scr",
    "ps1",
    "psm1",
    "py",
    "pyw",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "wsc",
    "sct",
    "hta",
    "html",
    "htm",
    "mht",
    "mhtml",
    "svg",
    "url",
    "lnk",
    "library-ms",
    "search-ms",
    "settingcontent-ms",
    "jar",
    "jnlp",
    "reg",
    "dll",
    "cpl",
    "msc",
    "inf",
    "sh",
    "command",
    "app",
    "dmg",
    "pkg",
    "deb",
    "rpm",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "cab",
    "ace",
    "chm",
    "xll",
    "xlsb",
    "xlsm",
    "docm",
    "pptm",
    "one",
    "iqy",
    "slk",
];

/// Returns `true` if `filename` has an executable, script, macro, or disk-image extension that
/// should display an explicit safety warning before external launch.
#[must_use]
pub fn is_dangerous_attachment_name(filename: &str) -> bool {
    let trimmed = filename.trim().trim_end_matches(['.', ' ']);
    let lower = trimmed.to_ascii_lowercase();
    let Some(ext) = Path::new(&lower).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    DANGEROUS_EXTENSIONS.contains(&ext)
}

/// Tags a downloaded or externally launched attachment with the Windows Mark-of-the-Web
/// Alternate Data Stream (`ZoneId=3` Internet Zone) so Explorer and Office apply SmartScreen and
/// Protected View.
#[cfg(windows)]
fn write_windows_motw(path: &Path) {
    let mut ads = path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    let _ = std::fs::write(ads, b"[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(not(windows))]
fn write_windows_motw(_path: &Path) {}

/// Renders the compact attachment strip beneath the reading pane when a message has attachments.
pub fn attachment_strip(store: AppStore, attachments: &[AttachmentPart]) -> View {
    let mut strip = view()
        .w_full()
        .min_w(px(0.0))
        .pt_3()
        .gap_2()
        .border_t_1()
        .border_color(move || theme().border)
        .child(
            text(t!(
                "viewport.attachments_title",
                count = attachments.len().to_string()
            ))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || theme().muted_foreground),
        );

    let mut chips = view()
        .w_full()
        .min_w(px(0.0))
        .flex_row()
        .flex_wrap()
        .gap_2();
    for att in attachments {
        let filename = att
            .filename
            .clone()
            .unwrap_or_else(|| "attachment.bin".to_owned());
        let mime_type = att.mime_type.clone();
        let size = att.size;
        let raw_bytes = att.data.clone();
        let is_markdown = std::path::Path::new(&filename)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
        let preview_text = if mime_type.starts_with("text/") || is_markdown {
            String::from_utf8(att.data.clone())
                .ok()
                .map(SharedString::from)
        } else {
            None
        };
        let transcoded_rgba = if mime_type.starts_with("image/") {
            sanitize_image_bytes(&att.data, Some(&mime_type))
                .ok()
                .map(|img| (img.width, img.height, img.rgba))
        } else {
            None
        };

        let item = AttachmentPreviewItem {
            filename: filename.into(),
            mime_type: mime_type.into(),
            size_bytes: size,
            raw_bytes,
            preview_text,
            transcoded_rgba,
        };
        let label = t!(
            "viewport.attachment_item",
            name = item.filename.as_ref(),
            size = size.to_string()
        );
        chips = chips.child(
            view()
                .max_w(relative(1.0))
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .gap_2()
                .px_2p5()
                .py_1p5()
                .rounded(px(6.0))
                .bg(move || theme().card)
                .border_1()
                .border_color(move || theme().border)
                .child(icon(UiIcon::Paperclip, 17.0, move || {
                    theme().muted_foreground
                }))
                .child(
                    text(label)
                        .min_w(px(0.0))
                        .text_xs()
                        .text_color(move || theme().card_foreground),
                )
                .child(ui_button(
                    move || SharedString::from(t!("viewport.preview_attachment")),
                    ButtonVariant::Secondary,
                    ControlSize::Md,
                    None,
                    move || store.preview_attachment.set(Some(item.clone())),
                )),
        );
    }

    strip = strip.child(chips);
    strip
}

/// Renders the lazy in-memory attachment preview sheet when `store.preview_attachment` is set.
pub fn attachment_preview_sheet(store: AppStore) -> impl IntoElement {
    when(
        move || store.preview_attachment.with(Option::is_some),
        move || {
            let close = move || store.preview_attachment.set(None);
            let open_sig = signal(true);
            let danger_confirmed = signal(false);
            effect(move || {
                let _ = store.preview_attachment.get();
                danger_confirmed.set(false);
            });
            effect(move || {
                if !open_sig.get() {
                    close();
                }
            });

            let is_dangerous = move || {
                store.preview_attachment.with(|opt| {
                    opt.as_ref()
                        .is_some_and(|a| is_dangerous_attachment_name(a.filename.as_ref()))
                })
            };

            let launch_external = move || {
                let Some(att) = store.preview_attachment.get_untracked() else {
                    return;
                };
                if is_dangerous_attachment_name(att.filename.as_ref())
                    && !danger_confirmed.get_untracked()
                {
                    danger_confirmed.set(true);
                    return;
                }
                let blobs_dir = store
                    .backend
                    .with(|opt| opt.as_ref().map(|b| b.blobs.root_dir().to_path_buf()));
                let Some(base_dir) = blobs_dir else {
                    return;
                };
                if let Ok(guard) =
                    EphemeralFileGuard::create_in(&base_dir, att.filename.as_ref(), &att.raw_bytes)
                {
                    let path = guard.path().to_path_buf();
                    write_windows_motw(&path);
                    store.track_ephemeral_file_guard(guard);
                    spawn(async move {
                        let _ = open_path(path).await;
                    });
                }
            };

            ui_sheet(
                open_sig,
                view()
                    .test_id("attachment-preview-sheet")
                    .relative()
                    .max_h(px(520.0))
                    .child(dialog_close_button(close))
                    .child(
                        dialog_header(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::Paperclip, 19.0, move || theme().primary))
                                .child(
                                    text(move || {
                                        store
                                            .preview_attachment
                                            .get()
                                            .map(|a| a.filename)
                                            .unwrap_or_default()
                                    })
                                    .text_base()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || theme().popover_foreground),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(ui_button(
                                    move || SharedString::from(t!("viewport.save_attachment")),
                                    ButtonVariant::Secondary,
                                    ControlSize::Md,
                                    Some(UiIcon::Save),
                                    move || {
                                        let Some(att) = store.preview_attachment.get_untracked()
                                        else {
                                            return;
                                        };
                                        let suggested = att.filename.to_string();
                                        let data = att.raw_bytes;
                                        spawn(async move {
                                            if let Ok(Some(path)) =
                                                file_dialog().file_name(suggested).save_file().await
                                                && std::fs::write(&path, &data).is_ok()
                                            {
                                                write_windows_motw(&path);
                                                store.toasts.push(
                                                    t!(
                                                        "viewport.saved_attachment_toast",
                                                        path = path.display().to_string()
                                                    ),
                                                    Duration::from_secs(4),
                                                );
                                            }
                                        });
                                    },
                                ))
                                .child(ui_button(
                                    move || {
                                        SharedString::from(
                                            if is_dangerous() && danger_confirmed.get() {
                                                t!("viewport.attachment_open_anyway")
                                            } else {
                                                t!("viewport.open_safe_guard")
                                            },
                                        )
                                    },
                                    ButtonVariant::Outline,
                                    ControlSize::Md,
                                    Some(UiIcon::ExternalLink),
                                    launch_external,
                                )),
                        ),
                    )
                    .child(ui_separator())
                    .child(
                        dialog_body()
                            .gap_3()
                            .child(when(is_dangerous, move || {
                                ui_alert(
                                    nsh_ui::AlertVariant::Destructive,
                                    move || {
                                        SharedString::from(t!("viewport.attachment_danger_title"))
                                    },
                                    move || {
                                        SharedString::from(if danger_confirmed.get() {
                                            t!("viewport.attachment_danger_confirm_hint")
                                        } else {
                                            t!("viewport.attachment_danger_desc")
                                        })
                                    },
                                )
                            }))
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(ui_badge(
                                        move || SharedString::from(t!("viewport.open_safe_guard")),
                                        BadgeTone::Encrypted,
                                        Some(UiIcon::ShieldCheck),
                                    ))
                                    .child(
                                        text(move || t!("viewport.attachment_zeroize_note"))
                                            .flex_1()
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground),
                                    ),
                            )
                            .child(ui_card().child(scroll().max_h(px(280.0)).child(dynamic(
                                move || {
                                    let Some(att) = store.preview_attachment.get() else {
                                        return view().into_element();
                                    };
                                    if let Some((w, h, rgba)) = att.transcoded_rgba
                                        && w > 0
                                        && h > 0
                                    {
                                        let disp_w = (w as f32).min(480.0);
                                        let disp_h = (h as f32).min(260.0);
                                        let src = ImageSrc::rgba(w, h, rgba)
                                            .size(size(px(disp_w), px(disp_h)));
                                        return image(src)
                                            .test_id("attachment-preview-image")
                                            .w(px(disp_w))
                                            .h(px(disp_h))
                                            .object_fit(ResizeMode::Contain)
                                            .rounded(px(6.0))
                                            .into_element();
                                    }
                                    text(att.preview_text.unwrap_or_else(|| {
                                        SharedString::from(t!("viewport.attachment_zeroize_note"))
                                    }))
                                    .selectable(true)
                                    .text_xs()
                                    .text_color(move || theme().card_foreground)
                                    .into_element()
                                },
                            )))),
                    ),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_dangerous_executable_and_script_attachment_extensions() {
        for risky in [
            "invoice.pdf.exe",
            "Install.MSI",
            "script.ps1 ",
            "macro.xlsm",
            "login.html",
            "vector.svg",
            "shortcut.url",
            "addin.xll",
            "notebook.one",
            "runner.py",
            "bundle.msix",
            "update.appinstaller",
            "sheet.xlsb",
            "folder.library-ms",
        ] {
            assert!(
                is_dangerous_attachment_name(risky),
                "{risky} should be flagged as dangerous"
            );
        }
        assert!(!is_dangerous_attachment_name("security-summary.md"));
        assert!(!is_dangerous_attachment_name("statement.pdf"));
        assert!(!is_dangerous_attachment_name("photo.png"));
    }
}
