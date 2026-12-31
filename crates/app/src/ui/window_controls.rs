//! Crisp Quiet.md-inspired native app-drawn window controls (`Minimize`, `Maximize / Restore`,
//! `Close`) backed by NSH 0.12's [`TitleBarControls::App`] and [`WindowControl`] hit-test areas.
//!
//! On Windows and Linux, the platform hides its default thin caption glyphs so EcclesiaMail draws
//! thick `2.15 px` rounded-cap vector controls (`18 x 18 px` glyphs in `32 x 32 px` rounded
//! targets) while preserving native Windows 11 Snap Layouts, UI Automation button semantics, and
//! `closeOnPress` / Close-to-tray lifecycle guards. On macOS, native traffic lights remain active.

#[cfg(not(target_os = "macos"))]
use std::sync::OnceLock;

#[cfg(not(target_os = "macos"))]
use nsh_base::theme;
use nsh_core::desktop::{TitleBarControls, TitleBarOptions, TitleBarStyle};
#[cfg(not(target_os = "macos"))]
use nsh_core::desktop::{WindowControl, WindowMode};
#[cfg(not(target_os = "macos"))]
use nsh_core::element::desktop::current_window;
#[cfg(not(target_os = "macos"))]
use nsh_core::element::{ImageSrc, svg};
use nsh_core::prelude::*;

#[cfg(not(target_os = "macos"))]
use crate::ui::overlays::ui_tooltip;

/// Returns unified desktop [`TitleBarOptions`] for EcclesiaMail's custom hidden title bars.
///
/// Uses [`TitleBarControls::App`] on Windows and Linux so our bold Quiet.md-style controls replace
/// the system's thin glyphs, and keeps native traffic lights (`TitleBarControls::System`) on macOS.
#[must_use]
pub fn app_title_bar_options() -> TitleBarOptions {
    let mut title_bar = TitleBarOptions::default();
    title_bar.style = TitleBarStyle::Hidden;
    #[cfg(not(target_os = "macos"))]
    {
        title_bar.controls = TitleBarControls::App;
    }
    #[cfg(target_os = "macos")]
    {
        title_bar.controls = TitleBarControls::System;
    }
    title_bar
}

#[cfg(not(target_os = "macos"))]
fn minimize_svg() -> ImageSrc {
    static SRC: OnceLock<ImageSrc> = OnceLock::new();
    SRC.get_or_init(|| {
        ImageSrc::svg_markup(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.15" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/></svg>"#,
        )
    })
    .clone()
}

#[cfg(not(target_os = "macos"))]
fn maximize_svg() -> ImageSrc {
    static SRC: OnceLock<ImageSrc> = OnceLock::new();
    SRC.get_or_init(|| {
        ImageSrc::svg_markup(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.15" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3H5a2 2 0 0 0-2 2v3"/><path d="M21 8V5a2 2 0 0 0-2-2h-3"/><path d="M3 16v3a2 2 0 0 0 2 2h3"/><path d="M16 21h3a2 2 0 0 0 2-2v-3"/></svg>"#,
        )
    })
    .clone()
}

#[cfg(not(target_os = "macos"))]
fn restore_svg() -> ImageSrc {
    static SRC: OnceLock<ImageSrc> = OnceLock::new();
    SRC.get_or_init(|| {
        ImageSrc::svg_markup(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.15" stroke-linecap="round" stroke-linejoin="round"><rect width="12" height="12" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>"#,
        )
    })
    .clone()
}

#[cfg(not(target_os = "macos"))]
fn close_svg() -> ImageSrc {
    static SRC: OnceLock<ImageSrc> = OnceLock::new();
    SRC.get_or_init(|| {
        ImageSrc::svg_markup(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.15" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>"#,
        )
    })
    .clone()
}

#[cfg(not(target_os = "macos"))]
fn caption_glyph(src: ImageSrc) -> impl IntoElement {
    svg(src)
        .w(px(18.0))
        .h(px(18.0))
        .flex_shrink(0.0)
        .text_color(move || theme().foreground)
        .accessibility_elements_hidden(true)
}

/// Renders the Quiet.md-style top-right window caption buttons (`Minimize`, `Maximize / Restore`,
/// `Close`) on Windows and Linux. Renders an empty placeholder on macOS (which uses system traffic
/// lights on the leading edge).
#[must_use]
pub fn ui_window_controls(show_divider: bool) -> View {
    #[cfg(target_os = "macos")]
    {
        let _ = show_divider;
        view()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let win = current_window();
        let is_maximized =
            computed(move || win.state().is_some_and(|s| s.mode == WindowMode::Maximized));

        view()
            .direction(LayoutDirection::Ltr)
            .flex_row()
            .items_center()
            .gap(px(8.0))
            .flex_shrink(0.0)
            .window_drag(false)
            .children(show_divider.then(|| {
                view()
                    .mx(px(6.0))
                    .w(px(1.0))
                    .h(px(18.0))
                    .bg(move || theme().border)
                    .accessibility_elements_hidden(true)
            }))
            .child(
                view()
                    .test_id("window-control-minimize")
                    .w(px(32.0))
                    .h(px(32.0))
                    .rounded(px(8.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .window_control(WindowControl::Minimize)
                    .label(SharedString::from("Minimize"))
                    .tooltip(ui_tooltip(SharedString::from("Minimize")))
                    .hover(|s| s.bg(move || theme().accent))
                    .active(|s| s.bg(move || theme().accent.opacity(0.8)))
                    .child(caption_glyph(minimize_svg())),
            )
            .child(
                view()
                    .test_id("window-control-maximize")
                    .w(px(32.0))
                    .h(px(32.0))
                    .rounded(px(8.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .window_control(WindowControl::Maximize)
                    .label(move || {
                        SharedString::from(if is_maximized.get() {
                            "Restore"
                        } else {
                            "Maximize"
                        })
                    })
                    .tooltip(ui_tooltip(move || {
                        SharedString::from(if is_maximized.get() {
                            "Restore"
                        } else {
                            "Maximize"
                        })
                    }))
                    .hover(|s| s.bg(move || theme().accent))
                    .active(|s| s.bg(move || theme().accent.opacity(0.8)))
                    .child(dynamic(move || {
                        if is_maximized.get() {
                            caption_glyph(restore_svg()).into_element()
                        } else {
                            caption_glyph(maximize_svg()).into_element()
                        }
                    })),
            )
            .child(
                view()
                    .test_id("window-control-close")
                    .w(px(32.0))
                    .h(px(32.0))
                    .rounded(px(8.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .window_control(WindowControl::Close)
                    .label(SharedString::from("Close"))
                    .tooltip(ui_tooltip(SharedString::from("Close")))
                    .hover(|s| s.bg(move || theme().destructive.opacity(0.18)))
                    .active(|s| s.bg(move || theme().destructive.opacity(0.28)))
                    .child(caption_glyph(close_svg())),
            )
    }
}
