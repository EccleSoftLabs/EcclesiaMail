//! Pure-Rust Mode A email AST renderer walking [`ecclesiamail_renderer::NativeEmailDoc`] directly
//! into native NSH `View`, `Text`, `ui_email_cta_button`, `ui_inline_link`, and native GPU
//! `image(ImageSrc::rgba(...))` elements (zero WebViews, zero raw `nsh_base::button` leaks,
//! RTL-safe logical borders).

use std::collections::BTreeMap;

use ecclesiamail_core::ThreadId;
use ecclesiamail_renderer::{
    BoxStyle, FlexDirection, GridCell, HorizontalAlign, ImageSource, ImageTreatment,
    NativeEmailDoc, NshEmailNode, PhishingAlert, RichTextRun, SurfaceMode,
};
use nsh_base::theme;
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

use crate::state::{AppStore, InspectedUrl, email_data_color};
use crate::theme::{paper_dark_fg, paper_light_bg, paper_light_fg};
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, icon, ui_badge, ui_button, ui_email_cta_button,
    ui_inline_link,
};

/// Renders a compiled [`NativeEmailDoc`] natively in NSH without any embedded WebView.
pub fn render_native_email_doc(
    store: AppStore,
    thread_id: ThreadId,
    doc: &NativeEmailDoc,
    blind_loaded: bool,
) -> View {
    let surface = doc.surface_mode;
    let mut root = view().w_full().min_w(px(0.0)).gap_3();
    for node in &doc.nodes {
        root = root.child(render_node(store, &thread_id, node, surface, blind_loaded));
    }
    root
}

fn render_node(
    store: AppStore,
    thread_id: &ThreadId,
    node: &NshEmailNode,
    surface: SurfaceMode,
    blind_loaded: bool,
) -> AnyElement {
    match node {
        NshEmailNode::Grid {
            cell_spacing_px,
            style,
            cells,
            ..
        } => scroll()
            .horizontal()
            .w_full()
            .max_w(relative(1.0))
            .min_w(px(0.0))
            .child(render_grid(
                store,
                thread_id,
                *cell_spacing_px,
                style,
                cells,
                surface,
                blind_loaded,
            ))
            .into_element(),
        NshEmailNode::Flex {
            direction,
            style,
            children,
        } => {
            let mut box_el = apply_box_style(view().w_full().min_w(px(0.0)), style);
            if *direction == FlexDirection::Row {
                box_el = box_el.flex_row().flex_wrap();
            }
            for child in children {
                box_el = box_el.child(
                    view()
                        .min_w(px(0.0))
                        .max_w(relative(1.0))
                        .child(render_node(store, thread_id, child, surface, blind_loaded)),
                );
            }
            box_el.into_element()
        }
        NshEmailNode::RichText {
            heading_level,
            align,
            runs,
        } => render_rich_text(store, *heading_level, *align, runs, surface).into_element(),
        NshEmailNode::Link {
            href,
            display_text,
            phishing_alert,
            ..
        } => render_link_button(store, href, display_text, phishing_alert.clone()).into_element(),
        NshEmailNode::ButtonLink {
            href,
            label,
            background,
            foreground,
            border_radius_px,
            phishing_alert,
        } => {
            let bg = email_data_color(*background);
            let fg = email_data_color(*foreground);
            let href_hover = href.clone();
            let href_press = href.clone();
            let alert_hover = phishing_alert.clone();
            let alert_press = phishing_alert.clone();
            ui_email_cta_button(
                label.clone(),
                bg,
                fg,
                *border_radius_px,
                move || {
                    store.hovered_link.set(Some(InspectedUrl {
                        url: href_hover.clone().into(),
                        alert: alert_hover.clone(),
                    }));
                },
                move || {
                    store.hovered_link.set(Some(InspectedUrl {
                        url: href_press.clone().into(),
                        alert: alert_press.clone(),
                    }));
                },
            )
            .into_element()
        }
        NshEmailNode::BlobImage {
            source,
            alt,
            width_px,
            height_px,
            treatment,
            ..
        } => render_blob_image(
            store,
            thread_id.clone(),
            source,
            alt,
            *width_px,
            *height_px,
            *treatment,
            blind_loaded,
        )
        .into_element(),
        NshEmailNode::QuoteBlock { depth, children } => {
            let indent = (f32::from(*depth).min(4.0)) * 8.0;
            let mut quote = view()
                .w_full()
                .min_w(px(0.0))
                .ps(px(12.0 + indent))
                .py_1()
                .gap_2()
                .border_s(px(2.0))
                .border_s_color(move || theme().border);
            for child in children {
                quote = quote.child(render_node(store, thread_id, child, surface, blind_loaded));
            }
            quote.into_element()
        }
        NshEmailNode::List { ordered, items } => {
            let mut list_box = view().w_full().min_w(px(0.0)).gap_1p5().ps_2();
            for (idx, item_nodes) in items.iter().enumerate() {
                let marker = if *ordered {
                    format!("{}.", idx + 1)
                } else {
                    "-".to_owned()
                };
                let mut item_col = view().flex_1().min_w(px(0.0)).gap_1();
                for node in item_nodes {
                    item_col =
                        item_col.child(render_node(store, thread_id, node, surface, blind_loaded));
                }
                list_box = list_box.child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_start()
                        .gap_2()
                        .child(
                            text(marker)
                                .text_sm()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(item_col),
                );
            }
            list_box.into_element()
        }
        NshEmailNode::Divider { thickness_px, .. } => view()
            .w_full()
            .h(px(thickness_px.clamp(1.0, 4.0)))
            .my_2()
            .bg(move || theme().border)
            .into_element(),
    }
}

fn render_grid(
    store: AppStore,
    thread_id: &ThreadId,
    cell_spacing_px: f32,
    style: &BoxStyle,
    cells: &[GridCell],
    surface: SurfaceMode,
    blind_loaded: bool,
) -> View {
    let mut rows_by_index: BTreeMap<u16, Vec<&GridCell>> = BTreeMap::new();
    let mut max_cols: u16 = 1;
    for cell in cells {
        max_cols = max_cols.max(cell.col_start.saturating_add(cell.col_span.max(1)));
        rows_by_index.entry(cell.row_start).or_default().push(cell);
    }

    let gap = cell_spacing_px.clamp(0.0, 16.0);
    let mut table = apply_box_style(view(), style)
        .w_full()
        .gap(px(gap))
        .rounded(px(8.0))
        .border_1()
        .border_color(move || theme().border);
    table = if max_cols >= 3 {
        // Wide multi-column data tables preserve readable column width and scroll horizontally.
        table.min_w(px((f32::from(max_cols) * 140.0).min(840.0)))
    } else {
        table.min_w(px(0.0))
    };

    for (_row_idx, mut row_cells) in rows_by_index {
        row_cells.sort_by_key(|c| c.col_start);
        let mut row_view = view().w_full().min_w(px(0.0)).flex_row().gap(px(gap));
        for cell in row_cells {
            let mut cell_view = apply_box_style(view(), &cell.style)
                .flex_grow(f32::from(cell.col_span.max(1)))
                .basis(px(0.0))
                .min_w(px(0.0))
                .p_2()
                .gap_1();
            if cell.row_span > 1 {
                cell_view = cell_view.min_h(px(f32::from(cell.row_span) * 32.0));
            }
            for child in &cell.children {
                cell_view =
                    cell_view.child(render_node(store, thread_id, child, surface, blind_loaded));
            }
            row_view = row_view.child(cell_view);
        }
        table = table.child(row_view);
    }
    table
}

fn apply_box_style(mut el: View, style: &BoxStyle) -> View {
    if let Some(bg) = style.background {
        el = el.bg(email_data_color(bg));
    }
    if let Some(fg) = style.text_color {
        el = el.text_color(email_data_color(fg));
    }
    if style.padding.top > 0.0 {
        el = el.pt(px(style.padding.top.min(32.0)));
    }
    if style.padding.bottom > 0.0 {
        el = el.pb(px(style.padding.bottom.min(32.0)));
    }
    if style.padding.left > 0.0 {
        el = el.ps(px(style.padding.left.min(32.0)));
    }
    if style.padding.right > 0.0 {
        el = el.pe(px(style.padding.right.min(32.0)));
    }
    if style.gap > 0.0 {
        el = el.gap(px(style.gap.min(24.0)));
    }
    if let Some(max_w) = style.max_width_px {
        el = el.max_w(px(max_w.clamp(160.0, 960.0)));
    }
    if style.border_width_px > 0.0 {
        el = el.border_1();
        if let Some(bc) = style.border_color {
            el = el.border_color(email_data_color(bc));
        } else {
            el = el.border_color(move || theme().border);
        }
    }
    if style.border_radius_px > 0.0 {
        el = el.rounded(px(style.border_radius_px.min(20.0)));
    }
    match style.align {
        HorizontalAlign::Start => el,
        HorizontalAlign::Center => el.items_center(),
        HorizontalAlign::End => el.items_end(),
    }
}

fn render_rich_text(
    store: AppStore,
    heading_level: Option<u8>,
    align: HorizontalAlign,
    runs: &[RichTextRun],
    surface: SurfaceMode,
) -> View {
    let default_fg = move || match surface {
        SurfaceMode::Light => paper_light_fg(),
        SurfaceMode::Dark => paper_dark_fg(),
    };

    if let [run] = runs
        && run.link_href.is_none()
    {
        let mut t = style_text_run(run, heading_level, default_fg);
        t = t.w_full().min_w(px(0.0));
        let mut container = view().w_full().min_w(px(0.0));
        container = match align {
            HorizontalAlign::Start => container,
            HorizontalAlign::Center => container.items_center(),
            HorizontalAlign::End => container.items_end(),
        };
        return container.child(t);
    }

    let mut container = view()
        .w_full()
        .min_w(px(0.0))
        .max_w(relative(1.0))
        .flex_row()
        .flex_wrap()
        .items_baseline()
        .gap_1();
    container = match align {
        HorizontalAlign::Start => container,
        HorizontalAlign::Center => container.justify_center(),
        HorizontalAlign::End => container.justify_end(),
    };

    for run in runs {
        if let Some(href) = &run.link_href {
            container = container.child(render_link_button(
                store,
                href,
                &run.text,
                run.phishing_alert.clone(),
            ));
            continue;
        }
        let t = style_text_run(run, heading_level, default_fg)
            .min_w(px(0.0))
            .max_w(relative(1.0));
        container = container.child(t);
    }
    container
}

fn style_text_run(
    run: &RichTextRun,
    heading_level: Option<u8>,
    default_fg: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> Text {
    let mut t = text(run.text.clone()).selectable(true);
    if let Some(lvl) = heading_level {
        t = match lvl {
            1 => t.text_xl().font_weight(FontWeight::BOLD),
            2 => t.text_lg().font_weight(FontWeight::SEMIBOLD),
            _ => t.text_base().font_weight(FontWeight::SEMIBOLD),
        };
    } else if let Some(pt) = run.style.font_size_pt {
        t = t.text_size(px(pt.clamp(12.0, 28.0)));
    } else {
        t = t.text_sm().line_height(px(21.0));
    }
    if run.style.bold {
        t = t.font_weight(FontWeight::SEMIBOLD);
    }
    if run.style.underline {
        t = t.underline();
    }
    if let Some(c) = run.style.color {
        t = t.text_color(email_data_color(c));
    } else {
        t = t.text_color(default_fg);
    }
    t
}

fn render_link_button(
    store: AppStore,
    href: &str,
    display_text: &str,
    phishing_alert: Option<PhishingAlert>,
) -> impl IntoElement {
    let href_hover = href.to_owned();
    let href_press = href.to_owned();
    let alert_hover = phishing_alert.clone();
    let alert_press = phishing_alert.clone();
    let is_warn = phishing_alert.is_some() || href.starts_with("http://");

    ui_inline_link(
        display_text.to_owned(),
        t!("url_hover.inspect_link", url = href),
        is_warn,
        move || {
            store.hovered_link.set(Some(InspectedUrl {
                url: href_hover.clone().into(),
                alert: alert_hover.clone(),
            }));
        },
        move || {
            store.hovered_link.set(Some(InspectedUrl {
                url: href_press.clone().into(),
                alert: alert_press.clone(),
            }));
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "image renderer unpacks layout dimensions, source, treatment, and blind-load state directly from the AST node"
)]
fn render_blob_image(
    store: AppStore,
    thread_id: ThreadId,
    source: &ImageSource,
    alt: &str,
    width_px: Option<u32>,
    height_px: Option<u32>,
    treatment: ImageTreatment,
    blind_loaded: bool,
) -> View {
    let w = width_px.map_or(320.0, |v| (v as f32).clamp(64.0, 560.0));
    let h = height_px.map_or(88.0, |v| (v as f32).clamp(36.0, 260.0));
    let needs_light_pad = matches!(
        treatment,
        ImageTreatment::QrSafePad | ImageTreatment::DarkInkLightPad
    );

    match source {
        ImageSource::RemotePending { .. } if !blind_loaded => view()
            .w_full()
            .min_w(px(0.0))
            .max_w(px(w))
            .min_h(px(h.min(96.0)))
            .p_3()
            .gap_2()
            .rounded(px(8.0))
            .bg(move || theme().muted)
            .border_1()
            .border_color(move || theme().border)
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(icon(UiIcon::Shield, 15.0, move || theme().muted_foreground))
                    .child(
                        text(if alt.is_empty() {
                            t!("shield.title")
                        } else {
                            alt.to_owned()
                        })
                        .text_xs()
                        .text_color(move || theme().foreground),
                    ),
            )
            .child(
                text(t!("shield.images_pending_one"))
                    .number_of_lines(1)
                    .text_xs()
                    .text_color(move || theme().muted_foreground),
            )
            .child(ui_button(
                move || SharedString::from(t!("shield.load_images_blind")),
                ButtonVariant::Outline,
                ControlSize::Md,
                Some(UiIcon::Lock),
                move || store.load_blind_images_for_thread(thread_id.clone()),
            )),
        other => {
            let lookup_key = match other {
                ImageSource::InlineCid { cid } => Some(format!("cid:{cid}")),
                ImageSource::RemotePending { url, .. } => Some(url.clone()),
                _ => None,
            };
            let transcoded = lookup_key.and_then(|key| {
                store.backend.with(|opt| {
                    opt.as_ref()
                        .and_then(|b| b.transcoded_image(&thread_id, &key))
                })
            });

            let mut frame = view()
                .w_full()
                .min_w(px(0.0))
                .max_w(px(w))
                .p_3()
                .gap_2()
                .rounded(px(8.0))
                .border_1()
                .border_color(move || theme().border);
            frame = if needs_light_pad {
                frame.bg(paper_light_bg).text_color(paper_light_fg)
            } else {
                frame.bg(move || theme().card)
            };

            if let ImageSource::InlineData {
                data_uri,
                width,
                height,
            } = other
            {
                let disp_w = (*width as f32).clamp(24.0, w);
                let disp_h = (*height as f32).clamp(24.0, h);
                frame = frame.child(
                    image(ImageSrc::from(data_uri.clone()).size(size(px(disp_w), px(disp_h))))
                        .test_id("rendered-native-email-image")
                        .w(px(disp_w))
                        .h(px(disp_h))
                        .object_fit(ResizeMode::Contain)
                        .rounded(px(4.0)),
                );
            } else if let Some(img) = transcoded
                && img.width > 0
                && img.height > 0
            {
                let disp_w = (img.width as f32).min(w);
                let disp_h = (img.height as f32).min(h);
                let src = ImageSrc::rgba(img.width, img.height, img.rgba)
                    .size(size(px(disp_w), px(disp_h)));
                frame = frame.child(
                    image(src)
                        .test_id("rendered-native-email-image")
                        .w(px(disp_w))
                        .h(px(disp_h))
                        .object_fit(ResizeMode::Contain)
                        .rounded(px(4.0)),
                );
            }

            if matches!(other, ImageSource::RemotePending { .. }) {
                frame = frame.child(ui_badge(
                    move || SharedString::from(t!("shield.images_loaded_blind")),
                    BadgeTone::Encrypted,
                    Some(UiIcon::ShieldCheck),
                ));
            }
            if !alt.is_empty() {
                frame = frame.child(text(alt.to_owned()).text_xs().text_color(move || {
                    if needs_light_pad {
                        paper_light_fg()
                    } else {
                        theme().muted_foreground
                    }
                }));
            }
            frame
        }
    }
}
