//! Pure-Rust Mode A email AST renderer walking [`ecclesiamail_renderer::NativeEmailDoc`] directly
//! into native NSH `View`, `Text` (with inline interactive link spans), `ui_email_cta_button`, and
//! native GPU `image(ImageSrc::rgba(...))` elements (zero WebViews, zero raw `nsh_base::button`
//! leaks, RTL-safe logical borders).

use std::collections::BTreeMap;

use ecclesiamail_core::ThreadId;
use ecclesiamail_renderer::{
    BoxStyle, FlexDirection, GridCell, HorizontalAlign, ImageSource, ImageTreatment,
    NativeEmailDoc, NshEmailNode, PhishingAlert, RichTextRun, SurfaceMode, TextStyle,
};
use nsh_base::theme;
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

use crate::state::{AppStore, InspectedUrl, email_data_color};
use crate::theme::{paper_dark_fg, paper_light_bg, paper_light_fg};
use crate::ui::ui_email_cta_button;

/// Returns `true` when `node` produces visible content under the current `blind_loaded` state.
///
/// Filters out empty spacer tables, whitespace-only text runs, and blocked remote images so
/// nested layout wrappers never render phantom rows or blank vertical gaps.
#[must_use]
pub fn node_has_visible_content(node: &NshEmailNode, blind_loaded: bool) -> bool {
    match node {
        NshEmailNode::RichText { runs, .. } => runs.iter().any(|r| !r.text.trim().is_empty()),
        NshEmailNode::Link { display_text, .. } => !display_text.trim().is_empty(),
        NshEmailNode::ButtonLink { label, .. } => !label.trim().is_empty(),
        NshEmailNode::BlobImage { source, .. } => match source {
            ImageSource::RemotePending { .. } => blind_loaded,
            ImageSource::InlineCid { .. }
            | ImageSource::InlineData { .. }
            | ImageSource::LoadedBlob { .. } => true,
        },
        NshEmailNode::Divider { .. } => true,
        NshEmailNode::Grid { cells, .. } => cells
            .iter()
            .any(|cell| cell_has_visible_content(cell, blind_loaded)),
        NshEmailNode::Flex { children, .. } | NshEmailNode::QuoteBlock { children, .. } => children
            .iter()
            .any(|child| node_has_visible_content(child, blind_loaded)),
        NshEmailNode::List { items, .. } => items.iter().any(|item| {
            item.iter()
                .any(|child| node_has_visible_content(child, blind_loaded))
        }),
    }
}

fn cell_has_visible_content(cell: &GridCell, blind_loaded: bool) -> bool {
    cell.children
        .iter()
        .any(|child| node_has_visible_content(child, blind_loaded))
}

#[derive(Debug, Clone, Copy)]
struct RenderCtx {
    surface: SurfaceMode,
    blind_loaded: bool,
    reading_max_width_px: Option<f32>,
    in_row: bool,
}

impl RenderCtx {
    const fn with_in_row(self, in_row: bool) -> Self {
        Self { in_row, ..self }
    }
}

/// Renders a compiled [`NativeEmailDoc`] natively in NSH without any embedded WebView.
pub fn render_native_email_doc(
    store: AppStore,
    thread_id: ThreadId,
    doc: &NativeEmailDoc,
    blind_loaded: bool,
) -> View {
    render_native_email_doc_with_width(store, thread_id, doc, blind_loaded, None)
}

/// Renders a compiled [`NativeEmailDoc`] natively in NSH with an optional reading-width override.
///
/// When `reading_max_width_px` is `Some(w)` and `w > 600.0`, commercial wrapper constraints
/// (`>= 480.0`) relax up to `w` (or full width when `w >= 1400.0`), and inline images may expand
/// up to `w.min(1100.0)` while never upscaling past their natural pixel dimensions.
pub fn render_native_email_doc_with_width(
    store: AppStore,
    thread_id: ThreadId,
    doc: &NativeEmailDoc,
    blind_loaded: bool,
    reading_max_width_px: Option<f32>,
) -> View {
    let ctx = RenderCtx {
        surface: doc.surface_mode,
        blind_loaded,
        reading_max_width_px,
        in_row: false,
    };
    let mut root = view().w_full().min_w(px(0.0)).gap_3();
    for node in &doc.nodes {
        if !node_has_visible_content(node, blind_loaded) {
            continue;
        }
        root = root.child(render_node(store, &thread_id, node, ctx));
    }
    root
}

fn render_node(
    store: AppStore,
    thread_id: &ThreadId,
    node: &NshEmailNode,
    ctx: RenderCtx,
) -> AnyElement {
    match node {
        NshEmailNode::Grid {
            columns,
            cell_spacing_px,
            style,
            cells,
            ..
        } => {
            let grid_view = render_grid(store, thread_id, *cell_spacing_px, style, cells, ctx);
            if *columns <= 1 {
                grid_view.into_element()
            } else {
                scroll()
                    .horizontal()
                    .w_full()
                    .max_w(relative(1.0))
                    .min_w(px(0.0))
                    .child(grid_view)
                    .into_element()
            }
        }
        NshEmailNode::Flex {
            direction,
            style,
            children,
        } => {
            let is_row = *direction == FlexDirection::Row;
            let mut box_el = apply_box_style(
                view().w_full().min_w(px(0.0)),
                style,
                is_row,
                ctx.reading_max_width_px,
            );
            if is_row {
                box_el = box_el.flex_row().flex_wrap().items_center();
                box_el = match style.align {
                    HorizontalAlign::Start => box_el,
                    HorizontalAlign::Center => box_el.justify_center(),
                    HorizontalAlign::End => box_el.justify_end(),
                };
                if style.gap <= 0.0 {
                    box_el = box_el.gap(px(8.0));
                }
            }
            let child_ctx = ctx.with_in_row(is_row);
            for child in children {
                if !node_has_visible_content(child, ctx.blind_loaded) {
                    continue;
                }
                let rendered = render_node(store, thread_id, child, child_ctx);
                if is_row {
                    box_el = box_el.child(rendered);
                } else {
                    box_el =
                        box_el.child(view().min_w(px(0.0)).max_w(relative(1.0)).child(rendered));
                }
            }
            box_el.into_element()
        }
        NshEmailNode::RichText {
            heading_level,
            align,
            runs,
        } => render_rich_text(store, *heading_level, *align, runs, ctx.surface).into_element(),
        NshEmailNode::Link {
            href,
            display_text,
            style,
            phishing_alert,
        } => render_standalone_link(store, href, display_text, style, phishing_alert.clone())
            .into_element(),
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
            let link_ref = element_ref();
            // Wrap inside an auto-sized view so `ui_email_cta_button`'s internal `.self_start()`
            // does not override parent `<td align="center">` centering.
            view()
                .child(
                    ui_email_cta_button(
                        label.clone(),
                        bg,
                        fg,
                        *border_radius_px,
                        move || {
                            store.set_hovered_link(
                                Some(InspectedUrl {
                                    url: href_hover.clone().into(),
                                    alert: alert_hover.clone(),
                                }),
                                Some(link_ref),
                            );
                        },
                        move || {
                            store.set_hovered_link(
                                Some(InspectedUrl {
                                    url: href_press.clone().into(),
                                    alert: alert_press.clone(),
                                }),
                                Some(link_ref),
                            );
                        },
                    )
                    .element_ref(&link_ref),
                )
                .into_element()
        }
        NshEmailNode::BlobImage {
            source,
            alt,
            width_px,
            height_px,
            treatment,
            link_href,
            ..
        } => render_blob_image(
            store,
            thread_id.clone(),
            BlobImageSpec {
                source,
                alt,
                width_px: *width_px,
                height_px: *height_px,
                treatment: *treatment,
                link_href: link_href.as_deref(),
            },
            ctx,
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
            let child_ctx = ctx.with_in_row(false);
            for child in children {
                if !node_has_visible_content(child, ctx.blind_loaded) {
                    continue;
                }
                quote = quote.child(render_node(store, thread_id, child, child_ctx));
            }
            quote.into_element()
        }
        NshEmailNode::List { ordered, items } => {
            let mut list_box = view().w_full().min_w(px(0.0)).gap_1p5().ps_2();
            let mut visible_idx = 0usize;
            let child_ctx = ctx.with_in_row(false);
            for item_nodes in items {
                let visible_nodes: Vec<&NshEmailNode> = item_nodes
                    .iter()
                    .filter(|n| node_has_visible_content(n, ctx.blind_loaded))
                    .collect();
                if visible_nodes.is_empty() {
                    continue;
                }
                visible_idx += 1;
                let marker = if *ordered {
                    format!("{visible_idx}.")
                } else {
                    "-".to_owned()
                };
                let mut item_col = view().flex_1().min_w(px(0.0)).gap_1();
                for node in visible_nodes {
                    item_col = item_col.child(render_node(store, thread_id, node, child_ctx));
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
    ctx: RenderCtx,
) -> View {
    let mut rows_by_index: BTreeMap<u16, Vec<&GridCell>> = BTreeMap::new();
    let mut max_cols: u16 = 1;
    for cell in cells {
        max_cols = max_cols.max(cell.col_start.saturating_add(cell.col_span.max(1)));
        rows_by_index.entry(cell.row_start).or_default().push(cell);
    }

    let gap = cell_spacing_px.clamp(0.0, 16.0);
    let row_gap = if max_cols >= 2 { gap.max(8.0) } else { gap };
    let shrink_wrap = max_cols == 1 && ctx.in_row && style.width_px.is_none();

    let mut table = apply_box_style(view(), style, false, ctx.reading_max_width_px).gap(px(gap));
    if max_cols >= 3 {
        // Wide multi-column data tables preserve readable column width and scroll horizontally.
        table = table
            .w_full()
            .min_w(px((f32::from(max_cols) * 140.0).min(840.0)));
    } else if max_cols == 1 {
        if let Some(w) = style.width_px {
            if ctx.in_row || w < 480.0 {
                table = table
                    .w(px(w.clamp(24.0, 960.0)))
                    .max_w(relative(1.0))
                    .min_w(px(0.0));
                if !ctx.in_row {
                    table = match style.align {
                        HorizontalAlign::Start => table,
                        HorizontalAlign::Center => table.self_center(),
                        HorizontalAlign::End => table.self_end(),
                    };
                }
            } else {
                table = table.w_full().min_w(px(0.0));
                if let Some(mw) = effective_wrapper_max_width(w, ctx.reading_max_width_px) {
                    table = table.max_w(px(mw));
                    table = match style.align {
                        HorizontalAlign::Start => table,
                        HorizontalAlign::Center => table.self_center(),
                        HorizontalAlign::End => table.self_end(),
                    };
                }
            }
        } else if shrink_wrap {
            table = table.min_w(px(0.0)).max_w(relative(1.0));
        } else {
            table = table.w_full().min_w(px(0.0));
            if style.max_width_px.is_some() {
                table = match style.align {
                    HorizontalAlign::Start => table,
                    HorizontalAlign::Center => table.self_center(),
                    HorizontalAlign::End => table.self_end(),
                };
            }
        }
    } else {
        table = table.w_full().min_w(px(0.0));
    }

    let child_ctx = ctx.with_in_row(false);
    for (_row_idx, mut row_cells) in rows_by_index {
        if !row_cells
            .iter()
            .any(|cell| cell_has_visible_content(cell, ctx.blind_loaded))
        {
            continue;
        }
        row_cells.sort_by_key(|c| c.col_start);
        let mut row_view = if shrink_wrap {
            view()
                .min_w(px(0.0))
                .max_w(relative(1.0))
                .flex_row()
                .gap(px(row_gap))
        } else {
            view().w_full().min_w(px(0.0)).flex_row().gap(px(row_gap))
        };
        for cell in row_cells {
            let visible_children: Vec<&NshEmailNode> = cell
                .children
                .iter()
                .filter(|child| node_has_visible_content(child, ctx.blind_loaded))
                .collect();
            let mut cell_view =
                apply_box_style(view(), &cell.style, false, ctx.reading_max_width_px)
                    .min_w(px(0.0));
            if shrink_wrap {
                cell_view = cell_view.max_w(relative(1.0));
            } else {
                cell_view = cell_view
                    .flex_grow(f32::from(cell.col_span.max(1)))
                    .basis(px(0.0));
            }
            if visible_children.len() > 1 {
                cell_view = cell_view.gap_1();
            }
            if cell.row_span > 1 {
                cell_view = cell_view.min_h(px(f32::from(cell.row_span) * 32.0));
            }
            for child in visible_children {
                cell_view = cell_view.child(render_node(store, thread_id, child, child_ctx));
            }
            row_view = row_view.child(cell_view);
        }
        table = table.child(row_view);
    }
    table
}

fn effective_wrapper_max_width(authored_px: f32, reading_max_width_px: Option<f32>) -> Option<f32> {
    if let Some(w) = reading_max_width_px
        && w > 600.0
        && authored_px >= 480.0
    {
        if w >= 1400.0 {
            return None;
        }
        return Some(authored_px.max(w).clamp(160.0, 1400.0));
    }
    Some(authored_px.clamp(160.0, 960.0))
}

fn effective_inline_image_max_width(reading_max_width_px: Option<f32>) -> f32 {
    if let Some(w) = reading_max_width_px
        && w > 600.0
    {
        w.min(1100.0)
    } else {
        MAX_INLINE_IMAGE_WIDTH_PX
    }
}

fn apply_box_style(
    mut el: View,
    style: &BoxStyle,
    is_row: bool,
    reading_max_width_px: Option<f32>,
) -> View {
    if let Some(bg) = style.background
        && !bg.is_transparent()
    {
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
    if let Some(max_w) = style.max_width_px
        && let Some(effective) = effective_wrapper_max_width(max_w, reading_max_width_px)
    {
        el = el.max_w(px(effective));
    }
    if style.border_width_px > 0.0 && style.border_color.is_none_or(|c| !c.is_transparent()) {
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
    if is_row {
        el
    } else {
        match style.align {
            HorizontalAlign::Start => el,
            HorizontalAlign::Center => el.items_center(),
            HorizontalAlign::End => el.items_end(),
        }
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

    let mut paragraph = text("")
        .w_full()
        .min_w(px(0.0))
        .whitespace_normal()
        .selectable(true);
    paragraph = match align {
        HorizontalAlign::Start => paragraph,
        HorizontalAlign::Center => paragraph.text_center(),
        HorizontalAlign::End => paragraph.text_end(),
    };

    if heading_level.is_none() {
        if let Some(pt) = runs.iter().find_map(|r| r.style.font_size_pt) {
            let clamped = pt.clamp(11.0, 28.0);
            paragraph = paragraph
                .text_size(px(clamped))
                .line_height(px((clamped * 1.48).round()));
        } else {
            paragraph = paragraph.text_sm().line_height(px(21.0));
        }
    }

    for run in runs {
        paragraph = paragraph.child(style_text_run(store, run, heading_level, default_fg));
    }

    let mut container = view().w_full().min_w(px(0.0));
    container = match align {
        HorizontalAlign::Start => container,
        HorizontalAlign::Center => container.items_center(),
        HorizontalAlign::End => container.items_end(),
    };
    container.child(paragraph)
}

fn apply_text_style_fields(mut t: Text, style: &TextStyle, heading_level: Option<u8>) -> Text {
    if let Some(lvl) = heading_level {
        t = match lvl {
            1 => t.text_xl().font_weight(FontWeight::BOLD),
            2 => t.text_lg().font_weight(FontWeight::SEMIBOLD),
            _ => t.text_base().font_weight(FontWeight::SEMIBOLD),
        };
    } else if let Some(pt) = style.font_size_pt {
        let clamped = pt.clamp(11.0, 28.0);
        t = t
            .text_size(px(clamped))
            .line_height(px((clamped * 1.48).round()));
    } else {
        t = t.text_sm().line_height(px(21.0));
    }
    if style.bold && heading_level != Some(1) {
        t = t.font_weight(FontWeight::SEMIBOLD);
    }
    if style.italic {
        t = t.italic();
    }
    if style.strikethrough {
        t = t.line_through();
    }
    if style.monospace {
        t = t.font_family("JetBrains Mono, Consolas, monospace");
    }
    if let Some(bg) = style.background
        && !bg.is_transparent()
    {
        t = t.bg(email_data_color(bg));
    }
    t
}

fn apply_link_presentation_and_events(
    mut t: Text,
    store: AppStore,
    href: &str,
    style: &TextStyle,
    phishing_alert: Option<PhishingAlert>,
) -> Text {
    let is_warn = phishing_alert.is_some() || href.starts_with("http://");
    if style.underline {
        t = t.underline();
    }
    if is_warn {
        t = t.text_color(move || theme().destructive);
    } else if let Some(c) = style.color {
        t = t.text_color(email_data_color(c));
    } else {
        t = t.text_color(move || theme().primary);
    }

    let href_hover = href.to_owned();
    let href_press = href.to_owned();
    let alert_hover = phishing_alert.clone();
    let alert_press = phishing_alert;
    let link_ref = element_ref();
    t.element_ref(&link_ref)
        .cursor(Cursor::Pointer)
        .on_mouse_enter(move |_: &MouseEvent| {
            store.set_hovered_link(
                Some(InspectedUrl {
                    url: href_hover.clone().into(),
                    alert: alert_hover.clone(),
                }),
                Some(link_ref),
            );
        })
        .on_press(move || {
            store.set_hovered_link(
                Some(InspectedUrl {
                    url: href_press.clone().into(),
                    alert: alert_press.clone(),
                }),
                Some(link_ref),
            );
        })
}

fn style_text_run(
    store: AppStore,
    run: &RichTextRun,
    heading_level: Option<u8>,
    default_fg: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> Text {
    let mut t = apply_text_style_fields(text(run.text.clone()), &run.style, heading_level);
    if let Some(href) = &run.link_href {
        t = apply_link_presentation_and_events(
            t,
            store,
            href,
            &run.style,
            run.phishing_alert.clone(),
        );
    } else {
        if run.style.underline {
            t = t.underline();
        }
        if let Some(c) = run.style.color {
            t = t.text_color(email_data_color(c));
        } else {
            t = t.text_color(default_fg);
        }
    }
    t
}

fn render_standalone_link(
    store: AppStore,
    href: &str,
    display_text: &str,
    style: &TextStyle,
    phishing_alert: Option<PhishingAlert>,
) -> Text {
    let t = apply_text_style_fields(text(display_text.to_owned()), style, None)
        .min_w(px(0.0))
        .max_w(relative(1.0))
        .whitespace_normal()
        .selectable(true)
        .label(SharedString::from(t!("url_hover.inspect_link", url = href)));
    apply_link_presentation_and_events(t, store, href, style, phishing_alert)
}

/// Maximum logical display width for inline email images inside the reading pane canvas.
const MAX_INLINE_IMAGE_WIDTH_PX: f32 = 600.0;
/// Maximum logical display height for ultra-tall infographics (scaled proportionally).
const MAX_INLINE_IMAGE_HEIGHT_PX: f32 = 1400.0;

/// Computes aspect-ratio-preserving display dimensions `(width, height)` for a loaded email image.
///
/// Honors intrinsic decoded pixel dimensions first, respects optional HTML `width`/`height` hints
/// without squishing when only one side is specified, never upscales small logos/icons beyond
/// their natural pixels, and scales oversized images proportionally to fit `max_width`.
#[must_use]
pub fn compute_image_display_size(
    natural_w: u32,
    natural_h: u32,
    html_w: Option<u32>,
    html_h: Option<u32>,
    max_width: f32,
) -> (f32, f32) {
    let nat_w = (natural_w.max(1)) as f32;
    let nat_h = (natural_h.max(1)) as f32;
    let aspect = nat_h / nat_w;

    let (mut w, mut h) = match (html_w.filter(|&v| v > 0), html_h.filter(|&v| v > 0)) {
        (Some(hw), Some(hh)) => {
            let target_w = (hw as f32).min(nat_w);
            let html_aspect = (hh as f32) / (hw as f32);
            // If HTML width & height closely agree with the intrinsic aspect ratio, honor both;
            // otherwise lock to the image's natural aspect ratio so banners/photos never squish.
            if (html_aspect / aspect - 1.0).abs() <= 0.12 {
                (target_w, (hh as f32).min(nat_h))
            } else {
                (target_w, target_w * aspect)
            }
        }
        (Some(hw), None) => {
            let target_w = (hw as f32).min(nat_w);
            (target_w, target_w * aspect)
        }
        (None, Some(hh)) => {
            let target_h = (hh as f32).min(nat_h);
            (target_h / aspect, target_h)
        }
        (None, None) => (nat_w, nat_h),
    };

    let bound_w = max_width.max(64.0);
    if w > bound_w {
        let scale = bound_w / w;
        w *= scale;
        h *= scale;
    }
    if h > MAX_INLINE_IMAGE_HEIGHT_PX {
        let scale = MAX_INLINE_IMAGE_HEIGHT_PX / h;
        w *= scale;
        h *= scale;
    }
    (w.max(16.0), h.max(16.0))
}

struct BlobImageSpec<'a> {
    source: &'a ImageSource,
    alt: &'a str,
    width_px: Option<u32>,
    height_px: Option<u32>,
    treatment: ImageTreatment,
    link_href: Option<&'a str>,
}

fn render_blob_image(
    store: AppStore,
    thread_id: ThreadId,
    spec: BlobImageSpec<'_>,
    ctx: RenderCtx,
) -> View {
    let needs_light_pad = matches!(
        spec.treatment,
        ImageTreatment::QrSafePad | ImageTreatment::DarkInkLightPad
    );
    let max_image_width = effective_inline_image_max_width(ctx.reading_max_width_px);

    match spec.source {
        // Blocked remote images stay completely invisible inside the email body (zero dashed
        // placeholder banners); the unified Image icon in the Option A header dock loads them.
        ImageSource::RemotePending { .. } if !ctx.blind_loaded => view().w(px(0.0)).h(px(0.0)),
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

            // Seamless Inline framing: no outer padded card box and no duplicate green badge.
            let mut frame = view().min_w(px(0.0)).max_w(relative(1.0)).gap_1();
            if needs_light_pad {
                frame = frame
                    .p_1p5()
                    .rounded(px(6.0))
                    .bg(paper_light_bg)
                    .text_color(paper_light_fg);
            }

            if let ImageSource::InlineData {
                data_uri,
                width,
                height,
            } = other
            {
                let (disp_w, disp_h) = compute_image_display_size(
                    *width,
                    *height,
                    spec.width_px,
                    spec.height_px,
                    max_image_width,
                );
                let radius = if disp_w <= 32.0 { 2.0 } else { 4.0 };
                frame = frame.child(
                    image(ImageSrc::from(data_uri.clone()).size(size(px(disp_w), px(disp_h))))
                        .test_id("rendered-native-email-image")
                        .w(px(disp_w))
                        .h(px(disp_h))
                        .max_w(relative(1.0))
                        .object_fit(ResizeMode::Contain)
                        .rounded(px(radius)),
                );
            } else if let Some(img) = transcoded
                && img.width > 0
                && img.height > 0
            {
                let (disp_w, disp_h) = compute_image_display_size(
                    img.width,
                    img.height,
                    spec.width_px,
                    spec.height_px,
                    max_image_width,
                );
                let radius = if disp_w <= 32.0 { 2.0 } else { 4.0 };
                let src = ImageSrc::rgba(img.width, img.height, img.rgba)
                    .size(size(px(disp_w), px(disp_h)));
                frame = frame.child(
                    image(src)
                        .test_id("rendered-native-email-image")
                        .w(px(disp_w))
                        .h(px(disp_h))
                        .max_w(relative(1.0))
                        .object_fit(ResizeMode::Contain)
                        .rounded(px(radius)),
                );
            } else if !spec.alt.is_empty() {
                frame = frame.child(text(spec.alt.to_owned()).text_xs().text_color(move || {
                    if needs_light_pad {
                        paper_light_fg()
                    } else {
                        theme().muted_foreground
                    }
                }));
            }

            if let Some(href) = spec.link_href {
                let href_hover = href.to_owned();
                let href_press = href.to_owned();
                let alert_hover = ecclesiamail_renderer::analyze_url_phishing(href, None);
                let alert_press = alert_hover.clone();
                let link_ref = element_ref();
                frame = frame
                    .element_ref(&link_ref)
                    .cursor(Cursor::Pointer)
                    .label(SharedString::from(t!("url_hover.inspect_link", url = href)))
                    .on_mouse_enter(move |_: &MouseEvent| {
                        store.set_hovered_link(
                            Some(InspectedUrl {
                                url: href_hover.clone().into(),
                                alert: alert_hover.clone(),
                            }),
                            Some(link_ref),
                        );
                    })
                    .on_press(move || {
                        store.set_hovered_link(
                            Some(InspectedUrl {
                                url: href_press.clone().into(),
                                alert: alert_press.clone(),
                            }),
                            Some(link_ref),
                        );
                    });
            }
            frame
        }
    }
}

#[cfg(test)]
mod tests {
    use ecclesiamail_renderer::Srgb;

    use super::*;

    #[test]
    fn relaxes_wrapper_and_image_widths_without_upscaling_small_assets() {
        assert_eq!(effective_wrapper_max_width(600.0, None), Some(600.0));
        assert_eq!(effective_wrapper_max_width(600.0, Some(900.0)), Some(900.0));
        assert_eq!(effective_wrapper_max_width(320.0, Some(900.0)), Some(320.0));
        assert_eq!(effective_wrapper_max_width(600.0, Some(1440.0)), None);

        assert!((effective_inline_image_max_width(None) - 600.0).abs() < f32::EPSILON);
        assert!((effective_inline_image_max_width(Some(920.0)) - 920.0).abs() < f32::EPSILON);
        assert!((effective_inline_image_max_width(Some(1600.0)) - 1100.0).abs() < f32::EPSILON);

        // A 400x200 image must never upscale even when reading width allows up to 1100px.
        let (w, h) = compute_image_display_size(
            400,
            200,
            None,
            None,
            effective_inline_image_max_width(Some(1600.0)),
        );
        assert!((w - 400.0).abs() < 0.5);
        assert!((h - 200.0).abs() < 0.5);
    }

    #[test]
    fn preserves_natural_aspect_ratio_for_banners_portraits_and_small_logos() {
        // Mailchimp wide banner with width="564" and missing height: must NOT crush to 88px.
        let (bw, bh) = compute_image_display_size(1200, 380, Some(564), None, 600.0);
        assert!((bw - 564.0).abs() < 0.5);
        assert!((bh - 178.6).abs() < 0.5);

        // Tall portrait photo: must NOT cap height artificially at 260px.
        let (pw, ph) = compute_image_display_size(640, 820, None, None, 600.0);
        assert!((pw - 600.0).abs() < 0.5);
        assert!((ph - 768.75).abs() < 0.5);

        // Small brand logo: must NOT upscale beyond intrinsic 180x56.
        let (lw, lh) = compute_image_display_size(180, 56, Some(320), None, 600.0);
        assert!((lw - 180.0).abs() < 0.5);
        assert!((lh - 56.0).abs() < 0.5);
    }

    #[test]
    fn node_has_visible_content_filters_empty_spacer_grids_and_hidden_remote_images() {
        let empty_spacer_grid = NshEmailNode::Grid {
            columns: 1,
            rows: 1,
            cell_spacing_px: 0.0,
            style: BoxStyle::default(),
            cells: vec![GridCell {
                col_start: 0,
                col_span: 1,
                row_start: 0,
                row_span: 1,
                style: BoxStyle::default(),
                children: vec![NshEmailNode::RichText {
                    heading_level: None,
                    align: HorizontalAlign::Start,
                    runs: vec![RichTextRun {
                        text: "   \n\t ".to_owned(),
                        style: TextStyle::default(),
                        link_href: None,
                        phishing_alert: None,
                    }],
                }],
            }],
        };
        assert!(!node_has_visible_content(&empty_spacer_grid, false));
        assert!(!node_has_visible_content(&empty_spacer_grid, true));

        let pending_img = NshEmailNode::BlobImage {
            image_id: "img-1".to_owned(),
            source: ImageSource::RemotePending {
                url: "https://cdn.example.org/banner.png".to_owned(),
                quarantined: false,
            },
            alt: "Banner".to_owned(),
            width_px: Some(600),
            height_px: Some(190),
            treatment: ImageTreatment::Normal,
            link_href: None,
        };
        let remote_only_grid = NshEmailNode::Grid {
            columns: 1,
            rows: 1,
            cell_spacing_px: 0.0,
            style: BoxStyle::default(),
            cells: vec![GridCell {
                col_start: 0,
                col_span: 1,
                row_start: 0,
                row_span: 1,
                style: BoxStyle::default(),
                children: vec![pending_img],
            }],
        };
        assert!(!node_has_visible_content(&remote_only_grid, false));
        assert!(node_has_visible_content(&remote_only_grid, true));

        let inline_cid_img = NshEmailNode::BlobImage {
            image_id: "img-cid".to_owned(),
            source: ImageSource::InlineCid {
                cid: "logo@example.org".to_owned(),
            },
            alt: String::new(),
            width_px: Some(120),
            height_px: Some(40),
            treatment: ImageTreatment::Normal,
            link_href: None,
        };
        assert!(node_has_visible_content(&inline_cid_img, false));

        let flex_with_price = NshEmailNode::Flex {
            direction: FlexDirection::Column,
            style: BoxStyle::default(),
            children: vec![
                empty_spacer_grid,
                NshEmailNode::RichText {
                    heading_level: None,
                    align: HorizontalAlign::Start,
                    runs: vec![
                        RichTextRun {
                            text: "$".to_owned(),
                            style: TextStyle::default(),
                            link_href: None,
                            phishing_alert: None,
                        },
                        RichTextRun {
                            text: "9".to_owned(),
                            style: TextStyle::default(),
                            link_href: None,
                            phishing_alert: None,
                        },
                        RichTextRun {
                            text: "99".to_owned(),
                            style: TextStyle::default(),
                            link_href: None,
                            phishing_alert: None,
                        },
                    ],
                },
            ],
        };
        assert!(node_has_visible_content(&flex_with_price, false));

        let button = NshEmailNode::ButtonLink {
            href: "https://example.org/buy".to_owned(),
            label: "Buy now".to_owned(),
            background: Srgb::rgb(37, 99, 235),
            foreground: Srgb::rgb(255, 255, 255),
            border_radius_px: 6.0,
            phishing_alert: None,
        };
        assert!(node_has_visible_content(&button, false));
        assert!(node_has_visible_content(
            &NshEmailNode::Divider {
                color: None,
                thickness_px: 1.0,
            },
            false
        ));
    }
}
