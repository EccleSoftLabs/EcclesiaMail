//! Mode B Editorial Reader built on native `nsh_base::text_view` at a serene `680pt` reading
//! measure with selectable typography (*Newsreader*, *Merriweather*, *Inter*, *JetBrains Mono*),
//! `14-24pt` scaling with dedicated `Minus`/`Plus` icons & distinct accessibility labels, and
//! persistent preference saving.

use ecclesiamail_core::ReadingWidthMode;
use ecclesiamail_renderer::{EditorialBlock, EditorialDoc, SurfaceMode};
use nsh_base::{SelectItem, TextViewLinkPressEvent, text_view, theme};
use nsh_core::desktop::MenuRole;
use nsh_core::element::desktop::MenuItem;
use nsh_core::prelude::*;

use crate::state::{AppStore, InspectedUrl};
use crate::theme::{ReadingFont, paper_dark_fg, paper_light_fg};
use crate::ui::{ControlSize, clean_f32_to_f64, ui_number_input, ui_select, ui_separator};

/// Renders the Mode B `680pt` Editorial Reader surface and its typography toolbar.
pub fn editorial_reader_view(store: AppStore, doc: &EditorialDoc, surface: SurfaceMode) -> View {
    let markdown: SharedString = editorial_to_markdown(doc).into();
    let selected_text = signal(String::new());
    let minutes = doc.estimated_reading_minutes.to_string();
    let words = doc.word_count.to_string();
    let default_measure = doc.measure_pt;
    let measure = move || -> Length {
        if store.reading_width.get() == ReadingWidthMode::Full {
            relative(1.0).into()
        } else {
            px(store
                .effective_reading_max_width_px()
                .unwrap_or(default_measure))
            .into()
        }
    };

    let font_items: Vec<SelectItem> = ReadingFont::ALL
        .iter()
        .map(|f| SelectItem::new(f.id(), f.display_name()))
        .collect();

    let fg = move || match surface {
        SurfaceMode::Light => paper_light_fg(),
        SurfaceMode::Dark => paper_dark_fg(),
    };

    view()
        .w_full()
        .min_w(px(0.0))
        .items_center()
        .gap_4()
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .max_w(measure)
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_3()
                .child(
                    text(t!(
                        "viewport.reading_time",
                        minutes = minutes,
                        words = words
                    ))
                    .text_xs()
                    .tabular_nums()
                    .text_color(move || theme().muted_foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .min_w(px(0.0))
                        .gap_2()
                        .child(ui_select(
                            font_items,
                            move || Some(SharedString::from(store.reading_font.get().id())),
                            move || SharedString::from(store.reading_font.get().display_name()),
                            move || Some(SharedString::from(t!("viewport.font_family"))),
                            move |next: &Option<SharedString>| {
                                if let Some(id) = next {
                                    store.set_reading_font(ReadingFont::from_id(id.as_ref()));
                                }
                            },
                        ))
                        .child(
                            ui_number_input(
                                move || Some(clean_f32_to_f64(store.reading_font_size.get())),
                                14.0,
                                24.0,
                                0.5,
                                Some("pt"),
                                None,
                                ControlSize::Sm,
                                move || Some(SharedString::from(t!("settings.reading_font_size"))),
                                move |val| store.set_reading_font_size(val as f32),
                            )
                            .w(px(132.0))
                            .test_id("editorial-font-size-input"),
                        ),
                ),
        )
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .max_w(measure)
                .child(ui_separator()),
        )
        .child(
            view()
                .test_id("editorial-reader-column")
                .w_full()
                .min_w(px(0.0))
                .max_w(measure)
                .gap_3()
                .selectable(true)
                .on_text_selection_change(move |ev: &TextSelectionEvent| {
                    selected_text.set(ev.text.clone());
                })
                .context_menu(move || {
                    let has_sel = selected_text.with(|s| !s.trim().is_empty());
                    Some(vec![
                        MenuItem::role(MenuRole::Copy),
                        MenuItem::role(MenuRole::SelectAll),
                        MenuItem::separator(),
                        MenuItem::new(t!("viewport.ctx_reply_quote"))
                            .disabled(!has_sel)
                            .on_select(move || {
                                let sel = selected_text.get_untracked();
                                if !sel.trim().is_empty() {
                                    store.open_reply_with_quote(&sel);
                                }
                            }),
                        MenuItem::new(t!("viewport.ctx_search_selection"))
                            .disabled(!has_sel)
                            .on_select(move || {
                                let sel = selected_text.get_untracked();
                                if !sel.trim().is_empty() {
                                    store.search_vault_for(&sel);
                                }
                            }),
                    ])
                })
                .child(
                    text_view()
                        .w_full()
                        .min_w(px(0.0))
                        .markdown(Some(markdown))
                        .selectable(true)
                        .on_link_press(move |ev: &TextViewLinkPressEvent| {
                            let alert = ecclesiamail_renderer::analyze_url_phishing(&ev.url, None);
                            store.set_hovered_link(
                                Some(InspectedUrl {
                                    url: ev.url.clone(),
                                    alert,
                                }),
                                None,
                            );
                        })
                        .gap_3()
                        .font_family(move || store.reading_font.get().family_stack())
                        .text_size(move || px(store.reading_font_size.get()))
                        .line_height(move || px(store.reading_font_size.get() * 1.6))
                        .text_color(fg),
                ),
        )
}

fn editorial_to_markdown(doc: &EditorialDoc) -> String {
    let mut out = String::new();
    if let Some(title) = &doc.title {
        out.push_str("# ");
        out.push_str(title);
        out.push_str("\n\n");
    }
    if let Some(byline) = &doc.byline {
        out.push('*');
        out.push_str(byline);
        out.push_str("*\n\n");
    }
    for block in &doc.blocks {
        match block {
            EditorialBlock::Heading { level, text } => {
                let hashes = "#".repeat(usize::from((*level).clamp(1, 6)));
                out.push_str(&format!("{hashes} {text}\n\n"));
            }
            EditorialBlock::Paragraph { runs } => {
                for run in runs {
                    if let Some(href) = &run.link_href {
                        out.push_str(&format!("[{}]({})", run.text, href));
                    } else if run.style.bold {
                        out.push_str(&format!("**{}**", run.text));
                    } else if run.style.italic {
                        out.push_str(&format!("*{}*", run.text));
                    } else if run.style.monospace {
                        out.push_str(&format!("`{}`", run.text));
                    } else {
                        out.push_str(&run.text);
                    }
                }
                out.push_str("\n\n");
            }
            EditorialBlock::PullQuote { text, attribution } => {
                out.push_str(&format!("> {text}\n"));
                if let Some(attr) = attribution {
                    out.push_str(&format!("> - {attr}\n"));
                }
                out.push('\n');
            }
            EditorialBlock::CodeBlock { language, code } => {
                let lang = language.as_deref().unwrap_or("");
                out.push_str(&format!("```{lang}\n{code}\n```\n\n"));
            }
            EditorialBlock::BulletList { ordered, items } => {
                for (i, item) in items.iter().enumerate() {
                    if *ordered {
                        out.push_str(&format!("{}. {item}\n", i + 1));
                    } else {
                        out.push_str(&format!("- {item}\n"));
                    }
                }
                out.push('\n');
            }
            EditorialBlock::Figure { caption, alt, .. } => {
                let text = caption.as_deref().unwrap_or(alt.as_str());
                if !text.is_empty() {
                    out.push_str(&format!("*{text}*\n\n"));
                }
            }
            EditorialBlock::Divider => {
                out.push_str("---\n\n");
            }
        }
    }
    out
}
