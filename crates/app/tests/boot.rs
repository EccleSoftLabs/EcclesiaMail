//! Headless boot, RTL Arabic, pseudo-locale `en-XA`, and 16-theme contrast verification tests.

use nsh_core::element::Root;
use nsh_core::geometry::{px, size};
use nsh_core::platform::{Languages, Locale};
use nsh_core::prelude::*;
use nsh_engine::EngineConfig;
use nsh_testing::Headless;
use nsh_ui::{ButtonVariant, PressEvent, badge, button, separator};

use ecclesiamail_app::theme::{Contrast, FAMILIES, default_tokens, tokens_for};

fn start_with_locale(tag: &str, rtl: bool) -> Headless {
    let mut config = EngineConfig::new(ecclesiamail_app::root());
    config.viewport = size(px(1280.0), px(800.0));
    let locale = Locale::parse(tag).expect("valid BCP-47 locale tag");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    config.environment.rtl = rtl;
    Headless::start(config).expect("headless NSH engine starts")
}

#[test]
fn boots_pure_rust_nsh_shell() {
    let mut app = start_with_locale("en", false);
    app.wait_for("EcclesiaMail")
        .expect("root shell renders app title");
    assert!(app.screen().shows("Up to date"));
    assert!(app.screen().shows("Inbox"));
    assert!(app.screen().shows("Spam"));
    assert!(app.screen().shows("Today"));
    assert!(app.screen().shows("Reading List"));
    assert!(app.screen().shows("Sender Gate"));
    assert!(app.screen().shows("Structured View"));
}

#[test]
fn boots_in_arabic_rtl() {
    let mut app = start_with_locale("ar", true);
    app.wait_for("محدث - الآن")
        .expect("Arabic RTL localization renders");
    assert!(app.screen().shows("الوارد"));
    assert!(app.screen().shows("البريد المزعج"));
    assert!(app.screen().shows("بوابة المرسلين"));
}

#[test]
fn every_visible_text_goes_through_localization() {
    let mut app = start_with_locale("en-XA", false);
    app.wait_for("⟦ÉççļéšîåṀåîļ⟧")
        .expect("pseudo-locale renders root title");
    let untranslated: Vec<&str> = app
        .screen()
        .texts()
        .into_iter()
        .filter(|text| !text.contains('⟦') && text.chars().any(|c| c.is_ascii_alphabetic()))
        .collect();
    assert!(
        untranslated.is_empty(),
        "visible text bypassed localization: {untranslated:?}"
    );
}

#[test]
fn all_17_themes_and_contrast_tiers_build_cleanly() {
    assert_eq!(FAMILIES.len(), 17);
    for family in &FAMILIES {
        for contrast in [Contrast::Standard, Contrast::High] {
            let _tokens = tokens_for(family.id, contrast);
        }
    }
}

#[component]
fn NshUiSmokeSurface() -> impl IntoElement {
    let clicks = signal(0_u32);
    view()
        .gap_2()
        .p_4()
        .child(badge().child(text(move || format!("Clicks: {}", clicks.get()))))
        .child(separator())
        .child(
            button()
                .variant(ButtonVariant::Default)
                .on_press(move |_: &PressEvent| clicks.update(|c| *c += 1))
                .child("Trigger nsh-ui"),
        )
}

#[test]
fn nsh_ui_components_work_with_ecclesiamail_theme_tokens() {
    let root = Root::of::<NshUiSmokeSurface>().tokens(default_tokens());
    let mut app = Headless::start(EngineConfig::new(root)).expect("nsh-ui smoke surface boots");
    app.wait_for("Clicks: 0").expect("nsh-ui badge renders");
    app.press("Trigger nsh-ui")
        .expect("nsh-ui button handles press");
    app.wait_for("Clicks: 1")
        .expect("nsh-ui button press updates reactive state");
}
