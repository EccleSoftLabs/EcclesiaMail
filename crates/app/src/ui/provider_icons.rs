//! Authentic multi-color vector brand logos for every supported email provider.
//!
//! Every provider logo renders as a cached native NSH `svg(...)` element with crisp multi-color
//! brand geometry at any logical size (`14px` thread-row badges through `32px` onboarding tiles)
//! with zero external network fetches and zero blurry bitmap upscaling.

use std::sync::OnceLock;

use ecclesiamail_core::{AccountsBadgeFormat, ProviderBrand};
use nsh_base::theme;
use nsh_core::element::{ImageSrc, svg};
use nsh_core::prelude::*;

use crate::ui::icons::brand_mark_source;

const PROVIDER_BRAND_COUNT: usize = ProviderBrand::ALL.len();

fn wrapped_badge(bg_a: &str, bg_b: &str, inner: &str) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="{bg_a}"/><stop offset="100%" stop-color="{bg_b}"/></linearGradient></defs><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="url(#g)"/>{inner}</svg>"##
    )
}

fn provider_svg_markup(brand: ProviderBrand) -> String {
    match brand {
        // Official Google Gmail 4-color M envelope geometry
        ProviderBrand::Gmail => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="5.5" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="0.9"/><path fill="#4285F4" d="M4.5 17.5h2.7V11L3.6 8.3v8.3c0 .5.4.9.9.9z"/><path fill="#34A853" d="M16.8 17.5h2.7c.5 0 .9-.4.9-.9V8.3L16.8 11v6.5z"/><path fill="#FBBC05" d="M16.8 6.5V11l3.6-2.7V7.1c0-1.1-1.3-1.7-2.2-1.1l-1.4 1.05z"/><path fill="#EA4335" d="M7.2 11V6.5l4.8 3.6 4.8-3.6V11l-4.8 3.6L7.2 11z"/><path fill="#C5221F" d="M3.6 7.1v1.2L7.2 11V6.5L5.8 5.45C4.9 4.8 3.6 5.45 3.6 6.55V7.1z"/></svg>"##.to_owned(),

        // Official Microsoft Outlook multi-layer blue envelope + O tile
        ProviderBrand::Outlook => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="7" y="3" width="14" height="12" rx="2" fill="#0364B8"/><path fill="#28A8EA" d="M7 9.5L14 14l7-4.5v9a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-9z"/><path fill="#1490DF" d="M7 9.5L14 14l7-4.5V11l-7 4.6L7 11V9.5z"/><path fill="#50D9FF" d="M9 5h10v3.8L14 12 9 8.8V5z"/><rect x="2" y="6.5" width="11" height="11" rx="2.2" fill="#0078D4"/><ellipse cx="7.5" cy="12" rx="2.9" ry="3.4" fill="none" stroke="#FFFFFF" stroke-width="1.8"/></svg>"##.to_owned(),

        // Classic Microsoft Hotmail / Live blue + 4-color window envelope mark
        ProviderBrand::Hotmail => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="#0072C6"/><path fill="#FFFFFF" d="M5 8.2C5 7.5 5.5 7 6.2 7h11.6c.7 0 1.2.5 1.2 1.2v7.6c0 .7-.5 1.2-1.2 1.2H6.2c-.7 0-1.2-.5-1.2-1.2V8.2z" opacity="0.96"/><path fill="none" stroke="#0072C6" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M5.6 8l6.4 4.6L18.4 8"/><rect x="14.5" y="13.5" width="2.4" height="2.4" rx="0.4" fill="#F25022"/><rect x="17.3" y="13.5" width="2.4" height="2.4" rx="0.4" fill="#7FBA00"/><rect x="14.5" y="16.3" width="2.4" height="2.4" rx="0.4" fill="#00A4EF"/><rect x="17.3" y="16.3" width="2.4" height="2.4" rx="0.4" fill="#FFB900"/></svg>"##.to_owned(),

        // Yahoo Mail signature purple Y! mark
        ProviderBrand::Yahoo => wrapped_badge(
            "#720E9E",
            "#5200B8",
            r##"<path fill="#FFFFFF" d="M6.2 7.2h2.6l2.1 4.4 2.1-4.4h2.5l-3.4 6.6v3.4H9.6v-3.4L6.2 7.2z"/><circle cx="17.4" cy="15.9" r="1.35" fill="#FFFFFF"/><path fill="#FFFFFF" d="M16.5 7.2h2.1l-.5 6.4h-1.3l-.3-6.4z"/>"##,
        ),

        // Apple iCloud Mail vibrant sky-blue cloud & envelope mark
        ProviderBrand::ICloud => wrapped_badge(
            "#38BDF8",
            "#007AFF",
            r##"<path fill="#FFFFFF" d="M17.4 16.5H7.2a3.3 3.3 0 0 1-.4-6.58A4.6 4.6 0 0 1 15.8 9a3.5 3.5 0 0 1 1.6 7.5z"/><path fill="none" stroke="#007AFF" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" d="M8.5 11.4L12 13.8l3.5-2.4"/>"##,
        ),

        // Fastmail iconic royal-blue + warm-gold geometric F/envelope fold
        ProviderBrand::Fastmail => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="#1F51B6"/><path fill="#F5A623" d="M5 7.5L12 12.6 19 7.5V6.6c0-.6-.5-1.1-1.1-1.1H6.1C5.5 5.5 5 6 5 6.6v.9z"/><path fill="#FFFFFF" d="M5 9.2v8.2c0 .6.5 1.1 1.1 1.1h11.8c.6 0 1.1-.5 1.1-1.1V9.2l-7 5.1-7-5.1z"/><path fill="#F5A623" d="M12 14.3L19 9.2v2.4l-7 5-7-5V9.2l7 5.1z" opacity="0.28"/></svg>"##.to_owned(),

        // Proton Mail iconic purple layered envelope crystal
        ProviderBrand::Proton => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><defs><linearGradient id="pm1" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#B89CFF"/><stop offset="100%" stop-color="#6D4AFF"/></linearGradient><linearGradient id="pm2" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#6D4AFF"/><stop offset="100%" stop-color="#4A27D6"/></linearGradient></defs><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="#F4F0FF"/><path fill="url(#pm1)" d="M4.5 7.3c0-.9 1.05-1.45 1.8-.9l5.7 4.45 5.7-4.45c.75-.55 1.8 0 1.8.9v9.4c0 1-.8 1.8-1.8 1.8H6.3c-1 0-1.8-.8-1.8-1.8V7.3z"/><path fill="url(#pm2)" d="M15.6 10.6L19.5 7.5v9.2c0 1-.8 1.8-1.8 1.8h-2.1v-7.9z"/><path fill="#FFFFFF" opacity="0.22" d="M4.5 7.3L12 13.1l7.5-5.8v2.1L12 15.2 4.5 9.4V7.3z"/></svg>"##.to_owned(),

        // Aster Mail iconic crisp geometric blue M-wing / star mark
        ProviderBrand::Aster => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><defs><linearGradient id="am" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#3B82F6"/><stop offset="100%" stop-color="#1D4ED8"/></linearGradient></defs><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="url(#am)"/><path fill="#FFFFFF" d="M5.2 7.2c0-.7.82-1.12 1.38-.7L12 10.6l5.42-4.1c.56-.42 1.38 0 1.38.7v9.6c0 .66-.54 1.2-1.2 1.2H15.4v-6.1L12 14.5l-3.4-2.6V18H6.4c-.66 0-1.2-.54-1.2-1.2V7.2z"/><circle cx="12" cy="6.2" r="1.35" fill="#93C5FD"/></svg>"##.to_owned(),

        // Official EtherMail geometric violet hexagon + vibrant electric-blue E emblem (ethermail.io)
        ProviderBrand::EtherMail => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="5.5" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="0.9"/><g transform="translate(3.0 4.1) scale(0.123)"><path fill="#9D8CF6" d="M-0.35 64.15L36.40 127.76H109.88L146.63 64.11L109.66 0.24H36.17L-0.35 64.15ZM98.81 19.07L124.94 64.15L98.99 109.01H47.29L21.45 64.15L47.01 19.07H98.81Z"/><path fill="#1C64F2" d="M33.03 63.75L52.21 96.96H94.00L103.95 79.72L61.26 79.68L57.06 72.39H108.18L113.18 63.75L108.18 55.09H57.06L61.26 47.80H103.96L94.02 30.57H52.18L33.03 63.75Z"/></g></svg>"##.to_owned(),

        // Tuta signature deep crimson stylized wing/envelope emblem
        ProviderBrand::Tuta => wrapped_badge(
            "#B91C1C",
            "#840010",
            r##"<path fill="#FFFFFF" d="M5.5 7.5h13l-6.5 5.4L5.5 7.5zm0 2.5l6.5 5.2L18.5 10v6.8c0 .55-.45 1-1 1h-11c-.55 0-1-.45-1-1V10z"/>"##,
        ),

        // Zoho Mail signature 4-color tile envelope
        ProviderBrand::Zoho => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="0.9"/><rect x="4" y="6" width="7.5" height="5.5" rx="1.2" fill="#E42527"/><rect x="12.5" y="6" width="7.5" height="5.5" rx="1.2" fill="#089949"/><rect x="4" y="12.5" width="7.5" height="5.5" rx="1.2" fill="#226DB4"/><rect x="12.5" y="12.5" width="7.5" height="5.5" rx="1.2" fill="#F9B21D"/><path fill="none" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M5.4 7.8L12 12.6l6.6-4.8"/></svg>"##.to_owned(),

        // AOL Mail high-contrast obsidian + electric-blue Aol. badge
        ProviderBrand::Aol => wrapped_badge(
            "#1E293B",
            "#0F172A",
            r##"<path fill="#FFFFFF" d="M6.4 16.5L9.5 7.5h2.2l3.1 9h-2.2l-.6-2H9.2l-.6 2H6.4zm3.3-3.7h1.8l-.9-2.9-.9 2.9z"/><circle cx="17.1" cy="15.3" r="1.7" fill="#38BDF8"/>"##,
        ),

        // GMX deep navy envelope emblem
        ProviderBrand::Gmx => wrapped_badge(
            "#1C449B",
            "#102B6B",
            r##"<rect x="4.8" y="7.2" width="14.4" height="9.6" rx="1.6" fill="none" stroke="#FFFFFF" stroke-width="1.7"/><path fill="none" stroke="#FFFFFF" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M5.4 8.2L12 13l6.6-4.8"/>"##,
        ),

        // WEB.DE vivid yellow & cobalt blue emblem
        ProviderBrand::WebDe => wrapped_badge(
            "#FFD400",
            "#F5B800",
            r##"<rect x="4.8" y="7.2" width="14.4" height="9.6" rx="1.6" fill="#005CA9"/><path fill="none" stroke="#FFD400" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M5.5 8.2L12 12.8l6.5-4.6"/>"##,
        ),

        // Mail.com royal blue @ emblem
        ProviderBrand::MailCom => wrapped_badge(
            "#0066CC",
            "#00448A",
            r##"<circle cx="12" cy="12" r="3" fill="none" stroke="#FFFFFF" stroke-width="1.8"/><path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" d="M15 9v3.6a2.3 2.3 0 0 0 4.6 0v-.6a7.6 7.6 0 1 0-3.1 6.1"/>"##,
        ),

        // Yandex Mail iconic red flap + crisp white envelope
        ProviderBrand::Yandex => r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="#FC3F1D"/><rect x="4.6" y="7.2" width="14.8" height="10" rx="1.6" fill="#FFFFFF"/><path fill="#FC3F1D" d="M4.6 7.6L12 13.4l7.4-5.8H4.6z"/><path fill="#FFCC00" d="M12 13.4l7.4 3.8H4.6l7.4-3.8z" opacity="0.25"/></svg>"##.to_owned(),

        // Mail.ru signature blue + amber @ emblem
        ProviderBrand::MailRu => wrapped_badge(
            "#005FF9",
            "#0046C7",
            r##"<circle cx="12" cy="12" r="3.1" fill="none" stroke="#FFB800" stroke-width="1.9"/><path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" d="M15.1 9v3.4a2.3 2.3 0 0 0 4.6 0V12a7.7 7.7 0 1 0-3.2 6.2"/>"##,
        ),

        // Posteo clean forest green envelope + leaf shield
        ProviderBrand::Posteo => wrapped_badge(
            "#2E7D32",
            "#1B5E20",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M5.5 8.5h13v8.2a1.3 1.3 0 0 1-1.3 1.3H6.8a1.3 1.3 0 0 1-1.3-1.3V8.5zm0 0L12 13.4l6.5-4.9"/>"##,
        ),

        // Mailbox.org crisp teal-green security mail emblem
        ProviderBrand::MailboxOrg => wrapped_badge(
            "#0D9488",
            "#0F766E",
            r##"<rect x="5" y="7.2" width="14" height="9.6" rx="1.6" fill="none" stroke="#FFFFFF" stroke-width="1.7"/><path fill="none" stroke="#FFFFFF" stroke-width="1.7" stroke-linecap="round" d="M5.5 8.2L12 13l6.5-4.8"/><circle cx="17.6" cy="6.6" r="1.8" fill="#5EEAD4"/>"##,
        ),

        // StartMail deep indigo + privacy lock envelope
        ProviderBrand::StartMail => wrapped_badge(
            "#4338CA",
            "#312E81",
            r##"<path fill="#FFFFFF" d="M12 5.6l5.6 2.5v3.8c0 3.5-2.4 5.9-5.6 6.9-3.2-1-5.6-3.4-5.6-6.9V8.1L12 5.6z" opacity="0.22"/><path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M5.5 8.4h13v8.2h-13V8.4zm0 0L12 13.1l6.5-4.7"/>"##,
        ),

        // Mailfence signature steel-blue fence/envelope mark
        ProviderBrand::Mailfence => wrapped_badge(
            "#2563EB",
            "#1E40AF",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M6 17V9l6-3.5L18 9v8M6 12h12M12 5.5V17"/>"##,
        ),

        // Hushmail crisp cyan-blue private shield
        ProviderBrand::Hushmail => wrapped_badge(
            "#0284C7",
            "#0369A1",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M7.5 7v10M16.5 7v10M7.5 12h9"/>"##,
        ),

        // Migadu Swiss crimson minimalist M mark
        ProviderBrand::Migadu => wrapped_badge(
            "#DC2626",
            "#991B1B",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M6.2 16.8V7.6L12 13l5.8-5.4v9.2"/>"##,
        ),

        // Runbox Nordic blue + crisp white box
        ProviderBrand::Runbox => wrapped_badge(
            "#1D4ED8",
            "#1E3A8A",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 5.4l6.2 3.3v6.6L12 18.6l-6.2-3.3V8.7L12 5.4zm0 6.6l6.2-3.3M12 12v6.6M12 12L5.8 8.7"/>"##,
        ),

        // Purelymail minimalist violet-slate mail mark
        ProviderBrand::Purelymail => wrapped_badge(
            "#7C3AED",
            "#5B21B6",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M8.5 17V7.2h4.2a2.9 2.9 0 0 1 0 5.8H8.5"/>"##,
        ),

        // Disroot emerald/teal privacy mail mark
        ProviderBrand::Disroot => wrapped_badge(
            "#059669",
            "#047857",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M7.8 7.2h3.4a4.8 4.8 0 0 1 0 9.6H7.8V7.2z"/>"##,
        ),

        // Riseup bold crimson bird/star emblem
        ProviderBrand::Riseup => wrapped_badge(
            "#E11D48",
            "#9F1239",
            r##"<polygon fill="#FFFFFF" points="12 5.8 13.7 10.1 18.3 10.4 14.8 13.4 15.9 17.9 12 15.4 8.1 17.9 9.2 13.4 5.7 10.4 10.3 10.1"/>"##,
        ),

        // QQ Mail signature gold-and-navy envelope
        ProviderBrand::QqMail => wrapped_badge(
            "#1E3A8A",
            "#172554",
            r##"<rect x="5" y="7.4" width="14" height="9.4" rx="1.6" fill="#FACC15"/><path fill="none" stroke="#1E3A8A" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M5.6 8.3L12 13.1l6.4-4.8"/>"##,
        ),

        // NetEase 163/126 signature red envelope
        ProviderBrand::NetEase => wrapped_badge(
            "#E60012",
            "#B3000E",
            r##"<rect x="5" y="7.4" width="14" height="9.4" rx="1.6" fill="none" stroke="#FFFFFF" stroke-width="1.8"/><path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M5.6 8.3L12 13.1l6.4-4.8"/>"##,
        ),

        // Naver Mail iconic bright green N badge
        ProviderBrand::Naver => wrapped_badge(
            "#03C75A",
            "#02A54A",
            r##"<path fill="#FFFFFF" d="M7.5 16.8V7.2h2.7l3.6 5.2V7.2h2.7v9.6h-2.7l-3.6-5.2v5.2H7.5z"/>"##,
        ),

        // Orange Mail signature bright orange square badge
        ProviderBrand::Orange => wrapped_badge(
            "#FF7900",
            "#E66000",
            r##"<rect x="5.2" y="14.2" width="13.6" height="3.2" rx="0.9" fill="#FFFFFF"/><path fill="none" stroke="#FFFFFF" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M5.8 7.6L12 11.8l6.2-4.2"/>"##,
        ),

        // Generic IMAP / POP3 clean steel-blue server mail mark
        ProviderBrand::CustomImap => wrapped_badge(
            "#475569",
            "#334155",
            r##"<rect x="5" y="7.2" width="14" height="9.6" rx="1.6" fill="none" stroke="#FFFFFF" stroke-width="1.7"/><path fill="none" stroke="#FFFFFF" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M5.6 8.2L12 12.8l6.4-4.6"/>"##,
        ),

        // Generic JMAP vibrant cyan-indigo modern JSON mail mark
        ProviderBrand::CustomJmap => wrapped_badge(
            "#0EA5E9",
            "#2563EB",
            r##"<path fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M9 7.5c-1.3 0-1.8.6-1.8 1.8v1.4c0 .9-.5 1.3-1.2 1.3.7 0 1.2.4 1.2 1.3v1.4c0 1.2.5 1.8 1.8 1.8M15 7.5c1.3 0 1.8.6 1.8 1.8v1.4c0 .9.5 1.3 1.2 1.3-.7 0-1.2.4-1.2 1.3v1.4c0 1.2-.5 1.8-1.8 1.8"/><circle cx="12" cy="12" r="1.5" fill="#FFFFFF"/>"##,
        ),

        // Local encrypted EcclesiaMail vault (uses brand_mark_source directly)
        ProviderBrand::LocalVault => String::new(),
    }
}

/// Returns the cached native SVG [`ImageSrc`] for `brand`.
#[must_use]
pub fn provider_logo_source(brand: ProviderBrand) -> ImageSrc {
    if brand == ProviderBrand::LocalVault {
        return brand_mark_source();
    }
    static CACHE: [OnceLock<ImageSrc>; PROVIDER_BRAND_COUNT] =
        [const { OnceLock::new() }; PROVIDER_BRAND_COUNT];
    let slot = brand.slot_index();
    CACHE[slot]
        .get_or_init(|| ImageSrc::svg_markup(&provider_svg_markup(brand)))
        .clone()
}

/// Renders the authentic multi-color vector brand logo for `brand` at `size_pt`.
pub fn provider_logo(brand: ProviderBrand, size_pt: f32) -> impl IntoElement {
    svg(provider_logo_source(brand))
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .accessibility_elements_hidden(true)
}

/// Renders the authentic multi-color vector brand logo tightly clipped edge-to-edge inside a
/// `size_pt x size_pt` rounded container (`radius_pt`), stripping the outer SVG viewBox margin so
/// logo-only tiles (`2px` inset) and Unified Inbox corner badges (`1.3px` border) stay crisp and
/// concentric without double borders.
pub fn provider_logo_clipped(brand: ProviderBrand, size_pt: f32, radius_pt: f32) -> View {
    let scale = match brand {
        ProviderBrand::LocalVault => 1.0,
        ProviderBrand::Outlook => 1.04,
        ProviderBrand::Gmail | ProviderBrand::EtherMail => 1.11,
        _ => 1.14,
    };
    let inner_sz = size_pt * scale;
    let base = view()
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .rounded(px(radius_pt))
        .border_curve(BorderCurve::Continuous)
        .overflow_hidden()
        .items_center()
        .justify_center()
        .accessibility_elements_hidden(true);
    let base = if matches!(brand, ProviderBrand::Outlook) {
        base.bg(move || theme().card)
    } else {
        base
    };
    base.child(
        svg(provider_logo_source(brand))
            .w(px(inner_sz))
            .h(px(inner_sz))
            .flex_shrink(0.0)
            .accessibility_elements_hidden(true),
    )
}

/// Returns the cached native SVG [`ImageSrc`] for the Unified Inbox emblem.
#[must_use]
pub fn unified_inbox_logo_source() -> ImageSrc {
    static CACHE: OnceLock<ImageSrc> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            ImageSrc::svg_markup(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><defs><linearGradient id="ui_bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0A84FF"/><stop offset="100%" stop-color="#0055D4"/></linearGradient></defs><rect x="0" y="0" width="24" height="24" rx="5.5" fill="url(#ui_bg)"/><rect x="4.5" y="5.2" width="15" height="2.4" rx="1.2" fill="#FFFFFF" opacity="0.58"/><path fill="#FFFFFF" d="M4.5 9.6c0-.9.72-1.6 1.62-1.6h11.76c.9 0 1.62.7 1.62 1.6v7.1c0 1.15-.95 2.1-2.1 2.1H6.6c-1.15 0-2.1-.95-2.1-2.1V9.6zm2.4 1.2v2.2h2.75c.35 1.1 1.32 1.85 2.35 1.85s2-.75 2.35-1.85h2.75v-2.2H6.9z"/></svg>"##,
            )
        })
        .clone()
}

/// Renders the Unified Inbox brand tile tightly clipped inside `size_pt x size_pt` (`radius_pt`).
pub fn unified_inbox_logo_clipped(size_pt: f32, radius_pt: f32) -> View {
    view()
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .rounded(px(radius_pt))
        .border_curve(BorderCurve::Continuous)
        .overflow_hidden()
        .items_center()
        .justify_center()
        .accessibility_elements_hidden(true)
        .child(
            svg(unified_inbox_logo_source())
                .w(px(size_pt))
                .h(px(size_pt))
                .flex_shrink(0.0)
                .accessibility_elements_hidden(true),
        )
}

/// Formats an unread count for compact corner badge pills on logo-only account tiles so badges
/// stay bounded and never collide across an `8px` column gap.
#[must_use]
pub fn format_unread_badge(count: usize, format: AccountsBadgeFormat) -> String {
    match format {
        AccountsBadgeFormat::Cap99Plus => {
            if count > 99 {
                "99+".to_owned()
            } else {
                count.to_string()
            }
        }
        AccountsBadgeFormat::CompactK => {
            if count < 1_000 {
                count.to_string()
            } else if count < 10_000 {
                let tenths = count / 100;
                let whole = tenths / 10;
                let frac = tenths % 10;
                if frac == 0 {
                    format!("{whole}k")
                } else {
                    format!("{whole}.{frac}k")
                }
            } else if count < 100_000 {
                format!("{}k", count / 1_000)
            } else {
                "99k+".to_owned()
            }
        }
    }
}

/// Formats an exact integer count with ASCII comma grouping (for example `12840 -> "12,840"`)
/// for hover cards and accessibility labels.
#[must_use]
pub fn format_exact_count(count: usize) -> String {
    let digits = count.to_string();
    let len = digits.len();
    if len <= 3 {
        return digits;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unread_badge_compact_k_stays_bounded_for_large_inboxes() {
        assert_eq!(format_unread_badge(0, AccountsBadgeFormat::CompactK), "0");
        assert_eq!(format_unread_badge(5, AccountsBadgeFormat::CompactK), "5");
        assert_eq!(
            format_unread_badge(999, AccountsBadgeFormat::CompactK),
            "999"
        );
        assert_eq!(
            format_unread_badge(1_000, AccountsBadgeFormat::CompactK),
            "1k"
        );
        assert_eq!(
            format_unread_badge(1_240, AccountsBadgeFormat::CompactK),
            "1.2k"
        );
        assert_eq!(
            format_unread_badge(2_480, AccountsBadgeFormat::CompactK),
            "2.4k"
        );
        assert_eq!(
            format_unread_badge(9_999, AccountsBadgeFormat::CompactK),
            "9.9k"
        );
        assert_eq!(
            format_unread_badge(10_000, AccountsBadgeFormat::CompactK),
            "10k"
        );
        assert_eq!(
            format_unread_badge(12_840, AccountsBadgeFormat::CompactK),
            "12k"
        );
        assert_eq!(
            format_unread_badge(99_999, AccountsBadgeFormat::CompactK),
            "99k"
        );
        assert_eq!(
            format_unread_badge(100_000, AccountsBadgeFormat::CompactK),
            "99k+"
        );
        assert_eq!(
            format_unread_badge(250_000, AccountsBadgeFormat::CompactK),
            "99k+"
        );
    }

    #[test]
    fn unread_badge_cap_99_plus_caps_above_99() {
        assert_eq!(
            format_unread_badge(99, AccountsBadgeFormat::Cap99Plus),
            "99"
        );
        assert_eq!(
            format_unread_badge(100, AccountsBadgeFormat::Cap99Plus),
            "99+"
        );
        assert_eq!(
            format_unread_badge(12_840, AccountsBadgeFormat::Cap99Plus),
            "99+"
        );
    }

    #[test]
    fn exact_count_groups_thousands_cleanly() {
        assert_eq!(format_exact_count(0), "0");
        assert_eq!(format_exact_count(42), "42");
        assert_eq!(format_exact_count(999), "999");
        assert_eq!(format_exact_count(1_000), "1,000");
        assert_eq!(format_exact_count(12_840), "12,840");
        assert_eq!(format_exact_count(1_234_567), "1,234,567");
    }
}
