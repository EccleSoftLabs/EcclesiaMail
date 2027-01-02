//! Comprehensive integration tests for `ecclesiamail-renderer` (Task 5).
//!
//! Covers RFC 5322 legacy CJK/Cyrillic charsets, Microsoft TNEF (`winmail.dat`), RFC 8058
//! unsubscribe & `Authentication-Results`, CSS `@media` beacon scrubbing, HTML5 Layer 1 privacy
//! shield, Shannon-entropy quarantine, UTS #39 Punycode homograph detection, RFC 9458 OHTTP +
//! RFC 9292 Binary HTTP encapsulation roundtrips, memory-safe pixel transcoding & bomb blocking,
//! OKLab CTA & QR pad preservation, `<td colspan=2 rowspan=3>` Grid lowering, Mode B Editorial
//! extraction, and non-panicking verification of all committed `tests/fuzz/regressions/` seeds.

use std::collections::HashMap;
use std::path::PathBuf;

use base64::Engine;
use ecclesiamail_renderer::css_scrubber::scrub_stylesheet;
use ecclesiamail_renderer::editorial::{
    DEFAULT_EDITORIAL_MEASURE_PT, EditorialBlock, extract_editorial_blocks,
};
use ecclesiamail_renderer::layout_ast::{
    CompileOptions, FlexDirection, GridCell, HorizontalAlign, ImageSource, NshEmailNode,
    RichTextRun, SurfaceMode, compile_html_to_nsh_tree,
};
use ecclesiamail_renderer::mime::{AuthVerdict, parse_rfc5322, parse_tnef};
use ecclesiamail_renderer::ohttp_client::{
    BinaryHttpRequest, BinaryHttpResponse, FetchTrigger, ImageFetchPolicy, OhttpError,
    OhttpGateway, OhttpImageClient, OhttpKeyConfig, encapsulate_ohttp_request,
};
use ecclesiamail_renderer::oklab::{
    CTA_CHROMA_THRESHOLD, ColorRole, DarkSurfaceTheme, ImageTreatment, LightSurfaceReason, Srgb,
    SurfaceHint, WCAG_AA_TEXT_CONTRAST, adapt_color_for_dark_mode, classify_image_treatment,
    contrast_ratio, detect_surface_hint, oklab_to_oklch, srgb_to_oklab,
};
use ecclesiamail_renderer::sanitize::{
    PhishingReason, TrackerBlockReason, analyze_domain_homograph, sanitize_html,
    shannon_entropy_bits, strip_tracking_query_params,
};
use ecclesiamail_renderer::transcode::{
    SourceImageFormat, TranscodeError, analyze_image_pixels, sanitize_image_bytes,
};
use ecclesiamail_renderer::{RenderOptions, render_raw_email};
use encoding_rs::{EUC_KR, GB18030, ISO_2022_JP, KOI8_R, SHIFT_JIS, WINDOWS_1251};
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder};

// ============================================================================
// 1. Legacy CJK / Cyrillic Charsets, RFC 8058, Auth Badges & Microsoft TNEF
// ============================================================================

#[test]
fn decodes_legacy_cjk_and_cyrillic_charsets() {
    let cases: &[(&str, &encoding_rs::Encoding, &str)] = &[
        ("GB18030", GB18030, "欢迎使用教会邮件系统"),
        ("EUC-KR", EUC_KR, "안녕하세요 이메일 테스트입니다"),
        ("KOI8-R", KOI8_R, "Привет мир электронной почты"),
        ("Windows-1251", WINDOWS_1251, "Проверка кириллицы в письме"),
        ("Shift_JIS", SHIFT_JIS, "日本語メールのテスト"),
        ("ISO-2022-JP", ISO_2022_JP, "日本語の件名と本文"),
    ];

    for &(label, enc, expected) in cases {
        let (encoded, _, had_errors) = enc.encode(expected);
        assert!(!had_errors, "encoding fixture failed for {label}");
        let b64_subj = base64::engine::general_purpose::STANDARD.encode(encoded.as_ref());
        let b64_body = base64::engine::general_purpose::STANDARD.encode(encoded.as_ref());

        let raw_eml = format!(
            "From: Sender <sender@example.org>\r\n\
             To: User <user@example.org>\r\n\
             Subject: =?{label}?B?{b64_subj}?=\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=\"{label}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             {b64_body}\r\n"
        );

        let parsed = parse_rfc5322(raw_eml.as_bytes()).expect("parse legacy charset email");
        assert_eq!(parsed.subject, expected, "subject mismatch for {label}");
        assert_eq!(
            parsed.text_plain.as_deref().map(str::trim),
            Some(expected),
            "body mismatch for {label}"
        );
    }
}

#[test]
fn parses_list_unsubscribe_rfc8058_and_auth_badges() {
    let raw = b"From: Updates <news@example.org>\r\n\
        To: member@example.org\r\n\
        Subject: Monthly Update\r\n\
        List-Unsubscribe: <mailto:unsub@example.org>, <https://example.org/unsub/abc>\r\n\
        List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
        Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass; bimi=pass\r\n\
        BIMI-Location: v=BIMI1; a=https://example.org/brand.svg;\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\n\
        Hello subscriber.\r\n";

    let parsed = parse_rfc5322(raw).expect("parse email");
    let unsub = parsed.list_unsubscribe.expect("list-unsubscribe present");
    assert!(unsub.one_click_post);
    assert_eq!(unsub.https_urls, vec!["https://example.org/unsub/abc"]);
    assert_eq!(unsub.mailto_urls, vec!["mailto:unsub@example.org"]);

    assert_eq!(parsed.auth_badges.spf, AuthVerdict::Pass);
    assert_eq!(parsed.auth_badges.dkim, AuthVerdict::Pass);
    assert_eq!(parsed.auth_badges.dmarc, AuthVerdict::Pass);
    assert_eq!(parsed.auth_badges.bimi, AuthVerdict::Pass);
    assert_eq!(
        parsed.auth_badges.bimi_location.as_deref(),
        Some("https://example.org/brand.svg")
    );
}

fn build_synthetic_tnef(subject: &str, html: &str, att_name: &str, att_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // TNEF magic signature + 2-byte key
    out.extend_from_slice(&0x223E_9F78u32.to_le_bytes());
    out.extend_from_slice(&0x0001u16.to_le_bytes());

    let push_attr = |buf: &mut Vec<u8>, level: u8, attr_full: u32, payload: &[u8]| {
        buf.push(level);
        buf.extend_from_slice(&attr_full.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
        let checksum: u16 = payload
            .iter()
            .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
        buf.extend_from_slice(&checksum.to_le_bytes());
    };

    // OEM Codepage UTF-8 (65001)
    push_attr(&mut out, 0x01, 0x0006_9007, &65001u32.to_le_bytes());

    // attSubject (0x0001_8004)
    let mut subj_bytes = subject.as_bytes().to_vec();
    subj_bytes.push(0);
    push_attr(&mut out, 0x01, 0x0001_8004, &subj_bytes);

    // attMAPIProps (0x0006_9003) carrying PR_BODY_HTML (0x1013, PT_BINARY 0x0102)
    let mut mapi = Vec::new();
    mapi.extend_from_slice(&1u32.to_le_bytes()); // 1 property
    mapi.extend_from_slice(&0x0102u16.to_le_bytes()); // PT_BINARY
    mapi.extend_from_slice(&0x1013u16.to_le_bytes()); // PR_BODY_HTML
    mapi.extend_from_slice(&1u32.to_le_bytes()); // value count = 1
    let html_bytes = html.as_bytes();
    mapi.extend_from_slice(&(html_bytes.len() as u32).to_le_bytes());
    mapi.extend_from_slice(html_bytes);
    while mapi.len() % 4 != 0 {
        mapi.push(0);
    }
    push_attr(&mut out, 0x01, 0x0006_9003, &mapi);

    // LVL_ATTACHMENT: attAttachRenddata (0x0006_9002), attAttachTitle (0x0001_8010), attAttachData (0x0006_800F)
    push_attr(&mut out, 0x02, 0x0006_9002, &[0u8; 14]);
    let mut name_bytes = att_name.as_bytes().to_vec();
    name_bytes.push(0);
    push_attr(&mut out, 0x02, 0x0001_8010, &name_bytes);
    push_attr(&mut out, 0x02, 0x0006_800F, att_bytes);

    out
}

#[test]
fn decodes_microsoft_tnef_winmail_dat_inside_mime() {
    let tnef_bytes = build_synthetic_tnef(
        "Quarterly Budget",
        "<p>Attached is the Q4 report.</p>",
        "q4-budget.csv",
        b"item,amount\nservers,1200\n",
    );

    // Standalone TNEF parse
    let extracted = parse_tnef(&tnef_bytes).expect("parse tnef directly");
    assert_eq!(extracted.subject.as_deref(), Some("Quarterly Budget"));
    assert_eq!(
        extracted.body_html.as_deref(),
        Some("<p>Attached is the Q4 report.</p>")
    );
    assert_eq!(extracted.attachments.len(), 1);
    assert_eq!(
        extracted.attachments[0].filename.as_deref(),
        Some("q4-budget.csv")
    );
    assert_eq!(
        extracted.attachments[0].data,
        b"item,amount\nservers,1200\n"
    );

    // Embedded inside MIME email as application/ms-tnef
    let b64 = base64::engine::general_purpose::STANDARD.encode(&tnef_bytes);
    let raw_eml = format!(
        "From: Finance <finance@example.org>\r\n\
         To: Team <team@example.org>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"tnef-b\"\r\n\r\n\
         --tnef-b\r\n\
         Content-Type: application/ms-tnef; name=\"winmail.dat\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {b64}\r\n\
         --tnef-b--\r\n"
    );

    let parsed = parse_rfc5322(raw_eml.as_bytes()).expect("parse mime with winmail.dat");
    assert!(parsed.has_tnef);
    assert_eq!(parsed.subject, "Quarterly Budget");
    assert!(
        parsed
            .text_html
            .as_deref()
            .is_some_and(|h| h.contains("Q4 report"))
    );
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(
        parsed.attachments[0].filename.as_deref(),
        Some("q4-budget.csv")
    );
}

// ============================================================================
// 2. CSS @media Beacon Stripping & HTML5 Privacy Shield
// ============================================================================

#[test]
fn css_scrubber_strips_imports_fonts_behavior_expression_and_media_beacons() {
    let raw_css = r#"
        @import url("https://tracker.example/import.css");
        @font-face {
            font-family: "TrackFont";
            src: url("https://tracker.example/font.woff2");
        }
        @media (prefers-color-scheme: dark) {
            .box {
                background-image: url("https://beacon.example/dark-probe.png");
                color: #e2e8f0;
                padding: 12px;
            }
        }
        @media (min-width: 768px) {
            .escaped {
                background: \75rl("https://beacon.example/escaped-probe.gif");
                width: 600px;
            }
        }
        .legacy {
            behavior: url(evil.htc);
            width: expression(alert(1));
            background-color: #ffffff;
        }
    "#;

    let scrubbed = scrub_stylesheet(raw_css);
    assert_eq!(scrubbed.stats.stripped_imports, 1);
    assert_eq!(scrubbed.stats.stripped_font_faces, 1);
    assert_eq!(scrubbed.stats.stripped_media_urls, 2);
    assert!(scrubbed.stats.stripped_unsafe_declarations >= 2);

    assert!(!scrubbed.css.contains("@import"));
    assert!(!scrubbed.css.contains("@font-face"));
    assert!(!scrubbed.css.contains("dark-probe.png"));
    assert!(!scrubbed.css.contains("escaped-probe.gif"));
    assert!(!scrubbed.css.contains("behavior"));
    assert!(!scrubbed.css.contains("expression"));

    // Safe layout & color declarations survive inside @media and regular rules.
    assert!(scrubbed.css.contains("color: #e2e8f0"));
    assert!(scrubbed.css.contains("padding: 12px"));
    assert!(scrubbed.css.contains("width: 600px"));
    assert!(scrubbed.css.contains("background-color: #ffffff"));
}

#[test]
fn html_shield_blocks_trackers_strips_params_and_quarantines_high_entropy_banners() {
    let html = include_str!("../../../tests/fuzz/regressions/media_beacon_attack.html");
    let sanitized = sanitize_html(html);

    assert!(sanitized.shield.css_stats.stripped_imports >= 1);
    assert!(sanitized.shield.css_stats.stripped_font_faces >= 1);
    assert!(sanitized.shield.css_stats.stripped_media_urls >= 3);
    assert_eq!(sanitized.shield.stripped_prefetch_links, 3);
    assert!(sanitized.shield.stripped_dangerous_elements >= 6);

    // Verify 1x1, 2x2, display:none, opacity:0, pixel.*, mailtrack.io, sendgrid, list-manage are ALL blocked.
    let blocked_urls: Vec<&str> = sanitized
        .shield
        .blocked_trackers
        .iter()
        .map(|b| b.url.as_str())
        .collect();
    assert!(blocked_urls.iter().any(|u| u.contains("tiny.gif")));
    assert!(blocked_urls.iter().any(|u| u.contains("two-by-two.png")));
    assert!(blocked_urls.iter().any(|u| u.contains("hidden.png")));
    assert!(blocked_urls.iter().any(|u| u.contains("invisible.png")));
    assert!(
        blocked_urls
            .iter()
            .any(|u| u.contains("pixel.analytics-vendor.example"))
    );
    assert!(blocked_urls.iter().any(|u| u.contains("mailtrack.io")));
    assert!(
        blocked_urls
            .iter()
            .any(|u| u.contains("sendgrid.net/wf/open"))
    );
    assert!(
        blocked_urls
            .iter()
            .any(|u| u.contains("list-manage.com/track/open"))
    );

    assert!(
        sanitized
            .shield
            .blocked_trackers
            .iter()
            .any(|b| b.reason == TrackerBlockReason::TrackingPixel)
    );
    assert!(
        sanitized
            .shield
            .blocked_trackers
            .iter()
            .any(|b| b.reason == TrackerBlockReason::HiddenImage)
    );
    assert!(
        sanitized
            .shield
            .blocked_trackers
            .iter()
            .any(|b| b.reason == TrackerBlockReason::KnownTrackerHost)
    );

    // Tracking query params stripped from link (`utm_source`, `utm_medium`, `fbclid`, `gclid`, `mc_eid`, `yclid`, `igshid`).
    assert_eq!(sanitized.shield.stripped_query_params, 7);
    let (cleaned_link, count) = strip_tracking_query_params(
        "https://shop.example.org/item?id=42&utm_source=email&fbclid=1&gclid=2&mc_eid=3&mc_cid=4&yclid=5&igshid=6",
    );
    assert_eq!(count, 7);
    assert_eq!(cleaned_link, "https://shop.example.org/item?id=42");

    // High-entropy unique banner URL quarantined while clean static logo is NOT quarantined.
    assert_eq!(sanitized.shield.quarantined_high_entropy_urls.len(), 1);
    assert!(
        sanitized.shield.quarantined_high_entropy_urls[0]
            .url
            .contains("aB3dE7gH9jK2mN5pQ8rS1tU4vW6xY0zC9fL2")
    );
    assert!(shannon_entropy_bits("aB3dE7gH9jK2mN5pQ8rS1tU4vW6xY0zC9fL2") > 4.25);

    assert_eq!(sanitized.shield.safe_remote_images.len(), 2);
    let clean_logo = sanitized
        .shield
        .safe_remote_images
        .iter()
        .find(|img| img.url.ends_with("/logo.png"))
        .expect("clean logo kept for OHTTP load");
    assert!(!clean_logo.quarantined);
}

#[test]
fn detects_uts39_punycode_and_mixed_script_homographs() {
    let puny = analyze_domain_homograph("xn--pypal-4ve.com").expect("punycode flagged");
    assert_eq!(puny.raw_host, "xn--pypal-4ve.com");
    assert_eq!(puny.reason, PhishingReason::PunycodeHomograph);
    assert_eq!(puny.skeleton, "paypal.com");

    // Whole-script Cyrillic lookalike domain ("асе.example" -> skeleton "ace.example")
    let whole_cyr =
        analyze_domain_homograph("\u{0430}\u{0441}\u{0435}.example").expect("whole-script flagged");
    assert_eq!(whole_cyr.reason, PhishingReason::PunycodeHomograph);
    assert_eq!(whole_cyr.skeleton, "ace.example");

    // Raw Unicode Cyrillic small 'а' (U+0430) mixed with Latin "pypal"
    let mixed = analyze_domain_homograph("p\u{0430}ypal.com").expect("mixed-script flagged");
    assert_eq!(mixed.reason, PhishingReason::MixedScriptSpoof);
    assert_eq!(mixed.skeleton, "paypal.com");

    // Clean ASCII domain produces no alert.
    assert!(analyze_domain_homograph("mail.example.org").is_none());

    // Full homograph phishing regression email triggers alerts for all 4 links.
    let raw_phish = include_bytes!("../../../tests/fuzz/regressions/homograph_phish.eml");
    let rendered = render_raw_email(raw_phish, &RenderOptions::default()).expect("render phish");
    assert_eq!(rendered.mime.auth_badges.spf, AuthVerdict::Fail);
    assert_eq!(rendered.mime.auth_badges.dkim, AuthVerdict::Fail);
    assert_eq!(rendered.mime.auth_badges.dmarc, AuthVerdict::Fail);
    assert!(
        rendered.native_doc.shield.phishing_alerts.len() >= 4,
        "expected >= 4 phishing alerts, got {:?}",
        rendered.native_doc.shield.phishing_alerts
    );
    assert!(
        rendered
            .native_doc
            .shield
            .phishing_alerts
            .iter()
            .any(|a| a.reason == PhishingReason::DisplayDomainMismatch)
    );
    assert!(
        rendered
            .native_doc
            .shield
            .phishing_alerts
            .iter()
            .any(|a| a.reason == PhishingReason::AuthoritySpoof)
    );
}

#[test]
fn detects_multi_label_public_suffix_and_brand_impersonation_links() {
    use ecclesiamail_renderer::analyze_url_phishing;

    for (text, href) in [
        ("www.barclays.co.uk", "https://evil.co.uk/login"),
        ("mybank.com.au", "https://evil.com.au/verify"),
        ("Open PayPal", "https://paypal.com.evil.com/signin"),
        ("Sign in to PayPal", "https://paypa1.com/auth"),
        ("PayPal", "https://secure-paypal-login.com/verify"),
        ("Click here", "https://paypal.com.evil.com/steal"),
    ] {
        let alert = analyze_url_phishing(href, Some(text));
        assert!(
            alert.is_some(),
            "expected phishing alert for text={text:?} -> href={href:?}"
        );
    }

    for (text, href) in [
        ("Open PayPal", "https://www.paypal.com/signin"),
        ("www.barclays.co.uk", "https://online.barclays.co.uk/login"),
        ("Sign in to Google", "https://accounts.google.com/"),
    ] {
        let alert = analyze_url_phishing(href, Some(text));
        assert!(
            alert.is_none(),
            "legitimate link text={text:?} -> href={href:?} must not trigger alert, got {alert:?}"
        );
    }
}

// ============================================================================
// 3. IETF RFC 9458 Oblivious HTTP + RFC 9292 Binary HTTP Roundtrip
// ============================================================================

#[test]
fn ohttp_rfc9458_encapsulation_decapsulation_roundtrip_and_policy_checks() {
    let gateway = OhttpGateway::generate(7);
    let key_config = gateway.key_config();

    // Key config list binary serialization roundtrip (`application/ohttp-keys`).
    let key_list_bytes = OhttpKeyConfig::encode_key_list(std::slice::from_ref(&key_config));
    let decoded_config =
        OhttpKeyConfig::decode_from_key_list(&key_list_bytes).expect("decode ohttp key list");
    assert_eq!(decoded_config, key_config);

    // Reject plaintext http:// relay URLs.
    assert!(matches!(
        OhttpImageClient::new(
            "http://relay.example.org/ohttp",
            key_config.clone(),
            ImageFetchPolicy::AskViaBlindRelay
        ),
        Err(OhttpError::InvalidRelayUrl)
    ));

    // BlockAll policy blocks both user and background fetches.
    let blocked_client = OhttpImageClient::new(
        "https://relay.example.org/ohttp",
        key_config.clone(),
        ImageFetchPolicy::BlockAll,
    )
    .expect("construct blocked client");
    assert!(matches!(
        blocked_client.prepare_image_request(
            "https://cdn.example.org/hero.png",
            FetchTrigger::UserRequested
        ),
        Err(OhttpError::BlockedByPolicy)
    ));

    // AskViaBlindRelay blocks background pre-cache, allows explicit user request.
    let ask_client = OhttpImageClient::new(
        "https://relay.example.org/ohttp",
        key_config.clone(),
        ImageFetchPolicy::AskViaBlindRelay,
    )
    .expect("construct ask client");
    assert!(matches!(
        ask_client.prepare_image_request(
            "https://cdn.example.org/hero.png",
            FetchTrigger::BackgroundPreCache
        ),
        Err(OhttpError::BlockedByPolicy)
    ));

    // Encapsulate image GET request -> Relay sees ZERO plaintext URL or host.
    let target_url = "https://cdn.secret-publisher.example/assets/hero-banner.png?v=2";
    let (ohttp_req_wire, client_resp_decoder) = ask_client
        .prepare_image_request(target_url, FetchTrigger::UserRequested)
        .expect("encapsulate ohttp request");

    let wire_lossy = String::from_utf8_lossy(&ohttp_req_wire);
    assert!(
        !wire_lossy.contains("secret-publisher"),
        "relay must never see target origin host"
    );
    assert!(
        !wire_lossy.contains("hero-banner"),
        "relay must never see target image path"
    );

    // Gateway decapsulates exact Binary HTTP request.
    let (dec_req, gw_responder) = gateway
        .decapsulate_request(&ohttp_req_wire)
        .expect("gateway decapsulate request");
    assert_eq!(dec_req.method, "GET");
    assert_eq!(dec_req.scheme, "https");
    assert_eq!(dec_req.authority, "cdn.secret-publisher.example");
    assert_eq!(dec_req.path, "/assets/hero-banner.png?v=2");

    // Gateway encapsulates image response -> Relay sees ZERO plaintext image bytes.
    let fake_png_payload = b"\x89PNG\r\n\x1a\nSECRET_IMAGE_BYTES_123456".to_vec();
    let bhttp_resp = BinaryHttpResponse {
        status: 200,
        headers: vec![("content-type".to_string(), "image/png".to_string())],
        body: fake_png_payload.clone(),
    };
    let ohttp_resp_wire = gw_responder
        .encapsulate_response(&bhttp_resp)
        .expect("gateway seal response");
    assert!(
        !ohttp_resp_wire
            .windows(b"SECRET_IMAGE_BYTES".len())
            .any(|w| w == b"SECRET_IMAGE_BYTES"),
        "relay must never see plaintext response pixels"
    );

    // Client decapsulates exact Binary HTTP response.
    let recovered = client_resp_decoder
        .decapsulate_response(&ohttp_resp_wire)
        .expect("client decapsulate response");
    assert_eq!(recovered.status, 200);
    assert_eq!(recovered.header("content-type"), Some("image/png"));
    assert_eq!(recovered.body, fake_png_payload);

    // Tampered request ciphertext fails authentication cleanly.
    let req = BinaryHttpRequest::for_image_get(target_url).expect("build bhttp req");
    let (mut tampered, _) = encapsulate_ohttp_request(&key_config, &req).expect("encap");
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    assert!(matches!(
        gateway.decapsulate_request(&tampered),
        Err(OhttpError::CryptoFailure)
    ));
}

// ============================================================================
// 4. Memory-Safe Pixel Transcoder, Metadata Stripping, Bomb Guard & QR Detection
// ============================================================================

fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let enc = PngEncoder::new(&mut out);
    enc.write_image(rgba, width, height, ColorType::Rgba8.into())
        .expect("encode png");
    out
}

/// Inserts a PNG `tEXt` metadata chunk before `IEND` to verify metadata stripping.
fn inject_png_text_chunk(png: &[u8], key: &str, value: &str) -> Vec<u8> {
    let iend_offset = png.len() - 12;
    let mut data = Vec::new();
    data.extend_from_slice(key.as_bytes());
    data.push(0);
    data.extend_from_slice(value.as_bytes());

    let mut out = Vec::with_capacity(png.len() + data.len() + 12);
    out.extend_from_slice(&png[..iend_offset]);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(b"tEXt");
    out.extend_from_slice(&data);
    // CRC32 over type + data
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in b"tEXt".iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
    out.extend_from_slice(&png[iend_offset..]);
    out
}

/// Builds a synthetic 128x128 binary QR-code-like RGBA pattern (with 1:1:3:1:1 finder squares).
fn synthesize_qr_rgba(size: u32) -> Vec<u8> {
    let grid = 29usize;
    let cell = (size as usize) / grid;
    let mut rgba = vec![255u8; (size * size * 4) as usize];

    let mut set_module = |gx: usize, gy: usize, dark: bool| {
        let val = if dark { 0u8 } else { 255u8 };
        for py in (gy * cell)..((gy + 1) * cell).min(size as usize) {
            for px in (gx * cell)..((gx + 1) * cell).min(size as usize) {
                let idx = (py * size as usize + px) * 4;
                rgba[idx] = val;
                rgba[idx + 1] = val;
                rgba[idx + 2] = val;
                rgba[idx + 3] = 255;
            }
        }
    };

    let draw_finder = |set: &mut dyn FnMut(usize, usize, bool), ox: usize, oy: usize| {
        for dy in 0..7 {
            for dx in 0..7 {
                let is_border = dx == 0 || dx == 6 || dy == 0 || dy == 6;
                let is_center = (2..=4).contains(&dx) && (2..=4).contains(&dy);
                set(ox + dx, oy + dy, is_border || is_center);
            }
        }
    };

    draw_finder(&mut set_module, 2, 2);
    draw_finder(&mut set_module, grid - 9, 2);
    draw_finder(&mut set_module, 2, grid - 9);

    for gy in 2..(grid - 2) {
        for gx in 2..(grid - 2) {
            let in_finder = (gx < 10 && gy < 10)
                || (gx >= grid - 10 && gy < 10)
                || (gx < 10 && gy >= grid - 10);
            if !in_finder {
                let hash = (gx.wrapping_mul(17) ^ gy.wrapping_mul(31) ^ (gx * gy)) % 3;
                set_module(gx, gy, hash == 0);
            }
        }
    }
    rgba
}

#[test]
fn transcoder_strips_metadata_rasterizes_svg_blocks_bombs_and_detects_qr_and_dark_ink() {
    // 1. Metadata stripping from PNG
    let raw_rgba = [40, 120, 220, 255].repeat(16 * 16);
    let dirty_png = inject_png_text_chunk(
        &encode_rgba_to_png(16, 16, &raw_rgba),
        "Comment",
        "GPS_SECRET_EXIF_PAYLOAD",
    );
    assert!(
        dirty_png
            .windows(b"GPS_SECRET_EXIF_PAYLOAD".len())
            .any(|w| w == b"GPS_SECRET_EXIF_PAYLOAD")
    );

    let clean = sanitize_image_bytes(&dirty_png, Some("image/png")).expect("transcode png");
    assert_eq!(clean.source_format, SourceImageFormat::Png);
    assert_eq!((clean.width, clean.height), (16, 16));
    assert!(
        !clean
            .clean_png
            .windows(b"GPS_SECRET_EXIF_PAYLOAD".len())
            .any(|w| w == b"GPS_SECRET_EXIF_PAYLOAD"),
        "transcoded PNG must strip all text/EXIF chunks"
    );

    // 2. Sanitized SVG rasterization via resvg (stripping <script>)
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64">
        <script>alert('xss')</script>
        <rect x="4" y="4" width="56" height="56" fill="#2563eb"/>
    </svg>"##;
    let raster = sanitize_image_bytes(svg, Some("image/svg+xml")).expect("rasterize svg");
    assert_eq!(raster.source_format, SourceImageFormat::Svg);
    assert_eq!((raster.width, raster.height), (64, 64));
    assert!(!raster.clean_png.is_empty());

    // 3. Decompression bomb protection (> 4096x4096 PNG header rejected immediately)
    let mut bomb_png = encode_rgba_to_png(4, 4, &[0u8; 4 * 4 * 4]);
    // Patch IHDR width/height bytes (offsets 16..24) to 9000x9000 (> 4096 cap)
    bomb_png[16..20].copy_from_slice(&9000u32.to_be_bytes());
    bomb_png[20..24].copy_from_slice(&9000u32.to_be_bytes());
    // Recompute IHDR CRC32 (bytes 12..29)
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in &bomb_png[12..29] {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    bomb_png[29..33].copy_from_slice(&(!crc).to_be_bytes());
    let bomb_err = sanitize_image_bytes(&bomb_png, Some("image/png"));
    assert!(
        matches!(
            bomb_err,
            Err(TranscodeError::DecompressionBomb { .. } | TranscodeError::RasterDecode(_))
        ),
        "expected bomb rejection, got {bomb_err:?}"
    );

    // 4. QR code detection -> QrSafePad
    let qr_rgba = synthesize_qr_rgba(116);
    let qr_hints = analyze_image_pixels(116, 116, &qr_rgba);
    assert!(
        qr_hints.is_qr_or_barcode_like,
        "QR pattern should be detected"
    );
    assert_eq!(
        classify_image_treatment(&qr_hints),
        ImageTreatment::QrSafePad
    );

    // 5. Dark-ink transparent PNG detection -> DarkInkLightPad
    let mut dark_logo = vec![0u8; 64 * 64 * 4]; // transparent
    for y in 20..44 {
        for x in 12..52 {
            let idx = (y * 64 + x) * 4;
            dark_logo[idx] = 15;
            dark_logo[idx + 1] = 15;
            dark_logo[idx + 2] = 20;
            dark_logo[idx + 3] = 255;
        }
    }
    let dark_hints = analyze_image_pixels(64, 64, &dark_logo);
    assert!(dark_hints.has_dark_ink_on_transparency);
    assert_eq!(
        classify_image_treatment(&dark_hints),
        ImageTreatment::DarkInkLightPad
    );
}

// ============================================================================
// 5. OKLab Dark-Mode Contrast, CTA Preservation & Surface Hints
// ============================================================================

#[test]
fn oklab_preserves_cta_chroma_enforces_wcag_aa_and_detects_light_surfaces() {
    let theme = DarkSurfaceTheme::default();

    // Light page background inverts cleanly into dark surface range.
    let adapted_bg = adapt_color_for_dark_mode(
        Srgb::rgb(255, 255, 255),
        ColorRole::Surface,
        theme.canvas_bg,
        &theme,
    );
    assert!(srgb_to_oklab(adapted_bg).l < 0.35);

    // Dark ink text on dark surface is guaranteed >= 4.5:1 WCAG AA contrast.
    let adapted_text =
        adapt_color_for_dark_mode(Srgb::rgb(17, 24, 39), ColorRole::Text, adapted_bg, &theme);
    let ratio = contrast_ratio(adapted_text, adapted_bg);
    assert!(
        ratio >= WCAG_AA_TEXT_CONTRAST,
        "text contrast {ratio:.2} must be >= 4.5"
    );

    // Saturated brand CTA button (#2563eb royal blue) preserves C >= 0.10 chroma.
    let raw_cta = Srgb::rgb(37, 99, 235);
    let adapted_cta =
        adapt_color_for_dark_mode(raw_cta, ColorRole::AccentCta, theme.canvas_bg, &theme);
    let cta_lch = oklab_to_oklch(srgb_to_oklab(adapted_cta));
    assert!(
        cta_lch.c >= CTA_CHROMA_THRESHOLD,
        "CTA chroma {:.3} must remain >= 0.10",
        cta_lch.c
    );

    // Surface hints auto-preserve light surface for boarding passes, tickets, and receipts.
    assert_eq!(
        detect_surface_hint(
            "Your Boarding Pass - Flight 402",
            "Gate B12, Seat 14A",
            false
        ),
        SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::BoardingPass
        }
    );
    assert_eq!(
        detect_surface_hint(
            "Your Receipt from Cloud Books",
            "Subtotal $19.00, Total paid $19.00",
            false
        ),
        SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::Receipt
        }
    );
    assert_eq!(
        detect_surface_hint("Concert Event Ticket", "Scan at entry, Admit one", false),
        SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::Ticket
        }
    );
    assert_eq!(
        detect_surface_hint(
            "Weekly Engineering Notes",
            "Hello team, notes from Monday standup.",
            false
        ),
        SurfaceHint::AdaptDark
    );
}

// ============================================================================
// 6. Pure-Rust Table-to-NSH Grid AST (`colspan=2 rowspan=3`) & Editorial Mode B
// ============================================================================

fn find_first_grid(nodes: &[NshEmailNode]) -> Option<(u16, u16, &[GridCell])> {
    for node in nodes {
        match node {
            NshEmailNode::Grid {
                columns,
                rows,
                cells,
                ..
            } => return Some((*columns, *rows, cells)),
            NshEmailNode::Flex { children, .. } | NshEmailNode::QuoteBlock { children, .. } => {
                if let Some(found) = find_first_grid(children) {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

#[test]
fn lowers_colspan_2_rowspan_3_table_and_cta_button_into_nsh_grid_ast() {
    let html = r##"
    <html>
    <body>
      <!--[if mso]><v:rect>MSO_NOISE_IGNORED</v:rect><![endif]-->
      <table width="600" cellpadding="8" cellspacing="4" bgcolor="#ffffff">
        <tr>
          <td colspan="2" rowspan="3" bgcolor="#f1f5f9">Merged Hero Cell</td>
          <td>Row 0 Col 2</td>
        </tr>
        <tr>
          <td>Row 1 Col 2</td>
        </tr>
        <tr>
          <td>Row 2 Col 2</td>
        </tr>
        <tr>
          <td>Row 3 Col 0</td>
          <td>Row 3 Col 1</td>
          <td>
            <a href="https://example.org/confirm" style="background-color:#2563eb;color:#ffffff;padding:10px 16px;border-radius:6px;">
              Confirm Booking
            </a>
          </td>
        </tr>
      </table>
      <img src="cid:pass-qr" alt="Boarding Pass QR Code" width="140" height="140">
    </body>
    </html>
    "##;

    let mut treatments = HashMap::new();
    treatments.insert("cid:pass-qr".to_string(), ImageTreatment::QrSafePad);

    let doc = compile_html_to_nsh_tree(
        html,
        &CompileOptions {
            surface_mode: SurfaceMode::Dark,
            dark_theme: DarkSurfaceTheme::default(),
            subject_hint: Some("Your Boarding Pass".to_string()),
            known_image_treatments: treatments,
        },
    );

    assert_eq!(
        doc.surface_hint,
        SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::BoardingPass
        }
    );

    let (cols, rows, cells) =
        find_first_grid(&doc.nodes).expect("expected compiled NshEmailNode::Grid");
    assert_eq!(cols, 3, "expected 3 grid columns");
    assert_eq!(rows, 4, "expected 4 grid rows");

    // Verify merged cell at (row=0, col=0) with colspan=2, rowspan=3.
    let merged = cells
        .iter()
        .find(|c| c.row_start == 0 && c.col_start == 0)
        .expect("merged cell at (0,0)");
    assert_eq!(merged.col_span, 2);
    assert_eq!(merged.row_span, 3);

    // Rows 0, 1, 2 right-column cells MUST all shift to col_start == 2 because (0..3, 0..2) are occupied!
    for r in 0..3u16 {
        let right_cell = cells
            .iter()
            .find(|c| c.row_start == r && c.col_start == 2)
            .unwrap_or_else(|| panic!("expected cell at row {r}, col 2 shifted past rowspan=3"));
        assert_eq!(right_cell.col_span, 1);
        assert_eq!(right_cell.row_span, 1);
    }

    // Verify CTA button in row 3 col 2 preserves saturated blue chroma and WCAG AA button text.
    let cta_cell = cells
        .iter()
        .find(|c| c.row_start == 3 && c.col_start == 2)
        .expect("cta cell at (3,2)");
    let button = cta_cell
        .children
        .iter()
        .find_map(|n| match n {
            NshEmailNode::ButtonLink {
                label,
                background,
                foreground,
                ..
            } => Some((label.as_str(), *background, *foreground)),
            _ => None,
        })
        .expect("expected ButtonLink CTA node");
    assert_eq!(button.0, "Confirm Booking");
    assert!(oklab_to_oklch(srgb_to_oklab(button.1)).c >= CTA_CHROMA_THRESHOLD);
    assert!(contrast_ratio(button.2, button.1) >= WCAG_AA_TEXT_CONTRAST);

    // Verify QR image received QrSafePad treatment.
    let qr_img = doc.nodes.iter().find_map(|n| match n {
        NshEmailNode::BlobImage {
            source: ImageSource::InlineCid { cid },
            treatment,
            ..
        } if cid == "pass-qr" => Some(*treatment),
        _ => None,
    });
    assert_eq!(qr_img, Some(ImageTreatment::QrSafePad));
}

#[test]
fn editorial_reader_collapses_newsletter_tables_and_strips_boilerplate() {
    let newsletter = r#"
    <html>
    <body>
      <table><tr><td><a href="https://news.example/view">View in browser</a></td></tr></table>
      <table>
        <tr><td>
          <h1>Systems Engineering Weekly</h1>
          <p>Pure Rust email rendering eliminates browser engine overhead and keeps memory flat.</p>
          <blockquote>Simplicity and determinism outlast complex runtime layers.</blockquote>
          <pre><code class="language-rust">fn main() { println!("clean"); }</code></pre>
          <ul><li>Zero WebViews</li><li>Encrypted at rest</li></ul>
        </td></tr>
      </table>
      <table><tr><td><a href="https://news.example/unsub">Unsubscribe</a></td></tr></table>
    </body>
    </html>
    "#;

    let doc = extract_editorial_blocks(newsletter, Some("Fallback Title"), Some("Editorial Desk"));
    assert_eq!(doc.title.as_deref(), Some("Systems Engineering Weekly"));
    assert_eq!(doc.byline.as_deref(), Some("Editorial Desk"));
    assert!((doc.measure_pt - DEFAULT_EDITORIAL_MEASURE_PT).abs() < f32::EPSILON);
    assert!(doc.word_count >= 20);
    assert!(doc.estimated_reading_minutes >= 1);

    assert!(doc
        .blocks
        .iter()
        .any(|b| matches!(b, EditorialBlock::Heading { level: 1, text } if text == "Systems Engineering Weekly")));
    assert!(doc.blocks.iter().any(
        |b| matches!(b, EditorialBlock::PullQuote { text, .. } if text.contains("Simplicity"))
    ));
    assert!(
        doc.blocks.iter().any(
            |b| matches!(b, EditorialBlock::CodeBlock { language: Some(l), .. } if l == "rust")
        )
    );
    assert!(doc.blocks.iter().any(
        |b| matches!(b, EditorialBlock::BulletList { ordered: false, items } if items.len() == 2)
    ));

    // Boilerplate "View in browser" and "Unsubscribe" must be excluded.
    let serialized = serde_json::to_string(&doc).expect("serialize editorial doc");
    assert!(!serialized.to_ascii_lowercase().contains("view in browser"));
    assert!(!serialized.to_ascii_lowercase().contains("unsubscribe"));

    // Mode A NativeEmailDoc must extract the "View in browser" link into `view_in_browser_url`
    // and remove that boilerplate banner from the body nodes.
    let native = compile_html_to_nsh_tree(newsletter, &CompileOptions::default());
    assert_eq!(
        native.view_in_browser_url.as_deref(),
        Some("https://news.example/view")
    );
    let native_json = serde_json::to_string(&native.nodes).expect("serialize native nodes");
    assert!(!native_json.to_ascii_lowercase().contains("view in browser"));
}

// ============================================================================
// 7. Non-Panicking Regression Corpus Verification (`tests/fuzz/regressions/`)
// ============================================================================

#[test]
fn all_committed_fuzz_regression_seeds_parse_and_compile_without_panicking() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let regressions_dir = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("tests")
        .join("fuzz")
        .join("regressions");

    let entries: Vec<PathBuf> = std::fs::read_dir(&regressions_dir)
        .expect("read tests/fuzz/regressions directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();

    assert!(
        entries.len() >= 5,
        "expected >= 5 regression seeds in {}, found {}",
        regressions_dir.display(),
        entries.len()
    );

    for path in entries {
        let bytes = std::fs::read(&path).expect("read regression fixture");
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "eml" {
            let _ = parse_rfc5322(&bytes);
            let _ = render_raw_email(&bytes, &RenderOptions::default());
        } else {
            let html = String::from_utf8_lossy(&bytes);
            let sanitized = sanitize_html(&html);
            let doc = compile_html_to_nsh_tree(&html, &CompileOptions::default());
            let ed = extract_editorial_blocks(&html, None, None);
            assert!(
                !sanitized.dom.nodes.is_empty(),
                "DOM must remain valid for {}",
                path.display()
            );
            let _ = (doc.nodes.len(), ed.blocks.len());
        }
    }
}

// ============================================================================
// 8. Audit Remediation Regression Tests (P0-09, P0-10, P0-16, P2-05)
// ============================================================================

#[test]
fn p0_09_auth_results_uses_topmost_mx_header_and_blocks_pass_spoofing() {
    // Attacker injected a lower `Authentication-Results: evil.invalid; spf=pass; dkim=pass; dmarc=pass`
    // header underneath the receiving MX's real failure header.
    let spoofed = b"Received: by mx.example.org with ESMTPS; Wed, 23 Dec 2026 03:00:00 +0000\r\n\
        Authentication-Results: mx.example.org; spf=fail; dkim=softfail; dmarc=permerror\r\n\
        Received: from attacker.invalid (attacker.invalid [198.51.100.9]) by mx.example.org\r\n\
        Authentication-Results: evil.invalid; spf=pass; dkim=pass; dmarc=pass; bimi=pass\r\n\
        ARC-Authentication-Results: i=1; evil.invalid; spf=pass; dkim=pass; dmarc=pass\r\n\
        From: Boss <ceo@example.org>\r\n\
        To: victim@example.org\r\n\
        Subject: Urgent Wire Transfer\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\n\
        Please wire funds.\r\n";

    let parsed = parse_rfc5322(spoofed).expect("parse spoofed auth email");
    assert_eq!(parsed.auth_badges.spf, AuthVerdict::Fail);
    assert_eq!(parsed.auth_badges.dkim, AuthVerdict::SoftFail);
    assert_eq!(parsed.auth_badges.dmarc, AuthVerdict::PermError);
    assert_eq!(parsed.auth_badges.bimi, AuthVerdict::None);
    assert_eq!(parsed.auth_badges.raw_headers.len(), 3);

    // Even within a single topmost header, a trailing `spf=pass` cannot overwrite `spf=fail`.
    let dup_in_topmost = b"Authentication-Results: mx.example.org; spf=fail; spf=pass; dkim=permerror; dkim=pass\r\n\
        From: spoof@example.org\r\n\
        To: victim@example.org\r\n\
        Subject: Duplicate method spoof\r\n\r\n\
        Body.\r\n";
    let parsed_dup = parse_rfc5322(dup_in_topmost).expect("parse dup auth");
    assert_eq!(parsed_dup.auth_badges.spf, AuthVerdict::Fail);
    assert_eq!(parsed_dup.auth_badges.dkim, AuthVerdict::PermError);

    // Unsealed ARC-Authentication-Results (without ARC-Seal cv=pass) must not grant Pass.
    let unsealed_arc =
        b"ARC-Authentication-Results: i=1; evil.invalid; spf=pass; dkim=pass; dmarc=pass\r\n\
        From: spoof@example.org\r\n\
        To: victim@example.org\r\n\
        Subject: Unsealed ARC\r\n\r\n\
        Body.\r\n";
    let parsed_unsealed = parse_rfc5322(unsealed_arc).expect("parse unsealed arc");
    assert_eq!(parsed_unsealed.auth_badges.spf, AuthVerdict::None);
    assert_eq!(parsed_unsealed.auth_badges.dkim, AuthVerdict::None);
    assert_eq!(parsed_unsealed.auth_badges.dmarc, AuthVerdict::None);

    // Valid ARC-Seal cv=pass fallback works when no Authentication-Results header exists.
    let sealed_arc = b"ARC-Seal: i=1; a=rsa-sha256; d=relay.example.org; s=arc1; cv=pass\r\n\
        ARC-Authentication-Results: i=1; relay.example.org; spf=pass; dkim=pass; dmarc=pass\r\n\
        From: list@example.org\r\n\
        To: member@example.org\r\n\
        Subject: Sealed ARC\r\n\r\n\
        Body.\r\n";
    let parsed_sealed = parse_rfc5322(sealed_arc).expect("parse sealed arc");
    assert_eq!(parsed_sealed.auth_badges.spf, AuthVerdict::Pass);
    assert_eq!(parsed_sealed.auth_badges.dkim, AuthVerdict::Pass);
    assert_eq!(parsed_sealed.auth_badges.dmarc, AuthVerdict::Pass);
}

#[test]
fn p0_09_extracts_nested_message_rfc822_attached_emails_cleanly() {
    let raw = b"From: Forwarder <alice@example.org>\r\n\
        To: Bob <bob@example.org>\r\n\
        Subject: Fwd: Quarterly Notice\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"outer-b\"\r\n\r\n\
        --outer-b\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\n\
        See the forwarded message attached below.\r\n\
        --outer-b\r\n\
        Content-Type: message/rfc822\r\n\
        Content-Disposition: attachment; filename=\"original-notice.eml\"\r\n\r\n\
        From: Finance <finance@example.org>\r\n\
        To: Alice <alice@example.org>\r\n\
        Subject: Original Quarterly Notice\r\n\
        Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\n\
        Inner attached message body only.\r\n\
        --outer-b--\r\n";

    let parsed = parse_rfc5322(raw).expect("parse outer email with message/rfc822");
    assert_eq!(parsed.subject, "Fwd: Quarterly Notice");
    assert!(
        parsed
            .text_plain
            .as_deref()
            .is_some_and(|t| t.contains("See the forwarded message")
                && !t.contains("Inner attached message body")),
        "outer text body must not be polluted with nested message/rfc822 body: {:?}",
        parsed.text_plain
    );

    assert_eq!(parsed.attached_messages.len(), 1);
    let inner = &parsed.attached_messages[0];
    assert_eq!(inner.subject, "Original Quarterly Notice");
    assert_eq!(inner.from[0].address, "finance@example.org");
    assert!(
        inner
            .text_plain
            .as_deref()
            .is_some_and(|t| t.contains("Inner attached message body only."))
    );
    assert_eq!(inner.auth_badges.spf, AuthVerdict::Pass);

    assert!(
        parsed
            .attachments
            .iter()
            .any(|a| a.filename.as_deref() == Some("original-notice.eml")
                && a.mime_type == "message/rfc822"),
        "raw .eml attachment should remain downloadable"
    );
}

#[test]
fn p0_10_and_p2_05_svg_xxe_ntlm_links_multi_import_and_safe_inline_data_images() {
    let html = include_str!("../../../tests/fuzz/regressions/svg_xxe_and_ntlm_link.html");
    let sanitized = sanitize_html(html);

    // Verify ALL 3 @import URLs are recorded (not just the first one).
    assert_eq!(sanitized.shield.css_stats.stripped_imports, 3);
    assert!(
        sanitized
            .shield
            .css_stats
            .blocked_external_urls
            .iter()
            .any(|u| u.contains("tracker-a.example/one.css"))
    );
    assert!(
        sanitized
            .shield
            .css_stats
            .blocked_external_urls
            .iter()
            .any(|u| u.contains("tracker-b.example/two.css"))
    );
    assert!(
        sanitized
            .shield
            .css_stats
            .blocked_external_urls
            .iter()
            .any(|u| u.contains("tracker-c.example/three.css"))
    );

    // Verify NONE of the forbidden tags or attributes survive anywhere in the sanitized DOM.
    for node in &sanitized.dom.nodes {
        if let ecclesiamail_renderer::DomNodeKind::Element { tag, attrs } = &node.kind {
            assert!(
                !matches!(
                    tag.as_str(),
                    "svg"
                        | "foreignobject"
                        | "use"
                        | "math"
                        | "base"
                        | "meta"
                        | "script"
                        | "video"
                        | "audio"
                        | "picture"
                        | "source"
                ),
                "forbidden element <{tag}> survived sanitization"
            );
            for (k, v) in attrs {
                assert!(
                    !matches!(
                        k.as_str(),
                        "srcset"
                            | "imagesrcset"
                            | "poster"
                            | "background"
                            | "formaction"
                            | "xlink:href"
                    ),
                    "forbidden attribute {k}={v} survived sanitization"
                );
                if k == "href" {
                    let lower = v.to_ascii_lowercase();
                    assert!(
                        lower.starts_with("https://")
                            || lower.starts_with("http://")
                            || lower.starts_with("mailto:")
                            || lower.starts_with('#'),
                        "disallowed href scheme survived allowlist: {v}"
                    );
                }
            }
        }
    }

    // Verify safe href allowlist entries survive (`https://`, `mailto:`, `#details`).
    let surviving_hrefs: Vec<&str> = sanitized
        .dom
        .nodes
        .iter()
        .filter_map(|n| n.attr("href"))
        .collect();
    assert!(surviving_hrefs.contains(&"https://ecclesiamail.org/docs"));
    assert!(surviving_hrefs.contains(&"mailto:support@ecclesiamail.org"));
    assert!(surviving_hrefs.contains(&"#details"));
    assert_eq!(surviving_hrefs.len(), 3);

    // Verify evil inline data:image/svg+xml was blocked while valid inline data:image/png survived.
    assert!(
        sanitized
            .shield
            .blocked_trackers
            .iter()
            .any(|b| b.reason == TrackerBlockReason::UnsafeScheme
                && b.url.starts_with("data:image/svg+xml"))
    );
    assert_eq!(sanitized.inline_data_images.len(), 1);

    // Verify inline data:image/png with injected EXIF/tEXt metadata is cleanly transcoded and preserved in AST.
    let raw_rgba = [20, 90, 200, 255].repeat(16 * 16);
    let dirty_png = inject_png_text_chunk(
        &encode_rgba_to_png(16, 16, &raw_rgba),
        "Comment",
        "INLINE_EXIF_SECRET_MARKER",
    );
    let dirty_b64 = base64::engine::general_purpose::STANDARD.encode(&dirty_png);
    let inline_html = format!(
        "<html><body><img src=\"data:image/png;base64,{dirty_b64}\" alt=\"Receipt Stamp\"></body></html>"
    );
    let doc = compile_html_to_nsh_tree(&inline_html, &CompileOptions::default());
    let inline_uri = doc.nodes.iter().find_map(|n| match n {
        NshEmailNode::BlobImage {
            source:
                ImageSource::InlineData {
                    data_uri,
                    width: 16,
                    height: 16,
                },
            ..
        } => Some(data_uri.clone()),
        _ => None,
    });
    let clean_uri = inline_uri.expect("expected ImageSource::InlineData in compiled AST");
    let clean_b64 = clean_uri
        .strip_prefix("data:image/png;base64,")
        .expect("data png prefix");
    let decoded_clean = base64::engine::general_purpose::STANDARD
        .decode(clean_b64)
        .expect("decode clean png");
    assert!(
        !decoded_clean
            .windows(b"INLINE_EXIF_SECRET_MARKER".len())
            .any(|w| w == b"INLINE_EXIF_SECRET_MARKER"),
        "transcoded inline data image must strip metadata chunks"
    );
}

#[test]
fn p0_10_svg_transcoder_rejects_xxe_entities_external_dtd_and_strips_local_doctype_cleanly() {
    // 1. Nested bracket <!DOCTYPE svg [ <!ENTITY ...> ]> XXE payload MUST be rejected outright.
    let xxe_svg = br##"<!DOCTYPE svg [
        <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]><svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><text>&xxe;</text></svg>"##;
    assert!(matches!(
        sanitize_image_bytes(xxe_svg, Some("image/svg+xml")),
        Err(TranscodeError::SvgRaster(_))
    ));

    // 2. External SYSTEM DTD MUST be rejected outright.
    let ext_dtd_svg = br##"<!DOCTYPE svg SYSTEM "https://evil.example/xxe.dtd">
    <svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><rect width="32" height="32"/></svg>"##;
    assert!(matches!(
        sanitize_image_bytes(ext_dtd_svg, Some("image/svg+xml")),
        Err(TranscodeError::SvgRaster(_))
    ));

    // 3. External PUBLIC DTD MUST be rejected outright.
    let pub_dtd_svg = br##"<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
    <svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><rect width="32" height="32"/></svg>"##;
    assert!(matches!(
        sanitize_image_bytes(pub_dtd_svg, Some("image/svg+xml")),
        Err(TranscodeError::SvgRaster(_))
    ));

    // 4. Local <!DOCTYPE svg [ <!-- nested > inside comment --> ]> with no entity or external DTD
    //    is stripped cleanly without truncating the following valid <svg> content!
    let benign_local_doctype = br##"<!DOCTYPE svg [ <!-- benign > comment --> ]><svg xmlns="http://www.w3.org/2000/svg" width="24" height="24"><rect width="24" height="24" fill="#16a34a"/></svg>"##;
    let transcoded = sanitize_image_bytes(benign_local_doctype, Some("image/svg+xml"))
        .expect("benign local DOCTYPE should strip cleanly without truncating SVG");
    assert_eq!((transcoded.width, transcoded.height), (24, 24));
    assert_eq!(transcoded.source_format, SourceImageFormat::Svg);
}

#[test]
fn p0_16_ohttp_client_blocks_ssrf_ranges_on_relay_and_target_urls() {
    let gateway = OhttpGateway::generate(9);
    let key_config = gateway.key_config();

    let forbidden_hosts = [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "[::1]",
        "[fc00::1]",
        "[fd12:3456:789a::1]",
        "[fe80::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:10.0.0.1]",
        "[::ffff:169.254.169.254]",
        "[::ffff:192.168.1.1]",
        "[::ffff:7f00:1]",
        "[64:ff9b::127.0.0.1]",
        "localhost",
        "sub.localhost",
        "metadata.google.internal",
        "printer.local",
    ];

    let valid_client = OhttpImageClient::new(
        "https://relay.example.org/ohttp",
        key_config.clone(),
        ImageFetchPolicy::AskViaBlindRelay,
    )
    .expect("public relay accepted");

    for host in forbidden_hosts {
        let relay_url = format!("https://{host}/ohttp");
        assert!(
            matches!(
                OhttpImageClient::new(
                    &relay_url,
                    key_config.clone(),
                    ImageFetchPolicy::AskViaBlindRelay
                ),
                Err(OhttpError::InvalidRelayUrl)
            ),
            "relay SSRF host `{relay_url}` must be rejected"
        );

        let target_url = format!("https://{host}/secret.png");
        assert!(
            matches!(
                valid_client.prepare_image_request(&target_url, FetchTrigger::UserRequested),
                Err(OhttpError::InvalidTargetUrl)
            ),
            "target SSRF host `{target_url}` must be rejected"
        );
    }

    // Confirm bounded timeouts are configured by default and customizable.
    let (conn, read, total) = valid_client.timeouts();
    assert!(conn.as_secs() > 0 && read.as_secs() > 0 && total.as_secs() > 0);
}

#[test]
fn oklab_hex_color_and_svg_doctype_handle_multibyte_utf8_without_panicking() {
    use ecclesiamail_renderer::oklab::parse_css_color;

    for bad_hex in ["#€€", "#€€aa", "#€€€€€€", "#日本語"] {
        assert_eq!(
            parse_css_color(bad_hex),
            None,
            "non-ASCII hex color {bad_hex:?} must return None without panicking"
        );
    }
    assert_eq!(
        parse_css_color("#112233"),
        Some(Srgb::rgb(0x11, 0x22, 0x33))
    );

    let benign_non_ascii_doctype_svg = r##"<!DOCTYPE €>
<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">
  <rect width="16" height="16" fill="#2563eb"/>
</svg>"##
        .as_bytes();
    let transcoded = sanitize_image_bytes(benign_non_ascii_doctype_svg, Some("image/svg+xml"))
        .expect("SVG with non-ASCII DOCTYPE must transcode without panicking");
    assert_eq!(transcoded.source_format, SourceImageFormat::Svg);
    assert_eq!(transcoded.width, 16);
    assert_eq!(transcoded.height, 16);

    let external_dtd_non_ascii_svg = r##"<!DOCTYPE € SYSTEM "http://evil.invalid/dtd.xml">
<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">
  <rect width="16" height="16" fill="#2563eb"/>
</svg>"##
        .as_bytes();
    assert!(
        matches!(
            sanitize_image_bytes(external_dtd_non_ascii_svg, Some("image/svg+xml")),
            Err(TranscodeError::SvgRaster(_))
        ),
        "external SYSTEM DTD following non-ASCII characters in DOCTYPE must still be blocked"
    );
}

#[test]
fn resolve_border_treats_none_hidden_and_transparent_as_zero_width() {
    let html = r##"
    <html>
    <body>
      <table style="border: 1px none #ccc;">
        <tr>
          <td style="border: 2px hidden #111111;">None and hidden borders</td>
          <td style="border: 1px solid transparent;">Transparent border</td>
          <td style="border: 1px solid #2563eb;">Visible border</td>
        </tr>
      </table>
    </body>
    </html>
    "##;

    for surface_mode in [SurfaceMode::Light, SurfaceMode::Dark] {
        let doc = compile_html_to_nsh_tree(
            html,
            &CompileOptions {
                surface_mode,
                ..CompileOptions::default()
            },
        );
        let grid = doc
            .nodes
            .iter()
            .find_map(|n| match n {
                NshEmailNode::Grid { style, cells, .. } => Some((style, cells)),
                _ => None,
            })
            .expect("expected compiled Grid node");

        assert!(
            grid.0.border_width_px.abs() < f32::EPSILON,
            "border: 1px none #ccc must resolve to 0px width ({surface_mode:?})"
        );
        assert!(grid.0.border_color.is_none());

        assert_eq!(grid.1.len(), 3);
        assert!(
            grid.1[0].style.border_width_px.abs() < f32::EPSILON,
            "border: 2px hidden must resolve to 0px width ({surface_mode:?})"
        );
        assert!(grid.1[0].style.border_color.is_none());

        assert!(
            grid.1[1].style.border_width_px.abs() < f32::EPSILON,
            "border: 1px solid transparent must resolve to 0px width ({surface_mode:?})"
        );
        assert!(grid.1[1].style.border_color.is_none());

        assert!(
            (grid.1[2].style.border_width_px - 1.0).abs() < f32::EPSILON,
            "opaque solid border must retain 1px width ({surface_mode:?})"
        );
        assert!(
            grid.1[2]
                .style
                .border_color
                .is_some_and(|c| !c.is_transparent()),
            "opaque solid border must retain non-transparent color ({surface_mode:?})"
        );
    }
}

// ============================================================================
// 9. Commercial Newsletter Fidelity (Selectors, Social Bars, CTA, Whitespace)
// ============================================================================

fn collect_all_nodes<'a>(nodes: &'a [NshEmailNode], out: &mut Vec<&'a NshEmailNode>) {
    for node in nodes {
        out.push(node);
        match node {
            NshEmailNode::Grid { cells, .. } => {
                for cell in cells {
                    collect_all_nodes(&cell.children, out);
                }
            }
            NshEmailNode::Flex { children, .. } | NshEmailNode::QuoteBlock { children, .. } => {
                collect_all_nodes(children, out);
            }
            NshEmailNode::List { items, .. } => {
                for item in items {
                    collect_all_nodes(item, out);
                }
            }
            NshEmailNode::RichText { .. }
            | NshEmailNode::Link { .. }
            | NshEmailNode::ButtonLink { .. }
            | NshEmailNode::BlobImage { .. }
            | NshEmailNode::Divider { .. } => {}
        }
    }
}

#[test]
fn mailchimp_inline_social_icon_tables_and_inline_linked_icons_group_into_horizontal_row() {
    let html = r##"
    <html>
    <body>
      <table width="600" align="center">
        <tr>
          <td align="center">
            <table align="left" style="display:inline"><tr><td><a href="https://youtube.com/@studio"><img width="24" height="24" src="https://cdn.example.org/youtube.png" alt="YouTube"></a></td></tr></table>
            <table align="left" style="display:inline"><tr><td><a href="https://facebook.com/studio"><img width="24" height="24" src="https://cdn.example.org/facebook.png" alt="Facebook"></a></td></tr></table>
            <table align="left" style="display:inline"><tr><td><a href="https://instagram.com/studio"><img width="24" height="24" src="https://cdn.example.org/instagram.png" alt="Instagram"></a></td></tr></table>
            <table align="left" style="display:inline"><tr><td><a href="https://studio.example.org"><img width="24" height="24" src="https://cdn.example.org/link.png" alt="Website"></a></td></tr></table>
          </td>
        </tr>
        <tr>
          <td align="center">
            <a href="https://x.com/studio"><img width="24" height="24" src="https://cdn.example.org/x.png" alt="X"></a>
            <a href="https://github.com/studio"><img width="24" height="24" src="https://cdn.example.org/gh.png" alt="GitHub"></a>
          </td>
        </tr>
      </table>
    </body>
    </html>
    "##;

    let doc = compile_html_to_nsh_tree(html, &CompileOptions::default());
    let (_, _, cells) = find_first_grid(&doc.nodes).expect("expected outer layout Grid");
    assert_eq!(cells.len(), 2);

    // Row 0: 4 Mailchimp inline icon tables must unwrap and group into ONE centered horizontal Row.
    let mailchimp_row = cells[0]
        .children
        .iter()
        .find_map(|n| match n {
            NshEmailNode::Flex {
                direction: FlexDirection::Row,
                style,
                children,
            } => Some((style, children)),
            _ => None,
        })
        .expect("expected 4 inline social tables to group into Flex { direction: Row }");
    assert_eq!(mailchimp_row.0.align, HorizontalAlign::Center);
    assert_eq!(mailchimp_row.1.len(), 4);
    assert!(
        mailchimp_row.1.iter().all(|n| matches!(
            n,
            NshEmailNode::BlobImage {
                link_href: Some(_),
                ..
            }
        )),
        "every social icon should unwrap to a linked BlobImage instead of nested vertical Grids"
    );

    // Row 1: Consecutive bare <a><img></a> icon links must also group into ONE centered Row.
    let inline_row = cells[1]
        .children
        .iter()
        .find_map(|n| match n {
            NshEmailNode::Flex {
                direction: FlexDirection::Row,
                style,
                children,
            } => Some((style, children)),
            _ => None,
        })
        .expect("expected consecutive linked icons to group into Flex { direction: Row }");
    assert_eq!(inline_row.0.align, HorizontalAlign::Center);
    assert_eq!(inline_row.1.len(), 2);
}

#[test]
fn mailchimp_table_level_red_cta_button_compiles_with_white_foreground_and_radius() {
    let html = r##"
    <html>
    <body>
      <table style="background-color:#FF0000; border-radius:4px">
        <tr>
          <td>
            <a style="color:#FFFFFF; text-decoration:none; font-weight:bold" href="https://youtube.com">Watch on YouTube</a>
          </td>
        </tr>
      </table>
    </body>
    </html>
    "##;

    for surface_mode in [SurfaceMode::Light, SurfaceMode::Dark] {
        let doc = compile_html_to_nsh_tree(
            html,
            &CompileOptions {
                surface_mode,
                ..CompileOptions::default()
            },
        );
        let mut all = Vec::new();
        collect_all_nodes(&doc.nodes, &mut all);
        let cta = all
            .iter()
            .find_map(|n| match n {
                NshEmailNode::ButtonLink {
                    href,
                    label,
                    background,
                    foreground,
                    border_radius_px,
                    ..
                } => Some((href, label, *background, *foreground, *border_radius_px)),
                _ => None,
            })
            .expect("expected table-level Mailchimp CTA to compile into ButtonLink");

        assert_eq!(cta.0, "https://youtube.com/");
        assert_eq!(cta.1, "Watch on YouTube");
        assert!(
            cta.2.r >= 200 && cta.2.g <= 60 && cta.2.b <= 60,
            "expected vivid red CTA background in {surface_mode:?}, got {:?}",
            cta.2
        );
        assert_eq!(
            cta.3,
            Srgb::rgb(255, 255, 255),
            "expected crisp white CTA foreground in {surface_mode:?}, got {:?}",
            cta.3
        );
        assert!((cta.4 - 4.0).abs() < f32::EPSILON);
    }
}

#[test]
fn css_descendant_child_compound_selectors_and_specificity_apply_to_nested_elements() {
    let html = r##"
    <html>
    <head>
      <style>
        #templateFooter .mcnTextContent a {
          font-size: 12px;
          color: #656565;
          text-decoration: none;
        }
        td.mcnTextContent > p {
          font-size: 13px;
        }
        a {
          font-size: 20px;
          color: #0000FF;
        }
        #templateFooter .mcnTextContent a:hover {
          color: #FF0000;
        }
        #templateFooter .mcnTextContent {
          text-align: center;
        }
      </style>
    </head>
    <body>
      <table id="templateFooter">
        <tr>
          <td class="mcnTextContent">
            <p><em>Copyright 2026</em> <a href="https://example.org/unsub">unsubscribe from this list</a></p>
          </td>
        </tr>
      </table>
    </body>
    </html>
    "##;

    let doc = compile_html_to_nsh_tree(
        html,
        &CompileOptions {
            surface_mode: SurfaceMode::Light,
            ..CompileOptions::default()
        },
    );

    let mut all = Vec::new();
    collect_all_nodes(&doc.nodes, &mut all);
    let (align, runs): (HorizontalAlign, &[RichTextRun]) = all
        .iter()
        .find_map(|n| match n {
            NshEmailNode::RichText { align, runs, .. } => Some((*align, runs.as_slice())),
            _ => None,
        })
        .expect("expected compiled footer RichText paragraph");

    assert_eq!(
        align,
        HorizontalAlign::Center,
        "footer text-align: center must inherit into nested <p>"
    );

    let em_run = runs
        .iter()
        .find(|r| r.text.contains("Copyright"))
        .expect("expected <em> run");
    assert!(em_run.style.italic);
    assert_eq!(em_run.style.font_size_pt, Some(13.0));

    let link_run = runs
        .iter()
        .find(|r| r.link_href.as_deref() == Some("https://example.org/unsub"))
        .expect("expected footer link run");
    assert_eq!(
        link_run.style.font_size_pt,
        Some(12.0),
        "higher-specificity #templateFooter .mcnTextContent a must beat later `a` rule"
    );
    assert_eq!(
        link_run.style.color,
        Some(Srgb::rgb(0x65, 0x65, 0x65)),
        ":hover rule must be ignored and descendant rule color #656565 must apply"
    );
    assert!(
        !link_run.style.underline,
        "text-decoration: none must clear underline on links"
    );
}

#[test]
fn trims_leading_whitespace_at_paragraph_start_and_immediately_after_br() {
    let html = r##"
    <html>
    <body>
      <table>
        <tr>
          <td align="center">
            Listen on <a href="https://music.youtube.com">YouTube Music</a> today!<br>
             And I think of you.<br>
             <em> You are receiving this email.</em>
          </td>
        </tr>
      </table>
    </body>
    </html>
    "##;

    let doc = compile_html_to_nsh_tree(html, &CompileOptions::default());
    let mut all = Vec::new();
    collect_all_nodes(&doc.nodes, &mut all);
    let (align, runs): (HorizontalAlign, &[RichTextRun]) = all
        .iter()
        .find_map(|n| match n {
            NshEmailNode::RichText { align, runs, .. } => Some((*align, runs.as_slice())),
            _ => None,
        })
        .expect("expected compiled RichText runs");

    assert_eq!(
        align,
        HorizontalAlign::Center,
        "center alignment on <td> must be preserved on flushed RichText runs"
    );
    assert!(
        !runs[0].text.starts_with(' '),
        "first run must not start with stray whitespace: {:?}",
        runs[0].text
    );

    let full_text: String = runs.iter().map(|r| r.text.as_str()).collect();
    assert!(
        full_text.contains("Listen on YouTube Music today!"),
        "inline spacing around links must stay intact, got: {full_text:?}"
    );
    assert!(
        !full_text.contains("\n "),
        "lines after <br> must never begin with a leading space, got: {full_text:?}"
    );
    assert!(
        full_text.contains("\nAnd I think of you.\nYou are receiving this email."),
        "expected cleanly trimmed lines after <br>, got: {full_text:?}"
    );
}
