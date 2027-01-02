//! Verified BIMI (Brand Indicators for Message Identification) and known-sender SVG brand badge
//! resolver for EcclesiaMail.
//!
//! Enforces three non-negotiable security invariants:
//! 1. **Zero raw unproxied remote network fetches**: this module performs zero network I/O. Any
//!    remote `BIMI-Location` SVG URL must be prefetched separately through EcclesiaMail's OHTTP
//!    privacy relay (`OhttpImageClient`) and passed in as cached bytes.
//! 2. **Strict authentication gate**: neither BIMI indicators nor built-in known-sender brand
//!    badges are ever returned unless `DMARC` passed (`AuthVerdict::Pass`).
//! 3. **SVG Tiny PS / no-script sanitization**: every SVG payload is strictly bounded to 32 KiB,
//!    stripped of any XML DTD/entity declarations, active elements (`<script>`, `<foreignObject>`,
//!    `<image>`, `<animate>`, `<style>`, `<a>`, etc.), inline event handlers (`on*=`), and external
//!    URL references (`http:`, `https:`, `javascript:`, `data:`, `file:`).

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ecclesiamail_renderer::{
    AuthVerdict, AuthenticationBadges, TranscodedImage, filter_untrusted_auth_results,
    parse_rfc5322, sanitize_image_bytes,
};
use nsh_core::element::SharedString;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// Maximum permitted BIMI SVG Tiny PS document size (32 KiB per the BIMI specification).
pub const MAX_BIMI_SVG_BYTES: usize = 32 * 1024;

/// Maximum raw RFC 5322 header prefix scanned by [`extract_raw_header_slice`] (32 KiB).
pub const MAX_BIMI_HEADER_SCAN_BYTES: usize = 32 * 1024;

/// Errors returned while decoding or sanitizing BIMI headers and SVG Tiny PS indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BimiError {
    /// Raw SVG payload exceeded [`MAX_BIMI_SVG_BYTES`].
    PayloadTooLarge {
        /// Actual byte length received.
        size: usize,
        /// Maximum allowed byte length.
        max: usize,
    },
    /// SVG document was not valid UTF-8.
    InvalidUtf8,
    /// `BIMI-Indicator` header contained invalid Base64.
    InvalidBase64(String),
    /// SVG violated SVG Tiny PS safety rules (DTD, entity, script, event handler, or external URL).
    ForbiddenMarkup(String),
    /// Payload did not contain a root `<svg>` element.
    MissingSvgRoot,
    /// Pure-Rust `resvg` rasterization rejected the SVG document.
    RasterizationFailed(String),
}

impl fmt::Display for BimiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { size, max } => {
                write!(
                    f,
                    "BIMI SVG payload ({size} bytes) exceeds {max} byte limit"
                )
            }
            Self::InvalidUtf8 => f.write_str("BIMI SVG payload is not valid UTF-8"),
            Self::InvalidBase64(msg) => write!(f, "invalid BIMI-Indicator base64: {msg}"),
            Self::ForbiddenMarkup(msg) => write!(f, "forbidden BIMI SVG markup: {msg}"),
            Self::MissingSvgRoot => f.write_str("BIMI payload missing root <svg> element"),
            Self::RasterizationFailed(msg) => write!(f, "BIMI SVG rasterization failed: {msg}"),
        }
    }
}

impl std::error::Error for BimiError {}

/// Parsed `BIMI-Location` and `BIMI-Indicator` headers extracted from an RFC 5322 message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BimiHeaders {
    /// Validated HTTPS SVG logo URL (`l=` parameter from `BIMI-Location`).
    pub location_url: Option<String>,
    /// Validated HTTPS Verified Mark Certificate URL (`a=` parameter from `BIMI-Location`).
    pub authority_vmc_url: Option<String>,
    /// Decoded raw bytes from the `BIMI-Indicator` header (base64-encoded SVG Tiny PS).
    pub indicator_svg_bytes: Option<Vec<u8>>,
}

/// Trust provenance of a resolved sender brand badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BimiBadgeSource {
    /// Verified via `Authentication-Results` (`bimi=pass`, `dmarc=pass`) + inline `BIMI-Indicator`.
    VerifiedIndicatorHeader,
    /// Verified via `Authentication-Results` (`bimi=pass`, `dmarc=pass`) + OHTTP-cached SVG bytes.
    VerifiedCachedLogo,
    /// Verified via `DMARC=pass` + (`SPF=pass` or `DKIM=pass`) + built-in static domain vector mark.
    VerifiedKnownSender,
}

/// Sanitized SVG brand badge ready for native rendering in thread rows and reading pane headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBimiBadge {
    /// Normalized sender domain that was verified.
    pub sender_domain: String,
    /// Human-readable brand or domain label for tooltips and accessibility.
    pub brand_label: String,
    /// Provenance of this verified badge.
    pub source: BimiBadgeSource,
    /// Strictly sanitized SVG Tiny PS markup (zero scripts, zero external URLs).
    pub sanitized_svg: String,
    /// `true` when `bimi=pass` and a Verified Mark Certificate (`a=`) or `BIMI-Indicator` was
    /// present on the message.
    pub vmc_verified: bool,
    /// Optional validated HTTPS `BIMI-Location` SVG URL eligible for OHTTP blind relay prefetch.
    pub pending_ohttp_logo_url: Option<String>,
}

impl ResolvedBimiBadge {
    fn cached_known_brand_data_uri(&self) -> Option<SharedString> {
        if self.source != BimiBadgeSource::VerifiedKnownSender {
            return None;
        }
        known_brand_data_uris()
            .get(self.brand_label.as_str())
            .filter(|entry| entry.0 == self.sanitized_svg.as_str())
            .map(|entry| entry.1.clone())
    }

    /// Returns the sanitized SVG markup as a self-contained `data:image/svg+xml;base64,...`
    /// [`SharedString`], reusing the `OnceLock`-cached Base64 URI for built-in known-sender
    /// brand marks without re-encoding.
    #[must_use]
    pub fn to_data_uri_shared(&self) -> SharedString {
        if let Some(cached) = self.cached_known_brand_data_uri() {
            return cached;
        }
        let encoded = BASE64_STANDARD.encode(self.sanitized_svg.as_bytes());
        SharedString::from(format!("data:image/svg+xml;base64,{encoded}"))
    }

    /// Encodes the sanitized SVG markup as a self-contained `data:image/svg+xml;base64,...` URI,
    /// reusing the `OnceLock`-cached Base64 URI for built-in known-sender brand marks.
    #[must_use]
    pub fn to_data_uri(&self) -> String {
        if let Some(cached) = self.cached_known_brand_data_uri() {
            return cached.as_str().to_owned();
        }
        let encoded = BASE64_STANDARD.encode(self.sanitized_svg.as_bytes());
        format!("data:image/svg+xml;base64,{encoded}")
    }
}

/// Scans `raw` (capped at [`MAX_BIMI_HEADER_SCAN_BYTES`]) for the first `\r\n\r\n` or `\n\n`
/// header terminator and returns only the RFC 5322 header slice without decoding the body.
#[must_use]
pub fn extract_raw_header_slice(raw: &[u8]) -> &[u8] {
    let capped = &raw[..raw.len().min(MAX_BIMI_HEADER_SCAN_BYTES)];
    let end = find_header_end(capped).unwrap_or(capped.len());
    &capped[..end]
}

/// Resolves a verified BIMI or known-sender SVG brand badge by parsing only the RFC 5322 header
/// prefix of `raw` (via [`extract_raw_header_slice`]), skipping HTML sanitization, CSS scrubbing,
/// OKLab dark-mode adaptation, Grid AST lowering, and Editorial Reader compilation.
#[must_use]
pub fn resolve_bimi_from_raw_headers(
    raw: &[u8],
    trusted_authserv_domains: &[String],
) -> Option<ResolvedBimiBadge> {
    let header_slice = extract_raw_header_slice(raw);
    if header_slice.is_empty() {
        return None;
    }
    let mut parsed = parse_rfc5322(header_slice).ok()?;
    filter_untrusted_auth_results(&mut parsed.auth_badges, trusted_authserv_domains);
    let sender = parsed.from.first().map_or("", |a| a.address.as_str());
    if sender.is_empty() {
        return None;
    }
    let bimi_headers = parse_bimi_headers_from_rfc5322(header_slice);
    resolve_sender_bimi_badge(sender, &parsed.auth_badges, Some(&bimi_headers), None)
}

/// Extracts `BIMI-Location` (`l=` SVG logo URL, `a=` VMC authority URL) and `BIMI-Indicator`
/// (Base64 SVG Tiny PS) headers from raw RFC 5322 bytes without performing any network access.
#[must_use]
pub fn parse_bimi_headers_from_rfc5322(raw_rfc5322: &[u8]) -> BimiHeaders {
    let head_end = find_header_end(raw_rfc5322).unwrap_or(raw_rfc5322.len());
    let head_str = String::from_utf8_lossy(&raw_rfc5322[..head_end]);

    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in head_str.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(prev) = unfolded.last_mut() {
                prev.push(' ');
                prev.push_str(line.trim());
            }
        } else if !line.is_empty() {
            unfolded.push(line.to_owned());
        }
    }

    let mut out = BimiHeaders::default();
    for line in unfolded {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("bimi-location") {
            let (logo_url, vmc_url) = parse_bimi_location_header(val);
            if out.location_url.is_none() {
                out.location_url = logo_url;
            }
            if out.authority_vmc_url.is_none() {
                out.authority_vmc_url = vmc_url;
            }
        } else if name.eq_ignore_ascii_case("bimi-indicator")
            && out.indicator_svg_bytes.is_none()
            && let Ok(bytes) = decode_bimi_indicator_header(val)
        {
            out.indicator_svg_bytes = Some(bytes);
        }
    }
    out
}

/// Parses a `BIMI-Location` header value (`v=BIMI1; l=https://...; a=https://...`) into validated
/// `(logo_url, authority_vmc_url)` HTTPS URLs, rejecting non-HTTPS and SSRF private/loopback URLs.
#[must_use]
pub fn parse_bimi_location_header(raw_value: &str) -> (Option<String>, Option<String>) {
    let mut logo_url = None;
    let mut vmc_url = None;

    for part in raw_value.split(';') {
        let trimmed = part.trim();
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match key.as_str() {
            "l" if logo_url.is_none() => {
                if is_safe_public_https_url(val) {
                    logo_url = Some(val.to_owned());
                }
            }
            "a" if vmc_url.is_none() => {
                if is_safe_public_https_url(val) {
                    vmc_url = Some(val.to_owned());
                }
            }
            _ => {}
        }
    }

    (logo_url, vmc_url)
}

/// Decodes a Base64-encoded `BIMI-Indicator` header value into raw SVG bytes (bounded by
/// [`MAX_BIMI_SVG_BYTES`]).
///
/// # Errors
/// Returns [`BimiError::InvalidBase64`] or [`BimiError::PayloadTooLarge`] on invalid or oversized
/// indicator payloads.
pub fn decode_bimi_indicator_header(raw_value: &str) -> Result<Vec<u8>, BimiError> {
    let compact: String = raw_value.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(BimiError::InvalidBase64(
            "empty BIMI-Indicator value".to_owned(),
        ));
    }
    // Base64 expands 3 bytes to 4 characters; reject absurdly large headers before decoding.
    if compact.len() > (MAX_BIMI_SVG_BYTES * 4) / 3 + 16 {
        return Err(BimiError::PayloadTooLarge {
            size: compact.len(),
            max: MAX_BIMI_SVG_BYTES,
        });
    }
    let bytes = BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| BimiError::InvalidBase64(err.to_string()))?;
    if bytes.len() > MAX_BIMI_SVG_BYTES {
        return Err(BimiError::PayloadTooLarge {
            size: bytes.len(),
            max: MAX_BIMI_SVG_BYTES,
        });
    }
    Ok(bytes)
}

/// Validates and sanitizes an untrusted SVG payload strictly against BIMI SVG Tiny PS security
/// rules.
///
/// Rejects payloads larger than [`MAX_BIMI_SVG_BYTES`], non-UTF-8 inputs, XML DTD/entity
/// declarations, active or external-fetching elements (`<script>`, `<foreignObject>`, `<image>`,
/// `<iframe>`, `<object>`, `<embed>`, `<audio>`, `<video>`, `<a>`, `<style>`, `<animate>`, `<set>`,
/// `<handler>`, `<listener>`, `<use>`), inline `on*=` event handlers, and external URL schemes
/// (`http:`, `https:`, `javascript:`, `vbscript:`, `data:`, `file:`) outside standard XML
/// namespace URIs (`http://www.w3.org/2000/svg`, `http://www.w3.org/1999/xlink`).
///
/// # Errors
/// Returns [`BimiError`] if the input violates any SVG Tiny PS security constraint.
pub fn sanitize_bimi_svg_tiny_ps(raw_svg: &[u8]) -> Result<String, BimiError> {
    if raw_svg.is_empty() {
        return Err(BimiError::MissingSvgRoot);
    }
    if raw_svg.len() > MAX_BIMI_SVG_BYTES {
        return Err(BimiError::PayloadTooLarge {
            size: raw_svg.len(),
            max: MAX_BIMI_SVG_BYTES,
        });
    }

    let text = std::str::from_utf8(raw_svg).map_err(|_| BimiError::InvalidUtf8)?;
    let trimmed = text.trim_start_matches('\u{FEFF}').trim();
    let lower = trimmed.to_ascii_lowercase();

    if !lower.contains("<svg") || !lower.contains("</svg>") {
        return Err(BimiError::MissingSvgRoot);
    }

    for forbidden_decl in [
        "<!doctype",
        "<!entity",
        "<!element",
        "<!attlist",
        "<?xml-stylesheet",
    ] {
        if lower.contains(forbidden_decl) {
            return Err(BimiError::ForbiddenMarkup(format!(
                "disallowed XML declaration `{forbidden_decl}`"
            )));
        }
    }

    const FORBIDDEN_ELEMENTS: &[&str] = &[
        "script",
        "foreignobject",
        "iframe",
        "object",
        "embed",
        "audio",
        "video",
        "image",
        "feimage",
        "a",
        "animate",
        "animatemotion",
        "animatetransform",
        "set",
        "mpath",
        "handler",
        "listener",
        "style",
        "link",
        "meta",
        "use",
    ];

    for elem in FORBIDDEN_ELEMENTS {
        if contains_xml_element(&lower, elem) {
            return Err(BimiError::ForbiddenMarkup(format!(
                "disallowed SVG element `<{elem}>`"
            )));
        }
    }

    if contains_inline_event_handler(&lower) {
        return Err(BimiError::ForbiddenMarkup(
            "disallowed inline event handler attribute (`on*=`)".to_owned(),
        ));
    }

    for scheme in ["javascript:", "vbscript:", "data:", "file:"] {
        if lower.contains(scheme) {
            return Err(BimiError::ForbiddenMarkup(format!(
                "disallowed URI scheme `{scheme}`"
            )));
        }
    }

    if contains_non_namespace_remote_url(&lower) {
        return Err(BimiError::ForbiddenMarkup(
            "disallowed external http/https URL reference inside SVG".to_owned(),
        ));
    }

    // Reject CSS `url(...)` pointing anywhere outside local `#id` fragment references (such as
    // linearGradient fills like `fill="url(#g1)"`).
    if contains_external_css_url_func(&lower) {
        return Err(BimiError::ForbiddenMarkup(
            "disallowed non-fragment url(...) reference inside SVG".to_owned(),
        ));
    }

    Ok(trimmed.to_owned())
}

/// Sanitizes a BIMI SVG Tiny PS document and rasterizes it into metadata-free RGBA pixels via
/// [`ecclesiamail_renderer::sanitize_image_bytes`].
///
/// # Errors
/// Returns [`BimiError`] if SVG Tiny PS validation or pure-Rust `resvg` rasterization fails.
pub fn transcode_bimi_svg_badge(raw_svg: &[u8]) -> Result<TranscodedImage, BimiError> {
    let clean_svg = sanitize_bimi_svg_tiny_ps(raw_svg)?;
    sanitize_image_bytes(clean_svg.as_bytes(), Some("image/svg+xml"))
        .map_err(|err| BimiError::RasterizationFailed(err.to_string()))
}

/// Returns the validated HTTPS `BIMI-Location` SVG URL eligible for blind OHTTP relay prefetch
/// when `DMARC` and `BIMI` both passed, or `None` otherwise.
#[must_use]
pub fn pending_bimi_ohttp_url(
    auth: &AuthenticationBadges,
    headers: Option<&BimiHeaders>,
) -> Option<String> {
    if auth.dmarc != AuthVerdict::Pass || auth.bimi != AuthVerdict::Pass {
        return None;
    }
    if let Some(loc) = headers.and_then(|h| h.location_url.as_deref())
        && is_safe_public_https_url(loc)
    {
        return Some(loc.to_owned());
    }
    // `AuthenticationBadges::bimi_location` may store `a=` (VMC) from older parsers; only return
    // it if it actually points to an `.svg` indicator over public HTTPS.
    auth.bimi_location
        .as_deref()
        .filter(|u| {
            is_safe_public_https_url(u)
                && u.split(['?', '#']).next().is_some_and(|p| {
                    std::path::Path::new(p)
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("svg"))
                })
        })
        .map(str::to_owned)
}

/// Resolves a verified BIMI or known-sender SVG brand badge for `sender_email` using strictly
/// local data (zero direct network requests).
///
/// Resolution priority:
/// 1. `DMARC=pass` AND `BIMI=pass` with a valid sanitized `BIMI-Indicator` header payload.
/// 2. `DMARC=pass` AND `BIMI=pass` with caller-supplied `cached_ohttp_svg` bytes fetched via the
///    blind OHTTP privacy relay.
/// 3. `DMARC=pass` AND (`SPF=pass` or `DKIM=pass`) matching a curated built-in domain vector mark.
///
/// Returns `None` whenever `DMARC` did not pass or no safe verified badge is available.
#[must_use]
pub fn resolve_sender_bimi_badge(
    sender_email: &str,
    auth: &AuthenticationBadges,
    headers: Option<&BimiHeaders>,
    cached_ohttp_svg: Option<&[u8]>,
) -> Option<ResolvedBimiBadge> {
    if auth.dmarc != AuthVerdict::Pass {
        return None;
    }
    let domain = extract_sender_domain(sender_email)?;
    let pending_logo = pending_bimi_ohttp_url(auth, headers);
    let has_vmc = headers.and_then(|h| h.authority_vmc_url.as_ref()).is_some()
        || auth.bimi_location.is_some();

    if auth.bimi == AuthVerdict::Pass {
        if let Some(raw_indicator) = headers.and_then(|h| h.indicator_svg_bytes.as_deref())
            && let Ok(sanitized_svg) = sanitize_bimi_svg_tiny_ps(raw_indicator)
        {
            let brand_label = known_brand_for_domain(&domain)
                .map(|b| b.label.to_owned())
                .unwrap_or_else(|| domain.clone());
            return Some(ResolvedBimiBadge {
                sender_domain: domain,
                brand_label,
                source: BimiBadgeSource::VerifiedIndicatorHeader,
                sanitized_svg,
                vmc_verified: true,
                pending_ohttp_logo_url: None,
            });
        }

        if let Some(cached_svg) = cached_ohttp_svg
            && let Ok(sanitized_svg) = sanitize_bimi_svg_tiny_ps(cached_svg)
        {
            let brand_label = known_brand_for_domain(&domain)
                .map(|b| b.label.to_owned())
                .unwrap_or_else(|| domain.clone());
            return Some(ResolvedBimiBadge {
                sender_domain: domain,
                brand_label,
                source: BimiBadgeSource::VerifiedCachedLogo,
                sanitized_svg,
                vmc_verified: has_vmc,
                pending_ohttp_logo_url: None,
            });
        }
    }

    if (auth.spf == AuthVerdict::Pass || auth.dkim == AuthVerdict::Pass)
        && let Some(brand) = known_brand_for_domain(&domain)
    {
        return Some(ResolvedBimiBadge {
            sender_domain: domain,
            brand_label: brand.label.to_owned(),
            source: BimiBadgeSource::VerifiedKnownSender,
            sanitized_svg: brand.svg.to_owned(),
            vmc_verified: auth.bimi == AuthVerdict::Pass && has_vmc,
            pending_ohttp_logo_url: pending_logo,
        });
    }

    None
}

struct KnownSenderBrand {
    domains: &'static [&'static str],
    label: &'static str,
    svg: &'static str,
}

const KNOWN_SENDER_BRANDS: &[KnownSenderBrand] = &[
    KnownSenderBrand {
        domains: &["github.com", "githubusercontent.com"],
        label: "GitHub",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#181717"/><circle cx="12" cy="12" r="5.5" fill="none" stroke="#ffffff" stroke-width="2"/><circle cx="12" cy="12" r="2" fill="#ffffff"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["google.com", "gmail.com", "youtube.com"],
        label: "Google",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#ffffff"/><path d="M19 12.2c0-.5-.1-1-.2-1.4H12v2.8h3.9c-.2 1-.8 1.9-1.7 2.5v2h2.7c1.6-1.5 2.1-3.6 2.1-5.9z" fill="#4285F4"/><path d="M12 19.5c2 0 3.7-.7 4.9-1.8l-2.7-2c-.7.5-1.4.8-2.2.8-1.9 0-3.5-1.3-4.1-3H5.2v2.1C6.4 18 9 19.5 12 19.5z" fill="#34A853"/><path d="M7.9 13.5c-.2-.5-.3-1-.3-1.5s.1-1 .3-1.5V8.4H5.2C4.7 9.5 4.4 10.7 4.4 12s.3 2.5.8 3.6l2.7-2.1z" fill="#FBBC05"/><path d="M12 7.5c1.1 0 2.1.4 2.8 1.1l2.1-2.1C15.7 5.3 14 4.5 12 4.5 9 4.5 6.4 6 5.2 8.4l2.7 2.1c.6-1.7 2.2-3 4.1-3z" fill="#EA4335"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["apple.com", "icloud.com", "me.com"],
        label: "Apple",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#111111"/><circle cx="12" cy="13.5" r="5" fill="#ffffff"/><path d="M12 6.5c1.4-1.4 2.8-1.4 2.8-1.4s0 1.5-1.4 2.6c-.8.6-1.5.5-1.5.5s-.2-1 .1-1.7z" fill="#ffffff"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["microsoft.com", "outlook.com", "live.com", "office365.com"],
        label: "Microsoft",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#1f2937"/><rect x="5" y="5" width="6.2" height="6.2" fill="#F25022"/><rect x="12.8" y="5" width="6.2" height="6.2" fill="#7FBA00"/><rect x="5" y="12.8" width="6.2" height="6.2" fill="#00A4EF"/><rect x="12.8" y="12.8" width="6.2" height="6.2" fill="#FFB900"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["proton.me", "protonmail.com", "pm.me"],
        label: "Proton",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#6D4AFF"/><path d="M6 8.5 12 13l6-4.5V17H6V8.5z" fill="#ffffff"/><path d="M6 7h12l-6 4.8L6 7z" fill="#C4B5FD"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["fastmail.com", "fastmail.fm"],
        label: "Fastmail",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#2354C4"/><path d="M5 17 12 7l7 10H5z" fill="#F59E0B"/><path d="M9 17l3-4.5 3 4.5H9z" fill="#ffffff"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["stripe.com"],
        label: "Stripe",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#635BFF"/><path d="M15.6 9.8c0-1.6-1.4-2.5-3.5-2.5-1.8 0-3.2.7-3.2 2.2 0 2.9 4.5 2.1 4.5 4.1 0 .7-.6 1-1.6 1-1.2 0-2.4-.4-3.3-1v2.3c1 .5 2.2.8 3.4.8 2.3 0 3.9-1 3.9-2.8 0-3-4.5-2.2-4.5-4.1 0-.5.5-.8 1.2-.8 1 0 2 .3 2.8.8l.3-.2z" fill="#ffffff"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["cloudflare.com"],
        label: "Cloudflare",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#F38020"/><path d="M6.5 16h11a2.5 2.5 0 0 0 .4-5 4.5 4.5 0 0 0-8.6-1.2A3 3 0 0 0 6.5 16z" fill="#ffffff"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["paypal.com"],
        label: "PayPal",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#003087"/><path d="M9 17.5 10.6 7h4.2c2 0 3.2 1 2.9 2.9-.3 2.2-1.8 3.4-4 3.4h-1.8L11.2 17.5H9z" fill="#009CDE"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["amazon.com", "aws.amazon.com"],
        label: "Amazon",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#232F3E"/><path d="M6 15.5c3.5 2.4 8.5 2.4 12 0" fill="none" stroke="#FF9900" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="10" r="3" fill="#ffffff"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["slack.com"],
        label: "Slack",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#4A154B"/><rect x="6" y="9" width="12" height="2.2" rx="1.1" fill="#36C5F0"/><rect x="6" y="13" width="12" height="2.2" rx="1.1" fill="#2EB67D"/><rect x="9" y="6" width="2.2" height="12" rx="1.1" fill="#E01E5A"/><rect x="13" y="6" width="2.2" height="12" rx="1.1" fill="#ECB22E"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["linear.app"],
        label: "Linear",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#5E6AD2"/><circle cx="12" cy="12" r="5.5" fill="none" stroke="#ffffff" stroke-width="2"/><line x1="7.5" y1="16.5" x2="16.5" y2="7.5" stroke="#ffffff" stroke-width="2"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["dropbox.com"],
        label: "Dropbox",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#0061FF"/><polygon points="12,6 18,9.5 12,13 6,9.5" fill="#ffffff"/><polygon points="12,13 18,16.5 12,20 6,16.5" fill="#BFDBFE"/></svg>"##,
    },
    KnownSenderBrand {
        domains: &["notion.so", "makenotion.com"],
        label: "Notion",
        svg: r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#191919"/><path d="M8 17V7h2.2l3.8 6V7H16v10h-2.1l-3.9-6.1V17H8z" fill="#ffffff"/></svg>"##,
    },
];

fn known_brand_data_uris() -> &'static HashMap<&'static str, (&'static str, SharedString)> {
    static CACHE: OnceLock<HashMap<&'static str, (&'static str, SharedString)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        KNOWN_SENDER_BRANDS
            .iter()
            .map(|brand| {
                let encoded = BASE64_STANDARD.encode(brand.svg.as_bytes());
                (
                    brand.label,
                    (
                        brand.svg,
                        SharedString::from(format!("data:image/svg+xml;base64,{encoded}")),
                    ),
                )
            })
            .collect()
    })
}

fn known_brand_for_domain(domain: &str) -> Option<&'static KnownSenderBrand> {
    let norm = domain.trim().trim_matches('.').to_ascii_lowercase();
    KNOWN_SENDER_BRANDS.iter().find(|brand| {
        brand
            .domains
            .iter()
            .any(|candidate| norm == *candidate || norm.ends_with(&format!(".{candidate}")))
    })
}

fn extract_sender_domain(sender_email: &str) -> Option<String> {
    let trimmed = sender_email.trim();
    let bare = if let Some(open) = trimmed.find('<')
        && let Some(close) = trimmed[open + 1..].find('>')
    {
        trimmed[open + 1..open + 1 + close].trim()
    } else {
        trimmed
    };
    let (local, domain) = bare.split_once('@')?;
    let clean_domain = domain.trim().trim_matches('.').to_ascii_lowercase();
    if local.is_empty() || clean_domain.is_empty() || clean_domain.contains('@') {
        return None;
    }
    Some(clean_domain)
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i..].starts_with(b"\r\n\r\n") || raw[i..].starts_with(b"\n\n") {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_safe_public_https_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.host() {
        Some(Host::Domain(d)) => {
            let lower = d.to_ascii_lowercase();
            let tld = lower.rsplit('.').next().unwrap_or_default();
            !lower.is_empty()
                && lower != "localhost"
                && !matches!(tld, "local" | "internal")
                && lower.contains('.')
        }
        Some(Host::Ipv4(ip)) => !is_non_public_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => !is_non_public_ip(IpAddr::V6(ip)),
        None => false,
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn contains_xml_element(lower: &str, local_name: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(rel) = lower[idx..].find('<') else {
            break;
        };
        let pos = idx + rel;
        let rest = &lower[pos + 1..];
        let trimmed = rest.strip_prefix('/').unwrap_or(rest);
        let tag_end = trimmed
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '>' | '/'))
            .unwrap_or(trimmed.len());
        let tag = &trimmed[..tag_end];
        let local = tag.rsplit(':').next().unwrap_or(tag);
        if local == local_name {
            return true;
        }
        idx = pos + 1;
    }
    false
}

fn contains_inline_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == b'o' && bytes[i + 1] == b'n' {
            let prev_ok = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || bytes[i - 1] == b'/'
                || bytes[i - 1] == b'"'
                || bytes[i - 1] == b'\'';
            if prev_ok {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j > i + 2 {
                    let mut k = j;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if bytes.get(k) == Some(&b'=') {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_non_namespace_remote_url(lower: &str) -> bool {
    const ALLOWED_NS_PREFIXES: &[&str] = &[
        "http://www.w3.org/2000/svg",
        "https://www.w3.org/2000/svg",
        "http://www.w3.org/1999/xlink",
        "https://www.w3.org/1999/xlink",
        "http://www.w3.org/xml/1998/namespace",
        "http://www.w3.org/2000/xmlns/",
    ];

    for scheme in ["http://", "https://"] {
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(scheme) {
            let pos = cursor + rel;
            let rest = &lower[pos..];
            let url_end = rest
                .find(|c: char| {
                    c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | '<')
                })
                .unwrap_or(rest.len());
            let candidate = &rest[..url_end];
            if !ALLOWED_NS_PREFIXES.contains(&candidate) {
                return true;
            }
            cursor = pos + scheme.len();
        }
    }
    false
}

fn contains_external_css_url_func(lower: &str) -> bool {
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("url(") {
        let pos = cursor + rel + 4;
        let rest = lower[pos..].trim_start();
        let inner = rest.trim_start_matches(['"', '\'']).trim_start();
        if !inner.starts_with('#') {
            return true;
        }
        cursor = pos;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN_BIMI_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 24 24"><title>Acme</title><rect width="24" height="24" rx="4" fill="#1D4ED8"/><circle cx="12" cy="12" r="6" fill="#FFFFFF"/></svg>"##;

    fn auth_all_pass() -> AuthenticationBadges {
        AuthenticationBadges {
            spf: AuthVerdict::Pass,
            dkim: AuthVerdict::Pass,
            dmarc: AuthVerdict::Pass,
            bimi: AuthVerdict::Pass,
            bimi_location: Some("https://cdn.acme.example/bimi/vmc.pem".to_owned()),
            raw_headers: Vec::new(),
        }
    }

    #[test]
    fn sanitizes_valid_svg_tiny_ps_and_transcodes_cleanly() {
        let clean =
            sanitize_bimi_svg_tiny_ps(CLEAN_BIMI_SVG.as_bytes()).expect("valid SVG Tiny PS passes");
        assert!(clean.contains("<svg"));

        let transcoded =
            transcode_bimi_svg_badge(CLEAN_BIMI_SVG.as_bytes()).expect("resvg rasterizes");
        assert_eq!(transcoded.width, 24);
        assert_eq!(transcoded.height, 24);
    }

    #[test]
    fn rejects_scripts_event_handlers_dtd_entities_and_remote_refs() {
        let malicious_cases = [
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><script>alert(1)</script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)" viewBox="0 0 24 24"><rect width="24" height="24"/></svg>"#,
            r#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><foreignObject><div/></foreignObject></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><image href="https://tracker.evil/pixel.png"/></svg>"#,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect fill="url(https://tracker.evil/grad)"/></svg>"##,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><a href="javascript:alert(1)"><rect/></a></svg>"#,
        ];

        for payload in malicious_cases {
            let err = sanitize_bimi_svg_tiny_ps(payload.as_bytes())
                .expect_err("malicious SVG must be rejected");
            assert!(
                matches!(err, BimiError::ForbiddenMarkup(_)),
                "unexpected error for {payload}: {err}"
            );
        }

        let oversized = vec![b'a'; MAX_BIMI_SVG_BYTES + 1];
        assert!(matches!(
            sanitize_bimi_svg_tiny_ps(&oversized),
            Err(BimiError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn enforces_dmarc_gate_and_resolves_indicator_cached_and_known_sender_badges() {
        // DMARC failure must NEVER produce a badge even for a known brand domain.
        let mut spoofed = auth_all_pass();
        spoofed.dmarc = AuthVerdict::Fail;
        assert!(resolve_sender_bimi_badge("security@github.com", &spoofed, None, None).is_none());

        // Tier 1: Verified BIMI-Indicator header.
        let b64_svg = BASE64_STANDARD.encode(CLEAN_BIMI_SVG.as_bytes());
        let raw_msg = format!(
            "From: Brand <hello@acme.example>\r\n\
             BIMI-Location: v=BIMI1; l=https://cdn.acme.example/logo.svg; a=https://cdn.acme.example/vmc.pem\r\n\
             BIMI-Indicator: {b64_svg}\r\n\r\nBody"
        );
        let headers = parse_bimi_headers_from_rfc5322(raw_msg.as_bytes());
        assert_eq!(
            headers.location_url.as_deref(),
            Some("https://cdn.acme.example/logo.svg")
        );
        assert_eq!(
            headers.authority_vmc_url.as_deref(),
            Some("https://cdn.acme.example/vmc.pem")
        );

        let badge =
            resolve_sender_bimi_badge("hello@acme.example", &auth_all_pass(), Some(&headers), None)
                .expect("inline BIMI-Indicator resolves");
        assert_eq!(badge.source, BimiBadgeSource::VerifiedIndicatorHeader);
        assert!(badge.vmc_verified);
        assert!(
            badge
                .to_data_uri()
                .starts_with("data:image/svg+xml;base64,")
        );

        // Tier 2: OHTTP-cached SVG with bimi=pass and no inline indicator.
        let cached_badge = resolve_sender_bimi_badge(
            "hello@acme.example",
            &auth_all_pass(),
            None,
            Some(CLEAN_BIMI_SVG.as_bytes()),
        )
        .expect("OHTTP cached BIMI logo resolves");
        assert_eq!(cached_badge.source, BimiBadgeSource::VerifiedCachedLogo);

        // Tier 3: Known sender subdomain with DMARC=pass + DKIM=pass.
        let known_auth = AuthenticationBadges {
            spf: AuthVerdict::None,
            dkim: AuthVerdict::Pass,
            dmarc: AuthVerdict::Pass,
            bimi: AuthVerdict::None,
            bimi_location: None,
            raw_headers: Vec::new(),
        };
        let gh =
            resolve_sender_bimi_badge("noreply@notifications.github.com", &known_auth, None, None)
                .expect("known sender subdomain resolves");
        assert_eq!(gh.source, BimiBadgeSource::VerifiedKnownSender);
        assert_eq!(gh.brand_label, "GitHub");
    }

    #[test]
    fn bimi_location_parser_rejects_ssrf_and_plaintext_urls() {
        let (logo, vmc) = parse_bimi_location_header(
            "v=BIMI1; l=http://example.org/logo.svg; a=https://127.0.0.1/vmc.pem",
        );
        assert!(logo.is_none());
        assert!(vmc.is_none());
    }

    #[test]
    fn every_builtin_known_sender_svg_passes_tiny_ps_and_rasterization() {
        for brand in KNOWN_SENDER_BRANDS {
            sanitize_bimi_svg_tiny_ps(brand.svg.as_bytes())
                .unwrap_or_else(|e| panic!("{} SVG failed Tiny PS check: {e}", brand.label));
            let img = transcode_bimi_svg_badge(brand.svg.as_bytes())
                .unwrap_or_else(|e| panic!("{} SVG failed rasterization: {e}", brand.label));
            assert_eq!(img.width, 24, "{}", brand.label);
            assert_eq!(img.height, 24, "{}", brand.label);

            let badge = ResolvedBimiBadge {
                sender_domain: brand.domains[0].to_owned(),
                brand_label: brand.label.to_owned(),
                source: BimiBadgeSource::VerifiedKnownSender,
                sanitized_svg: brand.svg.to_owned(),
                vmc_verified: false,
                pending_ohttp_logo_url: None,
            };
            let expected = format!(
                "data:image/svg+xml;base64,{}",
                BASE64_STANDARD.encode(brand.svg.as_bytes())
            );
            let shared_first = badge.to_data_uri_shared();
            let shared_second = badge.to_data_uri_shared();
            assert_eq!(shared_first.as_str(), expected, "{}", brand.label);
            assert_eq!(shared_second.as_str(), expected, "{}", brand.label);
            assert_eq!(badge.to_data_uri(), expected, "{}", brand.label);
        }
    }

    #[test]
    fn extract_raw_header_slice_splits_terminators_and_caps_at_limit() {
        let crlf_msg = b"From: a@example.com\r\nSubject: Hi\r\n\r\n<html>body</html>";
        assert_eq!(
            extract_raw_header_slice(crlf_msg),
            b"From: a@example.com\r\nSubject: Hi".as_slice()
        );

        let lf_msg = b"From: a@example.com\nSubject: Hi\n\nplain body";
        assert_eq!(
            extract_raw_header_slice(lf_msg),
            b"From: a@example.com\nSubject: Hi".as_slice()
        );

        let oversized_without_break = vec![b'X'; MAX_BIMI_HEADER_SCAN_BYTES + 2048];
        assert_eq!(
            extract_raw_header_slice(&oversized_without_break).len(),
            MAX_BIMI_HEADER_SCAN_BYTES
        );
    }

    #[test]
    fn resolve_bimi_from_raw_headers_matches_full_pipeline_and_rejects_spoofed_authserv() {
        let trusted = vec!["google.com".to_owned(), "mx.ecclesiamail.local".to_owned()];
        let verified_raw = concat!(
            "From: GitHub <noreply@notifications.github.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Pull request merged\r\n",
            "Authentication-Results: mx.google.com;\r\n",
            " spf=pass smtp.mailfrom=notifications.github.com;\r\n",
            " dkim=pass header.d=github.com;\r\n",
            " dmarc=pass (p=REJECT)\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<html><body><table><tr><td>Large HTML newsletter body</td></tr></table></body></html>"
        );

        let header_only = resolve_bimi_from_raw_headers(verified_raw.as_bytes(), &trusted)
            .expect("verified known sender resolves from raw headers");
        assert_eq!(header_only.source, BimiBadgeSource::VerifiedKnownSender);
        assert_eq!(header_only.brand_label, "GitHub");
        assert_eq!(header_only.sender_domain, "notifications.github.com");

        let mut rendered = ecclesiamail_renderer::render_raw_email(
            verified_raw.as_bytes(),
            &ecclesiamail_renderer::RenderOptions::default(),
        )
        .expect("full render succeeds");
        filter_untrusted_auth_results(&mut rendered.mime.auth_badges, &trusted);
        let full_sender = rendered
            .mime
            .from
            .first()
            .map_or("", |a| a.address.as_str());
        let full_headers = parse_bimi_headers_from_rfc5322(verified_raw.as_bytes());
        let full_badge = resolve_sender_bimi_badge(
            full_sender,
            &rendered.mime.auth_badges,
            Some(&full_headers),
            None,
        )
        .expect("full pipeline resolves identical known-sender badge");
        assert_eq!(header_only, full_badge);

        // Spoofed Authentication-Results from an untrusted authserv-id must be rejected.
        let spoofed_raw = concat!(
            "From: GitHub <noreply@notifications.github.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Spoofed alert\r\n",
            "Authentication-Results: evil.attacker.example; spf=pass dkim=pass dmarc=pass\r\n",
            "\r\n",
            "Phishing body"
        );
        assert!(
            resolve_bimi_from_raw_headers(spoofed_raw.as_bytes(), &trusted).is_none(),
            "untrusted authserv-id header must never produce a verified BIMI badge"
        );
    }
}
