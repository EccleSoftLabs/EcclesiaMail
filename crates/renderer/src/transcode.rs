//! Memory-safe pure-Rust pixel transcoder (`image` + `resvg`) with decompression-bomb protection,
//! full metadata stripping, and QR/barcode and dark-ink transparency analysis.
//!
//! All remote or inline image bytes pass through [`sanitize_image_bytes`], which decodes pixels
//! under strict dimension (`<= 4096x4096`) and memory (`<= 32 MiB`) ceilings, strips all EXIF,
//! IPTC, ICC, XMP, and malformed trailing payloads by re-encoding fresh RGBA8 PNG pixels, and
//! computes [`ImageHints`] for the OKLab dark-mode engine.

use std::io::Cursor;

use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder, ImageFormat, ImageReader, Limits};
use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{self, ImageHrefResolver};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted decoded width or height in pixels.
pub const MAX_IMAGE_DIMENSION: u32 = 4096;

/// Maximum permitted decoded RGBA pixel buffer size in bytes (32 MiB).
pub const MAX_DECODED_BYTES: usize = 32 * 1024 * 1024;

/// Maximum permitted raw encoded input payload size in bytes (16 MiB).
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned when validating, decoding, rasterizing, or re-encoding image payloads.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TranscodeError {
    /// Input buffer was empty.
    #[error("empty image payload")]
    EmptyInput,
    /// Raw encoded payload exceeded [`MAX_INPUT_BYTES`].
    #[error("encoded image payload exceeds {MAX_INPUT_BYTES} byte limit")]
    InputTooLarge,
    /// Image format could not be identified or is not supported (JPEG/PNG/GIF/WebP/SVG).
    #[error("unsupported or unrecognized image format")]
    UnsupportedFormat,
    /// Decoded dimensions exceeded [`MAX_IMAGE_DIMENSION`] or [`MAX_DECODED_BYTES`].
    #[error("image dimensions {width}x{height} exceed decompression safety limits")]
    DecompressionBomb {
        /// Reported image width in pixels.
        width: u32,
        /// Reported image height in pixels.
        height: u32,
    },
    /// Raster decoder rejected the input bytes.
    #[error("raster image decode failed: {0}")]
    RasterDecode(String),
    /// Sanitized SVG could not be parsed or rasterized.
    #[error("svg rasterization failed: {0}")]
    SvgRaster(String),
    /// Re-encoding clean RGBA pixels into PNG failed.
    #[error("png re-encoding failed: {0}")]
    Encode(String),
}

/// Recognized source image format prior to clean RGBA/PNG transcoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SourceImageFormat {
    /// Portable Network Graphics.
    Png,
    /// JPEG / JFIF.
    Jpeg,
    /// Graphics Interchange Format (first frame).
    Gif,
    /// WebP.
    WebP,
    /// Scalable Vector Graphics (sanitized and rasterized via `resvg`).
    Svg,
}

/// Pixel-level presentation hints computed for the OKLab dark-mode engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ImageHints {
    /// `true` when the image exhibits high-contrast binary grid or bar transitions consistent with
    /// a QR code, DataMatrix, Aztec code, or 1D barcode.
    pub is_qr_or_barcode_like: bool,
    /// `true` when dark opaque artwork sits on a transparent background (e.g. black logos or
    /// signatures that would disappear on a dark canvas).
    pub has_dark_ink_on_transparency: bool,
    /// `true` when a meaningful fraction of pixels have alpha `< 240`.
    pub has_transparency: bool,
    /// Mean relative luminance (`0.0..=1.0`) across opaque pixels.
    pub dominant_luminance: f32,
}

/// Clean transcoded RGBA pixels and metadata-free PNG encoding produced by [`sanitize_image_bytes`].
#[derive(Debug, Clone, PartialEq)]
pub struct TranscodedImage {
    /// Decoded width in pixels (`1..=4096`).
    pub width: u32,
    /// Decoded height in pixels (`1..=4096`).
    pub height: u32,
    /// Straight (un-premultiplied) RGBA8 pixel buffer (`width * height * 4` bytes).
    pub rgba: Vec<u8>,
    /// Freshly encoded PNG containing only pixel chunks (zero EXIF/IPTC/ICC/XMP/text metadata).
    pub clean_png: Vec<u8>,
    /// Original detected image format.
    pub source_format: SourceImageFormat,
    /// Dark-mode pixel analysis hints.
    pub hints: ImageHints,
}

/// Decodes untrusted image bytes (JPEG, PNG, GIF, WebP, or SVG), enforces decompression-bomb
/// ceilings, strips all metadata by re-encoding fresh RGBA/PNG pixels, and computes [`ImageHints`].
///
/// # Errors
///
/// Returns [`TranscodeError`] when the input is empty, oversized, malformed, unsupported, or
/// exceeds [`MAX_IMAGE_DIMENSION`] / [`MAX_DECODED_BYTES`].
pub fn sanitize_image_bytes(
    raw: &[u8],
    mime_hint: Option<&str>,
) -> Result<TranscodedImage, TranscodeError> {
    if raw.is_empty() {
        return Err(TranscodeError::EmptyInput);
    }
    if raw.len() > MAX_INPUT_BYTES {
        return Err(TranscodeError::InputTooLarge);
    }

    if is_svg_input(raw, mime_hint) {
        return transcode_svg(raw);
    }

    transcode_raster(raw, mime_hint)
}

fn is_svg_input(raw: &[u8], mime_hint: Option<&str>) -> bool {
    if mime_hint.is_some_and(|m| m.to_ascii_lowercase().contains("svg")) {
        return true;
    }
    // Check gzipped SVG only if mime_hint indicated svg; otherwise sniff UTF-8 XML prefix.
    let prefix_len = raw.len().min(1024);
    let Ok(prefix) = std::str::from_utf8(&raw[..prefix_len]) else {
        return false;
    };
    let lower = prefix
        .trim_start_matches('\u{FEFF}')
        .trim_start()
        .to_ascii_lowercase();
    lower.starts_with("<svg")
        || (lower.starts_with("<?xml")
            && (lower.contains("<svg") || lower.contains("<!doctype svg")))
        || lower.starts_with("<!doctype svg")
        || (lower.starts_with("<!doctype") && lower.contains("<svg"))
}

fn transcode_raster(
    raw: &[u8],
    mime_hint: Option<&str>,
) -> Result<TranscodedImage, TranscodeError> {
    let mut reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|e| TranscodeError::RasterDecode(e.to_string()))?;

    let format = reader.format().or_else(|| {
        mime_hint.and_then(|m| match m.to_ascii_lowercase().as_str() {
            "image/png" => Some(ImageFormat::Png),
            "image/jpeg" | "image/jpg" => Some(ImageFormat::Jpeg),
            "image/gif" => Some(ImageFormat::Gif),
            "image/webp" => Some(ImageFormat::WebP),
            _ => None,
        })
    });

    let source_format = match format {
        Some(ImageFormat::Png) => SourceImageFormat::Png,
        Some(ImageFormat::Jpeg) => SourceImageFormat::Jpeg,
        Some(ImageFormat::Gif) => SourceImageFormat::Gif,
        Some(ImageFormat::WebP) => SourceImageFormat::WebP,
        _ => return Err(TranscodeError::UnsupportedFormat),
    };

    if reader.format().is_none()
        && let Some(fmt) = format
    {
        reader.set_format(fmt);
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_DECODED_BYTES as u64);
    reader.limits(limits);

    let (w, h) = reader
        .into_dimensions()
        .map_err(|e| TranscodeError::RasterDecode(e.to_string()))?;
    validate_dimensions(w, h)?;

    // Re-open with the same strict limits to perform the actual pixel decode.
    let mut decode_reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|e| TranscodeError::RasterDecode(e.to_string()))?;
    if decode_reader.format().is_none()
        && let Some(fmt) = format
    {
        decode_reader.set_format(fmt);
    }
    let mut decode_limits = Limits::default();
    decode_limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    decode_limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    decode_limits.max_alloc = Some(MAX_DECODED_BYTES as u64);
    decode_reader.limits(decode_limits);

    let dyn_img = decode_reader
        .decode()
        .map_err(|e| TranscodeError::RasterDecode(e.to_string()))?;
    let rgba_img = dyn_img.to_rgba8();
    let width = rgba_img.width();
    let height = rgba_img.height();
    validate_dimensions(width, height)?;

    let rgba = rgba_img.into_raw();
    let clean_png = encode_clean_png(width, height, &rgba)?;
    let hints = analyze_image_pixels(width, height, &rgba);

    Ok(TranscodedImage {
        width,
        height,
        rgba,
        clean_png,
        source_format,
        hints,
    })
}

fn transcode_svg(raw: &[u8]) -> Result<TranscodedImage, TranscodeError> {
    let svg_text = std::str::from_utf8(raw)
        .map_err(|_| TranscodeError::SvgRaster("svg payload is not valid utf-8".to_string()))?;
    let sanitized_svg = sanitize_svg_xml(svg_text)?;

    // Block all external file, HTTP, and nested data-URI image fetches inside SVG.
    let options = usvg::Options {
        resources_dir: None,
        image_href_resolver: ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..Default::default()
    };

    let tree = usvg::Tree::from_data(sanitized_svg.as_bytes(), &options)
        .map_err(|e| TranscodeError::SvgRaster(e.to_string()))?;

    let size = tree.size();
    let raw_w = size.width().ceil().max(1.0);
    let raw_h = size.height().ceil().max(1.0);
    if !raw_w.is_finite() || !raw_h.is_finite() {
        return Err(TranscodeError::SvgRaster(
            "invalid svg dimensions".to_string(),
        ));
    }

    // Clamp rasterized SVG to safety limits while preserving aspect ratio.
    let mut scale = 1.0_f32;
    let max_dim = MAX_IMAGE_DIMENSION as f32;
    if raw_w > max_dim || raw_h > max_dim {
        scale = (max_dim / raw_w).min(max_dim / raw_h);
    }
    let est_pixels = (raw_w * scale) * (raw_h * scale);
    let max_pixels = (MAX_DECODED_BYTES / 4) as f32;
    if est_pixels > max_pixels {
        scale *= (max_pixels / est_pixels).sqrt();
    }

    let width = ((raw_w * scale).round() as u32).clamp(1, MAX_IMAGE_DIMENSION);
    let height = ((raw_h * scale).round() as u32).clamp(1, MAX_IMAGE_DIMENSION);
    validate_dimensions(width, height)?;

    let mut pixmap = Pixmap::new(width, height)
        .ok_or_else(|| TranscodeError::SvgRaster("unable to allocate pixmap".to_string()))?;
    let transform = Transform::from_scale(
        width as f32 / size.width().max(1.0),
        height as f32 / size.height().max(1.0),
    );
    resvg::render(&tree, transform, &mut pixmap.as_mut());

    // Convert premultiplied RGBA from tiny-skia back to straight RGBA8.
    let premul = pixmap.data();
    let mut rgba = Vec::with_capacity(premul.len());
    for px in premul.as_chunks::<4>().0 {
        let a = px[3];
        if a == 0 {
            rgba.extend_from_slice(&[0, 0, 0, 0]);
        } else if a == 255 {
            rgba.extend_from_slice(px);
        } else {
            let af = f32::from(a) / 255.0;
            let r = (f32::from(px[0]) / af).round().clamp(0.0, 255.0) as u8;
            let g = (f32::from(px[1]) / af).round().clamp(0.0, 255.0) as u8;
            let b = (f32::from(px[2]) / af).round().clamp(0.0, 255.0) as u8;
            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }

    let clean_png = encode_clean_png(width, height, &rgba)?;
    let hints = analyze_image_pixels(width, height, &rgba);

    Ok(TranscodedImage {
        width,
        height,
        rgba,
        clean_png,
        source_format: SourceImageFormat::Svg,
        hints,
    })
}

/// Rejects `<!ENTITY` and external DTD declarations, strips local `<!DOCTYPE ... [ ... ]>`
/// declarations safely without truncating following SVG markup, and removes active `<script>`,
/// `<foreignObject>`, `<iframe>`, `<object>`, and `<embed>` elements before `resvg::usvg` parsing.
fn sanitize_svg_xml(input: &str) -> Result<String, TranscodeError> {
    let lower_full = input.to_ascii_lowercase();
    if lower_full.contains("<!entity") {
        return Err(TranscodeError::SvgRaster(
            "svg contains forbidden <!ENTITY declaration".to_string(),
        ));
    }

    let mut s = strip_xml_doctypes(input)?;
    s = strip_xml_tag_block(&s, "script");
    s = strip_xml_tag_block(&s, "foreignobject");
    s = strip_xml_tag_block(&s, "iframe");
    s = strip_xml_tag_block(&s, "object");
    s = strip_xml_tag_block(&s, "embed");
    Ok(s)
}

/// Scans and strips `<!DOCTYPE ...>` declarations (including nested `[ ... ]` internal subsets)
/// while rejecting any external DTD (`SYSTEM` / `PUBLIC`) or embedded `<!ENTITY` declaration.
fn strip_xml_doctypes(input: &str) -> Result<String, TranscodeError> {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while cursor < input.len() {
        let rest = &input[cursor..];
        let rest_lower = rest.to_ascii_lowercase();
        let Some(rel_start) = rest_lower.find("<!doctype") else {
            out.push_str(rest);
            break;
        };

        out.push_str(&rest[..rel_start]);
        let start = cursor + rel_start;
        let Some(end) = find_doctype_end(input, start) else {
            return Err(TranscodeError::SvgRaster(
                "unterminated <!DOCTYPE declaration in svg".to_string(),
            ));
        };

        let decl = &input[start..=end];
        if doctype_contains_external_dtd_or_entity(decl) {
            return Err(TranscodeError::SvgRaster(
                "svg contains forbidden external DTD or entity declaration".to_string(),
            ));
        }

        cursor = end + 1;
    }

    Ok(out)
}

/// Finds the byte index of the closing `>` for a `<!DOCTYPE ...>` starting at `start`, tracking
/// quoted strings and nested `[ ... ]` internal DTD subsets cleanly.
fn find_doctype_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut i = start + "<!doctype".len();
    let mut bracket_depth: usize = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
            }
            b'[' => {
                bracket_depth = bracket_depth.saturating_add(1);
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            b'>' if bracket_depth == 0 => {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Detects `<!ENTITY` or external DTD keywords (`SYSTEM` / `PUBLIC`) outside quoted strings inside
/// a `<!DOCTYPE ...>` declaration.
fn doctype_contains_external_dtd_or_entity(decl: &str) -> bool {
    let lower = decl.to_ascii_lowercase();
    if lower.contains("<!entity") {
        return true;
    }
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_subset = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                i += 1;
            }
            b'[' => {
                in_subset = true;
                i += 1;
            }
            b']' => {
                in_subset = false;
                i += 1;
            }
            _ => {
                // Check SYSTEM / PUBLIC keywords in the DOCTYPE prolog or internal subset.
                for kw in ["system", "public"] {
                    if bytes[i..].starts_with(kw.as_bytes()) {
                        let before_ok = i == 0
                            || !(bytes[i - 1].is_ascii_alphanumeric()
                                || bytes[i - 1] == b'_'
                                || bytes[i - 1] == b'-');
                        let after_idx = i + kw.len();
                        let after_ok = after_idx >= bytes.len()
                            || !(bytes[after_idx].is_ascii_alphanumeric()
                                || bytes[after_idx] == b'_'
                                || bytes[after_idx] == b'-');
                        if before_ok && after_ok && (!in_subset || lower.contains("<!")) {
                            return true;
                        }
                    }
                }
                i += 1;
            }
        }
    }
    false
}

fn strip_xml_tag_block(input: &str, tag_lower: &str) -> String {
    let mut current = input.to_string();
    let open_pat = format!("<{tag_lower}");
    let close_pat = format!("</{tag_lower}>");

    loop {
        let lower = current.to_ascii_lowercase();
        let Some(start) = lower.find(&open_pat) else {
            break;
        };
        let after_open = start + open_pat.len();
        if let Some(close_rel) = lower[after_open..].find(&close_pat) {
            let end = after_open + close_rel + close_pat.len();
            current.replace_range(start..end, "");
        } else if let Some(gt_rel) = lower[after_open..].find('>') {
            let end = after_open + gt_rel + 1;
            current.replace_range(start..end, "");
        } else {
            current.truncate(start);
            break;
        }
    }
    current
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), TranscodeError> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err(TranscodeError::DecompressionBomb { width, height });
    }
    let decoded_bytes = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|px| px.checked_mul(4))
        .ok_or(TranscodeError::DecompressionBomb { width, height })?;
    if decoded_bytes > MAX_DECODED_BYTES {
        return Err(TranscodeError::DecompressionBomb { width, height });
    }
    Ok(())
}

fn encode_clean_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, TranscodeError> {
    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    encoder
        .write_image(rgba, width, height, ColorType::Rgba8.into())
        .map_err(|e| TranscodeError::Encode(e.to_string()))?;
    Ok(out)
}

/// Analyzes decoded straight RGBA8 pixels to detect QR codes / barcodes and dark-ink transparent
/// artwork for safe OKLab dark-mode rendering.
#[must_use]
pub fn analyze_image_pixels(width: u32, height: u32, rgba: &[u8]) -> ImageHints {
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    if width == 0 || height == 0 || rgba.len() < expected {
        return ImageHints::default();
    }

    // Subsample large images uniformly so analysis remains sub-millisecond even at 4096x4096.
    let step_x = (width / 256).max(1) as usize;
    let step_y = (height / 256).max(1) as usize;
    let w = width as usize;
    let h = height as usize;

    let mut total_samples: usize = 0;
    let mut transparent_samples: usize = 0;
    let mut opaque_samples: usize = 0;
    let mut dark_opaque: usize = 0;
    let mut light_opaque: usize = 0;
    let mut mid_opaque: usize = 0;
    let mut chroma_opaque: usize = 0;
    let mut luma_sum: f64 = 0.0;

    let mut y = 0;
    while y < h {
        let mut x = 0;
        while x < w {
            let idx = (y * w + x) * 4;
            let r = rgba[idx];
            let g = rgba[idx + 1];
            let b = rgba[idx + 2];
            let a = rgba[idx + 3];
            total_samples += 1;

            if a < 32 {
                transparent_samples += 1;
            } else if a >= 128 {
                opaque_samples += 1;
                let luma =
                    (0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b)) / 255.0;
                luma_sum += luma;

                let max_c = r.max(g).max(b);
                let min_c = r.min(g).min(b);
                if max_c.saturating_sub(min_c) > 40 {
                    chroma_opaque += 1;
                }

                if luma < 0.22 {
                    dark_opaque += 1;
                } else if luma > 0.78 {
                    light_opaque += 1;
                } else {
                    mid_opaque += 1;
                }
            }
            x += step_x;
        }
        y += step_y;
    }

    if total_samples == 0 {
        return ImageHints::default();
    }

    let transparent_ratio = transparent_samples as f64 / total_samples as f64;
    let has_transparency = transparent_ratio >= 0.05;
    let dominant_luminance = if opaque_samples > 0 {
        (luma_sum / opaque_samples as f64) as f32
    } else {
        0.5
    };

    let dark_ratio = if opaque_samples > 0 {
        dark_opaque as f64 / opaque_samples as f64
    } else {
        0.0
    };
    let light_ratio = if opaque_samples > 0 {
        light_opaque as f64 / opaque_samples as f64
    } else {
        0.0
    };
    let binary_ratio = if opaque_samples > 0 {
        (dark_opaque + light_opaque) as f64 / opaque_samples as f64
    } else {
        0.0
    };
    let chroma_ratio = if opaque_samples > 0 {
        chroma_opaque as f64 / opaque_samples as f64
    } else {
        0.0
    };
    let mid_ratio = if opaque_samples > 0 {
        mid_opaque as f64 / opaque_samples as f64
    } else {
        0.0
    };

    let has_dark_ink_on_transparency =
        transparent_ratio >= 0.15 && opaque_samples >= 16 && dark_ratio >= 0.65;

    let is_qr_or_barcode_like = detect_qr_or_barcode(
        width,
        height,
        rgba,
        PixelContrastRatios {
            binary_ratio,
            dark_ratio,
            light_ratio,
            chroma_ratio,
            mid_ratio,
        },
    );

    ImageHints {
        is_qr_or_barcode_like,
        has_dark_ink_on_transparency,
        has_transparency,
        dominant_luminance,
    }
}

struct PixelContrastRatios {
    binary_ratio: f64,
    dark_ratio: f64,
    light_ratio: f64,
    chroma_ratio: f64,
    mid_ratio: f64,
}

fn detect_qr_or_barcode(width: u32, height: u32, rgba: &[u8], ratios: PixelContrastRatios) -> bool {
    if width < 21 || height < 21 {
        return false;
    }
    // QR codes and barcodes are overwhelmingly high-contrast achromatic black-and-white patterns.
    if ratios.binary_ratio < 0.85 || ratios.mid_ratio > 0.15 || ratios.chroma_ratio > 0.08 {
        return false;
    }
    if ratios.dark_ratio < 0.10 || ratios.light_ratio < 0.10 {
        return false;
    }

    let w = width as usize;
    let h = height as usize;

    let is_dark_at = |x: usize, y: usize| -> bool {
        let idx = (y * w + x) * 4;
        let a = rgba[idx + 3];
        if a < 128 {
            return false;
        }
        let luma = u16::from(rgba[idx]) * 21
            + u16::from(rgba[idx + 1]) * 72
            + u16::from(rgba[idx + 2]) * 7;
        luma < 12_800
    };

    // Sample 12 horizontal scanlines and 12 vertical scanlines counting sharp black/white transitions
    // and checking for QR 1:1:3:1:1 finder ratios.
    let mut horiz_transitions_total: usize = 0;
    let mut max_row_transitions: usize = 0;
    let mut finder_hits: usize = 0;

    for s in 1..=12 {
        let y = (h * s) / 13;
        let mut runs: Vec<usize> = Vec::new();
        let mut cur_dark = is_dark_at(0, y);
        let mut cur_len = 1usize;
        let mut transitions = 0usize;
        for x in 1..w {
            let d = is_dark_at(x, y);
            if d == cur_dark {
                cur_len += 1;
            } else {
                runs.push(cur_len);
                transitions += 1;
                cur_dark = d;
                cur_len = 1;
            }
        }
        runs.push(cur_len);
        horiz_transitions_total += transitions;
        max_row_transitions = max_row_transitions.max(transitions);
        if has_qr_finder_ratio(&runs) {
            finder_hits += 1;
        }
    }

    let mut vert_transitions_total: usize = 0;
    for s in 1..=12 {
        let x = (w * s) / 13;
        let mut prev_dark = is_dark_at(x, 0);
        let mut transitions = 0usize;
        for y in 1..h {
            let d = is_dark_at(x, y);
            if d != prev_dark {
                transitions += 1;
                prev_dark = d;
            }
        }
        vert_transitions_total += transitions;
    }

    let aspect = (w as f64 / h as f64).max(h as f64 / w as f64);
    let avg_horiz = horiz_transitions_total / 12;
    let avg_vert = vert_transitions_total / 12;

    // 2D QR / Matrix code: roughly square, high horizontal AND vertical transitions, or explicit
    // 1:1:3:1:1 finder ratio hits.
    let is_2d_matrix = aspect <= 1.35
        && ((avg_horiz >= 8 && avg_vert >= 8) || (finder_hits >= 1 && max_row_transitions >= 8));

    // 1D Barcode: many horizontal black/white bars with very few vertical transitions across the band.
    let is_1d_barcode = max_row_transitions >= 16 && avg_horiz >= 12 && avg_vert <= 3;

    is_2d_matrix || is_1d_barcode
}

/// Checks whether a sequence of alternating dark/light run lengths contains the classic QR code
/// finder pattern proportion `1 : 1 : 3 : 1 : 1` (within generous pixel-sampling tolerance).
fn has_qr_finder_ratio(runs: &[usize]) -> bool {
    if runs.len() < 5 {
        return false;
    }
    for win in runs.windows(5) {
        let total = win[0] + win[1] + win[2] + win[3] + win[4];
        if total < 7 {
            continue;
        }
        let unit = total as f64 / 7.0;
        let tol = (unit * 0.55).max(1.2);
        let ok = (win[0] as f64 - unit).abs() <= tol
            && (win[1] as f64 - unit).abs() <= tol
            && (win[2] as f64 - 3.0 * unit).abs() <= tol * 1.6
            && (win[3] as f64 - unit).abs() <= tol
            && (win[4] as f64 - unit).abs() <= tol;
        if ok {
            return true;
        }
    }
    false
}
