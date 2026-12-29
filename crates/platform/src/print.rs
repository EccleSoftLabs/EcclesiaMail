//! Native OS print job and HTML/text/raster-to-PDF print-spool abstraction.
//!
//! Renders plain text, HTML messages, or RGB pixel bands into a standards-compliant PDF-1.4 spool
//! stream with verified cross-reference offsets, and optionally dispatches the spooled PDF to the
//! native OS print queue (`ShellExecuteW` `"print"` verb on Windows, `lpr` on macOS/Linux).

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use thiserror::Error;
use zeroize::Zeroize;

/// Dedicated `.noindex` subfolder used for ephemeral print spool PDFs so OS search indexers
/// never index decrypted message printouts.
pub const EPHEMERAL_SPOOL_DIR_NAME: &str = "ecclesiamail-print.noindex";

static NEXT_SPOOL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Overwrites `path` in-place with zero bytes, syncs to storage, and unlinks it.
///
/// Succeeds quietly if `path` no longer exists.
///
/// # Errors
///
/// Returns an [`io::Error`] if an existing file cannot be opened, zeroized, or removed.
pub fn secure_zeroize_and_remove(path: &Path) -> io::Result<()> {
    match OpenOptions::new().write(true).open(path) {
        Ok(mut file) => {
            let len = file.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                file.seek(SeekFrom::Start(0))?;
                let zeros = [0u8; 8192];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len() as u64) as usize;
                    file.write_all(&zeros[..chunk])?;
                    remaining -= chunk as u64;
                }
                file.flush()?;
                let _ = file.sync_all();
            }
            drop(file);
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Sweeps and zeroizes any orphaned `.pdf` spool files inside `spool_dir/ecclesiamail-print.noindex`.
///
/// Call on startup to clean up temp files left behind by an unclean power loss.
///
/// # Errors
///
/// Returns an [`io::Error`] if the spool directory cannot be read.
pub fn sweep_orphaned_spool_files(spool_dir: &Path) -> io::Result<usize> {
    let noindex_dir = spool_dir.join(EPHEMERAL_SPOOL_DIR_NAME);
    if !noindex_dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(&noindex_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            secure_zeroize_and_remove(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// RAII drop guard that zeroizes and unlinks an ephemeral `.noindex` spool PDF on completion or
/// early error return so zero plaintext printouts remain on disk.
#[derive(Debug)]
pub struct EphemeralSpoolGuard {
    path: PathBuf,
    armed: bool,
}

impl EphemeralSpoolGuard {
    /// Creates an armed guard for `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    /// Returns the guarded ephemeral spool file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Immediately zeroizes and unlinks the guarded file, disarming the drop guard.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if zeroization or removal fails.
    pub fn shred_now(mut self) -> io::Result<()> {
        self.armed = false;
        secure_zeroize_and_remove(&self.path)
    }
}

impl Drop for EphemeralSpoolGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = secure_zeroize_and_remove(&self.path);
            self.armed = false;
        }
    }
}

/// Errors returned while preparing, spooling, or submitting a native print job.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PrintError {
    /// Print job contained no printable content.
    #[error("print document is empty")]
    EmptyDocument,
    /// Custom paper dimensions were non-positive or non-finite.
    #[error("invalid paper dimensions: {width_pt}x{height_pt} pt")]
    InvalidPaperSize {
        /// Requested page width in points.
        width_pt: f32,
        /// Requested page height in points.
        height_pt: f32,
    },
    /// Page margins left no printable area on the sheet.
    #[error("page margins exceed printable sheet dimensions")]
    InvalidMargins,
    /// RGB pixel band buffer did not contain enough bytes for the declared geometry.
    #[error(
        "invalid RGB band buffer: need at least {expected_min_bytes} bytes, got {actual_bytes}"
    )]
    InvalidBand {
        /// Minimum required byte length.
        expected_min_bytes: usize,
        /// Actual provided byte length.
        actual_bytes: usize,
    },
    /// OS printer submission command failed.
    #[error("OS print submission failed: {0}")]
    SpoolCommandFailed(String),
    /// Underlying I/O failure while writing spool output.
    #[error("print I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Standard and custom physical sheet sizes in PostScript points (`1 pt = 1/72 in`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PaperSize {
    /// US Letter (`612 x 792 pt`).
    Letter,
    /// ISO A4 (`595.28 x 841.89 pt`).
    A4,
    /// US Legal (`612 x 1008 pt`).
    Legal,
    /// Custom sheet dimensions in points.
    Custom {
        /// Width in points.
        width_pt: f32,
        /// Height in points.
        height_pt: f32,
    },
}

impl PaperSize {
    /// Resolves `(width_pt, height_pt)` adjusted for `orientation`.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError::InvalidPaperSize`] when custom dimensions are non-positive or NaN.
    pub fn dimensions_pt(self, orientation: PrintOrientation) -> Result<(f32, f32), PrintError> {
        let (w, h) = match self {
            Self::Letter => (612.0, 792.0),
            Self::A4 => (595.28, 841.89),
            Self::Legal => (612.0, 1008.0),
            Self::Custom {
                width_pt,
                height_pt,
            } => {
                if !width_pt.is_finite()
                    || !height_pt.is_finite()
                    || width_pt <= 0.0
                    || height_pt <= 0.0
                {
                    return Err(PrintError::InvalidPaperSize {
                        width_pt,
                        height_pt,
                    });
                }
                (width_pt, height_pt)
            }
        };
        Ok(match orientation {
            PrintOrientation::Portrait => (w, h),
            PrintOrientation::Landscape => (h, w),
        })
    }
}

/// Sheet orientation for printing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrintOrientation {
    /// Taller than wide.
    #[default]
    Portrait,
    /// Wider than tall.
    Landscape,
}

/// Page margins in PostScript points.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PageMargins {
    /// Top margin in points.
    pub top_pt: f32,
    /// Right margin in points.
    pub right_pt: f32,
    /// Bottom margin in points.
    pub bottom_pt: f32,
    /// Left margin in points.
    pub left_pt: f32,
}

impl Default for PageMargins {
    fn default() -> Self {
        Self {
            top_pt: 48.0,
            right_pt: 48.0,
            bottom_pt: 48.0,
            left_pt: 48.0,
        }
    }
}

/// Configuration for a single print job.
#[derive(Debug, Clone, PartialEq)]
pub struct PrintOptions {
    /// Job title shown in the OS print queue and PDF metadata.
    pub job_title: String,
    /// Target paper dimensions.
    pub paper: PaperSize,
    /// Portrait or landscape sheet layout.
    pub orientation: PrintOrientation,
    /// Printable sheet margins.
    pub margins: PageMargins,
    /// Requested copy count (clamped to at least 1).
    pub copies: u16,
    /// Body font size in points for text/HTML rendering.
    pub font_size_pt: f32,
}

impl Default for PrintOptions {
    fn default() -> Self {
        Self {
            job_title: "EcclesiaMail Message".to_owned(),
            paper: PaperSize::Letter,
            orientation: PrintOrientation::Portrait,
            margins: PageMargins::default(),
            copies: 1,
            font_size_pt: 11.0,
        }
    }
}

/// Source payload rendered by [`PrintJob`].
#[derive(Debug, Clone, PartialEq)]
pub enum PrintContent {
    /// Plain UTF-8 text lines wrapped automatically across pages.
    PlainText(String),
    /// HTML markup stripped cleanly to structured printable text lines.
    Html(String),
    /// Pre-rasterized RGB24 page images (`width * height * 3` bytes per page).
    RgbPages {
        /// Page pixel width.
        width: u32,
        /// Page pixel height.
        height: u32,
        /// Raster resolution in dots per inch.
        dpi: f32,
        /// One RGB24 buffer per page.
        pages: Vec<Vec<u8>>,
    },
}

/// A self-contained print job capable of rendering to PDF bytes or submitting to the OS spooler.
#[derive(Debug, Clone, PartialEq)]
pub struct PrintJob {
    /// Layout and queue options.
    pub options: PrintOptions,
    /// Printable document payload.
    pub content: PrintContent,
}

impl PrintJob {
    /// Creates a print job for plain text content.
    #[must_use]
    pub fn plain_text(title: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            options: PrintOptions {
                job_title: title.into(),
                ..PrintOptions::default()
            },
            content: PrintContent::PlainText(text.into()),
        }
    }

    /// Creates a print job for HTML email content.
    #[must_use]
    pub fn html(title: impl Into<String>, html: impl Into<String>) -> Self {
        Self {
            options: PrintOptions {
                job_title: title.into(),
                ..PrintOptions::default()
            },
            content: PrintContent::Html(html.into()),
        }
    }

    /// Renders this print job into a valid PDF-1.4 byte buffer.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError`] if options or content are invalid.
    pub fn render_to_pdf_bytes(&self) -> Result<Vec<u8>, PrintError> {
        let (paper_w, paper_h) = self.options.paper.dimensions_pt(self.options.orientation)?;
        let m = self.options.margins;
        if !m.top_pt.is_finite()
            || !m.bottom_pt.is_finite()
            || !m.left_pt.is_finite()
            || !m.right_pt.is_finite()
            || m.top_pt < 0.0
            || m.bottom_pt < 0.0
            || m.left_pt < 0.0
            || m.right_pt < 0.0
            || m.left_pt + m.right_pt >= paper_w - 12.0
            || m.top_pt + m.bottom_pt >= paper_h - 12.0
        {
            return Err(PrintError::InvalidMargins);
        }

        let mut spool =
            PdfPrintSpool::with_title(Vec::new(), paper_w, paper_h, &self.options.job_title)?;
        match &self.content {
            PrintContent::PlainText(text) => {
                if text.trim().is_empty() {
                    return Err(PrintError::EmptyDocument);
                }
                write_text_pages(&mut spool, text, paper_w, paper_h, &self.options)?;
            }
            PrintContent::Html(html) => {
                let extracted = html_to_printable_text(html);
                if extracted.trim().is_empty() {
                    return Err(PrintError::EmptyDocument);
                }
                write_text_pages(&mut spool, &extracted, paper_w, paper_h, &self.options)?;
            }
            PrintContent::RgbPages {
                width,
                height,
                dpi,
                pages,
            } => {
                if pages.is_empty()
                    || *width == 0
                    || *height == 0
                    || !dpi.is_finite()
                    || *dpi <= 0.0
                {
                    return Err(PrintError::EmptyDocument);
                }
                let actual_bytes = pages.first().map_or(0, Vec::len);
                let stride = usize::try_from(*width)
                    .ok()
                    .and_then(|w| w.checked_mul(3))
                    .ok_or(PrintError::InvalidBand {
                        expected_min_bytes: usize::MAX,
                        actual_bytes,
                    })?;
                let expected = usize::try_from(*height)
                    .ok()
                    .and_then(|h| stride.checked_mul(h))
                    .ok_or(PrintError::InvalidBand {
                        expected_min_bytes: usize::MAX,
                        actual_bytes,
                    })?;
                for page_rgb in pages {
                    if page_rgb.len() < expected {
                        return Err(PrintError::InvalidBand {
                            expected_min_bytes: expected,
                            actual_bytes: page_rgb.len(),
                        });
                    }
                    spool.add_rgb_image_page(
                        *width, *height, stride, page_rgb, m.left_pt, m.top_pt, *dpi,
                    )?;
                }
            }
        }
        spool.finish()
    }

    /// Renders this print job and writes the resulting PDF file to `dest`.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError`] if PDF generation or file writing fails.
    pub fn spool_to_pdf_file(&self, dest: &Path) -> Result<PathBuf, PrintError> {
        let bytes = self.render_to_pdf_bytes()?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, bytes)?;
        Ok(dest.to_path_buf())
    }

    /// Spools this job into an ephemeral `.noindex` PDF inside `spool_dir`, hands it to the native
    /// OS print subsystem (honoring `PrintOptions::copies`), and zeroizes + unlinks the temporary
    /// PDF cleanly on both completion and error.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError`] if spool creation fails or the OS refuses the print verb.
    pub fn submit_to_os_printer(&self, spool_dir: &Path) -> Result<PathBuf, PrintError> {
        self.submit_to_os_printer_with(spool_dir, dispatch_pdf_to_os)
            .map(|(path, _)| path)
    }

    fn submit_to_os_printer_with<F>(
        &self,
        spool_dir: &Path,
        mut dispatch: F,
    ) -> Result<(PathBuf, u16), PrintError>
    where
        F: FnMut(&Path, u16) -> Result<(), PrintError>,
    {
        let noindex_dir = spool_dir.join(EPHEMERAL_SPOOL_DIR_NAME);
        fs::create_dir_all(&noindex_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&noindex_dir, fs::Permissions::from_mode(0o700));
        }

        let safe_name: String = self
            .options
            .job_title
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(48)
            .collect();
        let seq = NEXT_SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = if safe_name.is_empty() {
            format!("ecclesiamail_print_{}_{}.pdf", std::process::id(), seq)
        } else {
            format!("{safe_name}_{}_{}.pdf", std::process::id(), seq)
        };
        let pdf_path = noindex_dir.join(file_name);

        let mut bytes = self.render_to_pdf_bytes()?;
        let write_res = write_ephemeral_file(&pdf_path, &bytes);
        bytes.zeroize();
        write_res?;

        // Arm the drop guard immediately so any dispatch error or unwind still zeroizes + unlinks.
        let guard = EphemeralSpoolGuard::new(pdf_path.clone());
        let copies = self.options.copies.max(1);
        dispatch(guard.path(), copies)?;
        guard.shred_now()?;
        Ok((pdf_path, copies))
    }
}

fn write_ephemeral_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

/// Runs a per-copy submission closure `copies.max(1)` times, stopping immediately on the first error.
fn dispatch_copy_loop<F>(copies: u16, mut submit_one: F) -> Result<u16, PrintError>
where
    F: FnMut(u16) -> Result<(), PrintError>,
{
    let total = copies.max(1);
    for copy_idx in 0..total {
        submit_one(copy_idx)?;
    }
    Ok(total)
}

fn dispatch_pdf_to_os(pdf_path: &Path, copies: u16) -> Result<(), PrintError> {
    #[cfg(windows)]
    {
        use std::mem::size_of;

        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
        };
        use windows::Win32::System::Threading::WaitForSingleObject;
        use windows::Win32::UI::Shell::{
            SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
        };
        use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
        use windows::core::{HSTRING, PCWSTR, w};

        let target = HSTRING::from(pdf_path.as_os_str());
        // SAFETY: COM STA initialized per MSDN `ShellExecuteExW` requirements.
        let coinit =
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        let should_uninit = coinit.is_ok();

        let result = dispatch_copy_loop(copies, |_copy_idx| {
            let mut sei = SHELLEXECUTEINFOW {
                cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_NOCLOSEPROCESS,
                lpVerb: w!("print"),
                lpFile: PCWSTR(target.as_ptr()),
                nShow: SW_HIDE.0,
                ..Default::default()
            };
            // SAFETY: `sei` is properly sized and `target` outlives `ShellExecuteExW`.
            unsafe { ShellExecuteExW(&raw mut sei) }.map_err(|err| {
                PrintError::SpoolCommandFailed(format!("ShellExecuteExW(\"print\") failed: {err}"))
            })?;
            if !sei.hProcess.is_invalid() {
                // Wait briefly so the OS spool handler opens the ephemeral PDF before cleanup.
                // SAFETY: `sei.hProcess` is a valid process handle returned by `ShellExecuteExW`.
                unsafe {
                    let _ = WaitForSingleObject(sei.hProcess, 5_000);
                    let _ = CloseHandle(sei.hProcess);
                }
            }
            Ok(())
        });

        if should_uninit {
            // SAFETY: matched with successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
        result.map(|_| ())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let status = std::process::Command::new("lpr")
            .arg("-#")
            .arg(copies.max(1).to_string())
            .arg(pdf_path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(PrintError::SpoolCommandFailed(format!(
                "lpr exited with status {status}"
            )))
        }
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (pdf_path, copies);
        Err(PrintError::SpoolCommandFailed(
            "no native print spooler on this platform".to_owned(),
        ))
    }
}

/// Converts email HTML into clean printable plain text, removing `<script>` and `<style>` blocks
/// and translating structural tags and common entities.
#[must_use]
pub fn html_to_printable_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut skip_tag: Option<&'static str> = None;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = html[i..].find('>') else {
                break;
            };
            let tag_inner = lower[i + 1..i + rel_end].trim();
            if let Some(skip) = skip_tag {
                let closing = format!("/{skip}");
                if tag_inner.starts_with(&closing) {
                    skip_tag = None;
                }
            } else if tag_inner.starts_with("script") {
                skip_tag = Some("script");
            } else if tag_inner.starts_with("style") {
                skip_tag = Some("style");
            } else if matches!(
                tag_inner.split_whitespace().next().unwrap_or(""),
                "br" | "br/"
                    | "/p"
                    | "/div"
                    | "/tr"
                    | "/li"
                    | "/h1"
                    | "/h2"
                    | "/h3"
                    | "/h4"
                    | "/h5"
                    | "/h6"
                    | "hr"
                    | "hr/"
            ) && !out.ends_with('\n')
            {
                out.push('\n');
            }
            i += rel_end + 1;
            continue;
        }

        if skip_tag.is_some() {
            i += 1;
            continue;
        }

        let next_tag = html[i..].find('<').map_or(bytes.len(), |pos| i + pos);
        let chunk = decode_basic_html_entities(&html[i..next_tag]);
        out.push_str(&chunk);
        i = next_tag;
    }

    // Collapse excessive trailing spaces per line while preserving paragraph structure.
    let mut cleaned_lines = Vec::new();
    for line in out.lines() {
        let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
        cleaned_lines.push(collapsed);
    }
    cleaned_lines.join("\n").trim().to_owned()
}

fn decode_basic_html_entities(text: &str) -> String {
    text.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

fn write_text_pages<W: Write>(
    spool: &mut PdfPrintSpool<W>,
    text: &str,
    paper_w: f32,
    paper_h: f32,
    options: &PrintOptions,
) -> Result<(), PrintError> {
    let font_size = options.font_size_pt.clamp(7.0, 28.0);
    let leading = font_size * 1.35;
    let printable_w = paper_w - options.margins.left_pt - options.margins.right_pt;
    let printable_h = paper_h - options.margins.top_pt - options.margins.bottom_pt;
    // Conservative Helvetica average character width (~0.55 em).
    let max_chars = ((printable_w / (font_size * 0.55)).floor() as usize).max(16);
    let lines_per_page = ((printable_h / leading).floor() as usize).max(1);

    let mut wrapped = Vec::new();
    for raw_line in text.lines() {
        if raw_line.is_empty() {
            wrapped.push(String::new());
            continue;
        }
        let mut current = String::new();
        let mut current_chars = 0usize;
        for word in raw_line.split_whitespace() {
            let word_chars = word.chars().count();
            if !current.is_empty() && current_chars + 1 + word_chars > max_chars {
                wrapped.push(std::mem::take(&mut current));
                current_chars = 0;
            }
            if !current.is_empty() {
                current.push(' ');
                current_chars += 1;
            }
            current.push_str(word);
            current_chars += word_chars;
        }
        if !current.is_empty() {
            wrapped.push(current);
        }
    }

    if wrapped.is_empty() {
        return Err(PrintError::EmptyDocument);
    }

    for chunk in wrapped.chunks(lines_per_page) {
        spool.add_text_page(
            chunk,
            options.margins.left_pt,
            paper_h - options.margins.top_pt - font_size,
            font_size,
            leading,
        )?;
    }
    Ok(())
}

const OBJ_CATALOG: usize = 1;
const OBJ_PAGES: usize = 2;
const OBJ_FONT_WINANSI: usize = 3;
const OBJ_FONT_UNICODE_TYPE0: usize = 4;
const OBJ_FONT_UNICODE_CID: usize = 5;
const OBJ_FONT_UNICODE_DESC: usize = 6;
const OBJ_FONT_UNICODE_TOUNICODE: usize = 7;
const OBJ_INFO: usize = 8;

/// Identity `/ToUnicode` CMap stream allowing lossless UTF-16BE Unicode text extraction for
/// Arabic, CJK, Cyrillic, and arbitrary BMP/supplementary scripts rendered under `/F2`.
const IDENTITY_TOUNICODE_CMAP: &str = "\
/CIDInit /ProcSet findresource begin\n\
12 dict begin\n\
begincmap\n\
/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
/CMapName /Adobe-Identity-UCS def\n\
/CMapType 2 def\n\
1 begincodespacerange\n\
<0000> <FFFF>\n\
endcodespacerange\n\
1 beginbfrange\n\
<0000> <FFFF> <0000>\n\
endbfrange\n\
endcmap\n\
CMapName currentdict /CMap defineresource pop\n\
end\n\
end\n";

/// Streaming PDF-1.4 print spool writer generating valid Unicode-safe text (WinAnsi Latin `/F1` +
/// Type0 Identity-H Unicode `/F2` with `/ToUnicode` CMap & `/ActualText`) and FlateDecode RGB
/// image pages.
#[derive(Debug)]
pub struct PdfPrintSpool<W: Write> {
    out: W,
    at: u64,
    offsets: Vec<u64>,
    pages: Vec<usize>,
    paper_width: f32,
    paper_height: f32,
}

impl<W: Write> PdfPrintSpool<W> {
    /// Initializes a new PDF-1.4 print spool stream for sheets of `paper_width x paper_height` pt.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError::Io`] if writing the PDF header fails.
    pub fn new(out: W, paper_width: f32, paper_height: f32) -> Result<Self, PrintError> {
        Self::with_title(out, paper_width, paper_height, "EcclesiaMail Message")
    }

    /// Initializes a new PDF-1.4 print spool stream with an explicit Unicode document `/Title`
    /// encoded in the PDF `/Info` dictionary as UTF-16BE (with BOM) when non-ASCII.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError::Io`] if writing the PDF header fails.
    pub fn with_title(
        out: W,
        paper_width: f32,
        paper_height: f32,
        title: &str,
    ) -> Result<Self, PrintError> {
        let mut spool = Self {
            out,
            at: 0,
            offsets: vec![0; OBJ_INFO + 1],
            pages: Vec::new(),
            paper_width,
            paper_height,
        };
        spool.put(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")?;

        spool.offsets[OBJ_CATALOG] = spool.at;
        spool.put(
            format!("{OBJ_CATALOG} 0 obj\n<< /Type /Catalog /Pages {OBJ_PAGES} 0 R >>\nendobj\n")
                .as_bytes(),
        )?;

        // /F1: Standard Type1 Helvetica with explicit WinAnsiEncoding for ASCII + accented Latin.
        spool.offsets[OBJ_FONT_WINANSI] = spool.at;
        spool.put(
            format!(
                "{OBJ_FONT_WINANSI} 0 obj\n\
                 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\n\
                 endobj\n"
            )
            .as_bytes(),
        )?;

        // /F2: Composite Type0 Identity-H Unicode font with /ToUnicode CMap for Arabic/CJK/etc.
        spool.offsets[OBJ_FONT_UNICODE_TYPE0] = spool.at;
        spool.put(
            format!(
                "{OBJ_FONT_UNICODE_TYPE0} 0 obj\n\
                 << /Type /Font /Subtype /Type0 /BaseFont /Helvetica-Unicode /Encoding /Identity-H \
                 /DescendantFonts [{OBJ_FONT_UNICODE_CID} 0 R] /ToUnicode {OBJ_FONT_UNICODE_TOUNICODE} 0 R >>\n\
                 endobj\n"
            )
            .as_bytes(),
        )?;

        spool.offsets[OBJ_FONT_UNICODE_CID] = spool.at;
        spool.put(
            format!(
                "{OBJ_FONT_UNICODE_CID} 0 obj\n\
                 << /Type /Font /Subtype /CIDFontType2 /BaseFont /Helvetica-Unicode \
                 /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
                 /FontDescriptor {OBJ_FONT_UNICODE_DESC} 0 R /DW 600 >>\n\
                 endobj\n"
            )
            .as_bytes(),
        )?;

        spool.offsets[OBJ_FONT_UNICODE_DESC] = spool.at;
        spool.put(
            format!(
                "{OBJ_FONT_UNICODE_DESC} 0 obj\n\
                 << /Type /FontDescriptor /FontName /Helvetica-Unicode /Flags 32 \
                 /FontBBox [-200 -250 1200 1000] /ItalicAngle 0 /Ascent 800 /Descent -200 \
                 /CapHeight 700 /StemV 80 >>\n\
                 endobj\n"
            )
            .as_bytes(),
        )?;

        spool.offsets[OBJ_FONT_UNICODE_TOUNICODE] = spool.at;
        let cmap_bytes = IDENTITY_TOUNICODE_CMAP.as_bytes();
        spool.put(
            format!(
                "{OBJ_FONT_UNICODE_TOUNICODE} 0 obj\n<< /Length {} >>\nstream\n",
                cmap_bytes.len()
            )
            .as_bytes(),
        )?;
        spool.put(cmap_bytes)?;
        spool.put(b"\nendstream\nendobj\n")?;

        // Document /Info dictionary with UTF-16BE BOM title for non-ASCII job titles.
        spool.offsets[OBJ_INFO] = spool.at;
        let encoded_title = encode_pdf_metadata_string(title);
        spool.put(
            format!(
                "{OBJ_INFO} 0 obj\n<< /Title {encoded_title} /Producer (EcclesiaMail) >>\nendobj\n"
            )
            .as_bytes(),
        )?;

        Ok(spool)
    }

    /// Appends one Unicode-safe text page to the spool.
    ///
    /// Uses `/F1` (`Helvetica` with `/WinAnsiEncoding`) for ASCII and accented Latin characters
    /// and `/F2` (`Type0` / `Identity-H` UTF-16BE hex with `/ToUnicode` CMap) for Arabic, CJK, and
    /// other non-WinAnsi Unicode scripts without ever turning characters into `'?'`.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError::Io`] if writing fails.
    pub fn add_text_page(
        &mut self,
        lines: &[String],
        start_x: f32,
        start_y: f32,
        font_size_pt: f32,
        leading_pt: f32,
    ) -> Result<(), PrintError> {
        let mut stream = String::new();
        let _ = writeln!(
            stream,
            "BT\n/F1 {font_size_pt:.2} Tf\n{leading_pt:.2} TL\n{start_x:.2} {start_y:.2} Td"
        );
        let mut active_unicode_font = false;

        for (idx, line) in lines.iter().enumerate() {
            if idx > 0 {
                stream.push_str("T* ");
            }
            let has_non_ascii = !line.is_ascii();
            if has_non_ascii {
                let actual = encode_utf16be_hex_with_bom(line);
                let _ = write!(stream, "/Span << /ActualText {actual} >> BDC ");
            }

            let segments = split_pdf_text_segments(line);
            if segments.is_empty() {
                if active_unicode_font {
                    let _ = write!(stream, "/F1 {font_size_pt:.2} Tf ");
                    active_unicode_font = false;
                }
                stream.push_str("() Tj");
            } else {
                for (seg_idx, seg) in segments.iter().enumerate() {
                    if seg_idx > 0 {
                        stream.push(' ');
                    }
                    match seg {
                        PdfTextSegment::WinAnsi(escaped) => {
                            if active_unicode_font {
                                let _ = write!(stream, "/F1 {font_size_pt:.2} Tf ");
                                active_unicode_font = false;
                            }
                            let _ = write!(stream, "({escaped}) Tj");
                        }
                        PdfTextSegment::UnicodeHex(hex) => {
                            if !active_unicode_font {
                                let _ = write!(stream, "/F2 {font_size_pt:.2} Tf ");
                                active_unicode_font = true;
                            }
                            let _ = write!(stream, "<{hex}> Tj");
                        }
                    }
                }
            }

            if has_non_ascii {
                stream.push_str(" EMC");
            }
            stream.push('\n');
        }
        stream.push_str("ET\n");

        let content_obj = self.object(
            &format!("<< /Length {} >>", stream.len()),
            Some(stream.as_bytes()),
        )?;
        let w = self.paper_width;
        let h = self.paper_height;
        let page_obj = self.object(
            &format!(
                "<< /Type /Page /Parent {OBJ_PAGES} 0 R /MediaBox [0 0 {w:.4} {h:.4}] \
                 /Resources << /Font << /F1 {OBJ_FONT_WINANSI} 0 R /F2 {OBJ_FONT_UNICODE_TYPE0} 0 R >> >> \
                 /Contents {content_obj} 0 R >>"
            ),
            None,
        )?;
        self.pages.push(page_obj);
        Ok(())
    }

    /// Appends a single RGB24 raster page compressed with FlateDecode.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError::EmptyDocument`] if `width`, `height`, `stride`, or `dpi` is
    /// non-positive/non-finite, [`PrintError::InvalidBand`] if `rgb` is too short or overflows,
    /// or [`PrintError::Io`] on write error.
    #[expect(
        clippy::too_many_arguments,
        reason = "PDF raster image placement binds pixel geometry, stride, buffer, page origin, and DPI"
    )]
    pub fn add_rgb_image_page(
        &mut self,
        width: u32,
        height: u32,
        stride: usize,
        rgb: &[u8],
        left_pt: f32,
        top_pt: f32,
        dpi: f32,
    ) -> Result<(), PrintError> {
        if width == 0 || height == 0 || stride == 0 || !dpi.is_finite() || dpi <= 0.0 {
            return Err(PrintError::EmptyDocument);
        }
        let w = usize::try_from(width).map_err(|_| PrintError::InvalidBand {
            expected_min_bytes: usize::MAX,
            actual_bytes: rgb.len(),
        })?;
        let h = usize::try_from(height).map_err(|_| PrintError::InvalidBand {
            expected_min_bytes: usize::MAX,
            actual_bytes: rgb.len(),
        })?;
        let row_bytes = w.checked_mul(3).ok_or(PrintError::InvalidBand {
            expected_min_bytes: usize::MAX,
            actual_bytes: rgb.len(),
        })?;
        if stride < row_bytes {
            return Err(PrintError::InvalidBand {
                expected_min_bytes: row_bytes.saturating_mul(h),
                actual_bytes: rgb.len(),
            });
        }
        let min_bytes = stride
            .checked_mul(h - 1)
            .and_then(|prefix| prefix.checked_add(row_bytes))
            .ok_or(PrintError::InvalidBand {
                expected_min_bytes: usize::MAX,
                actual_bytes: rgb.len(),
            })?;
        if rgb.len() < min_bytes {
            return Err(PrintError::InvalidBand {
                expected_min_bytes: min_bytes,
                actual_bytes: rgb.len(),
            });
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        for row in rgb.chunks(stride).take(h) {
            encoder.write_all(&row[..row_bytes])?;
        }
        let packed = encoder.finish()?;
        let img_obj = self.object(
            &format!(
                "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>",
                packed.len()
            ),
            Some(&packed),
        )?;
        let pt_per_px = 72.0 / dpi;
        let draw_w = width as f32 * pt_per_px;
        let draw_h = height as f32 * pt_per_px;
        let bottom = self.paper_height - top_pt - draw_h;
        let content =
            format!("q {draw_w:.4} 0 0 {draw_h:.4} {left_pt:.4} {bottom:.4} cm /I0 Do Q\n");
        let content_obj = self.object(
            &format!("<< /Length {} >>", content.len()),
            Some(content.as_bytes()),
        )?;
        let pw = self.paper_width;
        let ph = self.paper_height;
        let page_obj = self.object(
            &format!(
                "<< /Type /Page /Parent {OBJ_PAGES} 0 R /MediaBox [0 0 {pw:.4} {ph:.4}] \
                 /Resources << /XObject << /I0 {img_obj} 0 R >> >> /Contents {content_obj} 0 R >>"
            ),
            None,
        )?;
        self.pages.push(page_obj);
        Ok(())
    }

    /// Finalizes the page tree, cross-reference table, and trailer, returning the inner writer.
    ///
    /// # Errors
    ///
    /// Returns [`PrintError::Io`] if writing or flushing fails.
    pub fn finish(mut self) -> Result<W, PrintError> {
        let kids: String = self.pages.iter().map(|p| format!("{p} 0 R ")).collect();
        self.offsets[OBJ_PAGES] = self.at;
        let tree = format!(
            "{OBJ_PAGES} 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {} >>\nendobj\n",
            self.pages.len()
        );
        self.put(tree.as_bytes())?;
        let xref_start = self.at;
        let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", self.offsets.len());
        for offset in &self.offsets[1..] {
            let _ = writeln!(xref, "{offset:010} 00000 n ");
        }
        let _ = writeln!(
            xref,
            "trailer\n<< /Size {} /Root {OBJ_CATALOG} 0 R /Info {OBJ_INFO} 0 R >>\nstartxref\n{xref_start}\n%%EOF",
            self.offsets.len()
        );
        self.put(xref.as_bytes())?;
        self.out.flush()?;
        Ok(self.out)
    }

    fn object(&mut self, dict: &str, stream: Option<&[u8]>) -> Result<usize, PrintError> {
        let num = self.offsets.len();
        self.offsets.push(self.at);
        self.put(format!("{num} 0 obj\n{dict}\n").as_bytes())?;
        if let Some(bytes) = stream {
            self.put(b"stream\n")?;
            self.put(bytes)?;
            self.put(b"\nendstream\n")?;
        }
        self.put(b"endobj\n")?;
        Ok(num)
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), PrintError> {
        self.out.write_all(bytes)?;
        self.at += bytes.len() as u64;
        Ok(())
    }
}

enum PdfTextSegment {
    /// Escaped WinAnsiEncoding byte sequence for `/F1`.
    WinAnsi(String),
    /// Big-endian UTF-16 hexadecimal code units for `/F2` (`Identity-H`).
    UnicodeHex(String),
}

/// Maps a Unicode scalar to its exact PDF `WinAnsiEncoding` (Windows-1252) byte value, if present.
fn char_to_winansi_byte(ch: char) -> Option<u8> {
    let cp = ch as u32;
    if (0x20..=0x7E).contains(&cp) || (0xA0..=0xFF).contains(&cp) {
        return Some(cp as u8);
    }
    match ch {
        '\u{20AC}' => Some(0x80),
        '\u{201A}' => Some(0x82),
        '\u{0192}' => Some(0x83),
        '\u{201E}' => Some(0x84),
        '\u{2026}' => Some(0x85),
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{02C6}' => Some(0x88),
        '\u{2030}' => Some(0x89),
        '\u{0160}' => Some(0x8A),
        '\u{2039}' => Some(0x8B),
        '\u{0152}' => Some(0x8C),
        '\u{017D}' => Some(0x8E),
        '\u{2018}' => Some(0x91),
        '\u{2019}' => Some(0x92),
        '\u{201C}' => Some(0x93),
        '\u{201D}' => Some(0x94),
        '\u{2022}' => Some(0x95),
        '\u{2013}' => Some(0x96),
        '\u{2014}' => Some(0x97),
        '\u{02DC}' => Some(0x98),
        '\u{2122}' => Some(0x99),
        '\u{0161}' => Some(0x9A),
        '\u{203A}' => Some(0x9B),
        '\u{0153}' => Some(0x9C),
        '\u{017E}' => Some(0x9E),
        '\u{0178}' => Some(0x9F),
        _ => None,
    }
}

fn push_winansi_byte(out: &mut String, byte: u8) {
    match byte {
        b'\\' => out.push_str(r"\\"),
        b'(' => out.push_str(r"\("),
        b')' => out.push_str(r"\)"),
        0x20..=0x7E => out.push(char::from(byte)),
        other => {
            let _ = write!(out, "\\{other:03o}");
        }
    }
}

fn push_utf16be_hex_char(out: &mut String, ch: char) {
    let mut buf = [0u16; 2];
    for unit in ch.encode_utf16(&mut buf) {
        let _ = write!(out, "{unit:04X}");
    }
}

fn encode_utf16be_hex_with_bom(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 4 + 6);
    out.push_str("<FEFF");
    for ch in text.chars() {
        push_utf16be_hex_char(&mut out, ch);
    }
    out.push('>');
    out
}

fn encode_pdf_metadata_string(text: &str) -> String {
    if text.is_ascii() && !text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        let mut escaped = String::with_capacity(text.len() + 2);
        escaped.push('(');
        for b in text.bytes() {
            push_winansi_byte(&mut escaped, b);
        }
        escaped.push(')');
        escaped
    } else {
        encode_utf16be_hex_with_bom(text)
    }
}

/// Splits a Unicode text line into contiguous WinAnsi (`/F1`) and UTF-16BE CID (`/F2`) runs so
/// ASCII, accented Latin, Arabic, CJK, and all other Unicode scripts serialize cleanly without
/// ever substituting `'?'`.
fn split_pdf_text_segments(line: &str) -> Vec<PdfTextSegment> {
    let mut segments: Vec<PdfTextSegment> = Vec::new();
    let mut winansi_buf = String::new();
    let mut unicode_hex_buf = String::new();

    for ch in line.chars() {
        if ch.is_control() {
            continue;
        }
        if let Some(byte) = char_to_winansi_byte(ch) {
            if !unicode_hex_buf.is_empty() {
                segments.push(PdfTextSegment::UnicodeHex(std::mem::take(
                    &mut unicode_hex_buf,
                )));
            }
            push_winansi_byte(&mut winansi_buf, byte);
        } else {
            if !winansi_buf.is_empty() {
                segments.push(PdfTextSegment::WinAnsi(std::mem::take(&mut winansi_buf)));
            }
            push_utf16be_hex_char(&mut unicode_hex_buf, ch);
        }
    }

    if !winansi_buf.is_empty() {
        segments.push(PdfTextSegment::WinAnsi(winansi_buf));
    }
    if !unicode_hex_buf.is_empty() {
        segments.push(PdfTextSegment::UnicodeHex(unicode_hex_buf));
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_html_email_to_valid_pdf_with_accurate_xref() {
        let job = PrintJob::html(
            "Quarterly Summary",
            "<html><head><style>body{color:red}</style></head><body><h1>Hello &amp; Welcome</h1><p>Meeting at (10:00).</p><script>alert(1)</script></body></html>",
        );
        let pdf = job.render_to_pdf_bytes().expect("render pdf");
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("Hello & Welcome"));
        assert!(text.contains(r"Meeting at \(10:00\)."));
        assert!(!text.contains("alert(1)"));
        assert!(text.contains("/Count 1"));

        let xref_pos: usize = text
            .rsplit("startxref\n")
            .next()
            .and_then(|tail| tail.lines().next())
            .and_then(|s| s.parse().ok())
            .expect("startxref offset");
        assert!(String::from_utf8_lossy(&pdf[xref_pos..]).starts_with("xref\n0 "));
    }

    #[test]
    fn encodes_accented_latin_arabic_and_cjk_without_question_mark_corruption() {
        let title = "Résumé مرحبا 日本語";
        let body = "Café naïve über €50\nمرحبا بالعالم\n日本語メール";
        let job = PrintJob::plain_text(title, body);
        let pdf = job.render_to_pdf_bytes().expect("render unicode pdf");
        let text = String::from_utf8_lossy(&pdf);

        // Zero '?' replacement corruption anywhere in the PDF text stream.
        assert!(
            !text.contains('?'),
            "non-ASCII text must never be replaced with '?'"
        );

        // Title in /Info dictionary is UTF-16BE with BOM (`FEFF` + `0052 00E9 ...`).
        assert!(text.contains("/Title <FEFF"));
        // WinAnsi accented Latin encodes é (0xE9 = \351), ï (0xEF = \357), ü (0xFC = \374), € (0x80 = \200).
        assert!(text.contains(r"Caf\351 na\357ve \374ber \20050"));
        // Arabic "مرحبا" (U+0645 U+0631 U+062D U+0628 U+0627) encoded in UTF-16BE hex under /F2.
        assert!(text.contains("06450631062D06280627"));
        // CJK "日本語" (U+65E5 U+672C U+8A9E) encoded in UTF-16BE hex under /F2.
        assert!(text.contains("65E5672C8A9E"));
        // /ActualText carries UTF-16BE BOM hex for exact copy-paste/accessibility.
        assert!(text.contains("/ActualText <FEFF"));
        assert!(text.contains("/Encoding /WinAnsiEncoding"));
        assert!(text.contains("/Encoding /Identity-H"));
    }

    #[test]
    fn ephemeral_spool_guard_zeroizes_and_unlinks_on_success_and_error_and_honors_copies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut job = PrintJob::plain_text("Confidential Memo", "Secret payroll figures.");
        job.options.copies = 3;

        // 1. Success path: dispatch receives copies=3 and file exists during dispatch, then is
        //    zeroized and unlinked before returning.
        let mut observed_copies = 0u16;
        let mut existed_during_dispatch = false;
        let (spooled_path, returned_copies) = job
            .submit_to_os_printer_with(dir.path(), |path, copies| {
                observed_copies = copies;
                existed_during_dispatch = path.is_file();
                assert!(
                    path.to_string_lossy().contains(EPHEMERAL_SPOOL_DIR_NAME),
                    "temp PDF must reside inside .noindex folder"
                );
                Ok(())
            })
            .expect("submit succeeds");
        assert_eq!(observed_copies, 3);
        assert_eq!(returned_copies, 3);
        assert!(existed_during_dispatch);
        assert!(
            !spooled_path.exists(),
            "temp spool PDF must be zeroized and unlinked after submission"
        );

        // 2. Error path: dispatch fails, and EphemeralSpoolGuard still removes the temp PDF cleanly.
        let mut failed_path: Option<PathBuf> = None;
        let err = job.submit_to_os_printer_with(dir.path(), |path, _copies| {
            failed_path = Some(path.to_path_buf());
            assert!(path.is_file());
            Err(PrintError::SpoolCommandFailed("printer offline".to_owned()))
        });
        assert!(matches!(err, Err(PrintError::SpoolCommandFailed(_))));
        assert!(
            !failed_path.expect("path recorded").exists(),
            "temp spool PDF must be zeroized and unlinked on dispatch error"
        );

        // 3. Copy loop honors copies (clamping 0 -> 1, honoring 3 -> 3).
        let mut count = 0u16;
        assert_eq!(
            dispatch_copy_loop(0, |_| {
                count += 1;
                Ok(())
            })
            .expect("0 clamped to 1"),
            1
        );
        assert_eq!(count, 1);

        let mut multi = 0u16;
        assert_eq!(
            dispatch_copy_loop(3, |_| {
                multi += 1;
                Ok(())
            })
            .expect("3 copies"),
            3
        );
        assert_eq!(multi, 3);

        // 4. Orphan sweep removes leftover files inside .noindex.
        let orphan = dir
            .path()
            .join(EPHEMERAL_SPOOL_DIR_NAME)
            .join("orphan_crash.pdf");
        fs::write(&orphan, b"%PDF-1.4\nSENSITIVE_BODY").expect("write orphan");
        assert_eq!(sweep_orphaned_spool_files(dir.path()).expect("sweep"), 1);
        assert!(!orphan.exists());
    }

    #[test]
    fn renders_rgb_raster_page_to_pdf() {
        let job = PrintJob {
            options: PrintOptions::default(),
            content: PrintContent::RgbPages {
                width: 4,
                height: 2,
                dpi: 144.0,
                pages: vec![vec![128u8; 4 * 2 * 3]],
            },
        };
        let pdf = job.render_to_pdf_bytes().expect("render raster pdf");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("/Subtype /Image"));
        assert!(text.contains("/Filter /FlateDecode"));
    }

    #[test]
    fn rejects_zero_geometry_zero_stride_and_overflowing_rgb_dimensions() {
        let mut spool = PdfPrintSpool::new(Vec::new(), 612.0, 792.0).expect("spool");
        assert!(matches!(
            spool.add_rgb_image_page(0, 2, 0, &[], 48.0, 48.0, 144.0),
            Err(PrintError::EmptyDocument)
        ));
        assert!(matches!(
            spool.add_rgb_image_page(0, 2, 12, &[0u8; 24], 48.0, 48.0, 144.0),
            Err(PrintError::EmptyDocument)
        ));
        assert!(matches!(
            spool.add_rgb_image_page(4, 0, 12, &[0u8; 24], 48.0, 48.0, 144.0),
            Err(PrintError::EmptyDocument)
        ));
        assert!(matches!(
            spool.add_rgb_image_page(4, 2, 0, &[0u8; 24], 48.0, 48.0, 144.0),
            Err(PrintError::EmptyDocument)
        ));
        assert!(matches!(
            spool.add_rgb_image_page(
                u32::MAX,
                u32::MAX,
                usize::MAX,
                &[0u8; 16],
                48.0,
                48.0,
                144.0
            ),
            Err(PrintError::InvalidBand { .. })
        ));

        let overflow_job = PrintJob {
            options: PrintOptions::default(),
            content: PrintContent::RgbPages {
                width: u32::MAX,
                height: u32::MAX,
                dpi: 144.0,
                pages: vec![vec![0u8; 16]],
            },
        };
        assert!(matches!(
            overflow_job.render_to_pdf_bytes(),
            Err(PrintError::InvalidBand { .. })
        ));
    }
}
