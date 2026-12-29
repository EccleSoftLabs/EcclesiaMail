//! Lossless streaming RFC 4155 `.mbox` and `.eml` import and export.
//!
//! Preserves message bytes across roundtrips by applying reversible `>From ` quoting (RFC 4155 /
//! mboxrd style) whenever a body line begins with zero or more `>` characters followed by `From `.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use thiserror::Error;

/// Default RFC 4155 envelope timestamp used when an exported message omits one.
pub const DEFAULT_ENVELOPE_DATE: &str = "Thu Jan  1 00:00:00 1970";

/// Single message stored inside or read from an `.mbox` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MboxMessage {
    /// Envelope sender token on the `From ` separator line (for example `"alice@example.com"`).
    pub envelope_sender: String,
    /// Envelope timestamp string on the `From ` separator line.
    pub envelope_date: String,
    /// Unescaped RFC 5322 raw message bytes.
    pub raw_rfc5322: Vec<u8>,
}

/// Errors returned while importing or exporting `.mbox` / `.eml` archives.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PortabilityError {
    /// Underlying filesystem or stream I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// `.mbox` file contained non-blank data before the first `From ` envelope separator.
    #[error("malformed mbox stream: content found before initial 'From ' separator")]
    MissingInitialSeparator,
    /// Envelope sender contains whitespace or newline characters.
    #[error("invalid mbox envelope sender: {0}")]
    InvalidEnvelopeSender(String),
}

/// Streaming RFC 4155 / mboxrd reader yielding one [`MboxMessage`] at a time.
#[derive(Debug)]
pub struct MboxReader<R: BufRead> {
    reader: R,
    pending_envelope: Option<(String, String)>,
    finished: bool,
}

impl<R: BufRead> MboxReader<R> {
    /// Wraps any [`BufRead`] source in a streaming `.mbox` reader.
    #[must_use]
    pub const fn new(reader: R) -> Self {
        Self {
            reader,
            pending_envelope: None,
            finished: false,
        }
    }

    fn read_next(&mut self) -> Result<Option<MboxMessage>, PortabilityError> {
        if self.finished {
            return Ok(None);
        }

        let mut line = Vec::new();
        // Locate the initial `From ` envelope line if none is pending yet.
        while self.pending_envelope.is_none() {
            line.clear();
            let n = self.reader.read_until(b'\n', &mut line)?;
            if n == 0 {
                self.finished = true;
                return Ok(None);
            }
            if is_blank_line(&line) {
                continue;
            }
            if let Some(env) = parse_from_separator(&line) {
                self.pending_envelope = Some(env);
            } else {
                return Err(PortabilityError::MissingInitialSeparator);
            }
        }

        let Some((envelope_sender, envelope_date)) = self.pending_envelope.take() else {
            return Ok(None);
        };

        let mut body: Vec<u8> = Vec::new();
        let mut saw_trailing_blank = false;

        loop {
            line.clear();
            let n = self.reader.read_until(b'\n', &mut line)?;
            if n == 0 {
                self.finished = true;
                if saw_trailing_blank {
                    trim_last_newline_line(&mut body);
                }
                break;
            }
            if let Some(next_env) = parse_from_separator(&line) {
                self.pending_envelope = Some(next_env);
                // Strip the single synthetic blank separator line inserted before the next `From `.
                if saw_trailing_blank {
                    trim_last_newline_line(&mut body);
                }
                break;
            }
            saw_trailing_blank = is_blank_line(&line);
            let unescaped = unescape_mboxrd_line(&line);
            body.extend_from_slice(unescaped);
        }

        Ok(Some(MboxMessage {
            envelope_sender,
            envelope_date,
            raw_rfc5322: body,
        }))
    }
}

impl<R: BufRead> Iterator for MboxReader<R> {
    type Item = Result<MboxMessage, PortabilityError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.read_next() {
            Ok(Some(msg)) => Some(Ok(msg)),
            Ok(None) => None,
            Err(err) => {
                self.finished = true;
                Some(Err(err))
            }
        }
    }
}

/// Writes one [`MboxMessage`] in reversible mboxrd format to `writer`.
///
/// # Errors
/// Returns [`PortabilityError`] on invalid envelope sender or I/O failure.
pub fn write_mbox_message<W: Write>(
    writer: &mut W,
    msg: &MboxMessage,
) -> Result<(), PortabilityError> {
    let sender = if msg.envelope_sender.trim().is_empty() {
        "MAILER-DAEMON"
    } else {
        msg.envelope_sender.trim()
    };
    if sender.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(PortabilityError::InvalidEnvelopeSender(sender.to_owned()));
    }
    let date = if msg.envelope_date.trim().is_empty() {
        DEFAULT_ENVELOPE_DATE
    } else {
        msg.envelope_date.trim()
    };

    writeln!(writer, "From {sender} {date}")?;

    let mut pos = 0usize;
    let raw = &msg.raw_rfc5322;
    while pos < raw.len() {
        let end = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |rel| pos + rel + 1);
        let slice = &raw[pos..end];
        if needs_mboxrd_escape(slice) {
            writer.write_all(b">")?;
        }
        writer.write_all(slice)?;
        pos = end;
    }

    if !raw.ends_with(b"\n") {
        writer.write_all(b"\n")?;
    }
    // RFC 4155 blank line separating consecutive messages.
    writer.write_all(b"\n")?;
    Ok(())
}

/// Streams all messages from an `.mbox` file on disk.
///
/// # Errors
/// Returns [`PortabilityError`] if opening or parsing the file fails.
pub fn import_mbox(path: &Path) -> Result<Vec<MboxMessage>, PortabilityError> {
    let file = File::open(path)?;
    let reader = MboxReader::new(BufReader::new(file));
    reader.collect()
}

/// Exports a sequence of messages to an `.mbox` file on disk in lossless streaming mode.
///
/// # Errors
/// Returns [`PortabilityError`] if creating or writing the file fails.
pub fn export_mbox(path: &Path, messages: &[MboxMessage]) -> Result<usize, PortabilityError> {
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    for msg in messages {
        write_mbox_message(&mut writer, msg)?;
    }
    writer.flush()?;
    Ok(messages.len())
}

/// Reads a single raw `.eml` RFC 5322 message file without modifying its bytes.
///
/// # Errors
/// Returns [`PortabilityError::Io`] on filesystem failure.
pub fn import_eml(path: &Path) -> Result<Vec<u8>, PortabilityError> {
    Ok(fs::read(path)?)
}

/// Writes a single raw `.eml` RFC 5322 message file verbatim.
///
/// # Errors
/// Returns [`PortabilityError::Io`] on filesystem failure.
pub fn export_eml(path: &Path, raw_rfc5322: &[u8]) -> Result<(), PortabilityError> {
    fs::write(path, raw_rfc5322)?;
    Ok(())
}

fn is_blank_line(line: &[u8]) -> bool {
    line == b"\n" || line == b"\r\n"
}

fn parse_from_separator(line: &[u8]) -> Option<(String, String)> {
    let rest = line.strip_prefix(b"From ")?;
    let trimmed = trim_line_ending(rest);
    let text = std::str::from_utf8(trimmed).ok()?;
    let mut parts = text.splitn(2, ' ');
    let sender = parts.next()?.trim();
    if sender.is_empty() {
        return None;
    }
    let date = parts.next().unwrap_or(DEFAULT_ENVELOPE_DATE).trim();
    Some((sender.to_owned(), date.to_owned()))
}

fn trim_line_ending(line: &[u8]) -> &[u8] {
    let without_lf = line.strip_suffix(b"\n").unwrap_or(line);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

/// Returns `true` when `line` matches `^*>From ` (zero or more `>` followed by `From `).
fn needs_mboxrd_escape(line: &[u8]) -> bool {
    let after_quotes = line
        .iter()
        .position(|&b| b != b'>')
        .map_or(&[][..], |idx| &line[idx..]);
    after_quotes.starts_with(b"From ")
}

/// Removes one leading `>` if `line` matches `>+From ` (reversible mboxrd unescaping).
fn unescape_mboxrd_line(line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_prefix(b">")
        && needs_mboxrd_escape(rest)
    {
        return rest;
    }
    line
}

fn trim_last_newline_line(buf: &mut Vec<u8>) {
    if buf.ends_with(b"\r\n") {
        let new_len = buf.len() - 2;
        buf.truncate(new_len);
    } else if buf.ends_with(b"\n") {
        let new_len = buf.len() - 1;
        buf.truncate(new_len);
    }
}
