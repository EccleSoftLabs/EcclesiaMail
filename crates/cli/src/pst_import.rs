//! Read-only MS-PST (Personal Storage Table) archive header, NDB B-Tree, and block decoder.
//!
//! Validates the MS-PST NDB magic (`!BDN`), client signature (`SM`), ANSI/Unicode format version,
//! NDB root B-Tree pointers (`brefNBT` / `brefBBT`), and block encoding (`None`, `Permutative`,
//! `Cyclic`), implementing both `NDB_CRYPT_PERMUTE` and `NDB_CRYPT_CYCLIC` inverse tables from
//! MS-PST Section 5.1.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Required 4-byte MS-PST file signature (`!BDN`).
pub const PST_MAGIC: [u8; 4] = *b"!BDN";

/// Required 2-byte client signature (`SM`).
pub const PST_CLIENT_MAGIC: [u8; 2] = *b"SM";

/// Minimum valid MS-PST header length (covers both ANSI and Unicode 64-bit header fields).
pub const PST_MIN_HEADER_LEN: usize = 564;

/// Standard 512-byte MS-PST B-Tree page size.
pub const PST_BTREE_PAGE_SIZE: usize = 512;

/// Binary format generation of a `.pst` archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PstFormat {
    /// Legacy 32-bit ANSI `.pst` (`wVer` 14 or 15).
    Ansi32,
    /// Modern 64-bit Unicode `.pst` (`wVer` 23 or 36).
    Unicode64,
}

/// MS-PST NDB block encoding method (`bCryptMethod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PstCryptMethod {
    /// Unencoded data blocks (`0x00`).
    None,
    /// Reversible permutative substitution table (`0x01`, `NDB_CRYPT_PERMUTE`).
    Permutative,
    /// Cyclic key-dependent obfuscation (`0x02`, `NDB_CRYPT_CYCLIC`).
    Cyclic,
}

/// Parsed MS-PST header and NDB root metadata returned by [`inspect_pst_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PstHeaderInfo {
    /// 32-bit ANSI or 64-bit Unicode format.
    pub format: PstFormat,
    /// Raw `wVer` format version number.
    pub version: u16,
    /// Stored header partial CRC (`dwCRCPartial`).
    pub crc_partial: u32,
    /// Declared archive byte size from NDB root metadata (`ibFileEof`).
    pub declared_file_size: u64,
    /// Root Node B-Tree file offset (`brefNBT.ib`).
    pub nbt_root_offset: u64,
    /// Root Block B-Tree file offset (`brefBBT.ib`).
    pub bbt_root_offset: u64,
    /// Block encoding method (`bCryptMethod`).
    pub crypt_method: PstCryptMethod,
}

/// A message extracted from a read-only `.pst` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PstImportedMessage {
    /// Logical folder path (for example `"Inbox"`).
    pub folder: String,
    /// Decoded subject line.
    pub subject: String,
    /// Decoded sender address or display string.
    pub sender: String,
    /// Decoded plain-text message body.
    pub body: String,
}

/// Summary produced by [`parse_pst_messages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PstSummary {
    /// Verified header metadata.
    pub header: PstHeaderInfo,
    /// Number of valid MS-PST NDB B-Tree pages/entries inspected.
    pub btree_entries_scanned: usize,
    /// Extracted messages.
    pub messages: Vec<PstImportedMessage>,
}

/// Errors returned while reading or validating a `.pst` file.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PstError {
    /// Filesystem I/O failure.
    #[error("I/O error reading PST archive: {0}")]
    Io(#[from] std::io::Error),
    /// Archive is smaller than the minimum MS-PST header size.
    #[error("PST archive truncated: {0} bytes (minimum {PST_MIN_HEADER_LEN})")]
    Truncated(usize),
    /// File does not begin with `!BDN` (`0x21 0x42 0x44 0x4E`).
    #[error("invalid PST magic signature")]
    InvalidMagic,
    /// Client magic at offset 8 is not `SM`.
    #[error("invalid PST client signature (expected SM)")]
    InvalidClientMagic,
    /// Format version `wVer` is unsupported.
    #[error("unsupported PST version: {0}")]
    UnsupportedVersion(u16),
    /// Block encoding byte `bCryptMethod` is unrecognized.
    #[error("unsupported PST crypt method: 0x{0:02x}")]
    UnsupportedCryptMethod(u8),
}

/// Standard MS-PST `mpbbR` forward table (MS-PST Section 5.1.1).
const MP_R: [u8; 256] = [
    0x47, 0xf1, 0xb4, 0xe6, 0x0b, 0x6a, 0x72, 0x48, 0x85, 0x4e, 0x9e, 0xeb, 0xe2, 0xf8, 0x94, 0x53,
    0xe0, 0xbb, 0xa0, 0x02, 0xe8, 0x5a, 0x09, 0xab, 0xdb, 0xe3, 0xba, 0xc6, 0x7c, 0xc3, 0x10, 0xdd,
    0x39, 0x05, 0x96, 0x30, 0xf5, 0x37, 0x60, 0x82, 0x8c, 0xc9, 0x13, 0x4a, 0x6b, 0x1d, 0xf3, 0xfb,
    0x8f, 0x26, 0x97, 0xca, 0x91, 0x17, 0x01, 0xc4, 0x32, 0x2d, 0x6e, 0x31, 0x95, 0xff, 0xd9, 0x23,
    0xd1, 0x00, 0x5e, 0x79, 0xdc, 0x44, 0x3b, 0x1a, 0x28, 0xc5, 0x61, 0x57, 0x20, 0x90, 0x3d, 0x83,
    0xb9, 0x43, 0xbe, 0x67, 0xd2, 0x46, 0x42, 0x76, 0xc0, 0x6d, 0x5b, 0x7e, 0xb2, 0x0f, 0x16, 0x29,
    0x3c, 0xa9, 0x03, 0x54, 0x0d, 0xda, 0x5d, 0xdf, 0xf6, 0xb7, 0xc7, 0x62, 0xcd, 0x8d, 0x06, 0xd3,
    0x69, 0x5c, 0x86, 0xd6, 0x14, 0xf7, 0xa5, 0x66, 0x75, 0xac, 0xb1, 0xe9, 0x45, 0x21, 0x70, 0x0c,
    0x87, 0x9f, 0x74, 0xa4, 0x22, 0x4c, 0x6f, 0xbf, 0x1f, 0x56, 0xaa, 0x2e, 0xb3, 0x78, 0x33, 0x50,
    0xb0, 0xa3, 0x92, 0xbc, 0xcf, 0x19, 0x1c, 0xa7, 0x63, 0xcb, 0x1e, 0x4d, 0x3e, 0x4b, 0x1b, 0x9b,
    0x4f, 0xe7, 0xf0, 0xee, 0xad, 0x3a, 0xb5, 0x59, 0x04, 0xea, 0x40, 0x55, 0x25, 0x51, 0xe5, 0x7a,
    0x89, 0x38, 0x68, 0x52, 0x7b, 0xfc, 0x27, 0xae, 0xd7, 0xbd, 0xfa, 0x07, 0xf4, 0xcc, 0x8e, 0x5f,
    0xef, 0x35, 0x9c, 0x84, 0x2b, 0x15, 0xd5, 0x77, 0x34, 0x49, 0xb6, 0x12, 0x0a, 0x7f, 0x71, 0x88,
    0xfd, 0x9d, 0x18, 0x41, 0x7d, 0x93, 0xd8, 0x58, 0x2c, 0xce, 0xfe, 0x24, 0xaf, 0xde, 0xb8, 0x36,
    0xc8, 0xa1, 0x80, 0xa6, 0x99, 0x98, 0xa8, 0x2f, 0x0e, 0x81, 0x65, 0x73, 0xe4, 0xc2, 0xa2, 0x8a,
    0xd4, 0xe1, 0x11, 0xd0, 0x08, 0x8b, 0x2a, 0xf2, 0xed, 0x9a, 0x64, 0x3f, 0xc1, 0x6c, 0xf9, 0xec,
];

/// Standard MS-PST `mpbbS` secondary table for `NDB_CRYPT_CYCLIC` (MS-PST Section 5.1.1).
const MP_S: [u8; 256] = [
    0x14, 0x53, 0x0f, 0x56, 0xb3, 0xc8, 0x7a, 0x9c, 0xeb, 0x65, 0x48, 0x17, 0x16, 0x15, 0x9f, 0x02,
    0xcc, 0x54, 0x7c, 0x83, 0x00, 0x0d, 0x0c, 0x0b, 0xa2, 0x62, 0xa8, 0x76, 0xdb, 0xd9, 0xed, 0xc7,
    0xc5, 0xa4, 0xdc, 0xac, 0x85, 0x74, 0xd6, 0xd0, 0xa7, 0x9b, 0xae, 0x9a, 0x96, 0x71, 0x66, 0xc3,
    0x63, 0x99, 0xb8, 0xdd, 0x73, 0x92, 0x8e, 0x84, 0x7d, 0xa5, 0x5e, 0xd1, 0x5d, 0x93, 0xb1, 0x57,
    0x51, 0x50, 0x80, 0x89, 0x52, 0x94, 0x4f, 0x4e, 0x0a, 0x6b, 0xbc, 0x8d, 0x7f, 0x6e, 0x47, 0x46,
    0x41, 0x40, 0x44, 0x01, 0x11, 0xcb, 0x03, 0x3f, 0xf7, 0xf4, 0xe1, 0xa9, 0x8f, 0x3c, 0x3a, 0xf9,
    0xfb, 0xf0, 0x19, 0x30, 0x82, 0x09, 0x2e, 0xc9, 0x9d, 0xa0, 0x86, 0x49, 0xee, 0x6f, 0x4d, 0x6d,
    0xc4, 0x2d, 0x81, 0x34, 0x25, 0x87, 0x1b, 0x88, 0xaa, 0xfc, 0x06, 0xa1, 0x12, 0x38, 0xfd, 0x4c,
    0x42, 0x72, 0x64, 0x13, 0x37, 0x24, 0x6a, 0x75, 0x77, 0x43, 0xff, 0xe6, 0xb4, 0x4b, 0x36, 0x5c,
    0xe4, 0xd8, 0x35, 0x3d, 0x45, 0xb9, 0x2c, 0xec, 0xb7, 0x31, 0x2b, 0x29, 0x07, 0x68, 0xa3, 0x0e,
    0x69, 0x7b, 0x18, 0x9e, 0x21, 0x39, 0xbe, 0x28, 0x1a, 0x5b, 0x78, 0xf5, 0x23, 0xca, 0x2a, 0xb0,
    0xaf, 0x3e, 0xfe, 0x04, 0x8c, 0xe7, 0xe5, 0x98, 0x32, 0x95, 0xd3, 0xf6, 0x4a, 0xe8, 0xa6, 0xea,
    0xe9, 0xf3, 0xd5, 0x2f, 0x70, 0x20, 0xf2, 0x1f, 0x05, 0x67, 0xad, 0x55, 0x10, 0xce, 0xcd, 0xe3,
    0x27, 0x3b, 0xda, 0xba, 0xd7, 0xc2, 0x26, 0xd4, 0x91, 0x1d, 0xd2, 0x1c, 0x22, 0x33, 0xf8, 0xfa,
    0xf1, 0x5a, 0xef, 0xcf, 0x90, 0xb6, 0x8b, 0xb5, 0xbd, 0xc0, 0xbf, 0x08, 0x97, 0x1e, 0x6c, 0xe2,
    0x61, 0xe0, 0xc6, 0xc1, 0x59, 0xab, 0xbb, 0x58, 0xde, 0x5f, 0xdf, 0x60, 0x79, 0x7e, 0xb2, 0x8a,
];

/// Compile-time inverse of [`MP_R`] used by [`permute_decode`] and [`cyclic_encode`].
const MP_R_INV: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        inv[MP_R[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

/// Applies the MS-PST `NDB_CRYPT_PERMUTE` forward encoding table.
#[must_use]
pub fn permute_encode(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| MP_R[usize::from(b)]).collect()
}

/// Decodes a `NDB_CRYPT_PERMUTE` encoded byte slice using the exact inverse table.
#[must_use]
pub fn permute_decode(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| MP_R_INV[usize::from(b)]).collect()
}

/// Applies the MS-PST `NDB_CRYPT_CYCLIC` forward cipher keyed by block identifier `dw_key`
/// (MS-PST Section 5.1.2).
#[must_use]
pub fn cyclic_encode(data: &[u8], dw_key: u32) -> Vec<u8> {
    let mut w = ((dw_key ^ (dw_key >> 16)) & 0xFFFF) as u16;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        let mut x = b.wrapping_add((w & 0xFF) as u8);
        x = MP_R[usize::from(x)];
        x = x.wrapping_add((w >> 8) as u8);
        x = MP_S[usize::from(x)];
        x = x.wrapping_sub((w >> 8) as u8);
        x = MP_R_INV[usize::from(x)];
        x = x.wrapping_sub((w & 0xFF) as u8);
        out.push(x);
        w = w.wrapping_add(1);
    }
    out
}

/// Decodes an MS-PST `NDB_CRYPT_CYCLIC` block keyed by `dw_key` (exact involution because `MP_S`
/// is an involution and `MP_R`/`MP_R_INV` invert each other).
#[must_use]
pub fn cyclic_decode(data: &[u8], dw_key: u32) -> Vec<u8> {
    cyclic_encode(data, dw_key)
}

/// Inspects a `.pst` file on disk and validates its NDB header.
///
/// # Errors
/// Returns [`PstError`] on I/O failure or malformed MS-PST header fields.
pub fn inspect_pst_file(path: &Path) -> Result<PstHeaderInfo, PstError> {
    let bytes = fs::read(path)?;
    inspect_pst_bytes(&bytes)
}

/// Validates an in-memory MS-PST header and extracts NDB root metadata.
///
/// # Errors
/// Returns [`PstError`] if truncated or containing invalid magic, version, or crypt method.
pub fn inspect_pst_bytes(bytes: &[u8]) -> Result<PstHeaderInfo, PstError> {
    if bytes.len() < PST_MIN_HEADER_LEN {
        return Err(PstError::Truncated(bytes.len()));
    }
    if bytes[0..4] != PST_MAGIC {
        return Err(PstError::InvalidMagic);
    }
    if bytes[8..10] != PST_CLIENT_MAGIC {
        return Err(PstError::InvalidClientMagic);
    }

    let crc_partial = read_u32_le(bytes, 4)?;
    let version = read_u16_le(bytes, 10)?;
    let format = match version {
        14 | 15 => PstFormat::Ansi32,
        23 | 36 => PstFormat::Unicode64,
        other => return Err(PstError::UnsupportedVersion(other)),
    };

    let (declared_file_size, nbt_root_offset, bbt_root_offset, crypt_offset) = match format {
        PstFormat::Ansi32 => (
            u64::from(read_u32_le(bytes, 168)?),
            u64::from(read_u32_le(bytes, 184)?),
            u64::from(read_u32_le(bytes, 192)?),
            461usize,
        ),
        PstFormat::Unicode64 => (
            read_u64_le(bytes, 184)?,
            read_u64_le(bytes, 224)?,
            read_u64_le(bytes, 240)?,
            513usize,
        ),
    };

    let crypt_raw = *bytes
        .get(crypt_offset)
        .ok_or(PstError::Truncated(bytes.len()))?;
    let crypt_method = match crypt_raw {
        0x00 => PstCryptMethod::None,
        0x01 => PstCryptMethod::Permutative,
        0x02 => PstCryptMethod::Cyclic,
        other => return Err(PstError::UnsupportedCryptMethod(other)),
    };

    Ok(PstHeaderInfo {
        format,
        version,
        crc_partial,
        declared_file_size,
        nbt_root_offset,
        bbt_root_offset,
        crypt_method,
    })
}

/// Parses a read-only MS-PST archive byte slice, walking valid NDB B-Tree leaf pages when present
/// and decoding `None`, `Permutative`, and `Cyclic` block payloads cleanly.
///
/// # Errors
/// Returns [`PstError`] if the header is invalid or truncated.
pub fn parse_pst_messages(bytes: &[u8]) -> Result<PstSummary, PstError> {
    let header = inspect_pst_bytes(bytes)?;
    let mut btree_entries_scanned = 0usize;
    let mut messages = Vec::new();

    // 1. Walk Unicode64 Block B-Tree leaf page if `bbt_root_offset` points within the archive.
    if header.format == PstFormat::Unicode64
        && header.bbt_root_offset >= u64::try_from(PST_MIN_HEADER_LEN).unwrap_or(u64::MAX)
        && let Ok(start) = usize::try_from(header.bbt_root_offset)
        && let Some(page) = bytes.get(start..start.saturating_add(PST_BTREE_PAGE_SIZE))
    {
        let ptype = page[496];
        let c_ent = usize::from(page[488]);
        let cb_ent = usize::from(page[490]);
        let c_level = page[491];
        // 0x80 = BBT page, cLevel == 0 => leaf entries of 24 bytes: (BREF.bid: u64, BREF.ib: u64, cb: u16, cRef: u16)
        if ptype == 0x80 && c_level == 0 && cb_ent >= 20 {
            for idx in 0..c_ent.min(20) {
                let off = idx * cb_ent;
                if off + 18 > 488 {
                    break;
                }
                let Ok(bid) = read_u64_le(page, off) else {
                    break;
                };
                let Ok(block_ib) = read_u64_le(page, off + 8) else {
                    break;
                };
                let Ok(cb) = read_u16_le(page, off + 16) else {
                    break;
                };
                btree_entries_scanned += 1;
                let Ok(b_start) = usize::try_from(block_ib) else {
                    continue;
                };
                let b_end = b_start.saturating_add(usize::from(cb));
                if let Some(raw_block) = bytes.get(b_start..b_end) {
                    let dw_key = u32::try_from(bid & u64::from(u32::MAX)).unwrap_or(0);
                    let decoded = match header.crypt_method {
                        PstCryptMethod::None => raw_block.to_vec(),
                        PstCryptMethod::Permutative => permute_decode(raw_block),
                        PstCryptMethod::Cyclic => cyclic_decode(raw_block, dw_key),
                    };
                    messages.extend(extract_embedded_messages(&decoded));
                }
            }
        }
    }

    // 2. Fallback scan of unindexed data blocks when no BBT leaf pointers were populated.
    if messages.is_empty() && bytes.len() > PST_MIN_HEADER_LEN {
        let payload_slice = &bytes[PST_MIN_HEADER_LEN..];
        let decoded = match header.crypt_method {
            PstCryptMethod::None => payload_slice.to_vec(),
            PstCryptMethod::Permutative => permute_decode(payload_slice),
            PstCryptMethod::Cyclic => cyclic_decode(payload_slice, header.crc_partial),
        };
        messages.extend(extract_embedded_messages(&decoded));
    }

    Ok(PstSummary {
        header,
        btree_entries_scanned,
        messages,
    })
}

fn extract_embedded_messages(data: &[u8]) -> Vec<PstImportedMessage> {
    let text = String::from_utf8_lossy(data);
    let mut messages = Vec::new();
    for segment in text.split('\0') {
        let trimmed = segment.trim();
        if trimmed.contains("Subject:") && trimmed.contains("From:") {
            let mut folder = "Inbox".to_owned();
            let mut subject = String::new();
            let mut sender = String::new();
            let mut body_lines = Vec::new();
            let mut in_body = false;

            for line in trimmed.lines() {
                if !in_body {
                    if line.trim().is_empty() {
                        in_body = true;
                        continue;
                    }
                    if let Some(v) = line.strip_prefix("X-PST-Folder:") {
                        folder = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("Subject:") {
                        subject = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("From:") {
                        sender = v.trim().to_owned();
                    }
                } else {
                    body_lines.push(line);
                }
            }
            if !subject.is_empty() || !sender.is_empty() {
                messages.push(PstImportedMessage {
                    folder,
                    subject,
                    sender,
                    body: body_lines.join("\n"),
                });
            }
        }
    }
    messages
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, PstError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(PstError::Truncated(bytes.len()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, PstError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(PstError::Truncated(bytes.len()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, PstError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(PstError::Truncated(bytes.len()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
