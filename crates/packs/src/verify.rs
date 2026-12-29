//! Signed `.expack` manifest and ZIP archive verifier.
//!
//! Security invariants:
//! 1. The default trust anchor [`PACKS_VERIFYING_KEY`] is compiled directly into the binary as
//!    `None` until production release signing infrastructure supplies a real maintainer Ed25519
//!    verifying key. Verifying keys are NEVER loaded from `settings.toml` or environment variables.
//! 2. The RFC 8032 section 7.1 test public key (seed = 32 zero bytes) and the all-zero identity
//!    key are unconditionally rejected even when passed explicitly into low-level verification APIs.
//! 3. Canonical manifest JSON is verified with strict Ed25519 verification (`verify_strict`),
//!    payload archive length and SHA-256 digest are verified in constant time, semver and ABI
//!    compatibility are enforced, and every ZIP entry is checked against zip-slip traversal
//!    (`..`, absolute paths, Windows drive/UNC prefixes, symlinks) and streaming uncompressed byte
//!    ceilings.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Compiled-in maintainer Ed25519 public key for `.expack` verification.
///
/// Remains `None` until official release signing configures a production key. While `None`,
/// pack verification and installation cleanly fail with [`PackError::SigningKeyUnavailable`].
pub const PACKS_VERIFYING_KEY: Option<[u8; 32]> = None;

/// Binary container magic header for `.expack` files (`"EXPK"`).
pub const EXPACK_MAGIC: &[u8; 4] = b"EXPK";

/// Current `.expack` binary envelope format version.
pub const EXPACK_FORMAT_VERSION: u16 = 1;

/// Current host pack ABI version required by signed `.expack` manifests.
pub const CURRENT_PACK_ABI_VERSION: u32 = 1;

/// Maximum permitted manifest JSON size inside an `.expack` container (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Maximum number of entries permitted inside a single `.expack` ZIP payload.
pub const MAX_ARCHIVE_ENTRIES: usize = 4096;

/// Default maximum total uncompressed bytes permitted when extracting an `.expack` (512 MiB).
pub const DEFAULT_MAX_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Raw 32-byte verifying keys from well-known test vectors that are unconditionally rejected.
///
/// Entry 0: RFC 8032 section 7.1 TEST 1 public key.
/// Entry 1: Public key derived from the all-zero 32-byte seed.
const FORBIDDEN_TEST_PUBLIC_KEYS: [[u8; 32]; 2] = [
    [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ],
    [
        0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d, 0x62, 0xa3, 0xa8, 0xd0, 0x2a, 0x6f, 0x0d,
        0x73, 0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6, 0x3a, 0xc0, 0x48, 0xa1, 0x8b, 0x59,
        0xda, 0x29,
    ],
];

/// Fixed header length: magic (4) + format version (2) + Ed25519 signature (64) + manifest length (4).
const EXPACK_HEADER_LEN: usize = 4 + 2 + 64 + 4;

/// Errors returned while verifying, unpacking, or installing a signed `.expack` archive.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PackError {
    /// No compiled-in or explicitly supplied signing key is available (`PACKS_VERIFYING_KEY` is `None`).
    #[error("pack verification key is unavailable in this build")]
    SigningKeyUnavailable,
    /// Caller supplied the forbidden RFC 8032 section 7.1 test public key.
    #[error("forbidden RFC 8032 test verifying key rejected unconditionally")]
    ForbiddenTestKey,
    /// Verifying key bytes did not represent a valid, non-zero Ed25519 public key.
    #[error("invalid Ed25519 verifying key")]
    InvalidVerifyingKey,
    /// `.expack` container header was truncated, had bad magic, or unsupported format version.
    #[error("malformed .expack container: {0}")]
    InvalidContainer(String),
    /// Ed25519 signature over canonical manifest JSON failed strict verification.
    #[error("invalid Ed25519 signature on pack manifest")]
    InvalidSignature,
    /// Manifest JSON was not encoded in canonical sorted-key compact form.
    #[error("pack manifest JSON is not canonical")]
    NonCanonicalManifest,
    /// Manifest JSON could not be parsed or contained invalid fields.
    #[error("invalid pack manifest: {0}")]
    InvalidManifest(String),
    /// Payload ZIP archive size did not match `manifest.payload_size`.
    #[error("pack payload size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch {
        /// Size declared in signed manifest.
        expected: u64,
        /// Actual payload length in bytes.
        actual: u64,
    },
    /// Payload ZIP archive SHA-256 digest did not match `manifest.payload_sha256`.
    #[error("pack payload SHA-256 digest mismatch")]
    DigestMismatch,
    /// Pack requires a different ABI version than the host supports.
    #[error("incompatible pack ABI version: pack requires {pack_abi}, host supports {host_abi}")]
    IncompatibleAbi {
        /// ABI declared in the manifest.
        pack_abi: u32,
        /// Host ABI expected by verifier.
        host_abi: u32,
    },
    /// Host application semver falls outside the pack's supported version bounds.
    #[error("incompatible host version {host}: pack requires {constraint}")]
    IncompatibleHostVersion {
        /// Current host application version.
        host: String,
        /// Unmet manifest version constraint.
        constraint: String,
    },
    /// ZIP archive contained a path traversal, absolute path, drive prefix, or symlink entry.
    #[error("unsafe archive entry path rejected: `{0}`")]
    UnsafeArchivePath(String),
    /// ZIP archive exceeded the configured maximum uncompressed byte limit.
    #[error("archive uncompressed size exceeded limit of {limit} bytes")]
    UncompressedSizeLimitExceeded {
        /// Configured ceiling in bytes.
        limit: u64,
    },
    /// ZIP archive structure could not be read or contained too many entries.
    #[error("invalid ZIP archive: {0}")]
    ZipError(String),
    /// Filesystem I/O failure during extraction or atomic swap.
    #[error("pack I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Strict semantic version (`MAJOR.MINOR.PATCH` with optional `-prerelease`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Optional pre-release tag (absent sorts higher than present per semver precedence).
    pub prerelease: Option<String>,
}

impl SemVer {
    /// Creates a release semantic version (`major.minor.patch`).
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            prerelease: None,
        }
    }

    /// Compares two semantic versions following SemVer 2.0.0 precedence.
    #[must_use]
    pub fn cmp_semver(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.cmp_semver(other)
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.prerelease {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = PackError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let (core, prerelease) = match trimmed.split_once('-') {
            Some((c, pre)) => {
                if pre.is_empty()
                    || !pre
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return Err(PackError::InvalidManifest(format!(
                        "invalid semver prerelease in `{raw}`"
                    )));
                }
                (c, Some(pre.to_owned()))
            }
            None => (trimmed, None),
        };
        let mut parts = core.split('.');
        let parse_num = |part: Option<&str>| -> Result<u64, PackError> {
            let s =
                part.ok_or_else(|| PackError::InvalidManifest(format!("invalid semver `{raw}`")))?;
            if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
                return Err(PackError::InvalidManifest(format!(
                    "invalid semver component `{s}` in `{raw}`"
                )));
            }
            s.parse::<u64>()
                .map_err(|_| PackError::InvalidManifest(format!("invalid semver `{raw}`")))
        };
        let major = parse_num(parts.next())?;
        let minor = parse_num(parts.next())?;
        let patch = parse_num(parts.next())?;
        if parts.next().is_some() {
            return Err(PackError::InvalidManifest(format!(
                "too many version components in `{raw}`"
            )));
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

/// Signed metadata describing one `.expack` package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackManifest {
    /// Pack ABI version expected by the binary/assets inside the pack.
    pub abi_version: u32,
    /// Optional relative executable entrypoint path inside the pack directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    /// Safe pack identifier (`1..=64` ASCII lowercase, digits, `-`, `.`, never leading `.`).
    pub id: String,
    /// SPDX license identifier for the pack payload.
    pub license: String,
    /// Optional maximum host semver supported by this pack (inclusive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_host_version: Option<String>,
    /// Minimum host semver required by this pack (inclusive).
    pub min_host_version: String,
    /// Exact lowercase 64-hex SHA-256 digest of the payload ZIP archive bytes.
    pub payload_sha256: String,
    /// Exact byte size of the payload ZIP archive.
    pub payload_size: u64,
    /// Human-readable display title.
    pub title: String,
    /// Semantic version of this pack (`MAJOR.MINOR.PATCH`).
    pub version: String,
}

impl PackManifest {
    /// Serializes this manifest into deterministic compact canonical JSON (sorted object keys,
    /// zero insignificant whitespace).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidManifest`] if serialization fails.
    pub fn canonical_json(&self) -> Result<Vec<u8>, PackError> {
        let value = serde_json::to_value(self)
            .map_err(|err| PackError::InvalidManifest(err.to_string()))?;
        let canonical = canonicalize_json_value(value);
        serde_json::to_vec(&canonical).map_err(|err| PackError::InvalidManifest(err.to_string()))
    }

    /// Validates all structural invariants on manifest fields (ID safety, semver syntax, SHA-256
    /// hex formatting, entrypoint path containment).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidManifest`] or [`PackError::UnsafeArchivePath`] on violation.
    pub fn validate(&self) -> Result<(), PackError> {
        if !is_valid_pack_id(&self.id) {
            return Err(PackError::InvalidManifest(format!(
                "unsafe pack id `{}`",
                self.id
            )));
        }
        let _ = SemVer::from_str(&self.version)?;
        let min_v = SemVer::from_str(&self.min_host_version)?;
        if let Some(max_raw) = &self.max_host_version {
            let max_v = SemVer::from_str(max_raw)?;
            if min_v.cmp_semver(&max_v) == std::cmp::Ordering::Greater {
                return Err(PackError::InvalidManifest(format!(
                    "min_host_version ({min_v}) exceeds max_host_version ({max_v})"
                )));
            }
        }
        if self.title.trim().is_empty() {
            return Err(PackError::InvalidManifest(
                "manifest title must not be empty".to_owned(),
            ));
        }
        if self.license.trim().is_empty() {
            return Err(PackError::InvalidManifest(
                "manifest license must not be empty".to_owned(),
            ));
        }
        if self.payload_sha256.len() != 64
            || !self
                .payload_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PackError::InvalidManifest(
                "payload_sha256 must be 64 lowercase hex characters".to_owned(),
            ));
        }
        if let Some(entry) = &self.entrypoint {
            let _ = validate_archive_entry_path(entry)?;
        }
        Ok(())
    }
}

fn canonicalize_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

/// Returns `true` when `id` is a safe folder-name pack identifier (`1..=64` ASCII lowercase,
/// digits, `-`, or `.`, never starting with `.` and never containing `..`).
#[must_use]
pub fn is_valid_pack_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// Validates a single ZIP entry path against zip-slip traversal, absolute paths, drive prefixes,
/// UNC paths, NUL bytes, and control characters, returning a clean relative [`PathBuf`].
///
/// # Errors
///
/// Returns [`PackError::UnsafeArchivePath`] if the entry could escape the pack directory.
pub fn validate_archive_entry_path(raw_name: &str) -> Result<PathBuf, PackError> {
    if raw_name.is_empty()
        || raw_name.contains('\0')
        || raw_name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
    }
    if raw_name.starts_with('/') || raw_name.starts_with('\\') {
        return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
    }
    // Reject Windows drive prefixes (`C:\...`, `C:foo`, `\\?\...`) and colon-based ADS paths.
    if raw_name.contains(':') {
        return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
    }
    // Reject backslashes outright so cross-platform archives cannot smuggle Windows separators.
    if raw_name.contains('\\') {
        return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
    }

    let trimmed = raw_name.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
    }

    let mut clean = PathBuf::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
        }
        clean.push(segment);
    }

    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(PackError::UnsafeArchivePath(raw_name.to_owned()));
        }
    }
    Ok(clean)
}

/// Validates a raw 32-byte Ed25519 public key, rejecting `None`, all-zero keys, and forbidden
/// well-known test verifying keys (RFC 8032 section 7.1 TEST 1 and zero-seed test key).
fn resolve_verifying_key(raw_key: Option<&[u8; 32]>) -> Result<VerifyingKey, PackError> {
    let bytes = raw_key.ok_or(PackError::SigningKeyUnavailable)?;
    for forbidden in &FORBIDDEN_TEST_PUBLIC_KEYS {
        if bool::from(bytes.ct_eq(forbidden)) {
            return Err(PackError::ForbiddenTestKey);
        }
    }
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(PackError::InvalidVerifyingKey);
    }
    VerifyingKey::from_bytes(bytes).map_err(|_| PackError::InvalidVerifyingKey)
}

/// Verified `.expack` manifest paired with its authenticated ZIP archive bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPack<'a> {
    /// Verified canonical pack manifest.
    pub manifest: PackManifest,
    /// Exact ZIP payload bytes verified against `manifest.payload_sha256` and `payload_size`.
    pub payload_zip: &'a [u8],
    /// Declared total uncompressed size across all archive entries.
    pub declared_uncompressed_bytes: u64,
}

/// Metadata returned after atomically installing a verified `.expack` into a packs root folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPack {
    /// Verified manifest of the installed pack.
    pub manifest: PackManifest,
    /// Directory where the pack files were atomically installed.
    pub install_dir: PathBuf,
    /// Total decompressed bytes written to disk.
    pub extracted_bytes: u64,
}

/// Verifier and atomic installer for Ed25519-signed `.expack` archives.
///
/// Defaults strictly to [`PACKS_VERIFYING_KEY`] (compiled-in trust anchor, never read from
/// settings files).
#[derive(Debug, Clone)]
pub struct PackVerifier {
    verifying_key: Option<[u8; 32]>,
    max_uncompressed_bytes: u64,
    host_version: SemVer,
    expected_abi_version: u32,
}

impl Default for PackVerifier {
    fn default() -> Self {
        Self::with_compiled_key()
    }
}

impl PackVerifier {
    /// Creates a verifier pinned strictly to the compiled-in [`PACKS_VERIFYING_KEY`].
    #[must_use]
    pub fn with_compiled_key() -> Self {
        Self::new(PACKS_VERIFYING_KEY)
    }

    /// Creates a verifier using an explicit optional 32-byte Ed25519 verifying key.
    ///
    /// Even when a key is supplied explicitly, the forbidden RFC 8032 test public key is still
    /// unconditionally rejected during verification.
    #[must_use]
    pub fn new(verifying_key: Option<[u8; 32]>) -> Self {
        let host_version =
            SemVer::from_str(env!("CARGO_PKG_VERSION")).unwrap_or_else(|_| SemVer::new(0, 1, 0));
        Self {
            verifying_key,
            max_uncompressed_bytes: DEFAULT_MAX_UNCOMPRESSED_BYTES,
            host_version,
            expected_abi_version: CURRENT_PACK_ABI_VERSION,
        }
    }

    /// Sets the maximum total uncompressed byte limit enforced during verification and extraction.
    #[must_use]
    pub const fn with_max_uncompressed_bytes(mut self, max_bytes: u64) -> Self {
        self.max_uncompressed_bytes = max_bytes;
        self
    }

    /// Sets the host application semantic version checked against `min_host_version` /
    /// `max_host_version`.
    #[must_use]
    pub fn with_host_version(mut self, version: SemVer) -> Self {
        self.host_version = version;
        self
    }

    /// Sets the expected pack ABI version checked against `manifest.abi_version`.
    #[must_use]
    pub const fn with_expected_abi(mut self, abi_version: u32) -> Self {
        self.expected_abi_version = abi_version;
        self
    }

    /// Verifies an `.expack` byte buffer in memory without touching the filesystem.
    ///
    /// Checks:
    /// 1. Trust anchor availability and RFC 8032 test-key blocklist.
    /// 2. Container framing (`EXPK`, format version 1, bounded manifest length).
    /// 3. Strict Ed25519 signature verification over raw canonical manifest JSON.
    /// 4. Canonical JSON roundtrip equality (no whitespace or duplicate-key smuggling).
    /// 5. Semver and ABI compatibility.
    /// 6. Exact payload size and constant-time SHA-256 digest match.
    /// 7. ZIP central directory entry path safety (no zip-slip / absolute / drive / symlink)
    ///    and total declared uncompressed size limit.
    ///
    /// # Errors
    ///
    /// Returns a specific [`PackError`] variant on any failed trust, format, digest, ABI, or
    /// archive-safety check.
    pub fn verify_expack<'a>(&self, bytes: &'a [u8]) -> Result<VerifiedPack<'a>, PackError> {
        let key = resolve_verifying_key(self.verifying_key.as_ref())?;

        if bytes.len() < EXPACK_HEADER_LEN {
            return Err(PackError::InvalidContainer(
                "file shorter than .expack header".to_owned(),
            ));
        }
        if &bytes[0..4] != EXPACK_MAGIC {
            return Err(PackError::InvalidContainer(
                "missing EXPK magic header".to_owned(),
            ));
        }
        let format_version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if format_version != EXPACK_FORMAT_VERSION {
            return Err(PackError::InvalidContainer(format!(
                "unsupported .expack format version {format_version}"
            )));
        }

        let sig_bytes = &bytes[6..70];
        let signature =
            Signature::from_slice(sig_bytes).map_err(|_| PackError::InvalidSignature)?;

        let manifest_len =
            u32::from_le_bytes([bytes[70], bytes[71], bytes[72], bytes[73]]) as usize;
        if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
            return Err(PackError::InvalidContainer(format!(
                "manifest length {manifest_len} out of bounds"
            )));
        }
        let manifest_end = EXPACK_HEADER_LEN
            .checked_add(manifest_len)
            .ok_or_else(|| PackError::InvalidContainer("manifest length overflow".to_owned()))?;
        if manifest_end > bytes.len() {
            return Err(PackError::InvalidContainer(
                "truncated manifest payload".to_owned(),
            ));
        }

        let manifest_bytes = &bytes[EXPACK_HEADER_LEN..manifest_end];
        let payload_zip = &bytes[manifest_end..];

        // Verify signature strictly over the exact manifest bytes before trusting parsed JSON.
        key.verify_strict(manifest_bytes, &signature)
            .map_err(|_| PackError::InvalidSignature)?;

        let manifest: PackManifest = serde_json::from_slice(manifest_bytes)
            .map_err(|err| PackError::InvalidManifest(err.to_string()))?;
        manifest.validate()?;

        // Enforce canonical JSON representation (rejects duplicate keys and non-canonical framing).
        let canonical = manifest.canonical_json()?;
        if manifest_bytes != canonical.as_slice() {
            return Err(PackError::NonCanonicalManifest);
        }

        // Check ABI and host semantic version compatibility.
        if manifest.abi_version != self.expected_abi_version {
            return Err(PackError::IncompatibleAbi {
                pack_abi: manifest.abi_version,
                host_abi: self.expected_abi_version,
            });
        }
        let min_host = SemVer::from_str(&manifest.min_host_version)?;
        if self.host_version.cmp_semver(&min_host) == std::cmp::Ordering::Less {
            return Err(PackError::IncompatibleHostVersion {
                host: self.host_version.to_string(),
                constraint: format!(">= {min_host}"),
            });
        }
        if let Some(max_raw) = &manifest.max_host_version {
            let max_host = SemVer::from_str(max_raw)?;
            if self.host_version.cmp_semver(&max_host) == std::cmp::Ordering::Greater {
                return Err(PackError::IncompatibleHostVersion {
                    host: self.host_version.to_string(),
                    constraint: format!("<= {max_host}"),
                });
            }
        }

        // Verify exact payload byte length and constant-time SHA-256 digest.
        let actual_size = payload_zip.len() as u64;
        if actual_size != manifest.payload_size {
            return Err(PackError::SizeMismatch {
                expected: manifest.payload_size,
                actual: actual_size,
            });
        }
        let expected_digest = hex::decode(&manifest.payload_sha256)
            .map_err(|err| PackError::InvalidManifest(err.to_string()))?;
        let actual_digest = Sha256::digest(payload_zip);
        if !bool::from(actual_digest.as_slice().ct_eq(expected_digest.as_slice())) {
            return Err(PackError::DigestMismatch);
        }

        // Audit every ZIP archive entry before extraction.
        let declared_uncompressed_bytes = self.inspect_zip_payload(payload_zip, &manifest)?;

        Ok(VerifiedPack {
            manifest,
            payload_zip,
            declared_uncompressed_bytes,
        })
    }

    /// Verifies and atomically extracts an `.expack` into `packs_root/<manifest.id>`.
    ///
    /// Extraction occurs inside a staging directory and streams every file with a hard byte
    /// counter so zip bombs that lie about declared sizes are caught and cleaned up before any
    /// directory swap occurs.
    ///
    /// # Errors
    ///
    /// Returns [`PackError`] if verification fails, extraction exceeds limits, or I/O fails.
    pub fn install_expack(
        &self,
        bytes: &[u8],
        packs_root: &Path,
    ) -> Result<InstalledPack, PackError> {
        let verified = self.verify_expack(bytes)?;
        fs::create_dir_all(packs_root)?;

        let staging = packs_root.join(format!(
            ".{}.staging-{}",
            verified.manifest.id,
            std::process::id()
        ));
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }

        let extract_result = self.extract_zip_checked(verified.payload_zip, &staging);
        let extracted_bytes = match extract_result {
            Ok(total) => total,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                return Err(err);
            }
        };

        // Write verified canonical manifest into the installed pack directory.
        let canonical_manifest = verified.manifest.canonical_json()?;
        if let Err(err) = fs::write(staging.join("manifest.json"), canonical_manifest) {
            let _ = fs::remove_dir_all(&staging);
            return Err(err.into());
        }

        let target = packs_root.join(&verified.manifest.id);
        let backup = packs_root.join(format!(
            ".{}.old-{}",
            verified.manifest.id,
            std::process::id()
        ));
        if backup.exists() {
            let _ = fs::remove_dir_all(&backup);
        }
        if target.exists() {
            fs::rename(&target, &backup)?;
        }
        if let Err(err) = fs::rename(&staging, &target) {
            let _ = fs::remove_dir_all(&staging);
            if backup.exists() {
                let _ = fs::rename(&backup, &target);
            }
            return Err(err.into());
        }
        if backup.exists() {
            let _ = fs::remove_dir_all(&backup);
        }

        Ok(InstalledPack {
            manifest: verified.manifest,
            install_dir: target,
            extracted_bytes,
        })
    }

    fn inspect_zip_payload(
        &self,
        payload_zip: &[u8],
        manifest: &PackManifest,
    ) -> Result<u64, PackError> {
        let mut archive = zip::ZipArchive::new(Cursor::new(payload_zip))
            .map_err(|err| PackError::ZipError(err.to_string()))?;
        if archive.len() > MAX_ARCHIVE_ENTRIES {
            return Err(PackError::ZipError(format!(
                "archive contains {} entries, exceeding limit {MAX_ARCHIVE_ENTRIES}",
                archive.len()
            )));
        }

        let mut total_uncompressed: u64 = 0;
        let mut found_entrypoint = manifest.entrypoint.is_none();

        for idx in 0..archive.len() {
            let file = archive
                .by_index_raw(idx)
                .map_err(|err| PackError::ZipError(err.to_string()))?;
            let raw_name = file
                .name()
                .map_err(|err| PackError::ZipError(err.to_string()))?;
            let clean_rel = validate_archive_entry_path(raw_name.as_ref())?;
            if file.enclosed_name().is_none() {
                return Err(PackError::UnsafeArchivePath(raw_name.into_owned()));
            }
            // Reject Unix symlinks (mode 0o120000) so extracted archives cannot point outside root.
            if file
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170_000) == 0o120_000)
            {
                return Err(PackError::UnsafeArchivePath(format!(
                    "symlink entry forbidden: {}",
                    raw_name
                )));
            }
            total_uncompressed = total_uncompressed.checked_add(file.size()).ok_or(
                PackError::UncompressedSizeLimitExceeded {
                    limit: self.max_uncompressed_bytes,
                },
            )?;
            if total_uncompressed > self.max_uncompressed_bytes {
                return Err(PackError::UncompressedSizeLimitExceeded {
                    limit: self.max_uncompressed_bytes,
                });
            }
            if let Some(ep) = &manifest.entrypoint
                && clean_rel == Path::new(ep)
                && !file.is_dir()
            {
                found_entrypoint = true;
            }
        }

        if !found_entrypoint {
            return Err(PackError::InvalidManifest(format!(
                "declared entrypoint `{}` not found in archive",
                manifest.entrypoint.as_deref().unwrap_or_default()
            )));
        }
        Ok(total_uncompressed)
    }

    fn extract_zip_checked(&self, payload_zip: &[u8], staging: &Path) -> Result<u64, PackError> {
        fs::create_dir_all(staging)?;
        let mut archive = zip::ZipArchive::new(Cursor::new(payload_zip))
            .map_err(|err| PackError::ZipError(err.to_string()))?;
        let mut total_written: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];

        for idx in 0..archive.len() {
            let mut file = archive
                .by_index(idx)
                .map_err(|err| PackError::ZipError(err.to_string()))?;
            let raw_name = file
                .name()
                .map_err(|err| PackError::ZipError(err.to_string()))?
                .into_owned();
            let clean_rel = validate_archive_entry_path(&raw_name)?;
            if file.enclosed_name().is_none() {
                return Err(PackError::UnsafeArchivePath(raw_name));
            }
            if file
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170_000) == 0o120_000)
            {
                return Err(PackError::UnsafeArchivePath(raw_name));
            }

            let dest = staging.join(clean_rel);
            if file.is_dir() {
                fs::create_dir_all(&dest)?;
                continue;
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&dest)?;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total_written = total_written.checked_add(n as u64).ok_or(
                    PackError::UncompressedSizeLimitExceeded {
                        limit: self.max_uncompressed_bytes,
                    },
                )?;
                if total_written > self.max_uncompressed_bytes {
                    return Err(PackError::UncompressedSizeLimitExceeded {
                        limit: self.max_uncompressed_bytes,
                    });
                }
                out.write_all(&buf[..n])?;
            }
        }

        Ok(total_written)
    }
}

/// Builds and signs a canonical `.expack` container from `manifest` and `payload_zip`.
///
/// Updates `manifest.payload_size` and `manifest.payload_sha256` from `payload_zip`, validates
/// the manifest, encodes canonical JSON, signs the canonical JSON bytes with `signing_key`, and
/// writes the `EXPK` binary container.
///
/// # Errors
///
/// Returns [`PackError`] if `manifest` fails validation or exceeds [`MAX_MANIFEST_BYTES`].
pub fn build_signed_expack(
    manifest: &mut PackManifest,
    payload_zip: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>, PackError> {
    manifest.payload_size = payload_zip.len() as u64;
    manifest.payload_sha256 = hex::encode(Sha256::digest(payload_zip));
    manifest.validate()?;

    let manifest_bytes = manifest.canonical_json()?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(PackError::InvalidContainer(
            "canonical manifest exceeds maximum size".to_owned(),
        ));
    }

    let signature = signing_key.sign(&manifest_bytes).to_bytes();
    let manifest_len_u32 = u32::try_from(manifest_bytes.len())
        .map_err(|_| PackError::InvalidContainer("manifest length overflow".to_owned()))?;

    let mut out = Vec::with_capacity(EXPACK_HEADER_LEN + manifest_bytes.len() + payload_zip.len());
    out.extend_from_slice(EXPACK_MAGIC);
    out.extend_from_slice(&EXPACK_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&signature);
    out.extend_from_slice(&manifest_len_u32.to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(payload_zip);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_archive_entry_paths_strictly() {
        assert_eq!(
            validate_archive_entry_path("bin/worker.exe").expect("valid"),
            PathBuf::from("bin/worker.exe")
        );
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "\\windows\\system32\\cmd.exe",
            "../escape.txt",
            "a/../../escape.txt",
            "C:/evil.txt",
            "C:evil.txt",
            "a\\b.txt",
            "dir/./file.txt",
        ] {
            assert!(
                matches!(
                    validate_archive_entry_path(bad),
                    Err(PackError::UnsafeArchivePath(_))
                ),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn parses_and_orders_semver() {
        let v1 = SemVer::from_str("0.1.0").expect("v1");
        let v2 = SemVer::from_str("0.2.0-beta.1").expect("v2");
        let v3 = SemVer::from_str("0.2.0").expect("v3");
        assert_eq!(v1.cmp_semver(&v2), std::cmp::Ordering::Less);
        assert_eq!(v2.cmp_semver(&v3), std::cmp::Ordering::Less);
        assert!(SemVer::from_str("01.2.3").is_err());
        assert!(SemVer::from_str("1.2").is_err());
    }
}
