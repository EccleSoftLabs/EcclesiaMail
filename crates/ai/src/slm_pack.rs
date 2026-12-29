//! Signed `local-slm.expack` lifecycle manager enforcing the `>= 16 GiB` desktop RAM gate
//! and deterministic 30-second idle auto-unload.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum host physical memory required to load a 4-bit local SLM pack (`16 GiB`).
pub const MIN_DESKTOP_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Default idle timeout after which loaded model weights are unloaded (`30 seconds`).
pub const DEFAULT_IDLE_UNLOAD_MS: u64 = 30_000;

/// Descriptor of an Ed25519-verified `local-slm.expack` bundle ready for on-demand loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSlmPack {
    /// Pack identifier (for example `"local-slm-q4"`).
    pub pack_id: String,
    /// Pack semantic version.
    pub version: String,
    /// Verified 64-character lowercase SHA-256 hex digest of the pack payload.
    pub verified_sha256_hex: String,
    /// Path to the verified weight file on disk.
    pub weights_path: PathBuf,
    /// Estimated resident memory footprint when loaded in bytes.
    pub estimated_ram_bytes: u64,
}

/// Current lifecycle state of [`SlmPackManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlmState {
    /// Model weights are unloaded (`0` bytes resident).
    Unloaded,
    /// Model weights are loaded and ready for inference.
    Loaded {
        /// Identifier of the loaded pack.
        pack_id: String,
        /// Resident footprint in bytes.
        resident_bytes: u64,
        /// Monotonic timestamp (ms) of the last inference or load.
        last_used_ms: u64,
    },
}

/// Errors returned when validating or loading a local SLM pack.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SlmError {
    /// Host machine has less than the 16 GiB RAM required for local SLM weights.
    #[error(
        "insufficient desktop RAM for local SLM pack: {available_bytes} bytes available, {required_bytes} bytes required"
    )]
    InsufficientSystemRam {
        /// Host physical RAM in bytes.
        available_bytes: u64,
        /// Required minimum RAM in bytes.
        required_bytes: u64,
    },
    /// Pack metadata is missing a valid 64-hex-char SHA-256 verification digest.
    #[error("refusing to load unverified SLM pack `{0}`")]
    UnverifiedPack(String),
    /// Inference attempted before a pack was loaded or after idle eviction.
    #[error("no local SLM pack is currently loaded")]
    NotLoaded,
}

/// Manages on-demand loading and 30-second idle eviction of signed `local-slm.expack` bundles.
#[derive(Debug, Clone)]
pub struct SlmPackManager {
    host_ram_bytes: u64,
    idle_unload_ms: u64,
    state: SlmState,
}

impl SlmPackManager {
    /// Creates a lifecycle manager for a host reporting `host_ram_bytes` of physical RAM.
    #[must_use]
    pub const fn new(host_ram_bytes: u64) -> Self {
        Self {
            host_ram_bytes,
            idle_unload_ms: DEFAULT_IDLE_UNLOAD_MS,
            state: SlmState::Unloaded,
        }
    }

    /// Overrides the idle eviction timeout in milliseconds.
    #[must_use]
    pub const fn with_idle_timeout_ms(mut self, idle_unload_ms: u64) -> Self {
        self.idle_unload_ms = idle_unload_ms;
        self
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> &SlmState {
        &self.state
    }

    /// Returns the currently resident model bytes (`0` when unloaded).
    #[must_use]
    pub const fn resident_bytes(&self) -> u64 {
        match self.state {
            SlmState::Unloaded => 0,
            SlmState::Loaded { resident_bytes, .. } => resident_bytes,
        }
    }

    /// Loads a verified local SLM pack if the host satisfies the `>= 16 GiB` desktop RAM gate.
    ///
    /// # Errors
    /// Returns [`SlmError::InsufficientSystemRam`] below 16 GiB or [`SlmError::UnverifiedPack`]
    /// if the SHA-256 digest is malformed.
    pub fn load(&mut self, pack: &VerifiedSlmPack, now_ms: u64) -> Result<(), SlmError> {
        if self.host_ram_bytes < MIN_DESKTOP_RAM_BYTES {
            return Err(SlmError::InsufficientSystemRam {
                available_bytes: self.host_ram_bytes,
                required_bytes: MIN_DESKTOP_RAM_BYTES,
            });
        }
        if !is_valid_sha256_hex(&pack.verified_sha256_hex) || pack.pack_id.trim().is_empty() {
            return Err(SlmError::UnverifiedPack(pack.pack_id.clone()));
        }

        self.state = SlmState::Loaded {
            pack_id: pack.pack_id.clone(),
            resident_bytes: pack.estimated_ram_bytes,
            last_used_ms: now_ms,
        };
        Ok(())
    }

    /// Records model activity at `now_ms`, refreshing the 30-second idle countdown.
    ///
    /// # Errors
    /// Returns [`SlmError::NotLoaded`] if no pack is currently resident.
    pub fn touch(&mut self, now_ms: u64) -> Result<(), SlmError> {
        match &mut self.state {
            SlmState::Loaded { last_used_ms, .. } => {
                *last_used_ms = now_ms;
                Ok(())
            }
            SlmState::Unloaded => Err(SlmError::NotLoaded),
        }
    }

    /// Checks idle time at `now_ms` and unloads the pack if `elapsed >= idle_unload_ms`.
    /// Returns `true` if a loaded pack was evicted.
    pub fn evict_if_idle(&mut self, now_ms: u64) -> bool {
        let should_unload = match self.state {
            SlmState::Loaded { last_used_ms, .. } => {
                now_ms.saturating_sub(last_used_ms) >= self.idle_unload_ms
            }
            SlmState::Unloaded => false,
        };
        if should_unload {
            self.state = SlmState::Unloaded;
            true
        } else {
            false
        }
    }

    /// Explicitly unloads any resident model weights immediately.
    pub fn unload(&mut self) {
        self.state = SlmState::Unloaded;
    }
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
