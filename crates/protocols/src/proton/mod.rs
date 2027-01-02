//! In-process bridgeless Proton Direct protocol adapter.
//!
//! Implements a pure-Rust port of the MIT-licensed SRP-6a authentication handshake with
//! OpenPGP clearsigned modulus verification + Miller-Rabin safe-prime checks, honest client
//! identification headers (`x-pm-appversion`), explicit Free-tier entitlement enforcement,
//! visible HTTP `9001` Human Verification handoff, authenticated Argon2id/PBKDF2 PGP key-slot
//! unlocking, hybrid X25519 + XChaCha20-Poly1305 message encryption/decryption, and `/mail/v4`
//! + `/core/v4/events` incremental synchronization.

pub mod auth;
pub mod keyring;
pub mod mail_api;
pub mod openpgp_keyring;
pub mod srp;

use thiserror::Error;

/// Default Proton Mail API root URL.
pub const DEFAULT_PROTON_API_BASE: &str = "https://mail-api.proton.me";

/// Official Proton API third-party `x-pm-appversion` identifier matching `ProtonMail/go-proton-api`.
///
/// EcclesiaMail NEVER spoofs `web-mail` headers or bypasses account entitlements; `"Other"` is
/// Proton's own documented platform identifier for independent API clients (resolving error 2064).
pub const PROTON_APP_VERSION: &str = "Other";

/// Proton API error code indicating interactive Human Verification is required.
pub const PROTON_CODE_HUMAN_VERIFICATION: u32 = 9001;

/// Proton API error code indicating third-party client entitlement is unavailable on Free plans.
pub const PROTON_CODE_ENTITLEMENT_REQUIRED: u32 = 86005;

/// Typed errors specific to the in-process Proton Direct adapter.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProtonError {
    /// Server-supplied PGP modulus failed signature/format, fingerprint, or 2048-bit safe-prime verification.
    #[error("invalid 2048-bit SRP modulus: {0}")]
    InvalidModulus(String),

    /// SRP-6a key derivation, bcrypt hashing, or ephemeral parameter validation failed.
    #[error("SRP-6a handshake error: {0}")]
    Srp(String),

    /// Server SRP proof did not match client's expected proof (possible MITM or wrong password).
    #[error("SRP-6a server proof verification failed")]
    ServerProofMismatch,

    /// Account lacks paid third-party client entitlement (e.g., Free-tier Proton account).
    #[error("paid Proton Mail entitlement required: {message}")]
    EntitlementRequired {
        /// Clear explanation surfaced to the user.
        message: String,
        /// Minimum plan name required for direct client access.
        required_plan: String,
    },

    /// Server returned HTTP code `9001` requiring visible user Human Verification.
    #[error("human verification required via {verification_url} (token_type={token_type})")]
    HumanVerificationRequired {
        /// Official visible verification URL to present directly to the user.
        verification_url: String,
        /// Challenge token type returned by the server (e.g., `"captcha"`, `"sms"`, `"email"`).
        token_type: String,
        /// Challenge token value passed back after the user completes verification.
        verification_token: String,
        /// Supported challenge methods reported by the server.
        methods: Vec<String>,
    },

    /// Account requires a second-factor TOTP code via `/auth/v4/2fa`.
    #[error("two-factor authentication (TOTP) required")]
    TwoFactorRequired,

    /// Login credentials or session token were rejected.
    #[error("proton authentication failed: {0}")]
    AuthenticationFailed(String),

    /// User or address PGP keyring is locked or passphrase/AEAD decryption failed.
    #[error("proton PGP keyring locked: {0}")]
    KeyringLocked(String),

    /// Proton REST API returned a non-1000 application error code.
    #[error("proton api error {code}: {message}")]
    ApiError {
        /// Numeric Proton API status code.
        code: u32,
        /// Server-supplied diagnostic message.
        message: String,
    },

    /// Wire JSON or PGP armor parsing error.
    #[error("proton parse error: {0}")]
    Parse(String),

    /// Underlying HTTPS transport error.
    #[error("proton transport error: {0}")]
    Transport(String),
}

impl ProtonError {
    /// Returns `true` when Proton rejected an expired or invalidated session token (`401` or
    /// authentication failure) so callers can trigger an automatic `/auth/v4/refresh` retry.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        match self {
            Self::ApiError { code: 401, .. } | Self::AuthenticationFailed(_) => true,
            Self::ApiError { message, .. } => {
                let lower = message.to_ascii_lowercase();
                lower.contains("invalid access token")
                    || lower.contains("invalid refresh token")
                    || (lower.contains("session")
                        && (lower.contains("expired") || lower.contains("invalid")))
            }
            _ => false,
        }
    }
}

/// Convenience result alias for Proton Direct operations.
pub type ProtonResult<T> = Result<T, ProtonError>;

pub use auth::{ProtonAuthClient, ProtonAuthInfo, ProtonSession, compute_totp_sha1};
pub use keyring::{
    AddressKeyRecord, EncryptedProtonPackage, KeySlotKdf, ProtonKeyring, UnlockedKeyHandle,
    UserKeyRecord, seal_address_key_for_user, seal_user_key_record,
};
pub use mail_api::{ProtonDirectAdapter, ProtonDirectConfig, ProtonEventBatch};
pub use openpgp_keyring::{
    ProtonApiAddress, ProtonApiKey, ProtonApiKeySalt, ProtonOpenPgpKeyring,
    ProtonRecipientKeyLookup, UnlockedProtonAddress, assemble_proton_rfc5322,
    parse_proton_addresses_response, parse_proton_key_salts_response,
    parse_proton_recipient_keys_response, parse_proton_user_keys_response,
};
pub use srp::{
    PinnedModulusKey, SrpProofs, SrpVerifier, build_clearsigned_modulus_ed25519,
    compute_srp_proofs, compute_srp_proofs_with_keys, compute_srp_verifier,
    compute_srp_verifier_with_keys, derive_proton_salted_key_passphrase,
    extract_and_verify_modulus, extract_and_verify_modulus_with_keys, is_probable_safe_prime_2048,
    openpgp_crc24, rfc5054_2048_safe_prime_le, verify_server_proof,
};
