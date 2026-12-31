//! OpenPGP Autocrypt 1.1, Web Key Directory (WKD), OpenPGP packet inspection,
//! S/MIME detached signature verification, and RFC 5652 / RFC 8551 DER ASN.1 CMS `SignedData`
//! parsing, serialization, signing, and verification with certificate trust-state evaluation.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey, Verifier as _,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Errors returned while parsing OpenPGP/Autocrypt/WKD data or processing S/MIME envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CryptoMessageError {
    /// Email address is missing a valid local-part or domain.
    #[error("invalid email address: {0}")]
    InvalidEmailAddress(String),
    /// Autocrypt header is malformed or missing mandatory attributes.
    #[error("invalid autocrypt header: {0}")]
    InvalidAutocryptHeader(String),
    /// Base64 decoding failed on key or signature material.
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),
    /// Binary OpenPGP packet framing is truncated or invalid.
    #[error("invalid openpgp packet framing: {0}")]
    InvalidOpenPgpPacket(String),
    /// Cryptographic key bytes are malformed for the declared algorithm.
    #[error("invalid cryptographic key: {0}")]
    InvalidKeyMaterial(String),
    /// Cryptographic signature bytes are malformed.
    #[error("invalid signature encoding: {0}")]
    InvalidSignatureEncoding(String),
    /// ASN.1 DER CMS or X.509 structure is truncated, non-canonical, or invalid.
    #[error("invalid ASN.1 DER CMS structure: {0}")]
    InvalidDerEncoding(String),
    /// CMS structure uses an unsupported digest, public key, or signature OID.
    #[error("unsupported CMS algorithm OID: {0}")]
    UnsupportedCmsAlgorithm(String),
    /// Generic OpenPGP armor, key, or message structure error.
    #[error("invalid cryptographic format: {0}")]
    InvalidFormat(String),
    /// Cryptographic decryption, key unlock, or signature verification failed.
    #[error("cryptographic verification or decryption failed: {0}")]
    VerificationFailed(String),
}

/// Autocrypt 1.1 `prefer-encrypt` header preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutocryptPreferEncrypt {
    /// Default Autocrypt state (`nopreference`).
    #[default]
    NoPreference,
    /// Sender prefers automatic opportunistic encryption (`mutual`).
    Mutual,
}

impl AutocryptPreferEncrypt {
    /// Returns the wire-format attribute value defined by Autocrypt 1.1.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::NoPreference => "nopreference",
            Self::Mutual => "mutual",
        }
    }
}

/// Parsed Autocrypt 1.1 email header (`Autocrypt: addr=...; prefer-encrypt=...; keydata=...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutocryptHeader {
    /// Email address advertised by the header.
    pub addr: String,
    /// Opportunistic encryption preference.
    pub prefer_encrypt: AutocryptPreferEncrypt,
    /// Decoded raw OpenPGP transferable public key packet bytes.
    pub keydata: Vec<u8>,
}

/// Web Key Directory (WKD) HTTPS endpoints computed from an email address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WkdUris {
    /// 32-character z-base-32 SHA-1 hash of the lowercased local-part.
    pub zbase32_hash: String,
    /// Advanced method URI (`https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/...`).
    pub advanced_uri: String,
    /// Direct method URI (`https://<domain>/.well-known/openpgpkey/hu/...`).
    pub direct_uri: String,
}

/// Structural summary extracted from a binary OpenPGP public key packet stream (RFC 4880 / 9580).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPgpPacketSummary {
    /// OpenPGP public-key version (`4` for RFC 4880, `6` for RFC 9580).
    pub primary_key_version: u8,
    /// Public-key algorithm ID byte (for example `22` EdDSA legacy, `27` Ed25519 RFC 9580, `1` RSA).
    pub primary_algorithm_id: u8,
    /// Primary key creation Unix timestamp in seconds.
    pub creation_timestamp: u32,
    /// Lowercase hexadecimal primary key fingerprint (SHA-1 for v4, SHA-256 for v6).
    pub fingerprint_hex: String,
    /// Ordered list of OpenPGP packet tag numbers encountered in the stream.
    pub packet_tags: Vec<u8>,
    /// Extracted UTF-8 User ID strings (packet tag 13).
    pub user_ids: Vec<String>,
}

/// Parses an Autocrypt 1.1 header value per Section 2.1 of the Autocrypt specification.
///
/// Unknown attributes prefixed with `_` are ignored as non-critical; unknown attributes
/// without `_` are rejected as critical extensions.
///
/// # Errors
///
/// Returns [`CryptoMessageError::InvalidAutocryptHeader`] or [`CryptoMessageError::InvalidBase64`]
/// if required `addr`/`keydata` attributes are missing, duplicated, or malformed.
pub fn parse_autocrypt_header(
    raw_header_value: &str,
) -> Result<AutocryptHeader, CryptoMessageError> {
    let mut addr: Option<String> = None;
    let mut prefer_encrypt: Option<AutocryptPreferEncrypt> = None;
    let mut keydata_b64: Option<String> = None;

    for part in raw_header_value.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(CryptoMessageError::InvalidAutocryptHeader(format!(
                "missing '=' in attribute: {trimmed}"
            )));
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();

        match key.as_str() {
            "addr" => {
                if addr.is_some() {
                    return Err(CryptoMessageError::InvalidAutocryptHeader(
                        "duplicate addr attribute".to_owned(),
                    ));
                }
                if !val.contains('@') {
                    return Err(CryptoMessageError::InvalidAutocryptHeader(
                        "addr attribute is not an email address".to_owned(),
                    ));
                }
                addr = Some(val.to_owned());
            }
            "prefer-encrypt" => {
                if prefer_encrypt.is_some() {
                    return Err(CryptoMessageError::InvalidAutocryptHeader(
                        "duplicate prefer-encrypt attribute".to_owned(),
                    ));
                }
                let parsed = match val.to_ascii_lowercase().as_str() {
                    "nopreference" => AutocryptPreferEncrypt::NoPreference,
                    "mutual" => AutocryptPreferEncrypt::Mutual,
                    other => {
                        return Err(CryptoMessageError::InvalidAutocryptHeader(format!(
                            "unknown prefer-encrypt value: {other}"
                        )));
                    }
                };
                prefer_encrypt = Some(parsed);
            }
            "keydata" => {
                if keydata_b64.is_some() {
                    return Err(CryptoMessageError::InvalidAutocryptHeader(
                        "duplicate keydata attribute".to_owned(),
                    ));
                }
                let compact: String = val.chars().filter(|c| !c.is_whitespace()).collect();
                keydata_b64 = Some(compact);
            }
            other if other.starts_with('_') => {
                // Non-critical extension attribute ignored per Autocrypt 1.1.
            }
            other => {
                return Err(CryptoMessageError::InvalidAutocryptHeader(format!(
                    "unsupported critical attribute: {other}"
                )));
            }
        }
    }

    let addr = addr.ok_or_else(|| {
        CryptoMessageError::InvalidAutocryptHeader("missing required addr attribute".to_owned())
    })?;
    let keydata_b64 = keydata_b64.ok_or_else(|| {
        CryptoMessageError::InvalidAutocryptHeader("missing required keydata attribute".to_owned())
    })?;

    let keydata = BASE64_STANDARD
        .decode(keydata_b64.as_bytes())
        .map_err(|e| CryptoMessageError::InvalidBase64(e.to_string()))?;
    if keydata.is_empty() || (keydata[0] & 0x80) == 0 {
        return Err(CryptoMessageError::InvalidAutocryptHeader(
            "keydata does not begin with a valid OpenPGP packet header".to_owned(),
        ));
    }

    Ok(AutocryptHeader {
        addr,
        prefer_encrypt: prefer_encrypt.unwrap_or(AutocryptPreferEncrypt::NoPreference),
        keydata,
    })
}

/// Formats an [`AutocryptHeader`] into a folded RFC 5322 `Autocrypt` header value.
#[must_use]
pub fn format_autocrypt_header(header: &AutocryptHeader) -> String {
    let encoded = BASE64_STANDARD.encode(&header.keydata);
    let mut out = format!(
        "addr={}; prefer-encrypt={}; keydata=",
        header.addr.trim(),
        header.prefer_encrypt.as_wire_str()
    );
    for chunk in encoded.as_bytes().chunks(72) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str("\r\n ");
            out.push_str(line);
        }
    }
    out
}

/// Computes the 32-character z-base-32 SHA-1 hash of an email local-part per the OpenPGP WKD spec.
#[must_use]
pub fn compute_wkd_hash(local_part: &str) -> String {
    let lower = local_part.to_lowercase();
    let digest = Sha1::digest(lower.as_bytes());
    zbase32_encode(&digest)
}

/// Computes both Advanced and Direct OpenPGP Web Key Directory (WKD) URIs for `email`.
///
/// # Errors
///
/// Returns [`CryptoMessageError::InvalidEmailAddress`] if `email` lacks a valid `local@domain`.
pub fn compute_wkd_uris(email: &str) -> Result<WkdUris, CryptoMessageError> {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(CryptoMessageError::InvalidEmailAddress(email.to_owned()));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(CryptoMessageError::InvalidEmailAddress(email.to_owned()));
    }
    let domain_lower = domain.to_ascii_lowercase();
    let hash = compute_wkd_hash(local);
    let encoded_local = percent_encode_query_value(local);

    let advanced_uri = format!(
        "https://openpgpkey.{domain_lower}/.well-known/openpgpkey/{domain_lower}/hu/{hash}?l={encoded_local}"
    );
    let direct_uri =
        format!("https://{domain_lower}/.well-known/openpgpkey/hu/{hash}?l={encoded_local}");

    Ok(WkdUris {
        zbase32_hash: hash,
        advanced_uri,
        direct_uri,
    })
}

/// Parses OpenPGP binary packets (RFC 4880 / RFC 9580) to inspect primary key metadata and
/// compute the standard v4 (SHA-1) or v6 (SHA-256) fingerprint.
///
/// # Errors
///
/// Returns [`CryptoMessageError::InvalidOpenPgpPacket`] if packet framing is invalid or no
/// primary public key packet (tag 6) is present.
pub fn inspect_openpgp_key_packets(
    bytes: &[u8],
) -> Result<OpenPgpPacketSummary, CryptoMessageError> {
    if bytes.is_empty() {
        return Err(CryptoMessageError::InvalidOpenPgpPacket(
            "empty OpenPGP key stream".to_owned(),
        ));
    }

    let mut pos = 0usize;
    let mut packet_tags = Vec::new();
    let mut user_ids = Vec::new();
    let mut primary_info: Option<(u8, u8, u32, String)> = None;

    while pos < bytes.len() {
        let header = bytes[pos];
        if (header & 0x80) == 0 {
            return Err(CryptoMessageError::InvalidOpenPgpPacket(
                "packet header missing mandatory MSB".to_owned(),
            ));
        }
        pos += 1;

        let (tag, body_len) = if (header & 0x40) != 0 {
            // New-format packet (RFC 4880 §4.2.2 / RFC 9580 §4.2)
            let tag = header & 0x3f;
            let len = read_new_format_length(bytes, &mut pos)?;
            (tag, len)
        } else {
            // Old-format packet (RFC 4880 §4.2.1)
            let tag = (header >> 2) & 0x0f;
            let len_type = header & 0x03;
            let len = read_old_format_length(bytes, &mut pos, len_type)?;
            (tag, len)
        };

        let end = pos
            .checked_add(body_len)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| {
                CryptoMessageError::InvalidOpenPgpPacket("packet length exceeds buffer".to_owned())
            })?;
        let body = &bytes[pos..end];
        pos = end;

        packet_tags.push(tag);

        if tag == 6 && primary_info.is_none() {
            primary_info = Some(parse_public_key_packet(body)?);
        } else if tag == 13
            && let Ok(uid) = std::str::from_utf8(body)
        {
            user_ids.push(uid.to_owned());
        }
    }

    let (version, algo, created, fingerprint_hex) = primary_info.ok_or_else(|| {
        CryptoMessageError::InvalidOpenPgpPacket(
            "missing primary public-key packet (tag 6)".to_owned(),
        )
    })?;

    Ok(OpenPgpPacketSummary {
        primary_key_version: version,
        primary_algorithm_id: algo,
        creation_timestamp: created,
        fingerprint_hex,
        packet_tags,
        user_ids,
    })
}

fn read_new_format_length(bytes: &[u8], pos: &mut usize) -> Result<usize, CryptoMessageError> {
    let first = *bytes
        .get(*pos)
        .ok_or_else(|| CryptoMessageError::InvalidOpenPgpPacket("truncated length".to_owned()))?;
    *pos += 1;
    if first < 192 {
        Ok(usize::from(first))
    } else if first < 224 {
        let second = *bytes.get(*pos).ok_or_else(|| {
            CryptoMessageError::InvalidOpenPgpPacket("truncated two-octet length".to_owned())
        })?;
        *pos += 1;
        Ok(((usize::from(first) - 192) << 8) + usize::from(second) + 192)
    } else if first == 255 {
        let slice = bytes.get(*pos..*pos + 4).ok_or_else(|| {
            CryptoMessageError::InvalidOpenPgpPacket("truncated five-octet length".to_owned())
        })?;
        *pos += 4;
        let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
        usize::try_from(len)
            .map_err(|_| CryptoMessageError::InvalidOpenPgpPacket("length overflow".to_owned()))
    } else {
        Err(CryptoMessageError::InvalidOpenPgpPacket(
            "partial-body-length packets not supported in key material".to_owned(),
        ))
    }
}

fn read_old_format_length(
    bytes: &[u8],
    pos: &mut usize,
    len_type: u8,
) -> Result<usize, CryptoMessageError> {
    match len_type {
        0 => {
            let len = *bytes.get(*pos).ok_or_else(|| {
                CryptoMessageError::InvalidOpenPgpPacket("truncated 1-byte length".to_owned())
            })?;
            *pos += 1;
            Ok(usize::from(len))
        }
        1 => {
            let slice = bytes.get(*pos..*pos + 2).ok_or_else(|| {
                CryptoMessageError::InvalidOpenPgpPacket("truncated 2-byte length".to_owned())
            })?;
            *pos += 2;
            Ok(usize::from(u16::from_be_bytes([slice[0], slice[1]])))
        }
        2 => {
            let slice = bytes.get(*pos..*pos + 4).ok_or_else(|| {
                CryptoMessageError::InvalidOpenPgpPacket("truncated 4-byte length".to_owned())
            })?;
            *pos += 4;
            let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            usize::try_from(len)
                .map_err(|_| CryptoMessageError::InvalidOpenPgpPacket("length overflow".to_owned()))
        }
        _ => Ok(bytes.len().saturating_sub(*pos)),
    }
}

fn parse_public_key_packet(body: &[u8]) -> Result<(u8, u8, u32, String), CryptoMessageError> {
    if body.len() < 6 {
        return Err(CryptoMessageError::InvalidOpenPgpPacket(
            "public-key packet too short".to_owned(),
        ));
    }
    let version = body[0];
    let created = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
    let algo = body[5];

    let fingerprint_hex = match version {
        4 => {
            // RFC 4880 §12.2: SHA-1(0x99 || len_u16_be || packet_body)
            let len_u16 = u16::try_from(body.len()).map_err(|_| {
                CryptoMessageError::InvalidOpenPgpPacket(
                    "v4 public-key packet > 65535 bytes".to_owned(),
                )
            })?;
            let mut hasher = Sha1::new();
            hasher.update([0x99]);
            hasher.update(len_u16.to_be_bytes());
            hasher.update(body);
            hex_lower(&hasher.finalize())
        }
        6 => {
            // RFC 9580 §5.5.4: SHA-256(0x9B || len_u32_be || packet_body)
            let len_u32 = u32::try_from(body.len()).map_err(|_| {
                CryptoMessageError::InvalidOpenPgpPacket("v6 public-key packet overflow".to_owned())
            })?;
            let mut hasher = Sha256::new();
            hasher.update([0x9b]);
            hasher.update(len_u32.to_be_bytes());
            hasher.update(body);
            hex_lower(&hasher.finalize())
        }
        other => {
            return Err(CryptoMessageError::InvalidOpenPgpPacket(format!(
                "unsupported OpenPGP key version: {other}"
            )));
        }
    };

    Ok((version, algo, created, fingerprint_hex))
}

/// Asymmetric signature algorithm supported for S/MIME detached envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmimeAlgorithm {
    /// RFC 8410 / RFC 8551 CMS Ed25519 signature.
    Ed25519,
    /// RFC 8551 CMS ECDSA over NIST P-256 with SHA-256.
    EcdsaP256Sha256,
}

/// Signer certificate metadata bound to an S/MIME detached signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateIdentity {
    /// SHA-256 fingerprint of the signer's certificate / public key identity.
    pub fingerprint_sha256: [u8; 32],
    /// Subject Common Name (`CN`).
    pub subject_cn: String,
    /// Subject Alternative Name (`rfc822Name`) email addresses bound to the certificate.
    pub subject_emails: Vec<String>,
    /// Issuer Common Name (`CN`).
    pub issuer_cn: String,
    /// Certificate validity start (Unix seconds).
    pub not_before_unix: i64,
    /// Certificate validity end (Unix seconds).
    pub not_after_unix: i64,
    /// Asymmetric signature algorithm of `public_key_bytes`.
    pub algorithm: SmimeAlgorithm,
    /// Raw public key bytes (32-byte Ed25519 verifying key or SEC1 P-256 public key).
    pub public_key_bytes: Vec<u8>,
}

/// Evaluated trust status of a verified S/MIME signer certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateTrustState {
    /// Signature is cryptographically valid, within validity dates, matches sender, and trusted.
    TrustedVerified,
    /// Signature is cryptographically valid and matches sender, but certificate is not in trust store.
    UntrustedSelfSigned,
    /// Certificate has passed `not_after_unix`.
    Expired,
    /// Certificate is not yet valid (`now < not_before_unix`).
    NotYetValid,
    /// Certificate does not authorize the message's `From` email address.
    EmailMismatch,
    /// Certificate fingerprint appears on the local revocation list.
    Revoked,
    /// Cryptographic signature over the canonicalized MIME payload failed verification.
    InvalidSignature,
}

/// S/MIME detached signature envelope (`multipart/signed`) carrying signer certificate metadata
/// and signature bytes over a CRLF-canonicalized MIME entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmimeDetachedEnvelope {
    /// Signature algorithm used.
    pub algorithm: SmimeAlgorithm,
    /// Signer certificate identity.
    pub signer: CertificateIdentity,
    /// Raw signature bytes (64-byte Ed25519 or 64-byte fixed-size P-256 signature).
    pub signature: Vec<u8>,
    /// Claimed signing timestamp in Unix seconds.
    pub signing_time_unix: i64,
}

/// Detailed verification report emitted by [`verify_detached_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmimeVerificationResult {
    /// Whether the underlying asymmetric signature verified over the canonicalized MIME bytes.
    pub signature_valid: bool,
    /// Overall certificate and identity trust classification.
    pub trust_state: CertificateTrustState,
    /// SHA-256 digest of the canonicalized payload bytes.
    pub payload_sha256: [u8; 32],
    /// Signer certificate fingerprint.
    pub signer_fingerprint_sha256: [u8; 32],
}

/// Canonicalizes line endings in a MIME entity to CRLF (`\r\n`) per RFC 8551 before signing or verifying.
#[must_use]
pub fn canonicalize_mime_crlf(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + payload.len() / 32);
    let mut i = 0usize;
    while i < payload.len() {
        match payload[i] {
            b'\r' => {
                out.push(b'\r');
                out.push(b'\n');
                if i + 1 < payload.len() && payload[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                out.push(b'\r');
                out.push(b'\n');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Signer certificate profile supplied when creating an S/MIME detached signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmimeSignerInfo {
    /// Subject Common Name (`CN`).
    pub subject_cn: String,
    /// Subject Alternative Name (`rfc822Name`) email addresses bound to the certificate.
    pub subject_emails: Vec<String>,
    /// Issuer Common Name (`CN`).
    pub issuer_cn: String,
    /// Certificate validity start (Unix seconds).
    pub not_before_unix: i64,
    /// Certificate validity end (Unix seconds).
    pub not_after_unix: i64,
    /// Claimed signing timestamp in Unix seconds.
    pub signing_time_unix: i64,
}

/// Produces a real Ed25519 S/MIME detached signature envelope over CRLF-canonicalized `payload`.
#[must_use]
pub fn sign_detached_ed25519(
    payload: &[u8],
    signing_key_seed: &[u8; 32],
    signer: SmimeSignerInfo,
) -> SmimeDetachedEnvelope {
    let signing_key = Ed25519SigningKey::from_bytes(signing_key_seed);
    let verifying_key = signing_key.verifying_key();
    let canonical = canonicalize_mime_crlf(payload);
    let sig: Ed25519Signature = signing_key.sign(&canonical);
    let pk_bytes = verifying_key.to_bytes().to_vec();
    let fingerprint_sha256 = compute_cert_fingerprint(
        SmimeAlgorithm::Ed25519,
        &signer.subject_cn,
        &signer.subject_emails,
        &signer.issuer_cn,
        signer.not_before_unix,
        signer.not_after_unix,
        &pk_bytes,
    );

    SmimeDetachedEnvelope {
        algorithm: SmimeAlgorithm::Ed25519,
        signer: CertificateIdentity {
            fingerprint_sha256,
            subject_cn: signer.subject_cn,
            subject_emails: signer.subject_emails,
            issuer_cn: signer.issuer_cn,
            not_before_unix: signer.not_before_unix,
            not_after_unix: signer.not_after_unix,
            algorithm: SmimeAlgorithm::Ed25519,
            public_key_bytes: pk_bytes,
        },
        signature: sig.to_bytes().to_vec(),
        signing_time_unix: signer.signing_time_unix,
    }
}

/// Produces a real ECDSA P-256 / SHA-256 S/MIME detached signature envelope over CRLF-canonicalized `payload`.
///
/// # Errors
///
/// Returns [`CryptoMessageError::InvalidKeyMaterial`] if `secret_scalar` is not a valid P-256 scalar.
pub fn sign_detached_p256(
    payload: &[u8],
    secret_scalar: &[u8; 32],
    signer: SmimeSignerInfo,
) -> Result<SmimeDetachedEnvelope, CryptoMessageError> {
    let signing_key = P256SigningKey::from_slice(secret_scalar)
        .map_err(|e| CryptoMessageError::InvalidKeyMaterial(e.to_string()))?;
    let verifying_key = signing_key.verifying_key();
    let canonical = canonicalize_mime_crlf(payload);
    let sig: P256Signature = signing_key.sign(&canonical);
    let pk_bytes = verifying_key.to_sec1_bytes().to_vec();
    let fingerprint_sha256 = compute_cert_fingerprint(
        SmimeAlgorithm::EcdsaP256Sha256,
        &signer.subject_cn,
        &signer.subject_emails,
        &signer.issuer_cn,
        signer.not_before_unix,
        signer.not_after_unix,
        &pk_bytes,
    );

    Ok(SmimeDetachedEnvelope {
        algorithm: SmimeAlgorithm::EcdsaP256Sha256,
        signer: CertificateIdentity {
            fingerprint_sha256,
            subject_cn: signer.subject_cn,
            subject_emails: signer.subject_emails,
            issuer_cn: signer.issuer_cn,
            not_before_unix: signer.not_before_unix,
            not_after_unix: signer.not_after_unix,
            algorithm: SmimeAlgorithm::EcdsaP256Sha256,
            public_key_bytes: pk_bytes,
        },
        signature: sig.to_bytes().to_vec(),
        signing_time_unix: signer.signing_time_unix,
    })
}

/// Verifies an [`SmimeDetachedEnvelope`] against `payload`, sender email, trust store, revocation list,
/// and current Unix timestamp.
#[must_use]
pub fn verify_detached_envelope(
    payload: &[u8],
    envelope: &SmimeDetachedEnvelope,
    sender_email: &str,
    trusted_fingerprints: &[[u8; 32]],
    revoked_fingerprints: &[[u8; 32]],
    now_unix: i64,
) -> SmimeVerificationResult {
    let canonical = canonicalize_mime_crlf(payload);
    let digest = Sha256::digest(&canonical);
    let mut payload_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(&digest);

    let expected_fp = compute_cert_fingerprint(
        envelope.signer.algorithm,
        &envelope.signer.subject_cn,
        &envelope.signer.subject_emails,
        &envelope.signer.issuer_cn,
        envelope.signer.not_before_unix,
        envelope.signer.not_after_unix,
        &envelope.signer.public_key_bytes,
    );

    let sig_ok = envelope.algorithm == envelope.signer.algorithm
        && expected_fp == envelope.signer.fingerprint_sha256
        && verify_raw_signature(
            envelope.algorithm,
            &envelope.signer.public_key_bytes,
            &canonical,
            &envelope.signature,
        );

    if !sig_ok {
        return SmimeVerificationResult {
            signature_valid: false,
            trust_state: CertificateTrustState::InvalidSignature,
            payload_sha256,
            signer_fingerprint_sha256: envelope.signer.fingerprint_sha256,
        };
    }

    let trust_state = if revoked_fingerprints
        .iter()
        .any(|fp| fp == &envelope.signer.fingerprint_sha256)
    {
        CertificateTrustState::Revoked
    } else if now_unix < envelope.signer.not_before_unix {
        CertificateTrustState::NotYetValid
    } else if now_unix > envelope.signer.not_after_unix {
        CertificateTrustState::Expired
    } else if !envelope
        .signer
        .subject_emails
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(sender_email.trim()))
    {
        CertificateTrustState::EmailMismatch
    } else if trusted_fingerprints
        .iter()
        .any(|fp| fp == &envelope.signer.fingerprint_sha256)
    {
        CertificateTrustState::TrustedVerified
    } else {
        CertificateTrustState::UntrustedSelfSigned
    };

    SmimeVerificationResult {
        signature_valid: true,
        trust_state,
        payload_sha256,
        signer_fingerprint_sha256: envelope.signer.fingerprint_sha256,
    }
}

fn verify_raw_signature(
    algorithm: SmimeAlgorithm,
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    match algorithm {
        SmimeAlgorithm::Ed25519 => {
            let Ok(pk_arr): Result<[u8; 32], _> = public_key_bytes.try_into() else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; 64], _> = signature_bytes.try_into() else {
                return false;
            };
            let Ok(vk) = Ed25519VerifyingKey::from_bytes(&pk_arr) else {
                return false;
            };
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            vk.verify(message, &sig).is_ok()
        }
        SmimeAlgorithm::EcdsaP256Sha256 => {
            let Ok(vk) = P256VerifyingKey::from_sec1_bytes(public_key_bytes) else {
                return false;
            };
            let Ok(sig) = P256Signature::from_slice(signature_bytes) else {
                return false;
            };
            vk.verify(message, &sig).is_ok()
        }
    }
}

fn compute_cert_fingerprint(
    algorithm: SmimeAlgorithm,
    subject_cn: &str,
    subject_emails: &[String],
    issuer_cn: &str,
    not_before_unix: i64,
    not_after_unix: i64,
    public_key_bytes: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:smime-cert-fp:v1\0");
    hasher.update(match algorithm {
        SmimeAlgorithm::Ed25519 => b"ed25519\0".as_slice(),
        SmimeAlgorithm::EcdsaP256Sha256 => b"p256\0".as_slice(),
    });
    hasher.update(subject_cn.as_bytes());
    hasher.update(b"\0");
    for email in subject_emails {
        hasher.update(email.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"\x1f");
    }
    hasher.update(b"\0");
    hasher.update(issuer_cn.as_bytes());
    hasher.update(b"\0");
    hasher.update(not_before_unix.to_be_bytes());
    hasher.update(not_after_unix.to_be_bytes());
    hasher.update(public_key_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn zbase32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_in_buffer: u32 = 0;

    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_in_buffer += 8;
        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let idx = ((buffer >> bits_in_buffer) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }

    if bits_in_buffer > 0 {
        let idx = ((buffer << (5 - bits_in_buffer)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }

    out
}

fn percent_encode_query_value(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// RFC 5652 / RFC 5280 / RFC 8551 / RFC 8419 DER ASN.1 CMS SignedData Support
// ============================================================================

const MAX_DER_DEPTH: usize = 32;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_CONSTRUCTED_0: u8 = 0xa0;
const TAG_CTX_CONSTRUCTED_3: u8 = 0xa3;
const TAG_CTX_PRIMITIVE_0: u8 = 0x80;
const TAG_CTX_PRIMITIVE_1: u8 = 0x81;

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_ED25519: &str = "1.3.101.112";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";
const OID_CONTENT_TYPE_ATTR: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST_ATTR: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME_ATTR: &str = "1.2.840.113549.1.9.5";
const OID_EMAIL_ADDRESS: &str = "1.2.840.113549.1.9.1";
const OID_COMMON_NAME: &str = "2.5.4.3";
const OID_SUBJECT_ALT_NAME: &str = "2.5.29.17";

/// Parsed RFC 5280 X.509 certificate embedded inside a CMS `SignedData` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedX509Certificate {
    /// Complete DER-encoded X.509 certificate bytes.
    pub raw_der: Vec<u8>,
    /// SHA-256 fingerprint over `raw_der`.
    pub fingerprint_sha256: [u8; 32],
    /// Raw DER-encoded issuer `Name` (`SEQUENCE`) for `IssuerAndSerialNumber` matching.
    pub issuer_der: Vec<u8>,
    /// Positive integer serial number bytes (big-endian DER value octets).
    pub serial_number: Vec<u8>,
    /// Subject Common Name (`CN`), if present.
    pub subject_cn: String,
    /// Issuer Common Name (`CN`), if present.
    pub issuer_cn: String,
    /// Email addresses extracted from SAN `rfc822Name` and Subject `emailAddress`.
    pub subject_emails: Vec<String>,
    /// Certificate `notBefore` timestamp in Unix seconds.
    pub not_before_unix: i64,
    /// Certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
    /// Recognized signature algorithm for the subject public key.
    pub algorithm: SmimeAlgorithm,
    /// Subject public key bytes (32-byte Ed25519 key or SEC1 P-256 key).
    pub public_key_bytes: Vec<u8>,
}

/// Parsed RFC 5652 `SignerInfo` entry inside a CMS `SignedData` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsSignerInfo {
    /// CMS `SignerInfo` version (`1` for `IssuerAndSerialNumber`, `3` for `SubjectKeyIdentifier`).
    pub version: u8,
    /// Matched issuer DER `Name` when version 1 `IssuerAndSerialNumber` is used.
    pub issuer_der: Option<Vec<u8>>,
    /// Matched certificate serial number bytes when version 1 `IssuerAndSerialNumber` is used.
    pub serial_number: Option<Vec<u8>>,
    /// Subject Key Identifier bytes when version 3 `[0]` is used.
    pub subject_key_identifier: Option<Vec<u8>>,
    /// Digest algorithm OID (e.g. `2.16.840.1.101.3.4.2.1` for SHA-256).
    pub digest_algorithm_oid: String,
    /// Re-tagged DER `SET OF Attribute` bytes (`0x31 ...`) when `signedAttrs` is present.
    pub signed_attrs_set_der: Option<Vec<u8>>,
    /// Content-Type OID attribute extracted from `signedAttrs`, if present.
    pub signed_content_type_oid: Option<String>,
    /// Message-Digest octets extracted from `signedAttrs`, if present.
    pub message_digest: Option<Vec<u8>>,
    /// Signing-Time Unix seconds extracted from `signedAttrs`, if present.
    pub signing_time_unix: Option<i64>,
    /// Signature algorithm OID (e.g. `1.3.101.112` or `1.2.840.10045.4.3.2`).
    pub signature_algorithm_oid: String,
    /// Raw signature octets from `SignerInfo.signature`.
    pub signature_bytes: Vec<u8>,
}

/// Parsed RFC 5652 CMS `ContentInfo(SignedData)` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsSignedData {
    /// CMS `SignedData` version (`1` or `3`).
    pub version: u8,
    /// Advertised digest algorithm OIDs.
    pub digest_algorithm_oids: Vec<String>,
    /// Encapsulated content type OID (`1.2.840.113549.1.7.1` for `id-data`).
    pub encap_content_type_oid: String,
    /// Optional inline encapsulated content octets (`None` for detached S/MIME).
    pub encap_content: Option<Vec<u8>>,
    /// Embedded X.509 certificates parsed from `certificates [0] IMPLICIT`.
    pub certificates: Vec<ParsedX509Certificate>,
    /// Parsed `SignerInfo` entries.
    pub signer_infos: Vec<CmsSignerInfo>,
}

/// Decodes either raw DER bytes or PEM-armored (`-----BEGIN PKCS7-----` / `-----BEGIN CMS-----`)
/// CMS `SignedData` into raw DER bytes.
///
/// # Errors
///
/// Returns [`CryptoMessageError::InvalidBase64`] or [`CryptoMessageError::InvalidDerEncoding`] if
/// the input is empty or malformed PEM.
pub fn decode_cms_pem_or_der(input: &[u8]) -> Result<Vec<u8>, CryptoMessageError> {
    if input.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "empty CMS payload".to_owned(),
        ));
    }
    if let Ok(text) = std::str::from_utf8(input) {
        let trimmed = text.trim();
        if trimmed.starts_with("-----BEGIN ") {
            let mut b64 = String::with_capacity(trimmed.len());
            let mut in_body = false;
            let mut saw_end = false;
            for line in trimmed.lines() {
                let l = line.trim();
                if l.starts_with("-----BEGIN ") {
                    in_body = true;
                    continue;
                }
                if l.starts_with("-----END ") {
                    saw_end = true;
                    break;
                }
                if in_body && !l.is_empty() {
                    b64.push_str(l);
                }
            }
            if !saw_end || b64.is_empty() {
                return Err(CryptoMessageError::InvalidDerEncoding(
                    "unterminated PEM CMS armor".to_owned(),
                ));
            }
            return BASE64_STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| CryptoMessageError::InvalidBase64(e.to_string()));
        }
    }
    Ok(input.to_vec())
}

/// Produces a standards-compliant RFC 5652 DER `ContentInfo(SignedData)` detached signature
/// using Ed25519 (RFC 8419, SHA-512 `signedAttrs`) with an embedded RFC 5280 X.509 v3 certificate.
///
/// # Errors
///
/// Returns [`CryptoMessageError`] if DER encoding or timestamp conversion fails.
pub fn sign_cms_detached_ed25519(
    payload: &[u8],
    signing_key_seed: &[u8; 32],
    signer: &SmimeSignerInfo,
) -> Result<Vec<u8>, CryptoMessageError> {
    let signing_key = Ed25519SigningKey::from_bytes(signing_key_seed);
    let pk_bytes = signing_key.verifying_key().to_bytes();
    let serial = derive_cert_serial(signer, &pk_bytes);

    let (cert_der, issuer_der) = build_x509_v3_cert(
        signer,
        &serial,
        SmimeAlgorithm::Ed25519,
        &pk_bytes,
        |tbs_der| Ok(signing_key.sign(tbs_der).to_bytes().to_vec()),
    )?;

    let canonical = canonicalize_mime_crlf(payload);
    let digest_sha512 = Sha512::digest(&canonical);

    let signed_attrs_inner =
        build_signed_attrs_inner(digest_sha512.as_slice(), signer.signing_time_unix)?;
    let signed_attrs_set = der_tlv(TAG_SET, &signed_attrs_inner);
    let sig_bytes = signing_key.sign(&signed_attrs_set).to_bytes().to_vec();

    build_cms_signed_data_der(
        OID_SHA512,
        OID_ED25519,
        &cert_der,
        &issuer_der,
        &serial,
        Some(&signed_attrs_inner),
        &sig_bytes,
    )
}

/// Produces a standards-compliant RFC 5652 DER `ContentInfo(SignedData)` detached signature
/// using ECDSA P-256 / SHA-256 (RFC 5753 / RFC 8551) with an embedded RFC 5280 X.509 v3 certificate.
///
/// # Errors
///
/// Returns [`CryptoMessageError`] if `secret_scalar` is invalid or DER encoding fails.
pub fn sign_cms_detached_p256(
    payload: &[u8],
    secret_scalar: &[u8; 32],
    signer: &SmimeSignerInfo,
) -> Result<Vec<u8>, CryptoMessageError> {
    let signing_key = P256SigningKey::from_slice(secret_scalar)
        .map_err(|e| CryptoMessageError::InvalidKeyMaterial(e.to_string()))?;
    let pk_bytes = signing_key.verifying_key().to_sec1_bytes().to_vec();
    let serial = derive_cert_serial(signer, &pk_bytes);

    let (cert_der, issuer_der) = build_x509_v3_cert(
        signer,
        &serial,
        SmimeAlgorithm::EcdsaP256Sha256,
        &pk_bytes,
        |tbs_der| {
            let sig: P256Signature = signing_key.sign(tbs_der);
            let raw: [u8; 64] = sig.to_bytes().into();
            Ok(encode_ecdsa_sig_der(&raw))
        },
    )?;

    let canonical = canonicalize_mime_crlf(payload);
    let digest_sha256 = Sha256::digest(&canonical);

    let signed_attrs_inner =
        build_signed_attrs_inner(digest_sha256.as_slice(), signer.signing_time_unix)?;
    let signed_attrs_set = der_tlv(TAG_SET, &signed_attrs_inner);
    let sig: P256Signature = signing_key.sign(&signed_attrs_set);
    let sig_raw: [u8; 64] = sig.to_bytes().into();
    let sig_der = encode_ecdsa_sig_der(&sig_raw);

    build_cms_signed_data_der(
        OID_SHA256,
        OID_ECDSA_WITH_SHA256,
        &cert_der,
        &issuer_der,
        &serial,
        Some(&signed_attrs_inner),
        &sig_der,
    )
}

/// Serializes an [`SmimeDetachedEnvelope`] into a standard RFC 5652 DER `ContentInfo(SignedData)`
/// structure carrying an X.509 v3 certificate and detached direct `SignerInfo`.
///
/// # Errors
///
/// Returns [`CryptoMessageError`] if key material, timestamps, or signature encoding is invalid.
pub fn encode_cms_signed_data_der(
    envelope: &SmimeDetachedEnvelope,
) -> Result<Vec<u8>, CryptoMessageError> {
    let signer_info = SmimeSignerInfo {
        subject_cn: envelope.signer.subject_cn.clone(),
        subject_emails: envelope.signer.subject_emails.clone(),
        issuer_cn: envelope.signer.issuer_cn.clone(),
        not_before_unix: envelope.signer.not_before_unix,
        not_after_unix: envelope.signer.not_after_unix,
        signing_time_unix: envelope.signing_time_unix,
    };
    let serial = derive_cert_serial(&signer_info, &envelope.signer.public_key_bytes);

    let (cert_der, issuer_der) = build_x509_v3_cert(
        &signer_info,
        &serial,
        envelope.algorithm,
        &envelope.signer.public_key_bytes,
        |_tbs_der| Ok(vec![0u8; 64]),
    )?;

    let (digest_oid, sig_oid, sig_bytes) = match envelope.algorithm {
        SmimeAlgorithm::Ed25519 => (OID_SHA512, OID_ED25519, envelope.signature.clone()),
        SmimeAlgorithm::EcdsaP256Sha256 => {
            let sig_arr: [u8; 64] = envelope.signature.as_slice().try_into().map_err(|_| {
                CryptoMessageError::InvalidSignatureEncoding(
                    "expected 64-byte P-256 signature".to_owned(),
                )
            })?;
            (
                OID_SHA256,
                OID_ECDSA_WITH_SHA256,
                encode_ecdsa_sig_der(&sig_arr),
            )
        }
    };

    build_cms_signed_data_der(
        digest_oid,
        sig_oid,
        &cert_der,
        &issuer_der,
        &serial,
        None,
        &sig_bytes,
    )
}

/// Parses an RFC 5652 DER-encoded CMS `ContentInfo(SignedData)` structure.
///
/// Enforces canonical DER lengths, rejects trailing garbage, and caps ASN.1 nesting depth.
///
/// # Errors
///
/// Returns [`CryptoMessageError::InvalidDerEncoding`] or
/// [`CryptoMessageError::UnsupportedCmsAlgorithm`] if the DER structure is malformed.
pub fn parse_cms_signed_data_der(der: &[u8]) -> Result<CmsSignedData, CryptoMessageError> {
    let (ci_tag, ci_body, rest) = read_der_tlv(der, 0)?;
    if ci_tag != TAG_SEQUENCE || !rest.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "ContentInfo must be a single DER SEQUENCE without trailing bytes".to_owned(),
        ));
    }

    let mut cur = ci_body;
    let content_type_oid = decode_oid(expect_der_tag(&mut cur, TAG_OID, 1)?)?;
    if content_type_oid != OID_SIGNED_DATA {
        return Err(CryptoMessageError::InvalidDerEncoding(format!(
            "expected id-signedData ({OID_SIGNED_DATA}), got {content_type_oid}"
        )));
    }

    let explicit_content = expect_der_tag(&mut cur, TAG_CTX_CONSTRUCTED_0, 1)?;
    if !cur.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "unexpected trailing elements in ContentInfo".to_owned(),
        ));
    }

    let mut sd_wrapper = explicit_content;
    let sd_body = expect_der_tag(&mut sd_wrapper, TAG_SEQUENCE, 2)?;
    if !sd_wrapper.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "unexpected trailing bytes after SignedData".to_owned(),
        ));
    }

    let mut sd = sd_body;
    let version_bytes = expect_der_tag(&mut sd, TAG_INTEGER, 3)?;
    let version = parse_small_der_u8(version_bytes)?;

    // digestAlgorithms SET OF AlgorithmIdentifier
    let digest_set = expect_der_tag(&mut sd, TAG_SET, 3)?;
    let mut digest_algorithm_oids = Vec::new();
    let mut dcur = digest_set;
    while !dcur.is_empty() {
        let alg_seq = expect_der_tag(&mut dcur, TAG_SEQUENCE, 4)?;
        let (oid, _) = parse_algorithm_identifier(alg_seq, 5)?;
        digest_algorithm_oids.push(oid);
    }

    // encapContentInfo SEQUENCE { eContentType OID, [0] EXPLICIT OCTET STRING OPTIONAL }
    let eci_body = expect_der_tag(&mut sd, TAG_SEQUENCE, 3)?;
    let mut eci = eci_body;
    let encap_content_type_oid = decode_oid(expect_der_tag(&mut eci, TAG_OID, 4)?)?;
    let encap_content = if !eci.is_empty() {
        let inner = expect_der_tag(&mut eci, TAG_CTX_CONSTRUCTED_0, 4)?;
        let mut inner_cur = inner;
        let octets = expect_der_tag(&mut inner_cur, TAG_OCTET_STRING, 5)?;
        if !inner_cur.is_empty() || !eci.is_empty() {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "trailing bytes in EncapsulatedContentInfo".to_owned(),
            ));
        }
        Some(octets.to_vec())
    } else {
        None
    };

    // Optional certificates [0] IMPLICIT CertificateSet
    let mut certificates = Vec::new();
    if let Some(&TAG_CTX_CONSTRUCTED_0) = sd.first() {
        let certs_body = expect_der_tag(&mut sd, TAG_CTX_CONSTRUCTED_0, 3)?;
        let mut ccur = certs_body;
        while !ccur.is_empty() {
            let start = ccur;
            let (tag, _body, next) = read_der_tlv(ccur, 4)?;
            let consumed = start.len() - next.len();
            let raw_cert = &start[..consumed];
            ccur = next;
            if tag == TAG_SEQUENCE {
                certificates.push(parse_x509_certificate_der(raw_cert)?);
            }
        }
    }

    // Optional crls [1] IMPLICIT RevocationInfoChoices (skip if present)
    if let Some(&0xa1) = sd.first() {
        let _ = expect_der_tag(&mut sd, 0xa1, 3)?;
    }

    // signerInfos SET OF SignerInfo
    let si_set = expect_der_tag(&mut sd, TAG_SET, 3)?;
    if !sd.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "unexpected trailing elements in SignedData".to_owned(),
        ));
    }

    let mut signer_infos = Vec::new();
    let mut scur = si_set;
    while !scur.is_empty() {
        let si_body = expect_der_tag(&mut scur, TAG_SEQUENCE, 4)?;
        signer_infos.push(parse_cms_signer_info(si_body, 5)?);
    }

    Ok(CmsSignedData {
        version,
        digest_algorithm_oids,
        encap_content_type_oid,
        encap_content,
        certificates,
        signer_infos,
    })
}

/// Verifies a DER-encoded RFC 5652 CMS `SignedData` detached signature against `payload`,
/// `sender_email`, trust store, revocation list, and `now_unix`.
///
/// # Errors
///
/// Returns [`CryptoMessageError`] if the CMS DER structure cannot be parsed.
pub fn verify_cms_detached_der(
    payload: &[u8],
    cms_der: &[u8],
    sender_email: &str,
    trusted_fingerprints: &[[u8; 32]],
    revoked_fingerprints: &[[u8; 32]],
    now_unix: i64,
) -> Result<SmimeVerificationResult, CryptoMessageError> {
    let signed_data = parse_cms_signed_data_der(cms_der)?;
    let canonical = canonicalize_mime_crlf(payload);

    let sha256_digest = Sha256::digest(&canonical);
    let mut payload_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(&sha256_digest);

    let Some(signer_info) = signed_data.signer_infos.first() else {
        return Ok(SmimeVerificationResult {
            signature_valid: false,
            trust_state: CertificateTrustState::InvalidSignature,
            payload_sha256,
            signer_fingerprint_sha256: [0u8; 32],
        });
    };

    let matched_cert = find_matching_cert(&signed_data.certificates, signer_info);
    let Some(cert) = matched_cert else {
        return Ok(SmimeVerificationResult {
            signature_valid: false,
            trust_state: CertificateTrustState::InvalidSignature,
            payload_sha256,
            signer_fingerprint_sha256: [0u8; 32],
        });
    };

    let expected_sig_alg = match signer_info.signature_algorithm_oid.as_str() {
        OID_ED25519 => Some(SmimeAlgorithm::Ed25519),
        OID_ECDSA_WITH_SHA256 => Some(SmimeAlgorithm::EcdsaP256Sha256),
        _ => None,
    };

    let sig_ok = match expected_sig_alg {
        Some(alg) if alg == cert.algorithm => {
            if let Some(signed_attrs_set_der) = &signer_info.signed_attrs_set_der {
                // RFC 5652 section 5.4: verify contentType + messageDigest attribute match payload,
                // then verify signature over the DER SET OF signedAttrs.
                let ct_ok = signer_info
                    .signed_content_type_oid
                    .as_deref()
                    .is_some_and(|oid| oid == signed_data.encap_content_type_oid);
                let digest_ok = match (
                    signer_info.digest_algorithm_oid.as_str(),
                    signer_info.message_digest.as_deref(),
                ) {
                    (OID_SHA256, Some(md)) => bool::from(md.ct_eq(&payload_sha256)),
                    (OID_SHA512, Some(md)) => {
                        let expected_512 = Sha512::digest(&canonical);
                        bool::from(md.ct_eq(expected_512.as_slice()))
                    }
                    _ => false,
                };
                ct_ok
                    && digest_ok
                    && verify_cms_signature_bytes(
                        alg,
                        &cert.public_key_bytes,
                        signed_attrs_set_der,
                        &signer_info.signature_bytes,
                    )
            } else {
                verify_cms_signature_bytes(
                    alg,
                    &cert.public_key_bytes,
                    &canonical,
                    &signer_info.signature_bytes,
                )
            }
        }
        _ => false,
    };

    if !sig_ok {
        return Ok(SmimeVerificationResult {
            signature_valid: false,
            trust_state: CertificateTrustState::InvalidSignature,
            payload_sha256,
            signer_fingerprint_sha256: cert.fingerprint_sha256,
        });
    }

    let trust_state = if revoked_fingerprints
        .iter()
        .any(|fp| fp == &cert.fingerprint_sha256)
    {
        CertificateTrustState::Revoked
    } else if now_unix < cert.not_before_unix {
        CertificateTrustState::NotYetValid
    } else if now_unix > cert.not_after_unix {
        CertificateTrustState::Expired
    } else if !cert
        .subject_emails
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(sender_email.trim()))
    {
        CertificateTrustState::EmailMismatch
    } else if trusted_fingerprints
        .iter()
        .any(|fp| fp == &cert.fingerprint_sha256)
    {
        CertificateTrustState::TrustedVerified
    } else {
        CertificateTrustState::UntrustedSelfSigned
    };

    Ok(SmimeVerificationResult {
        signature_valid: true,
        trust_state,
        payload_sha256,
        signer_fingerprint_sha256: cert.fingerprint_sha256,
    })
}

fn find_matching_cert<'a>(
    certs: &'a [ParsedX509Certificate],
    si: &CmsSignerInfo,
) -> Option<&'a ParsedX509Certificate> {
    if let (Some(issuer), Some(serial)) = (&si.issuer_der, &si.serial_number)
        && let Some(found) = certs
            .iter()
            .find(|c| c.issuer_der == *issuer && c.serial_number == *serial)
    {
        return Some(found);
    }
    if certs.len() == 1 {
        return certs.first();
    }
    None
}

fn verify_cms_signature_bytes(
    algorithm: SmimeAlgorithm,
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    match algorithm {
        SmimeAlgorithm::Ed25519 => {
            verify_raw_signature(algorithm, public_key_bytes, message, signature_bytes)
        }
        SmimeAlgorithm::EcdsaP256Sha256 => {
            if let Some(raw_rs) = decode_ecdsa_sig_der(signature_bytes) {
                verify_raw_signature(algorithm, public_key_bytes, message, &raw_rs)
            } else {
                verify_raw_signature(algorithm, public_key_bytes, message, signature_bytes)
            }
        }
    }
}

fn build_cms_signed_data_der(
    digest_oid: &str,
    sig_oid: &str,
    cert_der: &[u8],
    issuer_der: &[u8],
    serial: &[u8],
    signed_attrs_inner: Option<&[u8]>,
    signature_bytes: &[u8],
) -> Result<Vec<u8>, CryptoMessageError> {
    let digest_alg_id = encode_algorithm_identifier(digest_oid, None)?;
    let digest_algs_set = der_tlv(TAG_SET, &digest_alg_id);

    let encap_content_info = der_tlv(TAG_SEQUENCE, &encode_oid(OID_DATA)?);
    let certs_implicit = der_tlv(TAG_CTX_CONSTRUCTED_0, cert_der);

    let mut sid_body = Vec::with_capacity(issuer_der.len() + serial.len() + 4);
    sid_body.extend_from_slice(issuer_der);
    sid_body.extend_from_slice(&der_positive_integer(serial));
    let sid = der_tlv(TAG_SEQUENCE, &sid_body);

    let sig_alg_id = encode_algorithm_identifier(sig_oid, None)?;
    let sig_octet = der_tlv(TAG_OCTET_STRING, signature_bytes);

    let mut si_body = Vec::new();
    si_body.extend_from_slice(&der_small_uint(1));
    si_body.extend_from_slice(&sid);
    si_body.extend_from_slice(&digest_alg_id);
    if let Some(attrs) = signed_attrs_inner {
        si_body.extend_from_slice(&der_tlv(TAG_CTX_CONSTRUCTED_0, attrs));
    }
    si_body.extend_from_slice(&sig_alg_id);
    si_body.extend_from_slice(&sig_octet);
    let signer_info = der_tlv(TAG_SEQUENCE, &si_body);
    let signer_infos = der_tlv(TAG_SET, &signer_info);

    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_small_uint(1));
    sd_body.extend_from_slice(&digest_algs_set);
    sd_body.extend_from_slice(&encap_content_info);
    sd_body.extend_from_slice(&certs_implicit);
    sd_body.extend_from_slice(&signer_infos);
    let signed_data = der_tlv(TAG_SEQUENCE, &sd_body);

    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&encode_oid(OID_SIGNED_DATA)?);
    ci_body.extend_from_slice(&der_tlv(TAG_CTX_CONSTRUCTED_0, &signed_data));
    Ok(der_tlv(TAG_SEQUENCE, &ci_body))
}

fn build_signed_attrs_inner(
    digest: &[u8],
    signing_time_unix: i64,
) -> Result<Vec<u8>, CryptoMessageError> {
    let mut attrs = vec![
        encode_cms_attribute(OID_CONTENT_TYPE_ATTR, &encode_oid(OID_DATA)?)?,
        encode_cms_attribute(OID_MESSAGE_DIGEST_ATTR, &der_tlv(TAG_OCTET_STRING, digest))?,
        encode_cms_attribute(OID_SIGNING_TIME_ATTR, &encode_asn1_time(signing_time_unix))?,
    ];
    // Canonical DER SET OF ordering sorts member TLV encodings lexicographically.
    attrs.sort();
    let mut out = Vec::new();
    for a in attrs {
        out.extend_from_slice(&a);
    }
    Ok(out)
}

fn encode_cms_attribute(oid: &str, value_tlv: &[u8]) -> Result<Vec<u8>, CryptoMessageError> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_oid(oid)?);
    body.extend_from_slice(&der_tlv(TAG_SET, value_tlv));
    Ok(der_tlv(TAG_SEQUENCE, &body))
}

fn build_x509_v3_cert<F>(
    signer: &SmimeSignerInfo,
    serial: &[u8],
    algorithm: SmimeAlgorithm,
    public_key_bytes: &[u8],
    sign_tbs: F,
) -> Result<(Vec<u8>, Vec<u8>), CryptoMessageError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, CryptoMessageError>,
{
    let version = der_tlv(TAG_CTX_CONSTRUCTED_0, &der_small_uint(2)); // v3 = 2
    let serial_tlv = der_positive_integer(serial);
    let sig_alg = match algorithm {
        SmimeAlgorithm::Ed25519 => encode_algorithm_identifier(OID_ED25519, None)?,
        SmimeAlgorithm::EcdsaP256Sha256 => {
            encode_algorithm_identifier(OID_ECDSA_WITH_SHA256, None)?
        }
    };

    let issuer_der = encode_x509_name(&signer.issuer_cn, None)?;
    let primary_email = signer.subject_emails.first().map(String::as_str);
    let subject_der = encode_x509_name(&signer.subject_cn, primary_email)?;

    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&encode_asn1_time(signer.not_before_unix));
    validity_body.extend_from_slice(&encode_asn1_time(signer.not_after_unix));
    let validity = der_tlv(TAG_SEQUENCE, &validity_body);

    let spki_alg = match algorithm {
        SmimeAlgorithm::Ed25519 => encode_algorithm_identifier(OID_ED25519, None)?,
        SmimeAlgorithm::EcdsaP256Sha256 => {
            let curve_oid = encode_oid(OID_SECP256R1)?;
            encode_algorithm_identifier(OID_EC_PUBLIC_KEY, Some(&curve_oid))?
        }
    };
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&spki_alg);
    spki_body.extend_from_slice(&der_bit_string(public_key_bytes));
    let spki = der_tlv(TAG_SEQUENCE, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial_tlv);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer_der);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject_der);
    tbs_body.extend_from_slice(&spki);

    if !signer.subject_emails.is_empty() {
        let mut san_names = Vec::new();
        for email in &signer.subject_emails {
            san_names.extend_from_slice(&der_tlv(TAG_CTX_PRIMITIVE_1, email.trim().as_bytes()));
        }
        let san_seq = der_tlv(TAG_SEQUENCE, &san_names);
        let mut ext_body = Vec::new();
        ext_body.extend_from_slice(&encode_oid(OID_SUBJECT_ALT_NAME)?);
        ext_body.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &san_seq));
        let ext = der_tlv(TAG_SEQUENCE, &ext_body);
        let exts = der_tlv(TAG_SEQUENCE, &ext);
        tbs_body.extend_from_slice(&der_tlv(TAG_CTX_CONSTRUCTED_3, &exts));
    }

    let tbs_der = der_tlv(TAG_SEQUENCE, &tbs_body);
    let cert_sig = sign_tbs(&tbs_der)?;

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_bit_string(&cert_sig));
    let cert_der = der_tlv(TAG_SEQUENCE, &cert_body);

    Ok((cert_der, issuer_der))
}

fn derive_cert_serial(signer: &SmimeSignerInfo, public_key_bytes: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:x509-serial:v1\0");
    hasher.update(signer.subject_cn.as_bytes());
    hasher.update(b"\0");
    hasher.update(signer.issuer_cn.as_bytes());
    hasher.update(b"\0");
    hasher.update(public_key_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    // Ensure positive ASN.1 integer with MSB clear and non-zero.
    out[0] = (out[0] & 0x7f) | 0x01;
    out
}

fn encode_x509_name(cn: &str, email: Option<&str>) -> Result<Vec<u8>, CryptoMessageError> {
    let mut rdns = Vec::new();
    let mut cn_atv = Vec::new();
    cn_atv.extend_from_slice(&encode_oid(OID_COMMON_NAME)?);
    cn_atv.extend_from_slice(&der_tlv(TAG_UTF8_STRING, cn.as_bytes()));
    rdns.extend_from_slice(&der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &cn_atv)));

    if let Some(addr) = email {
        let mut em_atv = Vec::new();
        em_atv.extend_from_slice(&encode_oid(OID_EMAIL_ADDRESS)?);
        em_atv.extend_from_slice(&der_tlv(TAG_IA5_STRING, addr.trim().as_bytes()));
        rdns.extend_from_slice(&der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &em_atv)));
    }

    Ok(der_tlv(TAG_SEQUENCE, &rdns))
}

fn parse_x509_certificate_der(raw_der: &[u8]) -> Result<ParsedX509Certificate, CryptoMessageError> {
    let (cert_tag, cert_body, rest) = read_der_tlv(raw_der, 0)?;
    if cert_tag != TAG_SEQUENCE || !rest.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "X.509 certificate must be a DER SEQUENCE".to_owned(),
        ));
    }

    let mut cur = cert_body;
    let tbs = expect_der_tag(&mut cur, TAG_SEQUENCE, 1)?;
    let _sig_alg = expect_der_tag(&mut cur, TAG_SEQUENCE, 1)?;
    let _sig_val = expect_der_tag(&mut cur, TAG_BIT_STRING, 1)?;

    let mut tcur = tbs;
    // Optional [0] EXPLICIT version
    if let Some(&TAG_CTX_CONSTRUCTED_0) = tcur.first() {
        let _ = expect_der_tag(&mut tcur, TAG_CTX_CONSTRUCTED_0, 2)?;
    }

    let serial_number = expect_der_tag(&mut tcur, TAG_INTEGER, 2)?.to_vec();
    let _tbs_sig_alg = expect_der_tag(&mut tcur, TAG_SEQUENCE, 2)?;

    // Issuer Name (keep raw TLV bytes for IssuerAndSerialNumber matching)
    let issuer_start = tcur;
    let issuer_body = expect_der_tag(&mut tcur, TAG_SEQUENCE, 2)?;
    let issuer_len = issuer_start.len() - tcur.len();
    let issuer_der = issuer_start[..issuer_len].to_vec();
    let (issuer_cn, _) = parse_x509_name(issuer_body, 3)?;

    // Validity SEQUENCE { notBefore, notAfter }
    let validity_body = expect_der_tag(&mut tcur, TAG_SEQUENCE, 2)?;
    let mut vcur = validity_body;
    let not_before_unix = parse_asn1_time(&mut vcur, 3)?;
    let not_after_unix = parse_asn1_time(&mut vcur, 3)?;

    // Subject Name
    let subject_body = expect_der_tag(&mut tcur, TAG_SEQUENCE, 2)?;
    let (subject_cn, mut subject_emails) = parse_x509_name(subject_body, 3)?;

    // SubjectPublicKeyInfo
    let spki_body = expect_der_tag(&mut tcur, TAG_SEQUENCE, 2)?;
    let (algorithm, public_key_bytes) = parse_spki(spki_body, 3)?;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    while !tcur.is_empty() {
        let (tag, body, next) = read_der_tlv(tcur, 2)?;
        tcur = next;
        if tag == TAG_CTX_CONSTRUCTED_3 {
            let mut ext_wrap = body;
            let exts_seq = expect_der_tag(&mut ext_wrap, TAG_SEQUENCE, 3)?;
            let san_emails = parse_x509_san_emails(exts_seq, 4)?;
            for email in san_emails {
                if !subject_emails
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&email))
                {
                    subject_emails.push(email);
                }
            }
        }
    }

    let digest = Sha256::digest(raw_der);
    let mut fingerprint_sha256 = [0u8; 32];
    fingerprint_sha256.copy_from_slice(&digest);

    Ok(ParsedX509Certificate {
        raw_der: raw_der.to_vec(),
        fingerprint_sha256,
        issuer_der,
        serial_number,
        subject_cn,
        issuer_cn,
        subject_emails,
        not_before_unix,
        not_after_unix,
        algorithm,
        public_key_bytes,
    })
}

fn parse_x509_name(body: &[u8], depth: usize) -> Result<(String, Vec<String>), CryptoMessageError> {
    let mut cur = body;
    let mut cn = String::new();
    let mut emails = Vec::new();
    while !cur.is_empty() {
        let rdn_set = expect_der_tag(&mut cur, TAG_SET, depth)?;
        let mut rcur = rdn_set;
        while !rcur.is_empty() {
            let atv = expect_der_tag(&mut rcur, TAG_SEQUENCE, depth + 1)?;
            let mut acur = atv;
            let oid = decode_oid(expect_der_tag(&mut acur, TAG_OID, depth + 2)?)?;
            let (val_tag, val_bytes, _) = read_der_tlv(acur, depth + 2)?;
            if matches!(
                val_tag,
                TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING
            ) && let Ok(text) = std::str::from_utf8(val_bytes)
            {
                if oid == OID_COMMON_NAME && cn.is_empty() {
                    cn = text.to_owned();
                } else if oid == OID_EMAIL_ADDRESS {
                    emails.push(text.to_owned());
                }
            }
        }
    }
    Ok((cn, emails))
}

fn parse_spki(body: &[u8], depth: usize) -> Result<(SmimeAlgorithm, Vec<u8>), CryptoMessageError> {
    let mut cur = body;
    let alg_seq = expect_der_tag(&mut cur, TAG_SEQUENCE, depth)?;
    let (alg_oid, param_tlv) = parse_algorithm_identifier(alg_seq, depth + 1)?;
    let bit_str = expect_der_tag(&mut cur, TAG_BIT_STRING, depth)?;
    if bit_str.is_empty() || bit_str[0] != 0 {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "invalid SubjectPublicKeyInfo BIT STRING padding".to_owned(),
        ));
    }
    let pk_bytes = bit_str[1..].to_vec();

    match alg_oid.as_str() {
        OID_ED25519 => Ok((SmimeAlgorithm::Ed25519, pk_bytes)),
        OID_EC_PUBLIC_KEY => {
            let param = param_tlv.ok_or_else(|| {
                CryptoMessageError::UnsupportedCmsAlgorithm(
                    "ecPublicKey missing named curve parameter".to_owned(),
                )
            })?;
            let mut pcur = param;
            let curve_oid = decode_oid(expect_der_tag(&mut pcur, TAG_OID, depth + 2)?)?;
            if curve_oid != OID_SECP256R1 {
                return Err(CryptoMessageError::UnsupportedCmsAlgorithm(curve_oid));
            }
            Ok((SmimeAlgorithm::EcdsaP256Sha256, pk_bytes))
        }
        other => Err(CryptoMessageError::UnsupportedCmsAlgorithm(
            other.to_owned(),
        )),
    }
}

fn parse_x509_san_emails(exts_seq: &[u8], depth: usize) -> Result<Vec<String>, CryptoMessageError> {
    let mut cur = exts_seq;
    let mut emails = Vec::new();
    while !cur.is_empty() {
        let ext = expect_der_tag(&mut cur, TAG_SEQUENCE, depth)?;
        let mut ecur = ext;
        let oid = decode_oid(expect_der_tag(&mut ecur, TAG_OID, depth + 1)?)?;
        if oid != OID_SUBJECT_ALT_NAME {
            continue;
        }
        // Optional BOOLEAN critical flag (tag 0x01)
        if let Some(&0x01) = ecur.first() {
            let _ = expect_der_tag(&mut ecur, 0x01, depth + 1)?;
        }
        let extn_val = expect_der_tag(&mut ecur, TAG_OCTET_STRING, depth + 1)?;
        let mut sc = extn_val;
        let gen_names = expect_der_tag(&mut sc, TAG_SEQUENCE, depth + 2)?;
        let mut gcur = gen_names;
        while !gcur.is_empty() {
            let (tag, bytes, next) = read_der_tlv(gcur, depth + 3)?;
            gcur = next;
            if tag == TAG_CTX_PRIMITIVE_1
                && let Ok(email) = std::str::from_utf8(bytes)
            {
                emails.push(email.to_owned());
            }
        }
    }
    Ok(emails)
}

fn parse_cms_signer_info(body: &[u8], depth: usize) -> Result<CmsSignerInfo, CryptoMessageError> {
    let mut cur = body;
    let version = parse_small_der_u8(expect_der_tag(&mut cur, TAG_INTEGER, depth)?)?;

    let (sid_tag, sid_body, next) = read_der_tlv(cur, depth)?;
    cur = next;
    let (issuer_der, serial_number, subject_key_identifier) = match sid_tag {
        TAG_SEQUENCE => {
            let mut sc = sid_body;
            let iss_start = sc;
            let _ = expect_der_tag(&mut sc, TAG_SEQUENCE, depth + 1)?;
            let iss_len = iss_start.len() - sc.len();
            let issuer = iss_start[..iss_len].to_vec();
            let serial = expect_der_tag(&mut sc, TAG_INTEGER, depth + 1)?.to_vec();
            (Some(issuer), Some(serial), None)
        }
        TAG_CTX_PRIMITIVE_0 => (None, None, Some(sid_body.to_vec())),
        _ => {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "invalid SignerIdentifier tag".to_owned(),
            ));
        }
    };

    let digest_alg_seq = expect_der_tag(&mut cur, TAG_SEQUENCE, depth)?;
    let (digest_algorithm_oid, _) = parse_algorithm_identifier(digest_alg_seq, depth + 1)?;

    // Optional signedAttrs [0] IMPLICIT SET OF Attribute
    let mut signed_attrs_set_der = None;
    let mut signed_content_type_oid = None;
    let mut message_digest = None;
    let mut signing_time_unix = None;

    if let Some(&TAG_CTX_CONSTRUCTED_0) = cur.first() {
        let attrs_inner = expect_der_tag(&mut cur, TAG_CTX_CONSTRUCTED_0, depth)?;
        // RFC 5652 section 5.4: re-tag IMPLICIT [0] to EXPLICIT SET (0x31) for signature verification.
        signed_attrs_set_der = Some(der_tlv(TAG_SET, attrs_inner));

        let mut acur = attrs_inner;
        while !acur.is_empty() {
            let attr_seq = expect_der_tag(&mut acur, TAG_SEQUENCE, depth + 1)?;
            let mut atc = attr_seq;
            let attr_oid = decode_oid(expect_der_tag(&mut atc, TAG_OID, depth + 2)?)?;
            let attr_vals = expect_der_tag(&mut atc, TAG_SET, depth + 2)?;
            let mut vcur = attr_vals;
            if attr_oid == OID_CONTENT_TYPE_ATTR && !vcur.is_empty() {
                signed_content_type_oid =
                    Some(decode_oid(expect_der_tag(&mut vcur, TAG_OID, depth + 3)?)?);
            } else if attr_oid == OID_MESSAGE_DIGEST_ATTR && !vcur.is_empty() {
                message_digest =
                    Some(expect_der_tag(&mut vcur, TAG_OCTET_STRING, depth + 3)?.to_vec());
            } else if attr_oid == OID_SIGNING_TIME_ATTR && !vcur.is_empty() {
                signing_time_unix = Some(parse_asn1_time(&mut vcur, depth + 3)?);
            }
        }
    }

    let sig_alg_seq = expect_der_tag(&mut cur, TAG_SEQUENCE, depth)?;
    let (signature_algorithm_oid, _) = parse_algorithm_identifier(sig_alg_seq, depth + 1)?;
    let signature_bytes = expect_der_tag(&mut cur, TAG_OCTET_STRING, depth)?.to_vec();

    Ok(CmsSignerInfo {
        version,
        issuer_der,
        serial_number,
        subject_key_identifier,
        digest_algorithm_oid,
        signed_attrs_set_der,
        signed_content_type_oid,
        message_digest,
        signing_time_unix,
        signature_algorithm_oid,
        signature_bytes,
    })
}

fn parse_algorithm_identifier(
    seq_body: &[u8],
    depth: usize,
) -> Result<(String, Option<&[u8]>), CryptoMessageError> {
    let mut cur = seq_body;
    let oid = decode_oid(expect_der_tag(&mut cur, TAG_OID, depth)?)?;
    if cur.is_empty() || cur == [TAG_NULL, 0x00] {
        Ok((oid, None))
    } else {
        Ok((oid, Some(cur)))
    }
}

fn encode_algorithm_identifier(
    oid: &str,
    params: Option<&[u8]>,
) -> Result<Vec<u8>, CryptoMessageError> {
    let mut body = encode_oid(oid)?;
    if let Some(p) = params {
        body.extend_from_slice(p);
    }
    Ok(der_tlv(TAG_SEQUENCE, &body))
}

fn read_der_tlv(input: &[u8], depth: usize) -> Result<(u8, &[u8], &[u8]), CryptoMessageError> {
    if depth > MAX_DER_DEPTH {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "ASN.1 DER nesting depth limit exceeded".to_owned(),
        ));
    }
    if input.len() < 2 {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "truncated DER TLV header".to_owned(),
        ));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "indefinite or oversized DER length".to_owned(),
            ));
        }
        if input.len() < 2 + num_octets {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "truncated DER long-form length".to_owned(),
            ));
        }
        // Canonical DER forbids leading zero length octet.
        if input[2] == 0 {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "non-canonical DER length encoding".to_owned(),
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "non-minimal DER length encoding".to_owned(),
            ));
        }
        (len, 2 + num_octets)
    };

    let end = header_len
        .checked_add(len)
        .filter(|&e| e <= input.len())
        .ok_or_else(|| {
            CryptoMessageError::InvalidDerEncoding("DER TLV length exceeds buffer".to_owned())
        })?;
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn expect_der_tag<'a>(
    cursor: &mut &'a [u8],
    expected_tag: u8,
    depth: usize,
) -> Result<&'a [u8], CryptoMessageError> {
    let (tag, body, rest) = read_der_tlv(cursor, depth)?;
    if tag != expected_tag {
        return Err(CryptoMessageError::InvalidDerEncoding(format!(
            "expected DER tag 0x{expected_tag:02x}, got 0x{tag:02x}"
        )));
    }
    *cursor = rest;
    Ok(body)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let slice = &be[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(value);
    out
}

fn der_small_uint(val: u8) -> Vec<u8> {
    if val < 128 {
        der_tlv(TAG_INTEGER, &[val])
    } else {
        der_tlv(TAG_INTEGER, &[0x00, val])
    }
}

fn der_positive_integer(be_bytes: &[u8]) -> Vec<u8> {
    let first_nz = be_bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(be_bytes.len().saturating_sub(1));
    let trimmed = &be_bytes[first_nz..];
    if trimmed.is_empty() {
        return der_tlv(TAG_INTEGER, &[0]);
    }
    if (trimmed[0] & 0x80) != 0 {
        let mut prefixed = Vec::with_capacity(trimmed.len() + 1);
        prefixed.push(0x00);
        prefixed.extend_from_slice(trimmed);
        der_tlv(TAG_INTEGER, &prefixed)
    } else {
        der_tlv(TAG_INTEGER, trimmed)
    }
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(bytes);
    der_tlv(TAG_BIT_STRING, &buf)
}

fn parse_small_der_u8(bytes: &[u8]) -> Result<u8, CryptoMessageError> {
    if bytes.len() == 1 && (bytes[0] & 0x80) == 0 {
        Ok(bytes[0])
    } else {
        Err(CryptoMessageError::InvalidDerEncoding(
            "expected small non-negative DER INTEGER".to_owned(),
        ))
    }
}

fn encode_oid(oid: &str) -> Result<Vec<u8>, CryptoMessageError> {
    let arcs: Vec<u64> = oid
        .split('.')
        .map(|part| {
            part.parse::<u64>().map_err(|_| {
                CryptoMessageError::InvalidDerEncoding(format!("invalid OID arc: {oid}"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(CryptoMessageError::InvalidDerEncoding(format!(
            "invalid OID prefix: {oid}"
        )));
    }
    let mut body = Vec::with_capacity(arcs.len() * 2);
    let first = arcs[0] * 40 + arcs[1];
    encode_oid_base128(first, &mut body);
    for &arc in &arcs[2..] {
        encode_oid_base128(arc, &mut body);
    }
    Ok(der_tlv(TAG_OID, &body))
}

fn encode_oid_base128(mut val: u64, out: &mut Vec<u8>) {
    let mut chunks = [0u8; 10];
    let mut idx = 0usize;
    chunks[idx] = (val & 0x7f) as u8;
    idx += 1;
    val >>= 7;
    while val > 0 {
        chunks[idx] = ((val & 0x7f) as u8) | 0x80;
        idx += 1;
        val >>= 7;
    }
    for i in (0..idx).rev() {
        out.push(chunks[i]);
    }
}

fn decode_oid(body: &[u8]) -> Result<String, CryptoMessageError> {
    if body.is_empty() {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "empty OID value".to_owned(),
        ));
    }
    let mut pos = 0usize;
    let first = decode_oid_base128(body, &mut pos)?;
    let (arc0, arc1) = if first < 40 {
        (0u64, first)
    } else if first < 80 {
        (1u64, first - 40)
    } else {
        (2u64, first - 80)
    };
    let mut out = format!("{arc0}.{arc1}");
    while pos < body.len() {
        let arc = decode_oid_base128(body, &mut pos)?;
        out.push('.');
        out.push_str(&arc.to_string());
    }
    Ok(out)
}

fn decode_oid_base128(body: &[u8], pos: &mut usize) -> Result<u64, CryptoMessageError> {
    let mut val = 0u64;
    let mut count = 0usize;
    loop {
        let b = *body.get(*pos).ok_or_else(|| {
            CryptoMessageError::InvalidDerEncoding("truncated OID base-128 arc".to_owned())
        })?;
        *pos += 1;
        if count == 0 && b == 0x80 {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "non-canonical leading 0x80 in OID".to_owned(),
            ));
        }
        count += 1;
        if count > 9 {
            return Err(CryptoMessageError::InvalidDerEncoding(
                "OID arc overflow".to_owned(),
            ));
        }
        val = (val << 7) | u64::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
}

fn encode_ecdsa_sig_der(raw_64: &[u8; 64]) -> Vec<u8> {
    let r = der_positive_integer(&raw_64[..32]);
    let s = der_positive_integer(&raw_64[32..]);
    let mut body = Vec::with_capacity(r.len() + s.len());
    body.extend_from_slice(&r);
    body.extend_from_slice(&s);
    der_tlv(TAG_SEQUENCE, &body)
}

fn decode_ecdsa_sig_der(der: &[u8]) -> Option<[u8; 64]> {
    let (tag, body, rest) = read_der_tlv(der, 0).ok()?;
    if tag != TAG_SEQUENCE || !rest.is_empty() {
        return None;
    }
    let mut cur = body;
    let r = expect_der_tag(&mut cur, TAG_INTEGER, 1).ok()?;
    let s = expect_der_tag(&mut cur, TAG_INTEGER, 1).ok()?;
    if !cur.is_empty() {
        return None;
    }
    let mut out = [0u8; 64];
    copy_der_uint_to_fixed(r, &mut out[..32])?;
    copy_der_uint_to_fixed(s, &mut out[32..])?;
    Some(out)
}

fn copy_der_uint_to_fixed(int_bytes: &[u8], dst: &mut [u8]) -> Option<()> {
    let trimmed = if int_bytes.len() > 1 && int_bytes[0] == 0 {
        &int_bytes[1..]
    } else {
        int_bytes
    };
    if trimmed.is_empty() || trimmed.len() > dst.len() {
        return None;
    }
    let offset = dst.len() - trimmed.len();
    dst[offset..].copy_from_slice(trimmed);
    Some(())
}

fn encode_asn1_time(unix_secs: i64) -> Vec<u8> {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);

    if (1950..=2049).contains(&year) {
        let yy = year.rem_euclid(100);
        let text = format!("{yy:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        der_tlv(TAG_UTC_TIME, text.as_bytes())
    } else {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        der_tlv(TAG_GENERALIZED_TIME, text.as_bytes())
    }
}

fn parse_asn1_time(cursor: &mut &[u8], depth: usize) -> Result<i64, CryptoMessageError> {
    let (tag, bytes, rest) = read_der_tlv(cursor, depth)?;
    *cursor = rest;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CryptoMessageError::InvalidDerEncoding("non-UTF8 ASN.1 time".to_owned()))?;
    let body = text.strip_suffix('Z').ok_or_else(|| {
        CryptoMessageError::InvalidDerEncoding("ASN.1 time missing trailing Z".to_owned())
    })?;
    if !body.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "ASN.1 time contains non-ASCII digit bytes".to_owned(),
        ));
    }

    let (year, rest_digits) = match tag {
        TAG_UTC_TIME if body.len() == 12 => {
            let yy: i64 = body[..2].parse().map_err(|_| {
                CryptoMessageError::InvalidDerEncoding("invalid UTCTime year".to_owned())
            })?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &body[2..])
        }
        TAG_GENERALIZED_TIME if body.len() == 14 => {
            let year: i64 = body[..4].parse().map_err(|_| {
                CryptoMessageError::InvalidDerEncoding("invalid GeneralizedTime year".to_owned())
            })?;
            (year, &body[4..])
        }
        _ => {
            return Err(CryptoMessageError::InvalidDerEncoding(format!(
                "unsupported ASN.1 time tag 0x{tag:02x} or format: {text}"
            )));
        }
    };

    let month: u32 = rest_digits[0..2]
        .parse()
        .map_err(|_| CryptoMessageError::InvalidDerEncoding("invalid month".to_owned()))?;
    let day: u32 = rest_digits[2..4]
        .parse()
        .map_err(|_| CryptoMessageError::InvalidDerEncoding("invalid day".to_owned()))?;
    let hour: i64 = rest_digits[4..6]
        .parse()
        .map_err(|_| CryptoMessageError::InvalidDerEncoding("invalid hour".to_owned()))?;
    let min: i64 = rest_digits[6..8]
        .parse()
        .map_err(|_| CryptoMessageError::InvalidDerEncoding("invalid minute".to_owned()))?;
    let sec: i64 = rest_digits[8..10]
        .parse()
        .map_err(|_| CryptoMessageError::InvalidDerEncoding("invalid second".to_owned()))?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return Err(CryptoMessageError::InvalidDerEncoding(
            "ASN.1 time component out of range".to_owned(),
        ));
    }

    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_asn1_time_rejects_multibyte_utf8_without_panicking() {
        // 4 euro signs = 12 UTF-8 bytes, matching UTCTime body length while straddling char boundaries.
        let utc_tlv = der_tlv(TAG_UTC_TIME, "€€€€Z".as_bytes());
        let mut cursor = utc_tlv.as_slice();
        assert!(matches!(
            parse_asn1_time(&mut cursor, 0),
            Err(CryptoMessageError::InvalidDerEncoding(_))
        ));

        // 14 UTF-8 bytes matching GeneralizedTime body length with multi-byte chars.
        let gen_tlv = der_tlv(TAG_GENERALIZED_TIME, "€€€€00Z".as_bytes());
        let mut gen_cursor = gen_tlv.as_slice();
        assert!(matches!(
            parse_asn1_time(&mut gen_cursor, 0),
            Err(CryptoMessageError::InvalidDerEncoding(_))
        ));
    }
}
