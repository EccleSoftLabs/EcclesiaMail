//! IETF RFC 9458 Oblivious HTTP (OHTTP) client and gateway codecs over RFC 9292 Binary HTTP
//! (`message/bhttp`) and RFC 9180 HPKE Base Mode (`DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` +
//! `ChaCha20Poly1305`).
//!
//! Remote image fetches are encapsulated into an HPKE-encrypted `message/ohttp-req` payload sent
//! strictly to a non-colluding Oblivious Relay (`https://...`). The Relay observes the user's IP
//! address but never learns the target image URL or response pixels; the Oblivious Gateway
//! decrypts and fetches the image without ever observing the user's IP address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::time::Duration;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use url::{Host, Url};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// RFC 9180 KEM identifier for `DHKEM(X25519, HKDF-SHA256)`.
pub const KEM_DHKEM_X25519_HKDF_SHA256: u16 = 0x0020;

/// RFC 9180 KDF identifier for `HKDF-SHA256`.
pub const KDF_HKDF_SHA256: u16 = 0x0001;

/// RFC 9180 AEAD identifier for `ChaCha20Poly1305`.
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

/// RFC 9458 OHTTP request media type.
pub const MEDIA_TYPE_OHTTP_REQ: &str = "message/ohttp-req";

/// RFC 9458 OHTTP response media type.
pub const MEDIA_TYPE_OHTTP_RES: &str = "message/ohttp-res";

/// RFC 9458 OHTTP key configuration media type.
pub const MEDIA_TYPE_OHTTP_KEYS: &str = "application/ohttp-keys";

/// Default maximum encapsulated response size accepted from the OHTTP Relay (16 MiB).
pub const DEFAULT_MAX_OHTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default TCP/TLS connect timeout for OHTTP Relay requests.
pub const DEFAULT_OHTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket read timeout for OHTTP Relay responses.
pub const DEFAULT_OHTTP_READ_TIMEOUT: Duration = Duration::from_secs(20);

/// Default total wall-clock timeout for an OHTTP Relay exchange.
pub const DEFAULT_OHTTP_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE_ID: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
const OHTTP_REQUEST_INFO_LABEL: &[u8] = b"message/bhttp request\x00";
const OHTTP_RESPONSE_EXPORT_LABEL: &[u8] = b"message/bhttp response";

const NK: usize = 32; // ChaCha20Poly1305 key size
const NN: usize = 12; // ChaCha20Poly1305 nonce size
const NSECRET: usize = 32; // X25519 / HKDF-SHA256 shared secret size
const RESPONSE_NONCE_LEN: usize = NK; // max(Nn, Nk) per RFC 9458 Section 4.4

/// Errors returned during OHTTP key parsing, encapsulation, decapsulation, or relay transport.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OhttpError {
    /// Image fetch was denied by the configured [`ImageFetchPolicy`].
    #[error("remote image fetch blocked by privacy policy")]
    BlockedByPolicy,
    /// Relay URL is invalid or does not use HTTPS.
    #[error("relay url must be a valid https endpoint")]
    InvalidRelayUrl,
    /// Target image URL is invalid or uses a disallowed scheme.
    #[error("target image url must be a valid http or https url")]
    InvalidTargetUrl,
    /// OHTTP key configuration could not be parsed or uses an unsupported ciphersuite.
    #[error("invalid or unsupported ohttp key configuration")]
    InvalidKeyConfig,
    /// Encapsulated request or response payload is malformed or truncated.
    #[error("malformed ohttp or binary http payload")]
    MalformedPayload,
    /// HPKE / AEAD authentication failed during decapsulation.
    #[error("ohttp cryptographic authentication failed")]
    CryptoFailure,
    /// Binary HTTP framing or varint encoding failed.
    #[error("invalid binary http framing")]
    InvalidBinaryHttp,
    /// Relay returned an HTTP transport failure or oversized payload.
    #[error("ohttp relay transport error: {0}")]
    Transport(String),
}

/// Privacy policy controlling if and when remote email images may be fetched via OHTTP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ImageFetchPolicy {
    /// Never perform network image fetches.
    BlockAll,
    /// Fetch remote images only upon explicit user request, strictly through the OHTTP Relay.
    #[default]
    AskViaBlindRelay,
    /// Allow Layer 3 background jittered pre-caching (`5-45 min` CSPRNG window) via OHTTP Relay.
    DecoupledBlindPreCache,
}

/// Context explaining what initiated an image fetch request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FetchTrigger {
    /// Explicit user action ("Load images via Blind Relay").
    UserRequested,
    /// Background jittered pre-cache worker (`crates/sync`).
    BackgroundPreCache,
}

/// RFC 9458 Section 3.1 OHTTP Gateway public key configuration (`application/ohttp-keys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OhttpKeyConfig {
    /// Single-octet gateway key identifier.
    pub key_id: u8,
    /// RFC 9180 KEM identifier (`0x0020` = X25519).
    pub kem_id: u16,
    /// Gateway X25519 public key bytes.
    pub public_key: [u8; 32],
    /// Supported `(kdf_id, aead_id)` symmetric ciphersuites.
    pub symmetric_suites: Vec<(u16, u16)>,
}

impl OhttpKeyConfig {
    /// Creates an X25519 + HKDF-SHA256 + ChaCha20Poly1305 OHTTP key configuration.
    #[must_use]
    pub fn new_x25519_chacha20(key_id: u8, public_key: [u8; 32]) -> Self {
        Self {
            key_id,
            kem_id: KEM_DHKEM_X25519_HKDF_SHA256,
            public_key,
            symmetric_suites: vec![(KDF_HKDF_SHA256, AEAD_CHACHA20_POLY1305)],
        }
    }

    /// Encodes the key configuration in RFC 9458 Section 3.1 binary wire format.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let max_suites = usize::from(u16::MAX) / 4;
        let capped = &self.symmetric_suites[..self.symmetric_suites.len().min(max_suites)];
        let suites_byte_len =
            u16::try_from(capped.len().saturating_mul(4)).unwrap_or(u16::MAX - (u16::MAX % 4));
        let mut out = Vec::with_capacity(1 + 2 + 32 + 2 + usize::from(suites_byte_len));
        out.push(self.key_id);
        out.extend_from_slice(&self.kem_id.to_be_bytes());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&suites_byte_len.to_be_bytes());
        for &(kdf, aead) in capped {
            out.extend_from_slice(&kdf.to_be_bytes());
            out.extend_from_slice(&aead.to_be_bytes());
        }
        out
    }

    /// Encodes a length-prefixed `application/ohttp-keys` key configuration list (RFC 9458 §3.2).
    #[must_use]
    pub fn encode_key_list(configs: &[Self]) -> Vec<u8> {
        let mut out = Vec::new();
        for cfg in configs {
            let encoded = cfg.encode();
            let len = u16::try_from(encoded.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&encoded[..usize::from(len)]);
        }
        out
    }

    /// Parses a single RFC 9458 Section 3.1 binary key configuration.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidKeyConfig`] when truncated or using an unsupported KEM/suite.
    pub fn decode(bytes: &[u8]) -> Result<Self, OhttpError> {
        if bytes.len() < 1 + 2 + 32 + 2 {
            return Err(OhttpError::InvalidKeyConfig);
        }
        let key_id = bytes[0];
        let kem_id = u16::from_be_bytes([bytes[1], bytes[2]]);
        if kem_id != KEM_DHKEM_X25519_HKDF_SHA256 {
            return Err(OhttpError::InvalidKeyConfig);
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&bytes[3..35]);
        let suites_len = usize::from(u16::from_be_bytes([bytes[35], bytes[36]]));
        if suites_len == 0 || suites_len % 4 != 0 || 37 + suites_len > bytes.len() {
            return Err(OhttpError::InvalidKeyConfig);
        }
        let mut suites = Vec::with_capacity(suites_len / 4);
        for chunk in bytes[37..37 + suites_len].as_chunks::<4>().0 {
            let kdf = u16::from_be_bytes([chunk[0], chunk[1]]);
            let aead = u16::from_be_bytes([chunk[2], chunk[3]]);
            suites.push((kdf, aead));
        }
        let config = Self {
            key_id,
            kem_id,
            public_key,
            symmetric_suites: suites,
        };
        config.validate_supported()?;
        Ok(config)
    }

    /// Parses an `application/ohttp-keys` length-prefixed list and selects the first supported
    /// X25519 + HKDF-SHA256 + ChaCha20Poly1305 key configuration.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidKeyConfig`] if no supported configuration is present.
    pub fn decode_from_key_list(bytes: &[u8]) -> Result<Self, OhttpError> {
        let mut offset = 0usize;
        while offset + 2 <= bytes.len() {
            let item_len = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
            offset += 2;
            if offset + item_len > bytes.len() {
                return Err(OhttpError::InvalidKeyConfig);
            }
            if let Ok(cfg) = Self::decode(&bytes[offset..offset + item_len]) {
                return Ok(cfg);
            }
            offset += item_len;
        }
        Err(OhttpError::InvalidKeyConfig)
    }

    fn validate_supported(&self) -> Result<(), OhttpError> {
        if self.kem_id != KEM_DHKEM_X25519_HKDF_SHA256 {
            return Err(OhttpError::InvalidKeyConfig);
        }
        if !self
            .symmetric_suites
            .iter()
            .any(|&(kdf, aead)| kdf == KDF_HKDF_SHA256 && aead == AEAD_CHACHA20_POLY1305)
        {
            return Err(OhttpError::InvalidKeyConfig);
        }
        Ok(())
    }

    fn request_header(&self) -> [u8; 7] {
        let mut hdr = [0u8; 7];
        hdr[0] = self.key_id;
        hdr[1..3].copy_from_slice(&KEM_DHKEM_X25519_HKDF_SHA256.to_be_bytes());
        hdr[3..5].copy_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        hdr[5..7].copy_from_slice(&AEAD_CHACHA20_POLY1305.to_be_bytes());
        hdr
    }
}

/// Gateway key pair capable of decapsulating RFC 9458 OHTTP requests and sealing OHTTP responses.
pub struct OhttpGateway {
    key_id: u8,
    secret_key: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
}

impl std::fmt::Debug for OhttpGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhttpGateway")
            .field("key_id", &self.key_id)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl OhttpGateway {
    /// Generates a fresh X25519 OHTTP gateway key pair using OS CSPRNG entropy.
    #[must_use]
    pub fn generate(key_id: u8) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        Self::from_secret_bytes(key_id, *seed)
    }

    /// Constructs a gateway from explicit X25519 private key material.
    #[must_use]
    pub fn from_secret_bytes(key_id: u8, secret_bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        Self {
            key_id,
            secret_key: Zeroizing::new(secret.to_bytes()),
            public_key: public.to_bytes(),
        }
    }

    /// Returns the public [`OhttpKeyConfig`] advertised by this gateway.
    #[must_use]
    pub fn key_config(&self) -> OhttpKeyConfig {
        OhttpKeyConfig::new_x25519_chacha20(self.key_id, self.public_key)
    }

    /// Decapsulates an RFC 9458 `message/ohttp-req` payload into a [`BinaryHttpRequest`] and a
    /// one-time [`OhttpGatewayResponse`] sealer.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::MalformedPayload`], [`OhttpError::InvalidKeyConfig`], or
    /// [`OhttpError::CryptoFailure`] if decryption or authentication fails.
    pub fn decapsulate_request(
        &self,
        encapsulated_request: &[u8],
    ) -> Result<(BinaryHttpRequest, OhttpGatewayResponse), OhttpError> {
        // Header (7 bytes) + X25519 enc (32 bytes) + AEAD tag (>= 16 bytes)
        if encapsulated_request.len() < 7 + 32 + 16 {
            return Err(OhttpError::MalformedPayload);
        }
        let key_id = encapsulated_request[0];
        let kem_id = u16::from_be_bytes([encapsulated_request[1], encapsulated_request[2]]);
        let kdf_id = u16::from_be_bytes([encapsulated_request[3], encapsulated_request[4]]);
        let aead_id = u16::from_be_bytes([encapsulated_request[5], encapsulated_request[6]]);

        if key_id != self.key_id
            || kem_id != KEM_DHKEM_X25519_HKDF_SHA256
            || kdf_id != KDF_HKDF_SHA256
            || aead_id != AEAD_CHACHA20_POLY1305
        {
            return Err(OhttpError::InvalidKeyConfig);
        }

        let hdr = &encapsulated_request[0..7];
        let mut enc = [0u8; 32];
        enc.copy_from_slice(&encapsulated_request[7..39]);
        let ciphertext = &encapsulated_request[39..];

        let info = build_ohttp_request_info(hdr);
        let shared_secret = hpke_decap(&enc, &self.secret_key, &self.public_key)?;
        let ctx = hpke_key_schedule_base(&shared_secret, &info)?;
        let plaintext = aead_open(&ctx.key, &ctx.base_nonce, b"", ciphertext)?;
        let bhttp_req = BinaryHttpRequest::decode(&plaintext)?;

        let export_secret = hpke_export(
            &ctx.exporter_secret,
            OHTTP_RESPONSE_EXPORT_LABEL,
            RESPONSE_NONCE_LEN,
        )?;
        let responder = OhttpGatewayResponse { enc, export_secret };
        Ok((bhttp_req, responder))
    }
}

/// One-time gateway response encapsulator bound to a specific decapsulated OHTTP request.
pub struct OhttpGatewayResponse {
    enc: [u8; 32],
    export_secret: Zeroizing<[u8; RESPONSE_NONCE_LEN]>,
}

impl std::fmt::Debug for OhttpGatewayResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhttpGatewayResponse")
            .finish_non_exhaustive()
    }
}

impl OhttpGatewayResponse {
    /// Encapsulates a [`BinaryHttpResponse`] into an RFC 9458 `message/ohttp-res` payload.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::CryptoFailure`] or [`OhttpError::InvalidBinaryHttp`] on failure.
    pub fn encapsulate_response(
        self,
        response: &BinaryHttpResponse,
    ) -> Result<Vec<u8>, OhttpError> {
        let mut response_nonce = [0u8; RESPONSE_NONCE_LEN];
        OsRng.fill_bytes(&mut response_nonce);
        self.encapsulate_response_with_nonce(response, response_nonce)
    }

    fn encapsulate_response_with_nonce(
        self,
        response: &BinaryHttpResponse,
        response_nonce: [u8; RESPONSE_NONCE_LEN],
    ) -> Result<Vec<u8>, OhttpError> {
        let bhttp_bytes = response.encode()?;
        let material =
            derive_ohttp_response_key_nonce(&self.enc, &response_nonce, &self.export_secret)?;
        let ct = aead_seal(&material.key, &material.nonce, b"", &bhttp_bytes)?;

        let mut out = Vec::with_capacity(RESPONSE_NONCE_LEN + ct.len());
        out.extend_from_slice(&response_nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// One-time client response decoder bound to a specific encapsulated OHTTP request.
pub struct OhttpClientResponse {
    enc: [u8; 32],
    export_secret: Zeroizing<[u8; RESPONSE_NONCE_LEN]>,
}

impl std::fmt::Debug for OhttpClientResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhttpClientResponse")
            .finish_non_exhaustive()
    }
}

impl OhttpClientResponse {
    /// Decapsulates an RFC 9458 `message/ohttp-res` payload into a [`BinaryHttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::MalformedPayload`], [`OhttpError::CryptoFailure`], or
    /// [`OhttpError::InvalidBinaryHttp`] on failure.
    pub fn decapsulate_response(
        self,
        encapsulated_response: &[u8],
    ) -> Result<BinaryHttpResponse, OhttpError> {
        if encapsulated_response.len() < RESPONSE_NONCE_LEN + 16 {
            return Err(OhttpError::MalformedPayload);
        }
        let mut response_nonce = [0u8; RESPONSE_NONCE_LEN];
        response_nonce.copy_from_slice(&encapsulated_response[..RESPONSE_NONCE_LEN]);
        let ciphertext = &encapsulated_response[RESPONSE_NONCE_LEN..];

        let material =
            derive_ohttp_response_key_nonce(&self.enc, &response_nonce, &self.export_secret)?;
        let plaintext = aead_open(&material.key, &material.nonce, b"", ciphertext)?;
        BinaryHttpResponse::decode(&plaintext)
    }
}

/// Encapsulates a [`BinaryHttpRequest`] into an RFC 9458 `message/ohttp-req` payload using the
/// gateway's public [`OhttpKeyConfig`].
///
/// # Errors
///
/// Returns [`OhttpError::InvalidKeyConfig`], [`OhttpError::InvalidBinaryHttp`], or
/// [`OhttpError::CryptoFailure`] on failure.
pub fn encapsulate_ohttp_request(
    key_config: &OhttpKeyConfig,
    request: &BinaryHttpRequest,
) -> Result<(Vec<u8>, OhttpClientResponse), OhttpError> {
    let mut ephemeral_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *ephemeral_seed);
    encapsulate_ohttp_request_with_seed(key_config, request, *ephemeral_seed)
}

fn encapsulate_ohttp_request_with_seed(
    key_config: &OhttpKeyConfig,
    request: &BinaryHttpRequest,
    ephemeral_seed: [u8; 32],
) -> Result<(Vec<u8>, OhttpClientResponse), OhttpError> {
    key_config.validate_supported()?;
    let bhttp_bytes = request.encode()?;
    let hdr = key_config.request_header();
    let info = build_ohttp_request_info(&hdr);

    let (enc, shared_secret) = hpke_encap(&key_config.public_key, ephemeral_seed)?;
    let ctx = hpke_key_schedule_base(&shared_secret, &info)?;
    let ciphertext = aead_seal(&ctx.key, &ctx.base_nonce, b"", &bhttp_bytes)?;

    let export_secret = hpke_export(
        &ctx.exporter_secret,
        OHTTP_RESPONSE_EXPORT_LABEL,
        RESPONSE_NONCE_LEN,
    )?;

    let mut wire = Vec::with_capacity(7 + 32 + ciphertext.len());
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&enc);
    wire.extend_from_slice(&ciphertext);

    Ok((wire, OhttpClientResponse { enc, export_secret }))
}

/// Returns `true` if `ip` belongs to a loopback, RFC 1918 private, link-local, CGNAT, ULA,
/// IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible/NAT64 private, multicast, or reserved range.
#[must_use]
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ssrf_v4(v4),
        IpAddr::V6(v6) => is_forbidden_ssrf_v6(v6),
    }
}

fn is_forbidden_ssrf_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || a >= 240
}

fn is_forbidden_ssrf_v6(v6: Ipv6Addr) -> bool {
    // Reject all IPv4-mapped IPv6 addresses (`::ffff:0:0/96`).
    if v6.to_ipv4_mapped().is_some() {
        return true;
    }
    let segs = v6.segments();
    let seg0 = segs[0];
    if v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
    {
        return true;
    }
    // Deprecated IPv4-compatible `::a.b.c.d` (`::/96`), IPv4-translated `::ffff:0:a.b.c.d`, and
    // Well-Known NAT64 `64:ff9b::/96` wrapping non-public IPv4 addresses.
    let embedded_tail_v4 = Ipv4Addr::new(
        (segs[6] >> 8) as u8,
        segs[6] as u8,
        (segs[7] >> 8) as u8,
        segs[7] as u8,
    );
    if (segs[0..6] == [0, 0, 0, 0, 0, 0]
        || segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
        || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0])
        && is_forbidden_ssrf_v4(embedded_tail_v4)
    {
        return true;
    }
    // Local-use NAT64 `64:ff9b:1::/48` (RFC 8215).
    if seg0 == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 6to4 (`2002::/16`) embedding a non-public IPv4 address.
    if seg0 == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        if is_forbidden_ssrf_v4(embedded) {
            return true;
        }
    }
    false
}

fn validate_public_url_host(parsed: &Url) -> bool {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host() else {
        return false;
    };
    match host {
        Host::Ipv4(v4) => !is_forbidden_ssrf_v4(v4),
        Host::Ipv6(v6) => !is_forbidden_ssrf_v6(v6),
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.strip_suffix(".local").is_some()
                || lower.ends_with(".internal")
                || lower.ends_with(".home.arpa")
                || lower == "ip6-localhost"
                || lower == "ip6-loopback"
            {
                return false;
            }
            if let Ok(ip) = lower.parse::<IpAddr>() {
                return !is_forbidden_ssrf_ip(ip);
            }
            true
        }
    }
}

fn verify_resolved_relay_addrs(parsed: &Url) -> Result<(), OhttpError> {
    let host = parsed.host_str().ok_or(OhttpError::InvalidRelayUrl)?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| OhttpError::Transport(format!("relay dns resolution failed: {e}")))?;
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_forbidden_ssrf_ip(addr.ip()) {
            return Err(OhttpError::InvalidRelayUrl);
        }
    }
    if !saw_any {
        return Err(OhttpError::Transport(
            "relay dns returned no addresses".to_string(),
        ));
    }
    Ok(())
}

/// Configuration for the OHTTP blind image fetcher bound to a non-colluding Relay endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OhttpImageClient {
    relay_url: String,
    gateway_key_config: OhttpKeyConfig,
    policy: ImageFetchPolicy,
    max_response_bytes: usize,
    #[serde(default = "default_connect_timeout")]
    connect_timeout: Duration,
    #[serde(default = "default_read_timeout")]
    read_timeout: Duration,
    #[serde(default = "default_total_timeout")]
    total_timeout: Duration,
}

const fn default_connect_timeout() -> Duration {
    DEFAULT_OHTTP_CONNECT_TIMEOUT
}

const fn default_read_timeout() -> Duration {
    DEFAULT_OHTTP_READ_TIMEOUT
}

const fn default_total_timeout() -> Duration {
    DEFAULT_OHTTP_TOTAL_TIMEOUT
}

impl OhttpImageClient {
    /// Creates a new OHTTP image client.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidRelayUrl`] if `relay_url` is not a valid public `https://`
    /// URL, or [`OhttpError::InvalidKeyConfig`] if the gateway key configuration is unsupported.
    pub fn new(
        relay_url: &str,
        gateway_key_config: OhttpKeyConfig,
        policy: ImageFetchPolicy,
    ) -> Result<Self, OhttpError> {
        let parsed = Url::parse(relay_url).map_err(|_| OhttpError::InvalidRelayUrl)?;
        if parsed.scheme() != "https" || !validate_public_url_host(&parsed) {
            return Err(OhttpError::InvalidRelayUrl);
        }
        gateway_key_config.validate_supported()?;
        Ok(Self {
            relay_url: parsed.to_string(),
            gateway_key_config,
            policy,
            max_response_bytes: DEFAULT_MAX_OHTTP_RESPONSE_BYTES,
            connect_timeout: DEFAULT_OHTTP_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_OHTTP_READ_TIMEOUT,
            total_timeout: DEFAULT_OHTTP_TOTAL_TIMEOUT,
        })
    }

    /// Overrides the maximum accepted encapsulated response length in bytes.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(1024);
        self
    }

    /// Overrides connect, read, and total timeouts applied to Relay HTTP calls.
    #[must_use]
    pub fn with_timeouts(mut self, connect: Duration, read: Duration, total: Duration) -> Self {
        let floor = Duration::from_millis(100);
        self.connect_timeout = connect.max(floor);
        self.read_timeout = read.max(floor);
        self.total_timeout = total.max(floor);
        self
    }

    /// Returns the configured `(connect, read, total)` timeout tuple.
    #[must_use]
    pub const fn timeouts(&self) -> (Duration, Duration, Duration) {
        (self.connect_timeout, self.read_timeout, self.total_timeout)
    }

    /// Returns the configured non-colluding Relay URL.
    #[must_use]
    pub fn relay_url(&self) -> &str {
        &self.relay_url
    }

    /// Returns the active [`ImageFetchPolicy`].
    #[must_use]
    pub const fn policy(&self) -> ImageFetchPolicy {
        self.policy
    }

    /// Checks whether a fetch with `trigger` is permitted under the active [`ImageFetchPolicy`].
    #[must_use]
    pub const fn allows_fetch(&self, trigger: FetchTrigger) -> bool {
        match (self.policy, trigger) {
            (ImageFetchPolicy::BlockAll, _) => false,
            (ImageFetchPolicy::AskViaBlindRelay, FetchTrigger::UserRequested) => true,
            (ImageFetchPolicy::AskViaBlindRelay, FetchTrigger::BackgroundPreCache) => false,
            (ImageFetchPolicy::DecoupledBlindPreCache, _) => true,
        }
    }

    /// Builds and encapsulates an OHTTP `GET` image request without performing network I/O.
    ///
    /// Strips all identifying headers (`Cookie`, `Authorization`, `Referer`, custom `User-Agent`)
    /// so the remote origin sees only a minimal privacy-preserving image request.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::BlockedByPolicy`] when denied by policy, or
    /// [`OhttpError::InvalidTargetUrl`] for malformed/non-HTTP(S) URLs.
    pub fn prepare_image_request(
        &self,
        image_url: &str,
        trigger: FetchTrigger,
    ) -> Result<(Vec<u8>, OhttpClientResponse), OhttpError> {
        if !self.allows_fetch(trigger) {
            return Err(OhttpError::BlockedByPolicy);
        }
        let bhttp_req = BinaryHttpRequest::for_image_get(image_url)?;
        encapsulate_ohttp_request(&self.gateway_key_config, &bhttp_req)
    }

    /// Fetches a remote image strictly through the configured Oblivious HTTP Relay.
    ///
    /// Never connects directly to the image's origin server.
    ///
    /// # Errors
    ///
    /// Returns an [`OhttpError`] if policy blocks the fetch, encapsulation/decapsulation fails,
    /// or the Relay transport fails.
    pub fn fetch_image_via_relay(
        &self,
        image_url: &str,
        trigger: FetchTrigger,
    ) -> Result<BinaryHttpResponse, OhttpError> {
        let (ohttp_req_bytes, response_decoder) = self.prepare_image_request(image_url, trigger)?;

        let parsed_relay = Url::parse(&self.relay_url).map_err(|_| OhttpError::InvalidRelayUrl)?;
        if parsed_relay.scheme() != "https" || !validate_public_url_host(&parsed_relay) {
            return Err(OhttpError::InvalidRelayUrl);
        }
        verify_resolved_relay_addrs(&parsed_relay)?;

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(self.connect_timeout))
            .timeout_recv_response(Some(self.read_timeout))
            .timeout_recv_body(Some(self.read_timeout))
            .timeout_per_read(Some(self.read_timeout))
            .timeout_global(Some(self.total_timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into();

        let mut http_resp = agent
            .post(&self.relay_url)
            .header("Content-Type", MEDIA_TYPE_OHTTP_REQ)
            .header("Accept", MEDIA_TYPE_OHTTP_RES)
            .send(ohttp_req_bytes.as_slice())
            .map_err(|e| OhttpError::Transport(e.to_string()))?;

        let status = http_resp.status().as_u16();
        if status != 200 {
            return Err(OhttpError::Transport(format!(
                "relay returned http {status}"
            )));
        }

        let enc_resp = http_resp
            .body_mut()
            .with_config()
            .limit(self.max_response_bytes as u64)
            .read_to_vec()
            .map_err(|e| OhttpError::Transport(e.to_string()))?;

        response_decoder.decapsulate_response(&enc_resp)
    }
}

// ============================================================================
// RFC 9292 Binary Representation of HTTP Messages (`message/bhttp`)
// ============================================================================

/// RFC 9292 Known-Length Binary HTTP Request (`framing indicator = 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryHttpRequest {
    /// HTTP method (e.g. `"GET"`).
    pub method: String,
    /// URI scheme (`"https"` or `"http"`).
    pub scheme: String,
    /// Host (and optional `:port`) authority.
    pub authority: String,
    /// Request path and optional `?query`.
    pub path: String,
    /// Lowercase HTTP header `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Optional request body bytes.
    pub body: Vec<u8>,
}

impl BinaryHttpRequest {
    /// Builds a minimal privacy-preserving `GET` Binary HTTP request for a remote image URL.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidTargetUrl`] when `image_url` is not a valid `http`/`https` URL.
    pub fn for_image_get(image_url: &str) -> Result<Self, OhttpError> {
        let parsed = Url::parse(image_url).map_err(|_| OhttpError::InvalidTargetUrl)?;
        let scheme = parsed.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(OhttpError::InvalidTargetUrl);
        }
        if !validate_public_url_host(&parsed) {
            return Err(OhttpError::InvalidTargetUrl);
        }
        let host = parsed.host_str().ok_or(OhttpError::InvalidTargetUrl)?;
        let authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        Ok(Self {
            method: "GET".to_string(),
            scheme: scheme.to_string(),
            authority,
            path,
            headers: vec![(
                "accept".to_string(),
                "image/png,image/jpeg,image/webp,image/gif,image/svg+xml;q=0.8".to_string(),
            )],
            body: Vec::new(),
        })
    }

    /// Encodes the request in RFC 9292 Known-Length Request binary format.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidBinaryHttp`] if any length exceeds QUIC varint bounds.
    pub fn encode(&self) -> Result<Vec<u8>, OhttpError> {
        let mut out = Vec::new();
        encode_varint(0, &mut out)?; // Framing indicator 0: Known-Length Request
        encode_bytes(self.method.as_bytes(), &mut out)?;
        encode_bytes(self.scheme.as_bytes(), &mut out)?;
        encode_bytes(self.authority.as_bytes(), &mut out)?;
        encode_bytes(self.path.as_bytes(), &mut out)?;
        encode_field_section(&self.headers, &mut out)?;
        encode_bytes(&self.body, &mut out)?;
        encode_varint(0, &mut out)?; // Empty trailer field section
        Ok(out)
    }

    /// Decodes an RFC 9292 Known-Length Request binary buffer.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidBinaryHttp`] if framing or UTF-8 validation fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, OhttpError> {
        let mut cursor = 0usize;
        let framing = decode_varint(bytes, &mut cursor)?;
        if framing != 0 {
            return Err(OhttpError::InvalidBinaryHttp);
        }
        let method = decode_utf8_bytes(bytes, &mut cursor)?;
        let scheme = decode_utf8_bytes(bytes, &mut cursor)?;
        let authority = decode_utf8_bytes(bytes, &mut cursor)?;
        let path = decode_utf8_bytes(bytes, &mut cursor)?;
        let headers = decode_field_section(bytes, &mut cursor)?;
        let body = if cursor < bytes.len() {
            decode_bytes(bytes, &mut cursor)?.to_vec()
        } else {
            Vec::new()
        };
        if cursor < bytes.len() {
            let _trailers = decode_field_section(bytes, &mut cursor)?;
        }
        Ok(Self {
            method,
            scheme,
            authority,
            path,
            headers,
            body,
        })
    }
}

/// RFC 9292 Known-Length Binary HTTP Response (`framing indicator = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryHttpResponse {
    /// HTTP status code (e.g. `200`).
    pub status: u16,
    /// Lowercase response headers.
    pub headers: Vec<(String, String)>,
    /// Response body bytes (e.g. remote image bytes).
    pub body: Vec<u8>,
}

impl BinaryHttpResponse {
    /// Looks up the first matching header value (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Encodes the response in RFC 9292 Known-Length Response binary format.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidBinaryHttp`] if any length exceeds QUIC varint bounds.
    pub fn encode(&self) -> Result<Vec<u8>, OhttpError> {
        let mut out = Vec::new();
        encode_varint(1, &mut out)?; // Framing indicator 1: Known-Length Response
        encode_varint(u64::from(self.status), &mut out)?;
        encode_field_section(&self.headers, &mut out)?;
        encode_bytes(&self.body, &mut out)?;
        encode_varint(0, &mut out)?; // Empty trailer section
        Ok(out)
    }

    /// Decodes an RFC 9292 Known-Length Response binary buffer.
    ///
    /// # Errors
    ///
    /// Returns [`OhttpError::InvalidBinaryHttp`] on malformed framing or invalid status code.
    pub fn decode(bytes: &[u8]) -> Result<Self, OhttpError> {
        let mut cursor = 0usize;
        let framing = decode_varint(bytes, &mut cursor)?;
        if framing != 1 {
            return Err(OhttpError::InvalidBinaryHttp);
        }
        let status_u64 = decode_varint(bytes, &mut cursor)?;
        let status = u16::try_from(status_u64).map_err(|_| OhttpError::InvalidBinaryHttp)?;
        let headers = decode_field_section(bytes, &mut cursor)?;
        let body = if cursor < bytes.len() {
            decode_bytes(bytes, &mut cursor)?.to_vec()
        } else {
            Vec::new()
        };
        if cursor < bytes.len() {
            let _trailers = decode_field_section(bytes, &mut cursor)?;
        }
        Ok(Self {
            status,
            headers,
            body,
        })
    }
}

fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<(), OhttpError> {
    if value < (1 << 6) {
        out.push(value as u8);
    } else if value < (1 << 14) {
        let v = (value as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < (1 << 30) {
        let v = (value as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < (1 << 62) {
        let v = value | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(OhttpError::InvalidBinaryHttp);
    }
    Ok(())
}

fn decode_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64, OhttpError> {
    if *cursor >= bytes.len() {
        return Err(OhttpError::InvalidBinaryHttp);
    }
    let first = bytes[*cursor];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *cursor + len > bytes.len() {
        return Err(OhttpError::InvalidBinaryHttp);
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &bytes[*cursor + 1..*cursor + len] {
        val = (val << 8) | u64::from(b);
    }
    *cursor += len;
    Ok(val)
}

fn encode_bytes(data: &[u8], out: &mut Vec<u8>) -> Result<(), OhttpError> {
    encode_varint(data.len() as u64, out)?;
    out.extend_from_slice(data);
    Ok(())
}

fn decode_bytes<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], OhttpError> {
    let len_u64 = decode_varint(bytes, cursor)?;
    let len = usize::try_from(len_u64).map_err(|_| OhttpError::InvalidBinaryHttp)?;
    let end = cursor
        .checked_add(len)
        .ok_or(OhttpError::InvalidBinaryHttp)?;
    if end > bytes.len() {
        return Err(OhttpError::InvalidBinaryHttp);
    }
    let slice = &bytes[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn decode_utf8_bytes(bytes: &[u8], cursor: &mut usize) -> Result<String, OhttpError> {
    let slice = decode_bytes(bytes, cursor)?;
    std::str::from_utf8(slice)
        .map(ToString::to_string)
        .map_err(|_| OhttpError::InvalidBinaryHttp)
}

fn encode_field_section(fields: &[(String, String)], out: &mut Vec<u8>) -> Result<(), OhttpError> {
    let mut section = Vec::new();
    for (name, value) in fields {
        encode_bytes(name.to_ascii_lowercase().as_bytes(), &mut section)?;
        encode_bytes(value.as_bytes(), &mut section)?;
    }
    encode_bytes(&section, out)
}

fn decode_field_section(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<Vec<(String, String)>, OhttpError> {
    let section = decode_bytes(bytes, cursor)?;
    let mut inner = 0usize;
    let mut fields = Vec::new();
    while inner < section.len() {
        let name = decode_utf8_bytes(section, &mut inner)?;
        let value = decode_utf8_bytes(section, &mut inner)?;
        fields.push((name, value));
    }
    Ok(fields)
}

// ============================================================================
// RFC 9180 HPKE Base Mode (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20Poly1305)
// ============================================================================

struct HpkeContext {
    key: Zeroizing<[u8; NK]>,
    base_nonce: Zeroizing<[u8; NN]>,
    exporter_secret: Zeroizing<[u8; NSECRET]>,
}

fn build_ohttp_request_info(hdr: &[u8]) -> Vec<u8> {
    let mut info = Vec::with_capacity(OHTTP_REQUEST_INFO_LABEL.len() + hdr.len());
    info.extend_from_slice(OHTTP_REQUEST_INFO_LABEL);
    info.extend_from_slice(hdr);
    info
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut labeled_ikm =
        Vec::with_capacity(HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);

    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    out
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), OhttpError> {
    let len_u16 = u16::try_from(out.len()).map_err(|_| OhttpError::CryptoFailure)?;
    let mut labeled_info = Vec::with_capacity(
        2 + HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + info.len(),
    );
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| OhttpError::CryptoFailure)?;
    hk.expand(&labeled_info, out)
        .map_err(|_| OhttpError::CryptoFailure)
}

fn dhkem_extract_and_expand(
    dh: &[u8; 32],
    kem_context: &[u8],
) -> Result<Zeroizing<[u8; NSECRET]>, OhttpError> {
    let eae_prk = labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh);
    let mut shared_secret = Zeroizing::new([0u8; NSECRET]);
    labeled_expand(
        KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        kem_context,
        &mut *shared_secret,
    )?;
    Ok(shared_secret)
}

fn hpke_encap(
    pk_r_bytes: &[u8; 32],
    ephemeral_seed: [u8; 32],
) -> Result<([u8; 32], Zeroizing<[u8; NSECRET]>), OhttpError> {
    let sk_e = StaticSecret::from(ephemeral_seed);
    let pk_e = PublicKey::from(&sk_e);
    let pk_r = PublicKey::from(*pk_r_bytes);
    let dh = sk_e.diffie_hellman(&pk_r);
    let dh_bytes = Zeroizing::new(*dh.as_bytes());
    if dh_bytes.iter().all(|&b| b == 0) {
        return Err(OhttpError::CryptoFailure);
    }

    let enc = pk_e.to_bytes();
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(&enc);
    kem_context[32..].copy_from_slice(pk_r_bytes);

    let shared_secret = dhkem_extract_and_expand(&dh_bytes, &kem_context)?;
    Ok((enc, shared_secret))
}

fn hpke_decap(
    enc: &[u8; 32],
    sk_r_bytes: &[u8; 32],
    pk_r_bytes: &[u8; 32],
) -> Result<Zeroizing<[u8; NSECRET]>, OhttpError> {
    let sk_r = StaticSecret::from(*sk_r_bytes);
    let pk_e = PublicKey::from(*enc);
    let dh = sk_r.diffie_hellman(&pk_e);
    let dh_bytes = Zeroizing::new(*dh.as_bytes());
    if dh_bytes.iter().all(|&b| b == 0) {
        return Err(OhttpError::CryptoFailure);
    }

    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_r_bytes);

    dhkem_extract_and_expand(&dh_bytes, &kem_context)
}

fn hpke_key_schedule_base(
    shared_secret: &[u8; NSECRET],
    info: &[u8],
) -> Result<HpkeContext, OhttpError> {
    let psk_id_hash = labeled_extract(HPKE_SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(HPKE_SUITE_ID, b"", b"info_hash", info);

    let mut ks_context = Vec::with_capacity(1 + 32 + 32);
    ks_context.push(0x00); // mode_base
    ks_context.extend_from_slice(&*psk_id_hash);
    ks_context.extend_from_slice(&*info_hash);

    let secret = labeled_extract(HPKE_SUITE_ID, shared_secret, b"secret", b"");

    let mut key = Zeroizing::new([0u8; NK]);
    labeled_expand(HPKE_SUITE_ID, &secret, b"key", &ks_context, &mut *key)?;

    let mut base_nonce = Zeroizing::new([0u8; NN]);
    labeled_expand(
        HPKE_SUITE_ID,
        &secret,
        b"base_nonce",
        &ks_context,
        &mut *base_nonce,
    )?;

    let mut exporter_secret = Zeroizing::new([0u8; NSECRET]);
    labeled_expand(
        HPKE_SUITE_ID,
        &secret,
        b"exp",
        &ks_context,
        &mut *exporter_secret,
    )?;

    Ok(HpkeContext {
        key,
        base_nonce,
        exporter_secret,
    })
}

fn hpke_export(
    exporter_secret: &[u8; NSECRET],
    exporter_context: &[u8],
    len: usize,
) -> Result<Zeroizing<[u8; RESPONSE_NONCE_LEN]>, OhttpError> {
    if len != RESPONSE_NONCE_LEN {
        return Err(OhttpError::CryptoFailure);
    }
    let mut out = Zeroizing::new([0u8; RESPONSE_NONCE_LEN]);
    labeled_expand(
        HPKE_SUITE_ID,
        exporter_secret,
        b"sec",
        exporter_context,
        &mut *out,
    )?;
    Ok(out)
}

struct ResponseKeyNonce {
    key: Zeroizing<[u8; NK]>,
    nonce: Zeroizing<[u8; NN]>,
}

fn derive_ohttp_response_key_nonce(
    enc: &[u8; 32],
    response_nonce: &[u8; RESPONSE_NONCE_LEN],
    export_secret: &[u8; RESPONSE_NONCE_LEN],
) -> Result<ResponseKeyNonce, OhttpError> {
    let mut salt = Vec::with_capacity(enc.len() + response_nonce.len());
    salt.extend_from_slice(enc);
    salt.extend_from_slice(response_nonce);

    let (_, hk) = Hkdf::<Sha256>::extract(Some(&salt), export_secret);
    let mut key = Zeroizing::new([0u8; NK]);
    hk.expand(b"key", &mut *key)
        .map_err(|_| OhttpError::CryptoFailure)?;

    let mut nonce = Zeroizing::new([0u8; NN]);
    hk.expand(b"nonce", &mut *nonce)
        .map_err(|_| OhttpError::CryptoFailure)?;

    Ok(ResponseKeyNonce { key, nonce })
}

fn aead_seal(
    key: &[u8; NK],
    nonce: &[u8; NN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, OhttpError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| OhttpError::CryptoFailure)
}

fn aead_open(
    key: &[u8; NK],
    nonce: &[u8; NN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, OhttpError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| OhttpError::CryptoFailure)
}
