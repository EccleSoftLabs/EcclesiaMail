//! Optional out-of-process Tor-circuit image proxy worker (`arti-tor.expack`).
//!
//! Security and privacy invariants:
//! - Kept strictly outside the core `ecclesiamail` binary to preserve enterprise EDR cleanliness
//!   and the `<= 20 MB` installer budget.
//! - Uses remote DNS resolution (`socks5h://`) over the Tor circuit so image hostnames never leak
//!   to local clearnet DNS resolvers.
//! - **Strict no-clearnet-IP-leak invariant:** when a CDN returns HTTP `403`, `429`, `451`, or
//!   `503` over Tor, this worker unconditionally returns [`ArtiProxyError::CdnBlockedOverTor`] with
//!   `clearnet_fallback_allowed: false` and NEVER retries over a direct clearnet socket.
//! - Blocks non-HTTPS URLs, URL userinfo, localhost, and RFC 1918 / link-local / ULA addresses.

use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::ipc::{
    ERR_CLEARNET_BLOCKED, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, IpcError,
    IpcRequest, IpcRpcError, serve_framed_loop,
};

/// Default maximum remote image payload size fetched through the Tor circuit (10 MiB).
pub const DEFAULT_MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;

/// Default local Tor SOCKS5h endpoint (remote DNS inside Tor circuit).
pub const DEFAULT_TOR_SOCKS5H_ENDPOINT: &str = "socks5h://127.0.0.1:9050";

/// HTTP status codes treated as CDN Tor-exit blocks where clearnet fallback is strictly refused.
pub const CDN_BLOCK_STATUS_CODES: &[u16] = &[403, 429, 451, 503];

/// Sealed fallback behavior making silent clearnet downgrade unrepresentable in the type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPolicy {
    /// Refuse the fetch cleanly without ever opening a direct clearnet connection.
    #[default]
    RefuseOnBlock,
}

/// Errors returned by the out-of-process Tor-circuit image proxy worker.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ArtiProxyError {
    /// Remote CDN blocked the Tor exit node (HTTP 403/429/451/503); clearnet fallback is forbidden.
    #[error(
        "CDN blocked Tor circuit with HTTP {status} for `{url}`; clearnet fallback forbidden (clearnet_fallback_allowed={clearnet_fallback_allowed})"
    )]
    CdnBlockedOverTor {
        /// HTTP status code returned over Tor.
        status: u16,
        /// Requested image URL.
        url: String,
        /// Always `false` to assert no silent clearnet downgrade occurred.
        clearnet_fallback_allowed: bool,
    },
    /// Caller or redirect attempted a disallowed clearnet downgrade.
    #[error("clearnet downgrade is strictly forbidden for `{url}`: {reason}")]
    ClearnetDowngradeForbidden {
        /// Affected URL.
        url: String,
        /// Reason the downgrade was rejected.
        reason: String,
    },
    /// Target URL failed HTTPS-only or anti-SSRF validation.
    #[error("rejected remote image URL: {0}")]
    InvalidUrl(String),
    /// Proxy endpoint configuration did not use `socks5h://` remote DNS resolution.
    #[error("invalid Tor SOCKS5h endpoint `{0}`")]
    InvalidProxyEndpoint(String),
    /// Image body exceeded the configured maximum byte limit.
    #[error("remote image exceeded {limit} byte limit (received {actual} bytes)")]
    ResponseTooLarge {
        /// Configured ceiling.
        limit: usize,
        /// Observed size.
        actual: usize,
    },
    /// Underlying Tor circuit transport error.
    #[error("Tor circuit transport error: {0}")]
    Transport(String),
}

/// Policy governing one [`ArtiImageProxyWorker`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitFetchPolicy {
    /// Maximum response payload bytes accepted per image.
    pub max_image_bytes: usize,
    /// Per-request network timeout in milliseconds.
    pub timeout_ms: u64,
    /// Guaranteed no-clearnet fallback policy.
    pub fallback: FallbackPolicy,
}

impl Default for CircuitFetchPolicy {
    fn default() -> Self {
        Self {
            max_image_bytes: DEFAULT_MAX_IMAGE_BYTES,
            timeout_ms: 20_000,
            fallback: FallbackPolicy::RefuseOnBlock,
        }
    }
}

/// Request sent to [`ArtiImageProxyWorker::fetch_image`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFetchRequest {
    /// HTTPS image URL to fetch exclusively over Tor.
    pub url: String,
    /// Optional per-request max bytes override (capped by policy ceiling).
    pub max_bytes: Option<usize>,
    /// Explicitly rejected if a caller ever attempts to ask for clearnet fallback.
    #[serde(default)]
    pub allow_clearnet_fallback: bool,
}

/// Raw HTTP response returned by a [`TorCircuitTransport`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorCircuitResponse {
    /// HTTP status code received over the Tor circuit.
    pub status: u16,
    /// Response `Content-Type` header if present.
    pub content_type: Option<String>,
    /// Optional `Location` header for redirect inspection.
    pub location: Option<String>,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Opaque circuit identifier assigned by the Tor router.
    pub circuit_id: String,
}

/// Verified image payload returned after a Tor-only fetch succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFetchResponse {
    /// HTTP status code (`200`).
    pub status: u16,
    /// Response `Content-Type` header.
    pub content_type: String,
    /// Base64-encoded image bytes for JSON-RPC transport.
    pub body_b64: String,
    /// Total raw image byte length.
    pub byte_len: usize,
    /// Opaque Tor circuit identifier.
    pub circuit_id: String,
    /// Always `false`: confirms no clearnet socket was ever opened.
    pub clearnet_touched: bool,
}

/// Abstraction over a Tor circuit HTTP transport (real `socks5h://` client in production).
pub trait TorCircuitTransport: Send + Sync {
    /// Performs a single HTTP GET over an anonymous Tor circuit without following clearnet hops.
    ///
    /// # Errors
    ///
    /// Returns [`ArtiProxyError::Transport`] when the circuit cannot connect or complete I/O.
    fn fetch_over_tor(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<TorCircuitResponse, ArtiProxyError>;
}

/// Production Tor SOCKS5h HTTP transport backed by `ureq` (`socks-proxy` + `platform-verifier`).
///
/// Requires a `socks5h://` endpoint so DNS resolution happens exclusively inside the Tor exit
/// circuit, preventing local clearnet DNS leaks.
#[derive(Debug, Clone)]
pub struct Socks5hTorTransport {
    socks5h_proxy: String,
}

impl Socks5hTorTransport {
    /// Creates a Tor transport bound strictly to a `socks5h://` proxy URI.
    ///
    /// # Errors
    ///
    /// Returns [`ArtiProxyError::InvalidProxyEndpoint`] if `socks5h_proxy` does not start with
    /// `socks5h://`.
    pub fn new(socks5h_proxy: impl Into<String>) -> Result<Self, ArtiProxyError> {
        let proxy = socks5h_proxy.into();
        if !proxy.starts_with("socks5h://") {
            return Err(ArtiProxyError::InvalidProxyEndpoint(format!(
                "`{proxy}` must use socks5h:// to guarantee remote DNS resolution inside Tor"
            )));
        }
        Ok(Self {
            socks5h_proxy: proxy,
        })
    }

    /// Returns the configured `socks5h://` endpoint URI.
    #[must_use]
    pub fn proxy_uri(&self) -> &str {
        &self.socks5h_proxy
    }
}

impl TorCircuitTransport for Socks5hTorTransport {
    fn fetch_over_tor(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<TorCircuitResponse, ArtiProxyError> {
        let proxy = ureq::Proxy::new(&self.socks5h_proxy)
            .map_err(|err| ArtiProxyError::InvalidProxyEndpoint(err.to_string()))?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(Some(proxy))
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(timeout))
            .build()
            .into();

        let response = agent
            .get(url)
            .header("User-Agent", "EcclesiaMail-ImageProxy/1.0")
            .call()
            .map_err(|err| ArtiProxyError::Transport(err.to_string()))?;

        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let limit_plus_one = max_bytes.saturating_add(1) as u64;
        let mut reader = response.into_body().into_reader().take(limit_plus_one);
        let mut body = Vec::new();
        reader
            .read_to_end(&mut body)
            .map_err(|err| ArtiProxyError::Transport(err.to_string()))?;
        if body.len() > max_bytes {
            return Err(ArtiProxyError::ResponseTooLarge {
                limit: max_bytes,
                actual: body.len(),
            });
        }

        Ok(TorCircuitResponse {
            status,
            content_type,
            location,
            body,
            circuit_id: "socks5h-tor-circuit".to_owned(),
        })
    }
}

/// Validates that `url` is a public `https://` URL safe to fetch through Tor (rejecting clearnet
/// HTTP, credentials, localhost, and private/loopback/link-local IP literals).
///
/// # Errors
///
/// Returns [`ArtiProxyError::InvalidUrl`] or [`ArtiProxyError::ClearnetDowngradeForbidden`].
pub fn validate_https_image_url(url: &str) -> Result<(), ArtiProxyError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err(ArtiProxyError::InvalidUrl(
            "URL is empty or exceeds 4096 characters".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ArtiProxyError::InvalidUrl(
            "URL contains control characters".to_owned(),
        ));
    }
    if trimmed.starts_with("http://") {
        return Err(ArtiProxyError::ClearnetDowngradeForbidden {
            url: trimmed.to_owned(),
            reason: "plaintext http:// URLs are forbidden".to_owned(),
        });
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(ArtiProxyError::InvalidUrl(
            "only https:// image URLs are permitted".to_owned(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(ArtiProxyError::InvalidUrl(
            "URL is missing host authority".to_owned(),
        ));
    }
    if authority.contains('@') {
        return Err(ArtiProxyError::InvalidUrl(
            "URL userinfo credentials are forbidden".to_owned(),
        ));
    }

    let host = extract_host(authority)?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower.contains('%')
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.strip_suffix(".local").is_some()
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
        || host_lower == "ip6-localhost"
        || host_lower == "ip6-loopback"
    {
        return Err(ArtiProxyError::InvalidUrl(format!(
            "local hostname `{host}` is forbidden"
        )));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(ArtiProxyError::InvalidUrl(format!(
                "non-public IP address `{ip}` is forbidden"
            )));
        }
    } else if looks_like_obfuscated_ip(&host_lower) {
        return Err(ArtiProxyError::InvalidUrl(format!(
            "obfuscated numeric IP host `{host}` is forbidden"
        )));
    }
    Ok(())
}

fn looks_like_obfuscated_ip(host_lower: &str) -> bool {
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label.strip_prefix("0x").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                }))
    })
}

fn extract_host(authority: &str) -> Result<&str, ArtiProxyError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, _rest)) = after_open.split_once(']') else {
            return Err(ArtiProxyError::InvalidUrl(
                "unterminated IPv6 host literal".to_owned(),
            ));
        };
        Ok(ipv6)
    } else {
        Ok(authority.split(':').next().unwrap_or(authority))
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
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

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    // Unwrap IPv4-mapped IPv6 (`::ffff:0:0/96`, e.g. `::ffff:127.0.0.1`, `::ffff:10.0.0.1`,
    // `::ffff:169.254.169.254`) and apply strict IPv4 non-public filtering.
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_non_public_v4(mapped_v4);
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

    // Embedded trailing IPv4 in:
    // - deprecated IPv4-compatible `::/96` (`::127.0.0.1`, `::10.0.0.1`)
    // - IPv4-translated `::ffff:0:0:0/96`
    // - Well-Known NAT64 `64:ff9b::/96` (RFC 6052)
    let tail_v4 = Ipv4Addr::new(
        (segs[6] >> 8) as u8,
        segs[6] as u8,
        (segs[7] >> 8) as u8,
        segs[7] as u8,
    );
    if (segs[0..6] == [0, 0, 0, 0, 0, 0]
        || segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
        || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0])
        && is_non_public_v4(tail_v4)
    {
        return true;
    }

    // Local-use NAT64 `64:ff9b:1::/48` (RFC 8215) is strictly private/local.
    if seg0 == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }

    // 6to4 (`2002::/16`) embedding a private/loopback/link-local IPv4 address.
    if seg0 == 0x2002 {
        let embedded_v4 = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        if is_non_public_v4(embedded_v4) {
            return true;
        }
    }

    // Teredo (`2001:0000::/32`) carries inverted client IPv4 in the final 32 bits.
    if seg0 == 0x2001 && segs[1] == 0x0000 {
        let client_v4 = Ipv4Addr::new(
            !((segs[6] >> 8) as u8),
            !(segs[6] as u8),
            !((segs[7] >> 8) as u8),
            !(segs[7] as u8),
        );
        if is_non_public_v4(client_v4) {
            return true;
        }
    }

    false
}

/// Tor-only image fetch worker that guarantees zero clearnet IP leakage on CDN blocks.
#[derive(Debug)]
pub struct ArtiImageProxyWorker<T: TorCircuitTransport> {
    transport: T,
    policy: CircuitFetchPolicy,
}

impl<T: TorCircuitTransport> ArtiImageProxyWorker<T> {
    /// Creates a new image proxy worker with `transport` and `policy`.
    #[must_use]
    pub fn new(transport: T, policy: CircuitFetchPolicy) -> Self {
        Self { transport, policy }
    }

    /// Borrows the active fetch policy.
    #[must_use]
    pub const fn policy(&self) -> &CircuitFetchPolicy {
        &self.policy
    }

    /// Fetches an image strictly over the Tor circuit, unconditionally refusing any clearnet
    /// fallback on CDN HTTP 403/429/451/503 blocks.
    ///
    /// # Errors
    ///
    /// Returns [`ArtiProxyError::ClearnetDowngradeForbidden`] if the caller requested clearnet
    /// fallback or the server attempted a clearnet redirect, [`ArtiProxyError::CdnBlockedOverTor`]
    /// on HTTP 403/429/451/503, or validation/size/transport errors.
    pub fn fetch_image(
        &self,
        req: &ImageFetchRequest,
    ) -> Result<ImageFetchResponse, ArtiProxyError> {
        if req.allow_clearnet_fallback {
            return Err(ArtiProxyError::ClearnetDowngradeForbidden {
                url: req.url.clone(),
                reason: "caller requested clearnet fallback, which is unconditionally prohibited"
                    .to_owned(),
            });
        }
        validate_https_image_url(&req.url)?;

        let effective_max = req.max_bytes.map_or(self.policy.max_image_bytes, |n| {
            n.min(self.policy.max_image_bytes)
        });
        let timeout = Duration::from_millis(self.policy.timeout_ms.max(1000));
        let resp = self
            .transport
            .fetch_over_tor(&req.url, effective_max, timeout)?;

        if CDN_BLOCK_STATUS_CODES.contains(&resp.status) {
            return Err(ArtiProxyError::CdnBlockedOverTor {
                status: resp.status,
                url: req.url.clone(),
                clearnet_fallback_allowed: false,
            });
        }

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp.location.as_deref().unwrap_or("<missing>");
            return Err(ArtiProxyError::ClearnetDowngradeForbidden {
                url: req.url.clone(),
                reason: format!(
                    "unverified redirect (HTTP {}) to `{loc}` refused without clearnet follow",
                    resp.status
                ),
            });
        }

        if resp.status != 200 {
            return Err(ArtiProxyError::Transport(format!(
                "unexpected HTTP status {} over Tor circuit",
                resp.status
            )));
        }

        if resp.body.len() > effective_max {
            return Err(ArtiProxyError::ResponseTooLarge {
                limit: effective_max,
                actual: resp.body.len(),
            });
        }

        let byte_len = resp.body.len();
        let content_type = resp
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_owned());

        Ok(ImageFetchResponse {
            status: resp.status,
            content_type,
            body_b64: BASE64.encode(&resp.body),
            byte_len,
            circuit_id: resp.circuit_id,
            clearnet_touched: false,
        })
    }
}

/// Framed JSON-RPC 2.0 handler wrapping [`ArtiImageProxyWorker`].
#[derive(Debug)]
pub struct ArtiIpcHandler<T: TorCircuitTransport> {
    worker: ArtiImageProxyWorker<T>,
}

impl<T: TorCircuitTransport> ArtiIpcHandler<T> {
    /// Creates a new IPC handler backed by `worker`.
    #[must_use]
    pub fn new(worker: ArtiImageProxyWorker<T>) -> Self {
        Self { worker }
    }

    /// Dispatches one JSON-RPC request (`"arti.policy"`, `"arti.fetch_image"`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcRpcError`] with [`ERR_CLEARNET_BLOCKED`] on CDN 403/429 blocks or clearnet
    /// downgrade attempts.
    pub fn handle_request(&mut self, req: &IpcRequest) -> Result<Value, IpcRpcError> {
        match req.method.as_str() {
            "arti.policy" => Ok(json!({
                "fallback": self.worker.policy().fallback,
                "max_image_bytes": self.worker.policy().max_image_bytes,
                "clearnet_fallback_allowed": false,
                "dns_mode": "remote_socks5h",
            })),
            "arti.fetch_image" => {
                let fetch_req: ImageFetchRequest = serde_json::from_value(req.params.clone())
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                match self.worker.fetch_image(&fetch_req) {
                    Ok(resp) => serde_json::to_value(&resp)
                        .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string())),
                    Err(ArtiProxyError::CdnBlockedOverTor {
                        status,
                        url,
                        clearnet_fallback_allowed,
                    }) => Err(IpcRpcError::with_data(
                        ERR_CLEARNET_BLOCKED,
                        format!("CDN blocked Tor circuit with HTTP {status}"),
                        json!({
                            "http_status": status,
                            "url": url,
                            "clearnet_fallback_allowed": clearnet_fallback_allowed,
                        }),
                    )),
                    Err(ArtiProxyError::ClearnetDowngradeForbidden { url, reason }) => {
                        Err(IpcRpcError::with_data(
                            ERR_CLEARNET_BLOCKED,
                            reason,
                            json!({
                                "url": url,
                                "clearnet_fallback_allowed": false,
                            }),
                        ))
                    }
                    Err(err) => Err(IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string())),
                }
            }
            other => Err(IpcRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown arti proxy method `{other}`"),
            )),
        }
    }
}

/// Runs the standalone Tor image proxy pack worker over stdin/stdout framed JSON-RPC pipes.
///
/// # Errors
///
/// Returns [`IpcError`] on transport configuration or stream framing failure.
pub fn run_stdio_worker() -> Result<(), IpcError> {
    let transport = Socks5hTorTransport::new(DEFAULT_TOR_SOCKS5H_ENDPOINT)
        .map_err(|err| IpcError::ForbiddenEndpoint(err.to_string()))?;
    let worker = ArtiImageProxyWorker::new(transport, CircuitFetchPolicy::default());
    let mut handler = ArtiIpcHandler::new(worker);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    serve_framed_loop(&mut reader, &mut writer, |req| handler.handle_request(req))
}
