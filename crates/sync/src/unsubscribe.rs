//! RFC 8058 One-Click `List-Unsubscribe` (`List-Unsubscribe-Post`) parser and HTTP POST client.
//!
//! Enables tracker-free, single-click newsletter unsubscription without opening an untrusted
//! browser tab or leaking session cookies:
//! - Strictly verifies `List-Unsubscribe-Post` declares `List-Unsubscribe=One-Click`.
//! - Extracts the first `<https://...>` URI from `List-Unsubscribe`.
//! - Enforces SSRF host/IP validation (blocking loopback, RFC 1918, link-local, ULA, and
//!   IPv4-mapped IPv6 targets in production) and disables arbitrary HTTP redirects.
//! - Issues a direct `POST` with `Content-Type: application/x-www-form-urlencoded` and body
//!   `List-Unsubscribe=One-Click`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{SyncError, SyncResult};

/// Exact RFC 8058 §3.1 `application/x-www-form-urlencoded` body sent in One-Click POST requests.
pub const RFC8058_ONE_CLICK_BODY: &str = "List-Unsubscribe=One-Click";

/// Default timeout for RFC 8058 One-Click Unsubscribe HTTP POST requests.
pub const DEFAULT_UNSUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Host policy controlling whether loopback `http://` targets are permitted (for local tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnsubscribeHostPolicy {
    /// Production policy: strictly requires `https://` and blocks private/loopback/local hosts.
    PublicHttpsOnly,
    /// Loopback test policy: permits `http://127.0.0.1` / `http://localhost` for local testing.
    LoopbackTestOnly,
}

/// Validated RFC 8058 One-Click Unsubscribe target ready for HTTP POST execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneClickUnsubscribeTarget {
    /// Validated `https://` endpoint URL extracted from `List-Unsubscribe`.
    pub https_url: String,
    /// Exact form body (`"List-Unsubscribe=One-Click"`).
    pub post_body: String,
}

/// Parses `List-Unsubscribe` and `List-Unsubscribe-Post` headers per RFC 8058 under
/// [`UnsubscribeHostPolicy::PublicHttpsOnly`].
///
/// # Errors
/// Returns [`SyncError::InvalidInput`] if `List-Unsubscribe-Post` does not authorize One-Click,
/// no safe `https://` URI is present, or the host fails SSRF validation.
pub fn parse_rfc8058_one_click(
    list_unsubscribe: &str,
    list_unsubscribe_post: &str,
) -> SyncResult<OneClickUnsubscribeTarget> {
    parse_rfc8058_one_click_with_policy(
        list_unsubscribe,
        list_unsubscribe_post,
        UnsubscribeHostPolicy::PublicHttpsOnly,
    )
}

/// Parses `List-Unsubscribe` and `List-Unsubscribe-Post` headers per RFC 8058 under `policy`.
///
/// # Errors
/// Returns [`SyncError::InvalidInput`] if headers do not form a valid RFC 8058 One-Click target.
pub fn parse_rfc8058_one_click_with_policy(
    list_unsubscribe: &str,
    list_unsubscribe_post: &str,
    policy: UnsubscribeHostPolicy,
) -> SyncResult<OneClickUnsubscribeTarget> {
    if list_unsubscribe.bytes().any(|b| b < 0x20 || b == 0x7F)
        || list_unsubscribe_post.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(SyncError::InvalidInput(
            "List-Unsubscribe headers must not contain ASCII control characters".to_owned(),
        ));
    }

    let has_one_click = list_unsubscribe_post.split(';').any(|part| {
        let compact: String = part.chars().filter(|c| !c.is_whitespace()).collect();
        compact.eq_ignore_ascii_case(RFC8058_ONE_CLICK_BODY)
    });
    if !has_one_click {
        return Err(SyncError::InvalidInput(
            "List-Unsubscribe-Post header does not specify List-Unsubscribe=One-Click".to_owned(),
        ));
    }

    // Extract angle-bracketed `<URI>` tokens from List-Unsubscribe (RFC 2369 / RFC 8058).
    let mut rest = list_unsubscribe;
    let mut chosen_url: Option<String> = None;
    while let Some(open) = rest.find('<') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('>') else {
            break;
        };
        let candidate = after_open[..close].trim();
        rest = &after_open[close + 1..];

        if let Ok(parsed) = Url::parse(candidate)
            && (parsed.scheme() == "https"
                || (policy == UnsubscribeHostPolicy::LoopbackTestOnly && parsed.scheme() == "http"))
        {
            validate_unsubscribe_url(&parsed, policy)?;
            chosen_url = Some(parsed.into());
            break;
        }
    }

    let https_url = chosen_url.ok_or_else(|| {
        SyncError::InvalidInput(
            "List-Unsubscribe header contains no valid HTTPS One-Click URI".to_owned(),
        )
    })?;

    Ok(OneClickUnsubscribeTarget {
        https_url,
        post_body: RFC8058_ONE_CLICK_BODY.to_owned(),
    })
}

/// Executes an RFC 8058 One-Click Unsubscribe HTTP `POST` using [`UnsubscribeHostPolicy::PublicHttpsOnly`].
///
/// Sends zero cookies, disables HTTP redirects, enforces a 15-second timeout, and returns the
/// 2xx HTTP status code on success.
///
/// # Errors
/// Returns [`SyncError::InvalidInput`] on URL policy violation or [`SyncError::Internal`] on HTTP failure.
pub async fn execute_one_click_unsubscribe(target: &OneClickUnsubscribeTarget) -> SyncResult<u16> {
    execute_one_click_unsubscribe_with_policy(target, UnsubscribeHostPolicy::PublicHttpsOnly).await
}

/// Executes an RFC 8058 One-Click Unsubscribe HTTP `POST` under an explicit [`UnsubscribeHostPolicy`].
///
/// # Errors
/// Returns [`SyncError::InvalidInput`] on URL policy violation or [`SyncError::Internal`] on HTTP failure.
pub async fn execute_one_click_unsubscribe_with_policy(
    target: &OneClickUnsubscribeTarget,
    policy: UnsubscribeHostPolicy,
) -> SyncResult<u16> {
    let parsed = Url::parse(&target.https_url)
        .map_err(|err| SyncError::InvalidInput(format!("invalid unsubscribe url: {err}")))?;
    validate_unsubscribe_url(&parsed, policy)?;

    let body = if target.post_body.trim().is_empty() {
        RFC8058_ONE_CLICK_BODY
    } else {
        target.post_body.as_str()
    };
    if !body.eq_ignore_ascii_case(RFC8058_ONE_CLICK_BODY) {
        return Err(SyncError::InvalidInput(
            "RFC 8058 One-Click POST body must be List-Unsubscribe=One-Click".to_owned(),
        ));
    }

    // Ensure the rustls ring provider is installed before constructing a reqwest client.
    let _ = ecclesiamail_protocols::discovery::build_tls13_client_config();
    let client = reqwest::Client::builder()
        .timeout(DEFAULT_UNSUBSCRIBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| SyncError::Internal(format!("unsubscribe http client init: {err}")))?;

    let resp = client
        .post(parsed)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(RFC8058_ONE_CLICK_BODY)
        .send()
        .await
        .map_err(|err| SyncError::Internal(format!("unsubscribe POST failed: {err}")))?;

    let status = resp.status().as_u16();
    if (200..=299).contains(&status) {
        Ok(status)
    } else {
        Err(SyncError::Internal(format!(
            "unsubscribe endpoint returned non-2xx HTTP {status}"
        )))
    }
}

fn validate_unsubscribe_url(parsed: &Url, policy: UnsubscribeHostPolicy) -> SyncResult<()> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SyncError::InvalidInput(
            "unsubscribe url must not embed userinfo credentials".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| SyncError::InvalidInput("unsubscribe url missing host".to_owned()))?;
    let host_lower = host.to_ascii_lowercase();

    match policy {
        UnsubscribeHostPolicy::LoopbackTestOnly => {
            if parsed.scheme() != "https" && parsed.scheme() != "http" {
                return Err(SyncError::InvalidInput(format!(
                    "unsupported unsubscribe scheme `{}`",
                    parsed.scheme()
                )));
            }
            let is_loopback = matches!(host_lower.as_str(), "127.0.0.1" | "localhost" | "[::1]");
            if !is_loopback {
                return Err(SyncError::InvalidInput(
                    "LoopbackTestOnly policy permits only loopback hosts".to_owned(),
                ));
            }
            Ok(())
        }
        UnsubscribeHostPolicy::PublicHttpsOnly => {
            if parsed.scheme() != "https" {
                return Err(SyncError::InvalidInput(format!(
                    "RFC 8058 One-Click requires https://, got `{}://`",
                    parsed.scheme()
                )));
            }
            if host_lower == "localhost"
                || host_lower.ends_with(".localhost")
                || host_lower.strip_suffix(".local").is_some()
                || host_lower.ends_with(".internal")
            {
                return Err(SyncError::InvalidInput(format!(
                    "refusing local/private unsubscribe host `{host}`"
                )));
            }
            let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = unbracketed.parse::<IpAddr>()
                && is_non_public_ip(ip)
            {
                return Err(SyncError::InvalidInput(format!(
                    "refusing non-public unsubscribe IP `{ip}`"
                )));
            }
            Ok(())
        }
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_v4(v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xFE00) == 0xFC00
        || (ip.segments()[0] & 0xFFC0) == 0xFE80
}
