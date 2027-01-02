//! Proton `/auth/v4/info`, `/auth/v4`, `/auth/v4/2fa` (TOTP), entitlement checks,
//! honest `x-pm-appversion` headers, and visible HTTP `9001` Human Verification handoff.

use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::srp::{
    PinnedModulusKey, compute_srp_proofs, compute_srp_proofs_with_keys, verify_server_proof,
};
use super::{
    DEFAULT_PROTON_API_BASE, PROTON_APP_VERSION, PROTON_CODE_ENTITLEMENT_REQUIRED,
    PROTON_CODE_HUMAN_VERIFICATION, ProtonError, ProtonResult,
};

/// Official Proton visible Human Verification base URL.
pub const PROTON_VERIFY_BASE_URL: &str = "https://verify.proton.me";

/// Canonical Proton API media type expected by `mail-api.proton.me`.
const PROTON_API_ACCEPT: &str = "application/vnd.protonmail.v1+json";
/// Honest desktop client User-Agent header.
const PROTON_CLIENT_USER_AGENT: &str = concat!("EcclesiaMail/", env!("CARGO_PKG_VERSION"));

/// Proton API error code indicating the supplied Human Verification token is invalid or expired.
const PROTON_CODE_HV_INVALID_TOKEN: u32 = 9002;

/// Merges existing `Cookie` header pairs with fresh HTTP `Set-Cookie` response headers so
/// `/auth/v4`, `/auth/v4/2fa`, and `/core/v4/users` preserve the session cookies minted earlier.
#[must_use]
pub fn merge_cookie_headers(existing: Option<&str>, set_cookie_headers: &[&str]) -> Option<String> {
    let mut pairs: Vec<String> = Vec::new();
    let mut upsert = |raw_pair: &str| {
        if let Some((name, value)) = raw_pair.split_once('=') {
            let n = name.trim();
            let v = value.trim();
            if !n.is_empty() && !n.chars().any(char::is_control) && !v.chars().any(char::is_control)
            {
                let pair = format!("{n}={v}");
                if let Some(slot) = pairs.iter_mut().find(|p| p.starts_with(&format!("{n}="))) {
                    *slot = pair;
                } else {
                    pairs.push(pair);
                }
            }
        }
    };
    if let Some(prev) = existing {
        for part in prev.split(';') {
            upsert(part.trim());
        }
    }
    for raw in set_cookie_headers {
        let first = raw.split(';').next().map(str::trim).unwrap_or("");
        upsert(first);
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}

/// Extracts semicolon-separated `name=value` cookie pairs from HTTP `Set-Cookie` response headers
/// so `/auth/v4` correlates cleanly with the session cookie minted by `/auth/v4/info`.
#[must_use]
pub fn extract_cookie_header_values(set_cookie_headers: &[&str]) -> Option<String> {
    merge_cookie_headers(None, set_cookie_headers)
}

fn parse_proton_scopes(root: &Value) -> Vec<String> {
    if let Some(arr) = root["Scopes"].as_array() {
        let parsed: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    // Official `ProtonMail/go-proton-api` `/auth/v4` returns a singular space-separated `"Scope"` string.
    root["Scope"]
        .as_str()
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Response payload from `POST /auth/v4/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtonAuthInfo {
    /// PGP-clearsigned 2048-bit SRP modulus.
    pub modulus: String,
    /// Server-generated SRP ephemeral `B` (base64).
    pub server_ephemeral: String,
    /// SRP protocol version (`4`).
    pub version: u32,
    /// Base64 password salt.
    pub salt: String,
    /// Server SRP login session correlation token.
    pub srp_session: String,
}

/// Authenticated Proton session returned by `POST /auth/v4` (and updated after `/auth/v4/2fa`).
#[derive(Clone)]
pub struct ProtonSession {
    /// Session UID sent in `x-pm-uid`.
    pub uid: String,
    /// Bearer access token (zeroized on drop).
    pub access_token: Zeroizing<String>,
    /// Refresh token (zeroized on drop).
    pub refresh_token: Zeroizing<String>,
    /// Granted session scopes (e.g., `"full"`, `"mail"`, `"locked"`).
    pub scopes: Vec<String>,
    /// Whether TOTP 2FA verification is still pending.
    pub two_factor_pending: bool,
    /// Whether the account requires a FIDO2 hardware security key without TOTP fallback.
    pub fido2_only: bool,
    /// Whether the account has Proton Two-Password Mode enabled (`PasswordMode == 2`).
    pub two_password_mode: bool,
    /// Server SRP proof returned alongside session tokens.
    pub server_proof: String,
    /// Optional merged HTTP session cookies (`AUTH-...`, `Session-Id`, etc.) for follow-up calls.
    pub session_cookies: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ProtonSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonSession")
            .field("uid", &self.uid)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("two_factor_pending", &self.two_factor_pending)
            .field("fido2_only", &self.fido2_only)
            .field("two_password_mode", &self.two_password_mode)
            .field(
                "session_cookies",
                &self.session_cookies.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// Validates that an `x-pm-appversion` header value is honest and never spoofs Proton's web client.
///
/// # Errors
/// Returns [`ProtonError::AuthenticationFailed`] if the header is empty or spoofs `web-mail`.
pub fn validate_honest_app_version(app_version: &str) -> ProtonResult<()> {
    let lower = app_version.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with("web-mail") || lower.contains("web-mail@") {
        return Err(ProtonError::AuthenticationFailed(
            "honest x-pm-appversion required; spoofing web-mail headers is forbidden".to_owned(),
        ));
    }
    Ok(())
}

/// Enforces Proton's paid-plan entitlement boundary for third-party / bridgeless clients.
///
/// Proton's `User.Subscribed` bitmask has bit `0` (`0x01`) set for paid Mail plans.
/// Free-tier accounts (`subscribed_bitmask == 0`) receive a clear [`ProtonError::EntitlementRequired`].
///
/// # Errors
/// Returns [`ProtonError::EntitlementRequired`] when `subscribed_bitmask & 0x01 == 0`.
pub fn check_mail_entitlement(subscribed_bitmask: u32) -> ProtonResult<()> {
    if (subscribed_bitmask & 0x01) == 0 {
        return Err(ProtonError::EntitlementRequired {
            message: "Direct Proton Mail client access requires a paid Proton Mail plan (Mail Plus, Unlimited, or Business)."
                .to_owned(),
            required_plan: "Proton Mail Plus or higher".to_owned(),
        });
    }
    Ok(())
}

/// Inspects a raw Proton JSON API response body for error codes (`9001`, `86005`, auth failures).
///
/// On code `9001`, returns [`ProtonError::HumanVerificationRequired`] carrying the official
/// visible verification URL and token so the UI can present it directly to the user without
/// ever attempting to bypass or auto-solve a CAPTCHA.
///
/// # Errors
/// Returns the typed [`ProtonError`] when `Code != 1000` (or malformed JSON).
pub fn inspect_proton_response_code(json_str: &str) -> ProtonResult<Value> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| ProtonError::Parse(format!("proton json: {err}")))?;
    let raw_code = root["Code"].as_u64().unwrap_or(1000);
    let code = u32::try_from(raw_code)
        .map_err(|_| ProtonError::Parse(format!("proton api Code out of u32 range: {raw_code}")))?;
    if code == 1000 {
        return Ok(root);
    }
    let message = root["Error"]
        .as_str()
        .unwrap_or("unknown proton api error")
        .to_owned();

    if code == PROTON_CODE_HUMAN_VERIFICATION {
        let details = &root["Details"];
        let verification_token = details["HumanVerificationToken"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let methods: Vec<String> = details["HumanVerificationMethods"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["captcha".to_owned()]);
        // Match `ProtonMail/go-proton-api` (`hv.go`) and `ProtonMail/proton-bridge` (`hv_default.go`):
        // - URL format: `https://verify.proton.me/?methods=<comma-joined>&token=<token>`
        // - Retry header `x-pm-human-verification-token-type`: `<comma-joined methods>`
        let methods_param = methods.join(",");
        let token_type = methods_param.clone();
        let mut parsed = url::Url::parse(PROTON_VERIFY_BASE_URL)
            .map_err(|err| ProtonError::Parse(format!("invalid proton verify base url: {err}")))?;
        {
            let mut pairs = parsed.query_pairs_mut();
            pairs.append_pair("methods", &methods_param);
            pairs.append_pair("token", &verification_token);
        }
        let verification_url: String = parsed.into();
        return Err(ProtonError::HumanVerificationRequired {
            verification_url,
            token_type,
            verification_token,
            methods,
        });
    }

    if code == PROTON_CODE_HV_INVALID_TOKEN {
        return Err(ProtonError::AuthenticationFailed(
            "Human verification expired or was not completed yet. Open the verification link in your browser, finish the check, and try signing in again."
                .to_owned(),
        ));
    }

    if code == PROTON_CODE_ENTITLEMENT_REQUIRED {
        return Err(ProtonError::EntitlementRequired {
            message,
            required_plan: "Proton Mail Plus or higher".to_owned(),
        });
    }

    if code == 8002 || code == 10013 {
        return Err(ProtonError::AuthenticationFailed(message));
    }

    Err(ProtonError::ApiError { code, message })
}

/// Parses a `POST /auth/v4/info` JSON body into [`ProtonAuthInfo`].
///
/// # Errors
/// Returns [`ProtonError`] if the server returned an error code or missing fields.
pub fn parse_auth_info_response(json_str: &str) -> ProtonResult<ProtonAuthInfo> {
    let root = inspect_proton_response_code(json_str)?;
    let raw_version = root["Version"].as_u64().unwrap_or(4);
    let version = u32::try_from(raw_version).map_err(|_| {
        ProtonError::Parse(format!(
            "auth/v4/info Version out of u32 range: {raw_version}"
        ))
    })?;
    Ok(ProtonAuthInfo {
        modulus: root["Modulus"]
            .as_str()
            .ok_or_else(|| ProtonError::Parse("auth/v4/info missing Modulus".to_owned()))?
            .to_owned(),
        server_ephemeral: root["ServerEphemeral"]
            .as_str()
            .ok_or_else(|| ProtonError::Parse("auth/v4/info missing ServerEphemeral".to_owned()))?
            .to_owned(),
        version,
        salt: root["Salt"]
            .as_str()
            .ok_or_else(|| ProtonError::Parse("auth/v4/info missing Salt".to_owned()))?
            .to_owned(),
        srp_session: root["SRPSession"]
            .as_str()
            .ok_or_else(|| ProtonError::Parse("auth/v4/info missing SRPSession".to_owned()))?
            .to_owned(),
    })
}

/// Parses a `POST /auth/v4` login response and verifies the server's SRP-6a proof.
///
/// # Errors
/// Returns [`ProtonError::ServerProofMismatch`], [`ProtonError::HumanVerificationRequired`],
/// [`ProtonError::EntitlementRequired`], or [`ProtonError::Parse`].
pub fn parse_auth_login_response(
    json_str: &str,
    expected_server_proof: &str,
) -> ProtonResult<ProtonSession> {
    let root = inspect_proton_response_code(json_str)?;
    let server_proof = root["ServerProof"]
        .as_str()
        .ok_or_else(|| ProtonError::Parse("auth/v4 missing ServerProof".to_owned()))?
        .to_owned();
    verify_server_proof(&server_proof, expected_server_proof)?;

    let uid = root["UID"]
        .as_str()
        .ok_or_else(|| ProtonError::Parse("auth/v4 missing UID".to_owned()))?
        .to_owned();
    let access_token = Zeroizing::new(
        root["AccessToken"]
            .as_str()
            .ok_or_else(|| ProtonError::Parse("auth/v4 missing AccessToken".to_owned()))?
            .to_owned(),
    );
    let refresh_token =
        Zeroizing::new(root["RefreshToken"].as_str().unwrap_or_default().to_owned());
    let scopes = parse_proton_scopes(&root);
    let two_factor_mask = root["2FA"]["Enabled"].as_u64().unwrap_or(0);
    let has_totp = (two_factor_mask & 0x01) != 0;
    let has_fido2 = (two_factor_mask & 0x02) != 0;
    let fido2_only = has_fido2 && !has_totp;
    let has_full_scope = scopes.iter().any(|s| s == "full" || s == "mail");
    let two_factor_pending = has_totp && !has_full_scope;
    let two_password_mode = root["PasswordMode"].as_u64() == Some(2);

    Ok(ProtonSession {
        uid,
        access_token,
        refresh_token,
        scopes,
        two_factor_pending,
        fido2_only,
        two_password_mode,
        server_proof,
        session_cookies: None,
    })
}

/// Computes an RFC 6238 6-digit TOTP code using HMAC-SHA1 (30-second time step) for `/auth/v4/2fa`.
#[must_use]
pub fn compute_totp_sha1(secret: &[u8], unix_timestamp_secs: u64, time_step_secs: u64) -> String {
    let step = if time_step_secs == 0 {
        30
    } else {
        time_step_secs
    };
    let counter = unix_timestamp_secs / step;
    let mac = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = usize::from(mac[19] & 0x0F);
    let binary = (u32::from(mac[offset] & 0x7F) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    let otp = binary % 1_000_000;
    format!("{otp:06}")
}

/// Client handling Proton `/auth/v4/info`, `/auth/v4`, and `/auth/v4/2fa` flows.
#[derive(Clone)]
pub struct ProtonAuthClient {
    api_base_url: String,
    app_version: String,
    http: reqwest::Client,
    trusted_modulus_keys: Vec<PinnedModulusKey>,
}

impl std::fmt::Debug for ProtonAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonAuthClient")
            .field("api_base_url", &self.api_base_url)
            .field("app_version", &self.app_version)
            .field(
                "trusted_modulus_keys_count",
                &self.trusted_modulus_keys.len(),
            )
            .finish_non_exhaustive()
    }
}

impl ProtonAuthClient {
    /// Creates a new [`ProtonAuthClient`] enforcing honest `x-pm-appversion` identification.
    ///
    /// # Errors
    /// Returns [`ProtonError::AuthenticationFailed`] if `app_version` attempts to spoof `web-mail`,
    /// or [`ProtonError::Transport`] if HTTP client setup fails.
    pub fn new(api_base_url: Option<&str>, app_version: Option<&str>) -> ProtonResult<Self> {
        let ver = app_version.unwrap_or(PROTON_APP_VERSION);
        validate_honest_app_version(ver)?;
        let http = crate::discovery::shared_http_client()
            .map_err(|err| ProtonError::Transport(err.to_string()))?;
        Ok(Self {
            api_base_url: api_base_url
                .unwrap_or(DEFAULT_PROTON_API_BASE)
                .trim_end_matches('/')
                .to_owned(),
            app_version: ver.to_owned(),
            http,
            trusted_modulus_keys: Vec::new(),
        })
    }

    /// Configures pinned OpenPGP public keys used to cryptographically verify server-supplied SRP moduli.
    #[must_use]
    pub fn with_trusted_modulus_keys(mut self, keys: Vec<PinnedModulusKey>) -> Self {
        self.trusted_modulus_keys = keys;
        self
    }

    /// Returns the honest `x-pm-appversion` header value used on every request.
    #[must_use]
    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    /// Executes `POST /auth/v4/info` for `username`.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on network, parse, or human verification (`9001`) errors.
    pub async fn fetch_auth_info(&self, username: &str) -> ProtonResult<ProtonAuthInfo> {
        let (info, _) = self.fetch_auth_info_with_cookies(username).await?;
        Ok(info)
    }

    async fn fetch_auth_info_with_cookies(
        &self,
        username: &str,
    ) -> ProtonResult<(ProtonAuthInfo, Option<String>)> {
        // Match `ProtonMail/go-proton-api` (`manager_auth.go`): never send HV headers on `/auth/v4/info`
        // so single-use solved verification tokens are reserved exclusively for `POST /auth/v4`.
        let url = format!("{}/auth/v4/info", self.api_base_url);
        let resp = self
            .http
            .post(&url)
            .header("x-pm-appversion", &self.app_version)
            .header("accept", PROTON_API_ACCEPT)
            .header("user-agent", PROTON_CLIENT_USER_AGENT)
            .json(&json!({ "Username": username }))
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4/info: {err}")))?;
        let raw_cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let cookie_refs: Vec<&str> = raw_cookies.iter().map(String::as_str).collect();
        let cookie_header = extract_cookie_header_values(&cookie_refs);
        let text = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4/info body: {err}")))?;
        let info = parse_auth_info_response(&text)?;
        Ok((info, cookie_header))
    }

    /// Performs complete SRP-6a login (`POST /auth/v4/info` -> SRP proof -> `POST /auth/v4`)
    /// and verifies the returned `ServerProof`.
    ///
    /// # Errors
    /// Returns [`ProtonError`] on SRP failure, server proof mismatch, `9001` Human Verification,
    /// Free-tier entitlement error, or network error.
    pub async fn login_srp(
        &self,
        username: &str,
        password: &[u8],
        human_verification: Option<(&str, &str)>,
    ) -> ProtonResult<ProtonSession> {
        let (info, cookie_header) = self.fetch_auth_info_with_cookies(username).await?;
        if info.version < 3 {
            return Err(ProtonError::Srp(format!(
                "Proton account uses legacy SRP auth version {} (< 3). Update your Proton password or sign in via Proton Mail Bridge.",
                info.version
            )));
        }
        let proofs = if self.trusted_modulus_keys.is_empty() {
            compute_srp_proofs(password, &info.salt, &info.modulus, &info.server_ephemeral)?
        } else {
            compute_srp_proofs_with_keys(
                password,
                &info.salt,
                &info.modulus,
                &info.server_ephemeral,
                &self.trusted_modulus_keys,
            )?
        };

        let url = format!("{}/auth/v4", self.api_base_url);
        let mut req = self
            .http
            .post(&url)
            .header("x-pm-appversion", &self.app_version)
            .header("accept", PROTON_API_ACCEPT)
            .header("user-agent", PROTON_CLIENT_USER_AGENT)
            .json(&json!({
                "Username": username,
                "ClientEphemeral": proofs.client_ephemeral,
                "ClientProof": proofs.client_proof,
                "SRPSession": info.srp_session
            }));

        if let Some(cookie) = cookie_header.as_deref() {
            req = req.header(reqwest::header::COOKIE, cookie);
        }

        if let Some((token_type, token)) = human_verification {
            req = req
                .header("x-pm-human-verification-token-type", token_type)
                .header("x-pm-human-verification-token", token);
        }

        let resp = req
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4: {err}")))?;
        let resp_cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let resp_cookie_refs: Vec<&str> = resp_cookies.iter().map(String::as_str).collect();
        let merged_cookies = merge_cookie_headers(cookie_header.as_deref(), &resp_cookie_refs);
        let text = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4 body: {err}")))?;
        let mut session = parse_auth_login_response(&text, &proofs.expected_server_proof)?;
        session.session_cookies = merged_cookies.map(Zeroizing::new);
        Ok(session)
    }

    /// Submits a 6-digit TOTP code to `POST /auth/v4/2fa` for an authenticated session.
    ///
    /// # Errors
    /// Returns [`ProtonError`] if the code is rejected or transport fails.
    pub async fn submit_totp(
        &self,
        session: &mut ProtonSession,
        totp_code: &str,
    ) -> ProtonResult<()> {
        let url = format!("{}/auth/v4/2fa", self.api_base_url);
        let mut req = self
            .http
            .post(&url)
            .header("x-pm-appversion", &self.app_version)
            .header("accept", PROTON_API_ACCEPT)
            .header("user-agent", PROTON_CLIENT_USER_AGENT)
            .header("x-pm-uid", &session.uid)
            .bearer_auth(session.access_token.as_str())
            .json(&json!({ "TwoFactorCode": totp_code.trim() }));
        if let Some(cookies) = session.session_cookies.as_ref() {
            req = req.header(reqwest::header::COOKIE, cookies.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4/2fa: {err}")))?;
        let resp_cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let resp_cookie_refs: Vec<&str> = resp_cookies.iter().map(String::as_str).collect();
        let existing_cookies = session.session_cookies.as_deref().map(String::as_str);
        let merged = merge_cookie_headers(existing_cookies, &resp_cookie_refs);
        let text = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4/2fa body: {err}")))?;
        let root = inspect_proton_response_code(&text)?;
        let parsed_scopes = parse_proton_scopes(&root);
        if !parsed_scopes.is_empty() {
            session.scopes = parsed_scopes;
        }
        session.session_cookies = merged.map(Zeroizing::new);
        session.two_factor_pending = false;
        Ok(())
    }

    /// Refreshes an existing [`ProtonSession`] via `POST /auth/v4/refresh` so bridgeless Proton
    /// accounts stay signed in seamlessly across long sessions.
    ///
    /// Matches official `ProtonMail/go-proton-api` (`manager_auth.go`) by sending `UID`,
    /// `RefreshToken`, `ResponseType`, `GrantType`, `RedirectURI`, a random per-request `State`
    /// token, and the current `AccessToken`.
    ///
    /// # Errors
    /// Returns [`ProtonError`] if the refresh token was revoked or the network request fails.
    pub async fn refresh_session(&self, session: &ProtonSession) -> ProtonResult<ProtonSession> {
        let url = format!("{}/auth/v4/refresh", self.api_base_url);
        let state = generate_refresh_state_token();
        let body = build_refresh_request_body(session, &state);
        let mut req = self
            .http
            .post(&url)
            .header("x-pm-appversion", &self.app_version)
            .header("accept", PROTON_API_ACCEPT)
            .header("user-agent", PROTON_CLIENT_USER_AGENT)
            .header("x-pm-uid", &session.uid)
            .json(&body);
        if let Some(cookies) = session.session_cookies.as_ref() {
            req = req.header(reqwest::header::COOKIE, cookies.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton auth/v4/refresh: {err}")))?;
        let resp_cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let resp_cookie_refs: Vec<&str> = resp_cookies.iter().map(String::as_str).collect();
        let existing_cookies = session.session_cookies.as_deref().map(String::as_str);
        let merged = merge_cookie_headers(existing_cookies, &resp_cookie_refs);
        let text = resp
            .text()
            .await
            .map_err(|err| ProtonError::Transport(format!("proton refresh body: {err}")))?;
        let root = inspect_proton_response_code(&text)?;
        let access_token = Zeroizing::new(
            root["AccessToken"]
                .as_str()
                .ok_or_else(|| {
                    ProtonError::Parse("auth/v4/refresh missing AccessToken".to_owned())
                })?
                .to_owned(),
        );
        let refresh_token = Zeroizing::new(
            root["RefreshToken"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| session.refresh_token.as_str().to_owned()),
        );
        let parsed_scopes = parse_proton_scopes(&root);
        let scopes = if parsed_scopes.is_empty() {
            session.scopes.clone()
        } else {
            parsed_scopes
        };
        Ok(ProtonSession {
            uid: session.uid.clone(),
            access_token,
            refresh_token,
            scopes,
            two_factor_pending: false,
            fido2_only: false,
            two_password_mode: session.two_password_mode,
            server_proof: session.server_proof.clone(),
            session_cookies: merged.map(Zeroizing::new),
        })
    }
}

fn generate_refresh_state_token() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
    }
    out
}

fn build_refresh_request_body(session: &ProtonSession, state: &str) -> Value {
    json!({
        "UID": session.uid,
        "RefreshToken": session.refresh_token.as_str(),
        "ResponseType": "token",
        "GrantType": "refresh_token",
        "RedirectURI": "https://protonmail.ch",
        "State": state,
        "AccessToken": session.access_token.as_str(),
    })
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust FIPS 180-4 SHA-1 & RFC 2104 HMAC-SHA1 for RFC 6238 TOTP
// ---------------------------------------------------------------------------

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5C;
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cookie_pairs_from_proton_set_cookie_headers() {
        let headers = [
            "Session-Id=abc123; Path=/; HttpOnly; Secure",
            "Tag=default; Path=/; Secure",
            "Session-Id=xyz789; Path=/",
        ];
        assert_eq!(
            extract_cookie_header_values(&headers).as_deref(),
            Some("Session-Id=xyz789; Tag=default")
        );
        assert_eq!(extract_cookie_header_values(&[]), None);
    }

    #[test]
    fn refresh_request_body_includes_required_go_proton_api_fields_and_state() {
        let session = ProtonSession {
            uid: "uid-123".to_owned(),
            access_token: Zeroizing::new("expired-access-tok".to_owned()),
            refresh_token: Zeroizing::new("valid-refresh-tok".to_owned()),
            scopes: vec!["full".to_owned(), "mail".to_owned()],
            two_factor_pending: false,
            fido2_only: false,
            two_password_mode: false,
            server_proof: "proof".to_owned(),
            session_cookies: None,
        };
        let state = generate_refresh_state_token();
        assert_eq!(state.len(), 32);
        let body = build_refresh_request_body(&session, &state);
        assert_eq!(body["UID"].as_str(), Some("uid-123"));
        assert_eq!(body["RefreshToken"].as_str(), Some("valid-refresh-tok"));
        assert_eq!(body["AccessToken"].as_str(), Some("expired-access-tok"));
        assert_eq!(body["ResponseType"].as_str(), Some("token"));
        assert_eq!(body["GrantType"].as_str(), Some("refresh_token"));
        assert_eq!(body["RedirectURI"].as_str(), Some("https://protonmail.ch"));
        assert_eq!(body["State"].as_str(), Some(state.as_str()));

        let err_401 = ProtonError::ApiError {
            code: 401,
            message: "Invalid access token".to_owned(),
        };
        assert!(err_401.is_unauthorized());
    }
}
