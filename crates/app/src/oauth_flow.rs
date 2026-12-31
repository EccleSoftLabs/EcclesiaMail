//! One-Click Browser OAuth2 PKCE S256 Loopback Sign-In and Silent Refresh-Token Renewal.
//!
//! Implements RFC 6749 + RFC 7636 + RFC 8252 native desktop loopback OAuth2 (`127.0.0.1:0`) for
//! Gmail / Google Workspace, Microsoft 365 / Outlook / Hotmail, and Fastmail JMAP without ever
//! embedding client secrets or intercepting credentials through a third-party server.

use std::fmt;
use std::time::Duration;

use chrono::Utc;
use ecclesiamail_protocols::discovery::{OAuthClientOverride, PkceChallenge};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::time::timeout;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroize;

/// Default user-sign-in timeout waiting for the browser OAuth2 loopback callback (3 minutes).
pub const DEFAULT_OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);

/// Safety margin before token expiry when proactive silent refresh triggers (5 minutes).
pub const OAUTH_EXPIRY_SKEW_MS: i64 = 5 * 60 * 1_000;

/// Supported OAuth2 provider presets with canonical authorization and token endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProviderPreset {
    /// Google Gmail / Google Workspace (`accounts.google.com` + `oauth2.googleapis.com`).
    Gmail,
    /// Microsoft 365 / Outlook / Hotmail (`login.microsoftonline.com/common`).
    Microsoft,
    /// Fastmail JMAP OAuth2 (`api.fastmail.com/oauth`).
    Fastmail,
    /// Yahoo Mail OAuth2 (`api.login.yahoo.com/oauth2`).
    Yahoo,
}

impl OAuthProviderPreset {
    /// Canonical OAuth2 authorization endpoint URL.
    #[must_use]
    pub const fn auth_url(self) -> &'static str {
        match self {
            Self::Gmail => "https://accounts.google.com/o/oauth2/v2/auth",
            Self::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            Self::Fastmail => "https://api.fastmail.com/oauth/authorize",
            Self::Yahoo => "https://api.login.yahoo.com/oauth2/request_auth",
        }
    }

    /// Canonical OAuth2 token exchange & refresh endpoint URL.
    #[must_use]
    pub const fn token_url(self) -> &'static str {
        match self {
            Self::Gmail => "https://oauth2.googleapis.com/token",
            Self::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            Self::Fastmail => "https://api.fastmail.com/oauth/token",
            Self::Yahoo => "https://api.login.yahoo.com/oauth2/get_token",
        }
    }

    /// Recommended mail access scopes including offline refresh tokens.
    #[must_use]
    pub fn scopes(self) -> Vec<String> {
        match self {
            Self::Gmail => vec![
                "https://mail.google.com/".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ],
            Self::Microsoft => vec![
                "https://graph.microsoft.com/Mail.ReadWrite".to_owned(),
                "https://graph.microsoft.com/Mail.Send".to_owned(),
                "https://graph.microsoft.com/User.Read".to_owned(),
                "offline_access".to_owned(),
            ],
            Self::Fastmail => vec![
                "urn:ietf:params:jmap:core".to_owned(),
                "urn:ietf:params:jmap:mail".to_owned(),
                "urn:ietf:params:jmap:submission".to_owned(),
                "offline_access".to_owned(),
            ],
            Self::Yahoo => vec!["mail-w".to_owned(), "openid".to_owned(), "email".to_owned()],
        }
    }

    /// Human-readable provider display name for confirmation banners.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Gmail => "Gmail",
            Self::Microsoft => "Microsoft 365 / Outlook",
            Self::Fastmail => "Fastmail",
            Self::Yahoo => "Yahoo Mail",
        }
    }

    /// Official developer console URL where a Desktop OAuth2 Client ID can be created.
    #[must_use]
    pub const fn developer_console_url(self) -> &'static str {
        match self {
            Self::Gmail => "https://console.cloud.google.com/apis/credentials",
            Self::Microsoft => "https://entra.microsoft.com/",
            Self::Fastmail => "https://www.fastmail.com/developer/",
            Self::Yahoo => "https://developer.yahoo.com/apps/",
        }
    }
}

fn non_empty_static(raw: Option<&'static str>) -> Option<&'static str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

/// Returns optional build-time OAuth2 `(client_id, optional_client_secret)` injected via CI
/// release environment variables (`ECCLESIAMAIL_GMAIL_OAUTH_CLIENT_ID`, etc.) so packaged
/// releases can offer zero-setup one-click browser login without committing credentials to git.
#[must_use]
pub fn builtin_oauth_client(
    preset: OAuthProviderPreset,
) -> Option<(&'static str, Option<&'static str>)> {
    match preset {
        OAuthProviderPreset::Gmail => Some((
            non_empty_static(option_env!("ECCLESIAMAIL_GMAIL_OAUTH_CLIENT_ID"))?,
            non_empty_static(option_env!("ECCLESIAMAIL_GMAIL_OAUTH_CLIENT_SECRET")),
        )),
        OAuthProviderPreset::Microsoft => Some((
            non_empty_static(option_env!("ECCLESIAMAIL_MICROSOFT_OAUTH_CLIENT_ID"))?,
            non_empty_static(option_env!("ECCLESIAMAIL_MICROSOFT_OAUTH_CLIENT_SECRET")),
        )),
        OAuthProviderPreset::Yahoo => Some((
            non_empty_static(option_env!("ECCLESIAMAIL_YAHOO_OAUTH_CLIENT_ID"))?,
            non_empty_static(option_env!("ECCLESIAMAIL_YAHOO_OAUTH_CLIENT_SECRET")),
        )),
        OAuthProviderPreset::Fastmail => Some((
            non_empty_static(option_env!("ECCLESIAMAIL_FASTMAIL_OAUTH_CLIENT_ID"))?,
            non_empty_static(option_env!("ECCLESIAMAIL_FASTMAIL_OAUTH_CLIENT_SECRET")),
        )),
    }
}

/// Sealed OAuth2 token bundle persisted inside `AccountConnectionProfile` (zeroized on drop and
/// redacted from `Debug` output).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OAuthTokenSet {
    /// Active OAuth2 bearer access token.
    pub access_token: String,
    /// Long-lived OAuth2 refresh token for silent background renewal.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Unix epoch timestamp in milliseconds when `access_token` expires.
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    /// Token endpoint URL recorded for silent refresh without re-running discovery.
    #[serde(default)]
    pub token_url: Option<String>,
    /// Space-delimited scopes granted by the authorization server.
    #[serde(default)]
    pub scope: Option<String>,
}

impl fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("access_token", &"[REDACTED]")
            .field(
                "has_refresh_token",
                &self.refresh_token.as_deref().is_some_and(|s| !s.is_empty()),
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field("token_url", &self.token_url)
            .finish_non_exhaustive()
    }
}

impl Drop for OAuthTokenSet {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(ref mut rt) = self.refresh_token {
            rt.zeroize();
        }
    }
}

impl OAuthTokenSet {
    /// Returns `true` when the access token is expired or within [`OAUTH_EXPIRY_SKEW_MS`] of
    /// expiring at `now_ms`.
    #[must_use]
    pub const fn is_expired_or_soon(&self, now_ms: i64) -> bool {
        match self.expires_at_ms {
            Some(exp) => now_ms.saturating_add(OAUTH_EXPIRY_SKEW_MS) >= exp,
            None => false,
        }
    }
}

/// Active loopback OAuth2 authorization session ready to open in the user's default browser.
pub struct PendingBrowserOAuth {
    /// Complete RFC 6749 + RFC 7636 PKCE authorization URL to launch in the browser.
    pub authorize_url: String,
    /// Ephemeral localhost redirect URI (`http://127.0.0.1:<port>/callback`).
    pub redirect_uri: String,
    listener: TcpListener,
    expected_state: String,
    pkce: PkceChallenge,
    client_id: String,
    client_secret: Option<String>,
    token_url: String,
    provider_name: &'static str,
}

impl Drop for PendingBrowserOAuth {
    fn drop(&mut self) {
        if let Some(ref mut sec) = self.client_secret {
            sec.zeroize();
        }
    }
}

impl fmt::Debug for PendingBrowserOAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingBrowserOAuth")
            .field("redirect_uri", &self.redirect_uri)
            .field("token_url", &self.token_url)
            .field("provider_name", &self.provider_name)
            .finish_non_exhaustive()
    }
}

/// Binds an ephemeral loopback callback listener on `127.0.0.1:0` and constructs a PKCE S256
/// browser authorization session for `preset`.
///
/// # Errors
/// Returns a plain-language error if `client_id` is empty, the loopback socket cannot bind, or
/// URL construction fails.
pub async fn prepare_browser_oauth(
    preset: OAuthProviderPreset,
    client_id: &str,
    login_hint: Option<&str>,
) -> Result<PendingBrowserOAuth, String> {
    prepare_browser_oauth_with_secret(preset, client_id, None, login_hint).await
}

/// Binds an ephemeral loopback callback listener on `127.0.0.1:0` and constructs a PKCE S256
/// browser authorization session for `preset`, supporting an optional Desktop OAuth2
/// `client_secret` (required by Google Cloud Desktop OAuth clients on token exchange) and
/// automatic fallback to build-time OAuth credentials when `client_id` is blank.
///
/// # Errors
/// Returns a plain-language error if no `client_id` is available, the loopback socket cannot bind,
/// or URL construction fails.
pub async fn prepare_browser_oauth_with_secret(
    preset: OAuthProviderPreset,
    client_id: &str,
    client_secret: Option<&str>,
    login_hint: Option<&str>,
) -> Result<PendingBrowserOAuth, String> {
    let trimmed_id = client_id.trim();
    let trimmed_secret = client_secret.map(str::trim).filter(|s| !s.is_empty());
    let (resolved_id, resolved_secret): (String, Option<String>) = if !trimmed_id.is_empty() {
        (trimmed_id.to_owned(), trimmed_secret.map(str::to_owned))
    } else if let Some((bi_id, bi_sec)) = builtin_oauth_client(preset) {
        (bi_id.to_owned(), bi_sec.map(str::to_owned))
    } else {
        return Err(format!(
            "Enter a {} OAuth2 Client ID (and Client Secret for Google Desktop) in Browser OAuth2 settings below before signing in with your browser.",
            preset.display_name()
        ));
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|err| format!("Could not open local sign-in callback port: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("Could not inspect local callback address: {err}"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let pkce = OAuthClientOverride::generate_pkce_s256();
    let mut state_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut state_bytes);
    let expected_state = hex::encode(state_bytes);

    let cfg = OAuthClientOverride {
        client_id: resolved_id.clone(),
        auth_url: preset.auth_url().to_owned(),
        token_url: preset.token_url().to_owned(),
        scopes: preset.scopes(),
        redirect_uri: redirect_uri.clone(),
    };
    let mut authorize_url = cfg
        .build_authorization_url(&pkce, &expected_state, login_hint)
        .map_err(|err| format!("Could not build sign-in URL: {err}"))?;

    // Request offline refresh tokens on Google OAuth2 endpoints explicitly.
    if preset == OAuthProviderPreset::Gmail {
        authorize_url.push_str("&access_type=offline&prompt=consent");
    }

    Ok(PendingBrowserOAuth {
        authorize_url,
        redirect_uri,
        listener,
        expected_state,
        pkce,
        client_id: resolved_id,
        client_secret: resolved_secret,
        token_url: preset.token_url().to_owned(),
        provider_name: preset.display_name(),
    })
}

impl PendingBrowserOAuth {
    /// Awaits the browser loopback redirect on `127.0.0.1:<port>/callback` (ignoring stray
    /// browser probes such as `/favicon.ico` or non-`/callback` requests), validates CSRF `state`,
    /// exchanges the authorization code with the PKCE verifier for an [`OAuthTokenSet`], and ONLY
    /// sends the `"Signed in"` browser confirmation page after token exchange succeeds.
    ///
    /// # Errors
    /// Returns a plain-language error on timeout, user denial, CSRF mismatch, or token exchange
    /// failure.
    pub async fn wait_and_exchange(
        self,
        callback_timeout: Duration,
    ) -> Result<OAuthTokenSet, String> {
        let deadline = tokio::time::Instant::now() + callback_timeout;

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "Timed out waiting for {} sign-in in your browser. Please try again.",
                    self.provider_name
                ));
            }

            let (mut socket, _) = timeout(remaining, self.listener.accept())
                .await
                .map_err(|_| {
                    format!(
                        "Timed out waiting for {} sign-in in your browser. Please try again.",
                        self.provider_name
                    )
                })?
                .map_err(|err| format!("Sign-in callback connection error: {err}"))?;

            let mut buf = vec![0u8; 8192];
            let n = match timeout(Duration::from_secs(10), socket.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => continue,
            };
            let req_text = String::from_utf8_lossy(&buf[..n]);

            if !is_oauth_callback_path(&req_text) {
                let _ = write_http_html_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "<!DOCTYPE html><html><body>Not found</body></html>",
                )
                .await;
                continue;
            }

            match parse_oauth_callback_request(&req_text, &self.expected_state) {
                Ok(code) => {
                    let exchange = exchange_authorization_code(
                        self.token_url.clone(),
                        self.client_id.clone(),
                        self.client_secret.clone(),
                        self.redirect_uri.clone(),
                        code,
                        self.pkce.verifier.clone(),
                    )
                    .await;
                    match exchange {
                        Ok(tokens) => {
                            let html = build_callback_html(
                                true,
                                &format!("Signed in to {} via EcclesiaMail", self.provider_name),
                                "You can close this browser tab and return to EcclesiaMail.",
                            );
                            let _ = write_http_html_response(&mut socket, 200, "OK", &html).await;
                            return Ok(tokens);
                        }
                        Err(err) => {
                            let html = build_callback_html(
                                false,
                                "Sign-in could not be completed",
                                "Token exchange failed. Return to EcclesiaMail to see details and try again.",
                            );
                            let _ =
                                write_http_html_response(&mut socket, 502, "Bad Gateway", &html)
                                    .await;
                            return Err(err);
                        }
                    }
                }
                Err(err) => {
                    let html = build_callback_html(
                        false,
                        "Sign-in was not completed",
                        "Return to EcclesiaMail to review the error or try again.",
                    );
                    let _ = write_http_html_response(&mut socket, 400, "Bad Request", &html).await;
                    return Err(err);
                }
            }
        }
    }
}

/// Returns `true` only when the HTTP request targets the OAuth2 `/callback` endpoint.
#[must_use]
fn is_oauth_callback_path(http_request: &str) -> bool {
    let Some(first_line) = http_request.lines().next() else {
        return false;
    };
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path_and_query = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let path = path_and_query.split('?').next().unwrap_or("");
    path == "/callback"
}

/// Parses an HTTP `GET /callback?code=...&state=...` request line and validates the CSRF `state`
/// strictly BEFORE inspecting `error` or `code` parameters.
///
/// # Errors
/// Returns a plain-language error if `state` does not match, the provider returned an `error`
/// parameter, or `code` is missing.
pub fn parse_oauth_callback_request(
    http_request: &str,
    expected_state: &str,
) -> Result<String, String> {
    let first_line = http_request
        .lines()
        .next()
        .ok_or_else(|| "Empty browser callback request.".to_owned())?;
    let path_and_query = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "Malformed browser callback request line.".to_owned())?;
    let full = format!("http://127.0.0.1{path_and_query}");
    let parsed =
        url::Url::parse(&full).map_err(|err| format!("Malformed browser callback URL: {err}"))?;

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut oauth_error: Option<String> = None;
    let mut oauth_error_desc: Option<String> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => oauth_error = Some(v.into_owned()),
            "error_description" => oauth_error_desc = Some(v.into_owned()),
            _ => {}
        }
    }

    // Verify CSRF `state` BEFORE honoring any `error` query parameter so a forged or unrelated
    // loopback request cannot spoof or cancel an active sign-in attempt.
    let got_state = state.unwrap_or_default();
    if !constant_time_eq(got_state.as_bytes(), expected_state.as_bytes()) {
        return Err(
            "Sign-in security check (state) failed. Please retry from EcclesiaMail.".to_owned(),
        );
    }

    if let Some(err) = oauth_error {
        let detail = oauth_error_desc.unwrap_or(err);
        return Err(format!("Sign-in cancelled or refused: {detail}"));
    }

    code.filter(|c| !c.trim().is_empty())
        .ok_or_else(|| "Sign-in callback did not include an authorization code.".to_owned())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn write_http_html_response(
    socket: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    html: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n\
         {html}",
        html.len()
    );
    socket.write_all(resp.as_bytes()).await?;
    socket.flush().await
}

fn build_callback_html(ok: bool, title: &str, body: &str) -> String {
    let accent = if ok { "#0071e3" } else { "#d9383a" };
    let safe_title = escape_html(title);
    let safe_body = escape_html(body);
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{safe_title}</title></head>\
         <body style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;\
         background:#f5f5f7;color:#1d1d1f;display:flex;align-items:center;justify-content:center;\
         min-height:100vh;margin:0;\"><div style=\"background:#ffffff;border-radius:16px;\
         padding:28px 32px;max-width:420px;box-shadow:0 8px 28px rgba(0,0,0,0.08);\
         border-top:4px solid {accent};\"><h1 style=\"margin:0 0 8px;font-size:18px;\">{safe_title}</h1>\
         <p style=\"margin:0;font-size:14px;color:#6e6e73;line-height:1.5;\">{safe_body}</p>\
         </div></body></html>"
    )
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn build_oauth_https_agent() -> ureq::Agent {
    let tls_config = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls_config)
        .https_only(true)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent("EcclesiaMail-OAuth2/0.6")
        .build()
        .new_agent()
}

fn parse_token_response_json(body: &str, token_url: &str) -> Result<OAuthTokenSet, String> {
    let root: serde_json::Value = serde_json::from_str(body)
        .map_err(|err| format!("Invalid OAuth2 token response: {err}"))?;
    if let Some(err) = root["error"].as_str() {
        let desc = root["error_description"].as_str().unwrap_or(err);
        return Err(format!("OAuth2 server rejected sign-in: {desc}"));
    }
    let access_token = root["access_token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OAuth2 response missing access_token.".to_owned())?
        .to_owned();
    let refresh_token = root["refresh_token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let expires_in = root["expires_in"].as_i64().filter(|&s| s > 0);
    let expires_at_ms = expires_in.map(|secs| Utc::now().timestamp_millis() + secs * 1_000);
    let scope = root["scope"].as_str().map(str::to_owned);
    Ok(OAuthTokenSet {
        access_token,
        refresh_token,
        expires_at_ms,
        token_url: Some(token_url.to_owned()),
        scope,
    })
}

async fn exchange_authorization_code(
    token_url: String,
    client_id: String,
    client_secret: Option<String>,
    redirect_uri: String,
    code: String,
    code_verifier: String,
) -> Result<OAuthTokenSet, String> {
    tokio::task::spawn_blocking(move || {
        let agent = build_oauth_https_agent();
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &client_id)
            .append_pair("code", &code)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("code_verifier", &code_verifier);
        if let Some(secret) = client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ser.append_pair("client_secret", secret);
        }
        let form = ser.finish();
        let mut resp = agent
            .post(&token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .send(form.as_bytes())
            .map_err(|err| format!("OAuth2 token exchange request failed: {err}"))?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|err| format!("Could not read OAuth2 token response: {err}"))?;
        parse_token_response_json(&text, &token_url)
    })
    .await
    .map_err(|err| format!("OAuth2 exchange worker stopped: {err}"))?
}

/// Silently exchanges an OAuth2 `refresh_token` for a fresh access token before expiry.
///
/// # Errors
/// Returns a plain-language error if the refresh token was revoked or the network call fails.
pub async fn refresh_oauth2_access_token(
    token_url: &str,
    client_id: &str,
    refresh_token: &str,
) -> Result<OAuthTokenSet, String> {
    refresh_oauth2_access_token_with_secret(token_url, client_id, None, refresh_token).await
}

/// Silently exchanges an OAuth2 `refresh_token` for a fresh access token before expiry, including
/// an optional Desktop OAuth2 `client_secret` when required by Google Cloud Desktop OAuth clients.
///
/// # Errors
/// Returns a plain-language error if the refresh token was revoked or the network call fails.
pub async fn refresh_oauth2_access_token_with_secret(
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
) -> Result<OAuthTokenSet, String> {
    let token_url = token_url.trim().to_owned();
    let client_id = client_id.trim().to_owned();
    let client_secret = client_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let refresh_token = refresh_token.trim().to_owned();
    if token_url.is_empty() || client_id.is_empty() || refresh_token.is_empty() {
        return Err("Missing OAuth2 refresh credentials.".to_owned());
    }
    tokio::task::spawn_blocking(move || {
        let agent = build_oauth_https_agent();
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &client_id)
            .append_pair("refresh_token", &refresh_token);
        if let Some(secret) = client_secret.as_deref() {
            ser.append_pair("client_secret", secret);
        }
        let form = ser.finish();
        let mut resp = agent
            .post(&token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .send(form.as_bytes())
            .map_err(|err| format!("OAuth2 token refresh request failed: {err}"))?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|err| format!("Could not read OAuth2 refresh response: {err}"))?;
        let mut refreshed = parse_token_response_json(&text, &token_url)?;
        if refreshed.refresh_token.is_none() {
            refreshed.refresh_token = Some(refresh_token);
        }
        Ok(refreshed)
    })
    .await
    .map_err(|err| format!("OAuth2 refresh worker stopped: {err}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_callback_and_rejects_csrf_mismatch() {
        let req = "GET /callback?code=auth_code_123&state=expected_csrf_state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert_eq!(
            parse_oauth_callback_request(req, "expected_csrf_state").as_deref(),
            Ok("auth_code_123")
        );
        assert!(parse_oauth_callback_request(req, "wrong_state").is_err());

        let denied = "GET /callback?error=access_denied&error_description=User+cancelled&state=expected_csrf_state HTTP/1.1\r\n\r\n";
        let err = parse_oauth_callback_request(denied, "expected_csrf_state")
            .expect_err("denied callback with valid state must fail with provider detail");
        assert!(err.contains("User cancelled"));

        let forged_denied =
            "GET /callback?error=access_denied&error_description=Spoofed HTTP/1.1\r\n\r\n";
        let forged_err = parse_oauth_callback_request(forged_denied, "expected_csrf_state")
            .expect_err("error without valid state must fail CSRF check first");
        assert!(forged_err.contains("state"));
        assert!(!forged_err.contains("Spoofed"));

        assert!(is_oauth_callback_path(req));
        assert!(!is_oauth_callback_path(
            "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        ));
        assert!(!is_oauth_callback_path(
            "OPTIONS /callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        ));
    }

    #[test]
    fn token_set_expiry_and_debug_redaction() {
        let tokens = OAuthTokenSet {
            access_token: "super-secret-access-token".to_owned(),
            refresh_token: Some("super-secret-refresh-token".to_owned()),
            expires_at_ms: Some(1_000_000),
            token_url: Some(OAuthProviderPreset::Gmail.token_url().to_owned()),
            scope: Some("https://mail.google.com/".to_owned()),
        };
        let dbg = format!("{tokens:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!tokens.is_expired_or_soon(100_000));
        assert!(tokens.is_expired_or_soon(800_000));
    }

    #[test]
    fn parses_token_exchange_json_payload() {
        let raw = r#"{"access_token":"tok_abc","refresh_token":"ref_xyz","expires_in":3600,"scope":"mail"}"#;
        let parsed = parse_token_response_json(raw, OAuthProviderPreset::Microsoft.token_url())
            .expect("valid token json");
        assert_eq!(parsed.access_token, "tok_abc");
        assert_eq!(parsed.refresh_token.as_deref(), Some("ref_xyz"));
        assert!(parsed.expires_at_ms.is_some());
    }
}
