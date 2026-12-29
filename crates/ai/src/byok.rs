//! Consent-gated Bring-Your-Own-Key (BYOK) cloud and local Ollama API adapters.
//!
//! By default EcclesiaMail runs in [`AiPrivacyMode::AirGapped`], refusing every network call
//! before opening a socket or reading key material. Remote endpoints require HTTPS and an explicit
//! [`ByokConsentToken`] covering the requested provider and operation.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// System-wide AI privacy posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiPrivacyMode {
    /// Strict offline air gap: zero outbound AI network requests permitted (default).
    #[default]
    AirGapped,
    /// Only local signed `local-slm.expack` inference permitted; zero cloud calls.
    LocalSlmPackOnly,
    /// User explicitly consented to BYOK API calls for granted operations.
    ByokWithExplicitConsent,
}

/// Supported user-configured BYOK providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByokProvider {
    /// Anthropic Messages API.
    Anthropic,
    /// OpenAI Chat Completions API.
    OpenAi,
    /// Google Gemini GenerateContent API.
    Gemini,
    /// Local user-hosted Ollama daemon (`127.0.0.1` / `localhost`).
    OllamaLocal,
}

impl ByokProvider {
    /// Default canonical endpoint URL for this provider.
    #[must_use]
    pub const fn default_endpoint(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com/v1/messages",
            Self::OpenAi => "https://api.openai.com/v1/chat/completions",
            Self::Gemini => {
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
            }
            Self::OllamaLocal => "http://127.0.0.1:11434/api/chat",
        }
    }
}

/// Individual AI capability that requires explicit consent before BYOK transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByokOperation {
    /// Summarize a thread or message.
    Summarize,
    /// Draft or refine a reply.
    DraftAssist,
    /// Classify or extract structured fields.
    Classify,
}

/// Explicit user consent grant recorded when opting into a BYOK provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByokConsentToken {
    /// Authorized provider.
    pub provider: ByokProvider,
    /// Unix epoch milliseconds when the user granted consent.
    pub granted_at_ms: u64,
    /// Operations explicitly allowed by the user.
    pub allowed_operations: Vec<ByokOperation>,
    /// Whether consent is currently active (can be revoked in Settings).
    pub active: bool,
}

/// Request passed to [`ByokClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByokRequest {
    /// Operation being performed (checked against [`ByokConsentToken`]).
    pub operation: ByokOperation,
    /// Model identifier (for example `"gpt-4o-mini"` or `"llama3.2"`).
    pub model: String,
    /// System prompt instructions.
    pub system_prompt: String,
    /// User prompt content.
    pub user_prompt: String,
    /// Upper bound on output tokens.
    pub max_tokens: u32,
}

/// Response returned from a BYOK provider call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByokResponse {
    /// Provider that handled the request.
    pub provider: ByokProvider,
    /// Generated assistant text.
    pub text: String,
}

/// Fully constructed HTTP payload returned by [`ByokClient::prepare_call`] after all consent and
/// transport security gates pass.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedHttpCall {
    /// Target endpoint URL.
    pub url: String,
    /// HTTP headers (`name`, `value`).
    pub headers: Vec<(String, Zeroizing<String>)>,
    /// UTF-8 JSON body.
    pub json_body: String,
}

impl fmt::Debug for PreparedHttpCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedHttpCall")
            .field("url", &self.url)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.json_body.len())
            .finish()
    }
}

/// Errors returned by [`ByokClient`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AiError {
    /// Air-gap or local-only policy blocked all outbound network calls.
    #[error("outbound AI call blocked by active privacy mode ({0:?})")]
    AirGapBlocked(AiPrivacyMode),
    /// No active consent grant exists for this provider or operation.
    #[error("missing explicit user consent for {provider:?} operation {operation:?}")]
    ConsentRequired {
        /// Requested provider.
        provider: ByokProvider,
        /// Requested operation.
        operation: ByokOperation,
    },
    /// Remote cloud endpoint is not HTTPS or local Ollama URL leaves loopback.
    #[error("insecure or disallowed endpoint URL: {0}")]
    InsecureEndpoint(String),
    /// API key required for a remote cloud provider is empty.
    #[error("API key is required for {0:?}")]
    MissingApiKey(ByokProvider),
    /// Transport or HTTP error returned by the remote endpoint.
    #[error("BYOK transport error: {0}")]
    Transport(String),
    /// Response body could not be parsed.
    #[error("invalid BYOK response JSON: {0}")]
    InvalidResponse(String),
}

/// Consent-gated BYOK client whose API key is zeroized on drop and redacted in `Debug`.
pub struct ByokClient {
    mode: AiPrivacyMode,
    provider: ByokProvider,
    endpoint: String,
    api_key: Zeroizing<String>,
    consent: Option<ByokConsentToken>,
}

impl fmt::Debug for ByokClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByokClient")
            .field("mode", &self.mode)
            .field("provider", &self.provider)
            .field("endpoint", &self.endpoint)
            .field("api_key", &"[REDACTED]")
            .field(
                "consent_active",
                &self.consent.as_ref().is_some_and(|c| c.active),
            )
            .finish()
    }
}

impl ByokClient {
    /// Constructs a new [`ByokClient`] in [`AiPrivacyMode::AirGapped`] by default.
    #[must_use]
    pub fn new(provider: ByokProvider, api_key: String) -> Self {
        Self {
            mode: AiPrivacyMode::AirGapped,
            provider,
            endpoint: provider.default_endpoint().to_owned(),
            api_key: Zeroizing::new(api_key),
            consent: None,
        }
    }

    /// Overrides the endpoint URL (still subject to HTTPS / loopback validation).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Configures the active privacy mode and optional explicit consent token.
    #[must_use]
    pub fn with_privacy_policy(
        mut self,
        mode: AiPrivacyMode,
        consent: Option<ByokConsentToken>,
    ) -> Self {
        self.mode = mode;
        self.consent = consent;
        self
    }

    /// Revokes any active BYOK consent and reverts to [`AiPrivacyMode::AirGapped`].
    pub fn revoke_consent(&mut self) {
        self.mode = AiPrivacyMode::AirGapped;
        if let Some(token) = &mut self.consent {
            token.active = false;
        }
    }

    /// Validates privacy mode, consent grant, endpoint security, and constructs the HTTP call.
    ///
    /// # Errors
    /// Returns [`AiError`] if air-gapped, unconsented, missing credentials, or using an insecure
    /// endpoint.
    pub fn prepare_call(&self, req: &ByokRequest) -> Result<PreparedHttpCall, AiError> {
        if self.mode != AiPrivacyMode::ByokWithExplicitConsent {
            return Err(AiError::AirGapBlocked(self.mode));
        }
        let Some(token) = &self.consent else {
            return Err(AiError::ConsentRequired {
                provider: self.provider,
                operation: req.operation,
            });
        };
        if !token.active
            || token.provider != self.provider
            || !token.allowed_operations.contains(&req.operation)
        {
            return Err(AiError::ConsentRequired {
                provider: self.provider,
                operation: req.operation,
            });
        }

        validate_endpoint(self.provider, &self.endpoint)?;

        if self.provider != ByokProvider::OllamaLocal && self.api_key.trim().is_empty() {
            return Err(AiError::MissingApiKey(self.provider));
        }

        let (headers, body) = match self.provider {
            ByokProvider::Anthropic => (
                vec![
                    ("x-api-key".to_owned(), self.api_key.clone()),
                    (
                        "anthropic-version".to_owned(),
                        Zeroizing::new("2023-06-01".to_owned()),
                    ),
                ],
                serde_json::json!({
                    "model": req.model,
                    "max_tokens": req.max_tokens,
                    "system": req.system_prompt,
                    "messages": [{ "role": "user", "content": req.user_prompt }]
                }),
            ),
            ByokProvider::OpenAi => (
                vec![(
                    "authorization".to_owned(),
                    Zeroizing::new(format!("Bearer {}", self.api_key.as_str())),
                )],
                serde_json::json!({
                    "model": req.model,
                    "max_tokens": req.max_tokens,
                    "messages": [
                        { "role": "system", "content": req.system_prompt },
                        { "role": "user", "content": req.user_prompt }
                    ]
                }),
            ),
            ByokProvider::Gemini => (
                vec![("x-goog-api-key".to_owned(), self.api_key.clone())],
                serde_json::json!({
                    "systemInstruction": { "parts": [{ "text": req.system_prompt }] },
                    "contents": [{ "role": "user", "parts": [{ "text": req.user_prompt }] }],
                    "generationConfig": { "maxOutputTokens": req.max_tokens }
                }),
            ),
            ByokProvider::OllamaLocal => (
                Vec::new(),
                serde_json::json!({
                    "model": req.model,
                    "stream": false,
                    "messages": [
                        { "role": "system", "content": req.system_prompt },
                        { "role": "user", "content": req.user_prompt }
                    ]
                }),
            ),
        };

        Ok(PreparedHttpCall {
            url: self.endpoint.clone(),
            headers,
            json_body: body.to_string(),
        })
    }

    /// Executes a consented BYOK request over TLS (`ureq`).
    ///
    /// # Errors
    /// Returns [`AiError`] if blocked by privacy policy/consent or on network/parse failure.
    pub fn execute(&self, req: &ByokRequest) -> Result<ByokResponse, AiError> {
        let prepared = self.prepare_call(req)?;
        let mut builder = ureq::post(&prepared.url).header("content-type", "application/json");
        for (name, val) in &prepared.headers {
            builder = builder.header(name.as_str(), val.as_str());
        }
        let mut response = builder
            .send(prepared.json_body.as_bytes())
            .map_err(|e| AiError::Transport(e.to_string()))?;
        let text_body = response
            .body_mut()
            .read_to_string()
            .map_err(|e| AiError::Transport(e.to_string()))?;
        let parsed: serde_json::Value = serde_json::from_str(&text_body)
            .map_err(|e| AiError::InvalidResponse(e.to_string()))?;
        let extracted = extract_provider_text(self.provider, &parsed)
            .ok_or_else(|| AiError::InvalidResponse("missing text content field".to_owned()))?;
        Ok(ByokResponse {
            provider: self.provider,
            text: extracted,
        })
    }
}

fn validate_endpoint(provider: ByokProvider, endpoint: &str) -> Result<(), AiError> {
    if endpoint.chars().any(char::is_whitespace) {
        return Err(AiError::InsecureEndpoint(endpoint.to_owned()));
    }
    let parsed =
        url::Url::parse(endpoint).map_err(|_| AiError::InsecureEndpoint(endpoint.to_owned()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AiError::InsecureEndpoint(endpoint.to_owned()));
    }
    if provider == ByokProvider::OllamaLocal {
        let scheme_ok = matches!(parsed.scheme(), "http" | "https");
        let host_ok = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if scheme_ok && host_ok {
            Ok(())
        } else {
            Err(AiError::InsecureEndpoint(endpoint.to_owned()))
        }
    } else if parsed.scheme() == "https" && parsed.host_str().is_some() {
        Ok(())
    } else {
        Err(AiError::InsecureEndpoint(endpoint.to_owned()))
    }
}

fn extract_provider_text(provider: ByokProvider, value: &serde_json::Value) -> Option<String> {
    match provider {
        ByokProvider::Anthropic => value
            .get("content")?
            .as_array()?
            .first()?
            .get("text")?
            .as_str()
            .map(str::to_owned),
        ByokProvider::OpenAi => value
            .get("choices")?
            .as_array()?
            .first()?
            .get("message")?
            .get("content")?
            .as_str()
            .map(str::to_owned),
        ByokProvider::Gemini => value
            .get("candidates")?
            .as_array()?
            .first()?
            .get("content")?
            .get("parts")?
            .as_array()?
            .first()?
            .get("text")?
            .as_str()
            .map(str::to_owned),
        ByokProvider::OllamaLocal => value
            .get("message")?
            .get("content")?
            .as_str()
            .map(str::to_owned),
    }
}
