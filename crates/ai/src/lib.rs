//! Consent-gated local and optional BYOK intelligence for EcclesiaMail.
//!
//! All core classifiers ([`classifiers`]), [`followup::FollowUpGuard`], [`voice::VoiceProfile`],
//! and [`nl_query::compile_nl_query`] execute 100% locally with zero network access and stay well
//! under the 25 MB RAM ceiling. Heavy local model weights are isolated behind signed
//! `local-slm.expack` packages managed by [`slm_pack::SlmPackManager`] (`>= 16 GiB` desktop RAM
//! gate and 30-second idle auto-unload), and optional cloud endpoints in [`byok`] remain
//! air-gapped by default until explicitly enabled with a user consent grant.

pub mod byok;
pub mod classifiers;
pub mod followup;
pub mod nl_query;
pub mod slm_pack;
pub mod voice;

pub use byok::{
    AiError, AiPrivacyMode, ByokClient, ByokConsentToken, ByokOperation, ByokProvider, ByokRequest,
    ByokResponse, PreparedHttpCall,
};
pub use classifiers::{
    ActionItem, AuthVerdict, DeadlineCue, MessageSignals, RiskLevel, RiskReason,
    SpamPhishingVerdict, StreamClassification, classify_stream, extract_deadlines_and_actions,
    score_spam_phishing,
};
pub use followup::{FollowUpAlert, FollowUpConfig, FollowUpGuard, FollowUpUrgency, SentSnapshot};
pub use nl_query::{CompiledQuery, compile_nl_query};
pub use slm_pack::{
    DEFAULT_IDLE_UNLOAD_MS, MIN_DESKTOP_RAM_BYTES, SlmError, SlmPackManager, SlmState,
    VerifiedSlmPack,
};
pub use voice::{ToneBand, VoiceProfile};
