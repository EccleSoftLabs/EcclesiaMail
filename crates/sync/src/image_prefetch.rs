//! Decoupled Blind Pre-Cache scheduler for remote email images (`300..=2700 s` CSPRNG jitter).
//!
//! Decouples remote image fetch timestamps from actual user message-open timestamps by scheduling
//! non-tracker image URLs with cryptographically random 5-to-45-minute jitter over Oblivious HTTP
//! (RFC 9458), transcoding raw bytes in pure Rust, and persisting clean pixels into the encrypted
//! local blob store so opening a message triggers zero network requests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::rate_limit::DeviceConditions;
use crate::{SyncError, SyncResult};

/// Minimum CSPRNG pre-cache delay in seconds (5 minutes).
pub const MIN_PREFETCH_JITTER_SECS: u64 = 300;

/// Maximum CSPRNG pre-cache delay in seconds (45 minutes).
pub const MAX_PREFETCH_JITTER_SECS: u64 = 2_700;

/// Object-safe boxed future for async image pipeline traits.
pub type PrefetchFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// User-selected remote image privacy policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ImagePrefetchPolicy {
    /// Never fetch remote images automatically or on open.
    BlockAll,
    /// Never pre-fetch in background; fetch through OHTTP only on explicit user click.
    AskViaBlindRelay,
    /// Schedule non-tracker images in background with `300..=2700 s` CSPRNG jitter on unmetered Wi-Fi.
    DecoupledBlindPreCache,
}

/// Pending jittered image fetch job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledImageJob {
    /// Canonical remote image URL (already stripped of trackers by Layer 1).
    pub url: String,
    /// Deterministic SHA-256 hex digest of `url` serving as the encrypted blob key.
    pub blob_key: String,
    /// UTC timestamp when the message was discovered during sync.
    pub enqueued_at: DateTime<Utc>,
    /// Randomly selected CSPRNG jitter delay in seconds (`300..=2700`).
    pub jitter_secs: u64,
    /// Earliest UTC timestamp when this image may be fetched via OHTTP.
    pub execute_after: DateTime<Utc>,
}

/// Result of transcoding raw image bytes into sanitized pixel data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscodedBlob {
    /// Clean re-encoded PNG/RGBA image bytes (EXIF/ICC/exploits stripped).
    pub clean_bytes: Vec<u8>,
    /// Content MIME type (e.g., `"image/png"`).
    pub content_type: String,
}

/// Blind OHTTP + pixel transcoder + encrypted `BlobStore` execution pipeline.
pub trait BlindImagePipeline: Send + Sync {
    /// Fetches raw image bytes strictly through an OHTTP Relay/Gateway (never direct IP).
    fn fetch_via_ohttp(&self, url: &str) -> PrefetchFuture<'_, SyncResult<Vec<u8>>>;

    /// Transcodes raw untrusted image bytes into sanitized pixels stripping metadata and exploits.
    ///
    /// # Errors
    ///
    /// Returns [`SyncError`] if the raw image bytes are malformed, violate size or dimension caps,
    /// or fail pixel transcoding.
    fn transcode_pixels(&self, raw_bytes: &[u8]) -> SyncResult<TranscodedBlob>;

    /// Encrypts and writes sanitized pixels into the local `BlobStore` under `blob_key`.
    ///
    /// # Errors
    ///
    /// Returns [`SyncError`] if encrypting or persisting the transcoded blob to local storage
    /// fails.
    fn store_encrypted_blob(&self, blob_key: &str, blob: &TranscodedBlob) -> SyncResult<()>;
}

/// Samples a uniform CSPRNG jitter delay strictly inside `300..=2700` seconds (5 to 45 minutes)
/// using rejection sampling over OS entropy (`rand::rngs::OsRng`) to avoid modulo bias.
#[must_use]
pub fn sample_csprng_jitter_secs() -> u64 {
    let span = MAX_PREFETCH_JITTER_SECS - MIN_PREFETCH_JITTER_SECS + 1;
    let limit = u64::MAX - (u64::MAX % span);
    let mut buf = [0u8; 8];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let candidate = u64::from_le_bytes(buf);
        if candidate < limit {
            return MIN_PREFETCH_JITTER_SECS + (candidate % span);
        }
    }
}

/// Computes the deterministic SHA-256 hex blob cache key for `url`.
#[must_use]
pub fn image_blob_key(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Execution report returned by [`DecoupledImagePreCacher::execute_due`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrefetchBatchReport {
    /// Number of due jobs successfully fetched via OHTTP, transcoded, and stored.
    pub cached_count: usize,
    /// Number of due jobs that failed transiently and remain queued or dropped.
    pub failed_count: usize,
    /// Number of jobs still waiting for their jitter window to mature.
    pub remaining_pending: usize,
}

/// Jittered remote-image pre-cacher eliminating open-time tracking correlation.
#[derive(Debug, Clone)]
pub struct DecoupledImagePreCacher {
    policy: ImagePrefetchPolicy,
    pending: BTreeMap<String, ScheduledImageJob>,
    cached_keys: BTreeSet<String>,
}

impl DecoupledImagePreCacher {
    /// Creates a new [`DecoupledImagePreCacher`] configured with `policy`.
    #[must_use]
    pub fn new(policy: ImagePrefetchPolicy) -> Self {
        Self {
            policy,
            pending: BTreeMap::new(),
            cached_keys: BTreeSet::new(),
        }
    }

    /// Returns the active [`ImagePrefetchPolicy`].
    #[must_use]
    pub fn policy(&self) -> ImagePrefetchPolicy {
        self.policy
    }

    /// Updates the active [`ImagePrefetchPolicy`]; clears pending queue if policy disables pre-caching.
    pub fn set_policy(&mut self, policy: ImagePrefetchPolicy) {
        self.policy = policy;
        if policy != ImagePrefetchPolicy::DecoupledBlindPreCache {
            self.pending.clear();
        }
    }

    /// Returns `true` if `url` is already stored in the local encrypted blob cache (zero network on open).
    #[must_use]
    pub fn is_cached(&self, url: &str) -> bool {
        self.cached_keys.contains(&image_blob_key(url))
    }

    /// Returns all currently scheduled pending jobs.
    #[must_use]
    pub fn pending_jobs(&self) -> Vec<&ScheduledImageJob> {
        self.pending.values().collect()
    }

    /// Schedules a non-tracker `url` for background OHTTP pre-caching with `300..=2700 s` CSPRNG jitter.
    ///
    /// Returns `Ok(None)` when policy is not [`ImagePrefetchPolicy::DecoupledBlindPreCache`] or
    /// when `url` is already cached or pending.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidInput`] if `url` is not an `https://` URL.
    pub fn schedule_url(
        &mut self,
        url: &str,
        now: DateTime<Utc>,
    ) -> SyncResult<Option<ScheduledImageJob>> {
        if self.policy != ImagePrefetchPolicy::DecoupledBlindPreCache {
            return Ok(None);
        }
        let trimmed = url.trim();
        if !trimmed.starts_with("https://") {
            return Err(SyncError::InvalidInput(format!(
                "refusing non-HTTPS image URL for OHTTP pre-cache: {trimmed}"
            )));
        }
        let key = image_blob_key(trimmed);
        if self.cached_keys.contains(&key) || self.pending.contains_key(&key) {
            return Ok(None);
        }

        let jitter_secs = sample_csprng_jitter_secs();
        let execute_after = now + chrono::Duration::seconds(jitter_secs as i64);
        let job = ScheduledImageJob {
            url: trimmed.to_owned(),
            blob_key: key.clone(),
            enqueued_at: now,
            jitter_secs,
            execute_after,
        };
        self.pending.insert(key, job.clone());
        Ok(Some(job))
    }

    /// Executes all jobs whose CSPRNG jitter window has matured (`execute_after <= now`).
    ///
    /// Refuses execution if device conditions do not permit background prefetch (e.g., metered cellular).
    ///
    /// # Errors
    /// Returns [`SyncError::Deferred`] if device conditions disallow background pre-caching.
    pub async fn execute_due(
        &mut self,
        now: DateTime<Utc>,
        conditions: DeviceConditions,
        pipeline: &dyn BlindImagePipeline,
    ) -> SyncResult<PrefetchBatchReport> {
        if self.policy != ImagePrefetchPolicy::DecoupledBlindPreCache {
            return Ok(PrefetchBatchReport::default());
        }
        if !conditions.permits_background_prefetch() {
            return Err(SyncError::Deferred(
                "background image pre-cache requires unmetered Wi-Fi and non-critical thermals"
                    .to_owned(),
            ));
        }

        let due_keys: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, job)| job.execute_after <= now)
            .map(|(k, _)| k.clone())
            .collect();

        let mut report = PrefetchBatchReport::default();
        for key in due_keys {
            let Some(job) = self.pending.remove(&key) else {
                continue;
            };
            let fetch_result = async {
                let raw = pipeline.fetch_via_ohttp(&job.url).await?;
                let clean = pipeline.transcode_pixels(&raw)?;
                pipeline.store_encrypted_blob(&job.blob_key, &clean)?;
                Ok::<(), SyncError>(())
            }
            .await;

            match fetch_result {
                Ok(()) => {
                    self.cached_keys.insert(job.blob_key);
                    report.cached_count += 1;
                }
                Err(_) => {
                    report.failed_count += 1;
                }
            }
        }
        report.remaining_pending = self.pending.len();
        Ok(report)
    }

    /// Computes time remaining until the earliest pending job matures, if any.
    #[must_use]
    pub fn next_wake_delay(&self, now: DateTime<Utc>) -> Option<Duration> {
        let earliest = self.pending.values().map(|j| j.execute_after).min()?;
        let diff = earliest.signed_duration_since(now);
        if diff <= chrono::Duration::zero() {
            Some(Duration::ZERO)
        } else {
            diff.to_std().ok()
        }
    }
}
