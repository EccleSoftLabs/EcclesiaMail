//! Privacy-respecting, SSRF-hardened, pure-Rust sender icon fetcher and disk/memory cache for
//! EcclesiaMail's thread list.
//!
//! Resolves sender avatars directly without third-party tracking aggregators:
//! - Generic personal/freemail domains query Gravatar by SHA-256 of the normalized lowercase
//!   address with `d=404` so users without an uploaded photo cleanly fall back to monogram letters.
//! - Custom organization and newsletter domains probe direct HTTPS icon endpoints on the sender's
//!   domain (falling back to the apex/registrable domain and `www.` host when a mailing subdomain
//!   like `mail.example.com` serves no web icons).
//! - All downloaded icons (PNG, JPEG, GIF, WebP, SVG, and multi-entry ICO with PNG or uncompressed
//!   DIB BMP frames) are validated, decoded, centered into a crisp `80x80` RGBA canvas, and
//!   re-encoded into metadata-free PNG files cached on disk and in memory.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ecclesiamail_renderer::{SourceImageFormat, is_forbidden_ssrf_ip, sanitize_image_bytes};
use nsh_core::element::SharedString;
use sha2::{Digest as _, Sha256};
use tokio::sync::Semaphore;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use url::{Host, Url};

/// Maximum downloaded image payload size accepted for a sender icon (256 KiB).
pub const MAX_SENDER_ICON_BYTES: usize = 256 * 1024;

/// Maximum prefix read from a sender homepage when discovering `<link>` icon tags (32 KiB).
pub const MAX_HTML_HEAD_BYTES: usize = 32 * 1024;

/// Normalized square edge length in pixels for cached sender icon PNGs (`80x80`).
pub const SENDER_ICON_SIZE: u32 = 80;

/// Minimum width and height in pixels accepted for raster icons (rejects tiny tracking pixels).
const MIN_RASTER_ICON_DIMENSION: u32 = 12;

/// Minimum width and height in pixels accepted for rasterized SVG icons.
const MIN_SVG_ICON_DIMENSION: u32 = 8;

/// Maximum concurrent background sender icon fetches.
const MAX_CONCURRENT_FETCHES: usize = 4;

/// Per-request HTTP and DNS timeout.
const PER_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// End-to-end deadline for a single sender lookup across all candidate hosts and URLs.
const TOTAL_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum manual SSRF-verified redirect hops followed per HTTP request.
const MAX_REDIRECT_HOPS: usize = 3;

/// Negative cache time-to-live (24 hours) for domains or Gravatar hashes without an icon.
const MISS_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// User-Agent sent on direct HTTPS icon requests.
const SENDER_ICON_USER_AGENT: &str = "EcclesiaMail/0.10";

/// Generic personal and freemail provider domains routed to Gravatar (`d=404`) rather than domain
/// favicon discovery.
const FREEMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "ymail.com",
    "rocketmail.com",
    "yahoo.co.uk",
    "yahoo.fr",
    "yahoo.de",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "protonmail.ch",
    "pm.me",
    "ethermail.io",
    "aol.com",
    "fastmail.com",
    "fastmail.fm",
    "zoho.com",
    "gmx.com",
    "gmx.de",
    "web.de",
    "mail.com",
    "yandex.com",
    "yandex.ru",
    "qq.com",
    "163.com",
    "126.com",
    "tuta.com",
    "tutanota.com",
    "tuta.io",
];

/// Common two-label public suffixes used when deriving the registrable apex domain from a mailing
/// subdomain such as `news.bbc.co.uk`.
const TWO_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "edu.au", "co.nz",
    "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "com.br", "org.br", "com.mx", "co.in", "org.in",
    "co.za", "co.kr", "com.cn", "com.tw", "com.hk", "com.sg", "com.tr", "com.ar", "co.il",
    "com.pl", "com.ua", "com.ng", "co.ke", "com.my", "com.ph", "co.id",
];

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Result of a synchronous cached lookup in [`SenderIconStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderIconLookup {
    /// Cached sanitized `80x80` PNG data URI (`data:image/png;base64,...`).
    Hit(SharedString),
    /// Negative cache entry within its 24-hour TTL (render monogram letters).
    Miss,
    /// A background network fetch for this sender's cache key is currently in flight.
    Pending,
    /// Not yet fetched (or negative cache expired); caller may call
    /// [`SenderIconStore::try_begin_fetch`].
    Unchecked,
}

/// Deduplicated background fetch token returned by [`SenderIconStore::try_begin_fetch`] and
/// executed by [`SenderIconStore::execute_fetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderIconFetchJob {
    cache_key: String,
    target: FetchTarget,
}

impl SenderIconFetchJob {
    /// Returns the canonical cache key (`gravatar:<sha256>` or `domain:<host>`) for this job.
    #[must_use]
    pub fn cache_key(&self) -> &str {
        &self.cache_key
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FetchTarget {
    Gravatar { sha256_hex: String },
    Domain { hosts: Vec<String> },
}

#[derive(Debug, Clone)]
enum CacheEntry {
    Hit(SharedString),
    Miss { expires_at: Instant },
    Pending,
    Unchecked,
}

#[derive(Debug)]
struct SenderIconStoreInner {
    cache_dir: Option<PathBuf>,
    entries: Mutex<HashMap<String, CacheEntry>>,
    semaphore: Arc<Semaphore>,
}

/// Thread-safe, cheaply cloneable sender icon cache and direct HTTPS fetcher.
#[derive(Debug, Clone)]
pub struct SenderIconStore {
    inner: Arc<SenderIconStoreInner>,
}

impl Default for SenderIconStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SenderIconStore {
    /// Creates a new sender icon store backed by an optional on-disk cache directory.
    #[must_use]
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self {
            inner: Arc::new(SenderIconStoreInner {
                cache_dir,
                entries: Mutex::new(HashMap::new()),
                semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
            }),
        }
    }

    /// Performs an O(1) in-memory lookup for `sender_email`, checking the on-disk `.png` / `.miss`
    /// cache synchronously at most once per unique cache key.
    #[must_use]
    pub fn lookup_cached(&self, sender_email: &str) -> SenderIconLookup {
        let Some((cache_key, _)) = classify_sender(sender_email) else {
            return SenderIconLookup::Miss;
        };

        let now = Instant::now();
        {
            let mut entries = self
                .inner
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut remove_expired = false;
            if let Some(entry) = entries.get(&cache_key) {
                match entry {
                    CacheEntry::Hit(uri) => return SenderIconLookup::Hit(uri.clone()),
                    CacheEntry::Pending => return SenderIconLookup::Pending,
                    CacheEntry::Unchecked => return SenderIconLookup::Unchecked,
                    CacheEntry::Miss { expires_at } if now < *expires_at => {
                        return SenderIconLookup::Miss;
                    }
                    CacheEntry::Miss { .. } => {
                        remove_expired = true;
                    }
                }
            }
            if remove_expired {
                entries.remove(&cache_key);
            }
        }

        // Probe disk once outside the mutex and remember the result in memory.
        let disk_entry = self
            .inner
            .cache_dir
            .as_deref()
            .map_or(CacheEntry::Unchecked, |dir| {
                probe_disk_cache(dir, &cache_key)
            });

        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Preserve any concurrent state transition that won the race while disk was probed.
        if let Some(existing) = entries.get(&cache_key) {
            match existing {
                CacheEntry::Hit(uri) => return SenderIconLookup::Hit(uri.clone()),
                CacheEntry::Pending => return SenderIconLookup::Pending,
                CacheEntry::Miss { expires_at } if Instant::now() < *expires_at => {
                    return SenderIconLookup::Miss;
                }
                CacheEntry::Miss { .. } | CacheEntry::Unchecked => {}
            }
        }

        let lookup_result = match &disk_entry {
            CacheEntry::Hit(uri) => SenderIconLookup::Hit(uri.clone()),
            CacheEntry::Miss { .. } => SenderIconLookup::Miss,
            CacheEntry::Pending => SenderIconLookup::Pending,
            CacheEntry::Unchecked => SenderIconLookup::Unchecked,
        };
        entries.insert(cache_key, disk_entry);
        lookup_result
    }

    /// Marks `sender_email`'s cache key as [`SenderIconLookup::Pending`] and returns a
    /// [`SenderIconFetchJob`] if no cached hit, fresh miss, or in-flight fetch already exists.
    ///
    /// Guarantees that repeated calls for the same sender domain or Gravatar address spawn at most
    /// one concurrent network fetch.
    #[must_use]
    pub fn try_begin_fetch(&self, sender_email: &str) -> Option<SenderIconFetchJob> {
        let (cache_key, target) = classify_sender(sender_email)?;

        // Check if already resolved in memory without touching disk.
        let needs_disk_probe = {
            let entries = self
                .inner
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match entries.get(&cache_key) {
                Some(CacheEntry::Hit(_) | CacheEntry::Pending) => return None,
                Some(CacheEntry::Miss { expires_at }) if Instant::now() < *expires_at => {
                    return None;
                }
                Some(CacheEntry::Unchecked | CacheEntry::Miss { .. }) => false,
                None => self.inner.cache_dir.is_some(),
            }
        };

        let disk_probe = if needs_disk_probe {
            self.inner
                .cache_dir
                .as_deref()
                .map(|dir| probe_disk_cache(dir, &cache_key))
        } else {
            None
        };

        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        match entries.get(&cache_key) {
            Some(CacheEntry::Hit(_) | CacheEntry::Pending) => return None,
            Some(CacheEntry::Miss { expires_at }) if Instant::now() < *expires_at => return None,
            Some(CacheEntry::Unchecked | CacheEntry::Miss { .. }) | None => {}
        }

        if let Some(entry) = disk_probe {
            match entry {
                CacheEntry::Hit(_) | CacheEntry::Miss { .. } => {
                    entries.insert(cache_key, entry);
                    return None;
                }
                CacheEntry::Pending | CacheEntry::Unchecked => {}
            }
        }

        entries.insert(cache_key.clone(), CacheEntry::Pending);
        Some(SenderIconFetchJob { cache_key, target })
    }

    /// Executes a deduplicated [`SenderIconFetchJob`] under bounded concurrency, persists the
    /// sanitized `80x80` PNG (or 24-hour `.miss` marker) to disk, updates in-memory state, and
    /// returns `Some(data_uri)` if an icon was resolved.
    pub async fn execute_fetch(&self, job: SenderIconFetchJob) -> Option<SharedString> {
        let mut reset_guard = PendingResetGuard {
            inner: Arc::clone(&self.inner),
            cache_key: job.cache_key.clone(),
            armed: true,
        };

        let permit = Arc::clone(&self.inner.semaphore)
            .acquire_owned()
            .await
            .ok()?;
        let png_bytes = fetch_icon_png_for_target(&job.target).await;
        drop(permit);

        let cache_dir = self.inner.cache_dir.clone();
        let cache_key = job.cache_key;

        match png_bytes {
            Some(bytes) => {
                let uri = encode_png_data_uri(&bytes);
                if let Some(dir) = cache_dir {
                    let key_for_disk = cache_key.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        write_disk_png_cache(&dir, &key_for_disk, &bytes);
                    })
                    .await;
                }
                let mut entries = self
                    .inner
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                entries.insert(cache_key, CacheEntry::Hit(uri.clone()));
                reset_guard.armed = false;
                Some(uri)
            }
            None => {
                if let Some(dir) = cache_dir {
                    let key_for_disk = cache_key.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        write_disk_miss_cache(&dir, &key_for_disk);
                    })
                    .await;
                }
                let mut entries = self
                    .inner
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                entries.insert(
                    cache_key,
                    CacheEntry::Miss {
                        expires_at: Instant::now() + MISS_CACHE_TTL,
                    },
                );
                reset_guard.armed = false;
                None
            }
        }
    }

    /// Clears all in-memory entries and removes cached `.png` and `.miss` files from disk.
    pub fn clear_cache(&self) {
        {
            let mut entries = self
                .inner
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            entries.clear();
        }

        if let Some(dir) = self.inner.cache_dir.as_deref()
            && let Ok(read_dir) = std::fs::read_dir(dir)
        {
            for entry in read_dir.flatten() {
                let path = entry.path();
                let is_cache_file =
                    path.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| {
                            ext.eq_ignore_ascii_case("png")
                                || ext.eq_ignore_ascii_case("miss")
                                || ext.eq_ignore_ascii_case("tmp")
                        });
                if is_cache_file {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

/// Ensures an aborted/cancelled `execute_fetch` future never leaves a cache key stuck in
/// `CacheEntry::Pending`.
struct PendingResetGuard {
    inner: Arc<SenderIconStoreInner>,
    cache_key: String,
    armed: bool,
}

impl Drop for PendingResetGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(entries.get(&self.cache_key), Some(CacheEntry::Pending)) {
            entries.insert(self.cache_key.clone(), CacheEntry::Unchecked);
        }
    }
}

// ============================================================================
// Sender Classification & Cache Keys
// ============================================================================

/// Normalizes a raw `From` address (bare or `"Display Name <addr@domain>"`) into
/// `(normalized_email, normalized_domain)`.
fn parse_normalized_email(sender_email: &str) -> Option<(String, String)> {
    let trimmed = sender_email.trim();
    let bare = if let Some(open) = trimmed.find('<')
        && let Some(close) = trimmed[open + 1..].find('>')
    {
        trimmed[open + 1..open + 1 + close].trim()
    } else {
        trimmed
    };

    let (raw_local, raw_domain) = bare.split_once('@')?;
    let local = raw_local.trim().to_ascii_lowercase();
    let domain = raw_domain.trim().trim_matches('.').to_ascii_lowercase();

    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.contains('@')
        || local.chars().any(|c| c.is_whitespace() || c.is_control())
        || domain.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    if !is_valid_public_domain_label(&domain) {
        return None;
    }

    let email = format!("{local}@{domain}");
    Some((email, domain))
}

/// Classifies `sender_email` into its canonical cache key and fetch target.
fn classify_sender(sender_email: &str) -> Option<(String, FetchTarget)> {
    let (email, domain) = parse_normalized_email(sender_email)?;
    if FREEMAIL_DOMAINS.contains(&domain.as_str()) {
        let sha256_hex = sha256_hex_string(&email);
        let key = format!("gravatar:{sha256_hex}");
        return Some((key, FetchTarget::Gravatar { sha256_hex }));
    }

    let key = format!("domain:{domain}");
    let hosts = candidate_hosts_for_domain(&domain);
    Some((key, FetchTarget::Domain { hosts }))
}

/// Derives the ordered, deduplicated list of HTTPS hosts to probe for an organization domain:
/// exact domain first, then apex/registrable parent domain (for mailing subdomains like
/// `mail.rosemarysiemens.com`), then `www.<apex>`.
fn candidate_hosts_for_domain(domain: &str) -> Vec<String> {
    let mut hosts = Vec::with_capacity(3);
    push_unique_host(&mut hosts, domain.to_owned());

    if let Some(apex) = registrable_apex_domain(domain) {
        push_unique_host(&mut hosts, apex.clone());
        push_unique_host(&mut hosts, format!("www.{apex}"));
    } else if let Some(stripped) = domain.strip_prefix("www.") {
        push_unique_host(&mut hosts, stripped.to_owned());
    } else {
        push_unique_host(&mut hosts, format!("www.{domain}"));
    }

    hosts
}

fn push_unique_host(hosts: &mut Vec<String>, candidate: String) {
    if !hosts.contains(&candidate) && is_valid_public_domain_label(&candidate) {
        hosts.push(candidate);
    }
}

/// Extracts the parent apex/registrable domain when `domain` is a subdomain (e.g.,
/// `mail.rosemarysiemens.com` -> `Some("rosemarysiemens.com")`, `news.bbc.co.uk` ->
/// `Some("bbc.co.uk")`), or returns `None` when `domain` is already at the apex.
fn registrable_apex_domain(domain: &str) -> Option<String> {
    let labels: Vec<&str> = domain.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return None;
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let apex_label_count = if TWO_LABEL_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
        3
    } else {
        2
    };

    if labels.len() <= apex_label_count {
        return None;
    }

    Some(labels[labels.len() - apex_label_count..].join("."))
}

fn sha256_hex_string(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn encode_png_data_uri(png_bytes: &[u8]) -> SharedString {
    let encoded = BASE64_STANDARD.encode(png_bytes);
    SharedString::from(format!("data:image/png;base64,{encoded}"))
}

// ============================================================================
// Disk Cache Helpers
// ============================================================================

fn disk_cache_paths(dir: &Path, cache_key: &str) -> (PathBuf, PathBuf) {
    let hash = sha256_hex_string(cache_key);
    (
        dir.join(format!("{hash}.png")),
        dir.join(format!("{hash}.miss")),
    )
}

fn probe_disk_cache(dir: &Path, cache_key: &str) -> CacheEntry {
    let (png_path, miss_path) = disk_cache_paths(dir, cache_key);

    if let Ok(bytes) = std::fs::read(&png_path)
        && (8..=MAX_SENDER_ICON_BYTES).contains(&bytes.len())
        && bytes.starts_with(b"\x89PNG\r\n\x1a\n")
    {
        return CacheEntry::Hit(encode_png_data_uri(&bytes));
    }

    if let Ok(meta) = std::fs::metadata(&miss_path)
        && let Ok(modified) = meta.modified()
        && let Ok(age) = SystemTime::now().duration_since(modified)
        && age < MISS_CACHE_TTL
    {
        let remaining = MISS_CACHE_TTL.saturating_sub(age);
        return CacheEntry::Miss {
            expires_at: Instant::now() + remaining,
        };
    }

    CacheEntry::Unchecked
}

fn write_disk_png_cache(dir: &Path, cache_key: &str, png_bytes: &[u8]) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let (png_path, miss_path) = disk_cache_paths(dir, cache_key);
    if write_file_atomically(&png_path, png_bytes) {
        let _ = std::fs::remove_file(miss_path);
    }
}

fn write_disk_miss_cache(dir: &Path, cache_key: &str) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let (png_path, miss_path) = disk_cache_paths(dir, cache_key);
    if write_file_atomically(&miss_path, b"miss\n") {
        let _ = std::fs::remove_file(png_path);
    }
}

fn write_file_atomically(dest: &Path, bytes: &[u8]) -> bool {
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stem = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sender_icon");
    let tmp_path = dest.with_file_name(format!("{stem}.{pid}.{seq}.tmp"));

    if std::fs::write(&tmp_path, bytes).is_err() {
        return false;
    }
    if std::fs::rename(&tmp_path, dest).is_ok() {
        return true;
    }
    // Windows cannot rename over an existing file; remove destination and retry once.
    let _ = std::fs::remove_file(dest);
    if std::fs::rename(&tmp_path, dest).is_ok() {
        return true;
    }
    let _ = std::fs::remove_file(&tmp_path);
    std::fs::write(dest, bytes).is_ok()
}

// ============================================================================
// SSRF Validation & Direct HTTPS Fetching
// ============================================================================

/// Validates that `raw` is a public `https://` URL with no embedded credentials, no local or
/// private domain suffix, and no non-public IP literal.
fn validate_public_https_url(raw: &str) -> Option<Url> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }

    match parsed.host()? {
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if !is_valid_public_domain_label(&lower) {
                return None;
            }
        }
        Host::Ipv4(v4) => {
            if is_forbidden_ssrf_ip(IpAddr::V4(v4)) {
                return None;
            }
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ssrf_ip(IpAddr::V6(v6)) {
                return None;
            }
        }
    }

    Some(parsed)
}

fn is_valid_public_domain_label(lower: &str) -> bool {
    if lower.is_empty()
        || !lower.contains('.')
        || lower == "localhost"
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
        || lower.strip_suffix(".localhost").is_some()
        || lower.strip_suffix(".local").is_some()
        || lower.strip_suffix(".internal").is_some()
        || lower.strip_suffix(".home.arpa").is_some()
    {
        return false;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return !is_forbidden_ssrf_ip(ip);
    }
    true
}

/// Resolves `url`'s host via `tokio::net::lookup_host` and verifies that every returned IP is
/// globally routable.
async fn verify_public_dns(url: &Url, timeout: Duration) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let lookup =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host.to_owned(), port))).await;
    let Ok(Ok(addrs)) = lookup else {
        return false;
    };

    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_forbidden_ssrf_ip(addr.ip()) {
            return false;
        }
    }
    saw_any
}

#[derive(Debug)]
struct FetchedResponse {
    final_url: Url,
    content_type: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchFailure {
    /// Host did not respond, failed DNS/TLS, or timed out (skip remaining paths on this host).
    HostUnreachable,
    /// HTTP status was non-2xx, SSRF-blocked, or response exceeded image limit (try next path).
    NotFoundOrRejected,
}

#[derive(Debug)]
enum SingleHopOutcome {
    Ok {
        content_type: Option<String>,
        body: Vec<u8>,
    },
    Redirect(String),
    NotFoundOrRejected,
    TransportError,
}

/// Runs the full direct HTTPS fetch cascade for `target` within [`TOTAL_LOOKUP_TIMEOUT`].
async fn fetch_icon_png_for_target(target: &FetchTarget) -> Option<Vec<u8>> {
    let deadline = Instant::now() + TOTAL_LOOKUP_TIMEOUT;

    match target {
        FetchTarget::Gravatar { sha256_hex } => {
            let url = format!("https://www.gravatar.com/avatar/{sha256_hex}?d=404&s=80");
            let resp = fetch_https_checked(
                &url,
                "image/png,image/jpeg,image/webp,image/gif;q=0.8",
                MAX_SENDER_ICON_BYTES,
                true,
                deadline,
            )
            .await
            .ok()?;
            decode_and_sanitize_icon_to_png(&resp.body, resp.content_type.as_deref())
        }
        FetchTarget::Domain { hosts } => {
            let mut visited_hosts: HashSet<String> = HashSet::new();

            for host in hosts {
                if Instant::now() >= deadline {
                    break;
                }
                if !visited_hosts.insert(host.clone()) {
                    continue;
                }

                // 1 & 2: Direct Apple touch icons.
                let mut host_dead = false;
                for path in ["/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"] {
                    let url = format!("https://{host}{path}");
                    match fetch_icon_image_url(&url, deadline).await {
                        Ok(png) => return Some(png),
                        Err(FetchFailure::HostUnreachable) => {
                            host_dead = true;
                            break;
                        }
                        Err(FetchFailure::NotFoundOrRejected) => {}
                    }
                }
                if host_dead {
                    continue;
                }

                // 3: Discover `<link>` icon candidates from the first 32 KiB of `https://<host>/`.
                let home_url = format!("https://{host}/");
                match fetch_https_checked(
                    &home_url,
                    "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                    MAX_HTML_HEAD_BYTES,
                    false,
                    deadline,
                )
                .await
                {
                    Ok(html_resp) => {
                        if let Some(final_host) = html_resp.final_url.host_str() {
                            visited_hosts.insert(final_host.to_ascii_lowercase());
                        }
                        let head_html = String::from_utf8_lossy(&html_resp.body);
                        let candidates = parse_html_icon_links(&head_html, &html_resp.final_url);
                        for candidate in candidates.into_iter().take(4) {
                            if Instant::now() >= deadline {
                                return None;
                            }
                            if let Ok(png) =
                                fetch_icon_image_url(candidate.as_str(), deadline).await
                            {
                                return Some(png);
                            }
                        }
                    }
                    Err(FetchFailure::HostUnreachable) => continue,
                    Err(FetchFailure::NotFoundOrRejected) => {}
                }

                // 4, 5, 6: Standard root favicons.
                for path in ["/favicon.png", "/favicon.svg", "/favicon.ico"] {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    let url = format!("https://{host}{path}");
                    match fetch_icon_image_url(&url, deadline).await {
                        Ok(png) => return Some(png),
                        Err(FetchFailure::HostUnreachable) => break,
                        Err(FetchFailure::NotFoundOrRejected) => {}
                    }
                }
            }

            None
        }
    }
}

async fn fetch_icon_image_url(url: &str, deadline: Instant) -> Result<Vec<u8>, FetchFailure> {
    let resp = fetch_https_checked(
        url,
        "image/png,image/svg+xml,image/webp,image/x-icon,image/vnd.microsoft.icon,image/jpeg,image/gif;q=0.8,*/*;q=0.1",
        MAX_SENDER_ICON_BYTES,
        true,
        deadline,
    )
    .await?;

    decode_and_sanitize_icon_to_png(&resp.body, resp.content_type.as_deref())
        .ok_or(FetchFailure::NotFoundOrRejected)
}

/// Fetches a public HTTPS URL with manual SSRF-verified redirect following (`<= 3` hops), strict
/// per-request and total deadlines, and byte capping.
///
/// When `reject_if_oversized` is `true`, payloads larger than `max_bytes` are rejected (used for
/// images). When `false`, reading stops cleanly after the first `max_bytes` bytes (used for HTML
/// `<head>` inspection).
async fn fetch_https_checked(
    initial_url: &str,
    accept_header: &'static str,
    max_bytes: usize,
    reject_if_oversized: bool,
    deadline: Instant,
) -> Result<FetchedResponse, FetchFailure> {
    let mut current_url =
        validate_public_https_url(initial_url).ok_or(FetchFailure::NotFoundOrRejected)?;

    for hop in 0..=MAX_REDIRECT_HOPS {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(FetchFailure::HostUnreachable);
        };
        if remaining.is_zero() {
            return Err(FetchFailure::HostUnreachable);
        }
        let step_timeout = remaining.min(PER_REQUEST_TIMEOUT);

        if !verify_public_dns(&current_url, step_timeout).await {
            log::debug!("sender_icons: DNS/SSRF check rejected {current_url}");
            return Err(if hop == 0 {
                FetchFailure::HostUnreachable
            } else {
                FetchFailure::NotFoundOrRejected
            });
        }

        let url_str = current_url.as_str().to_owned();
        let hop_res = tokio::time::timeout(
            step_timeout,
            tokio::task::spawn_blocking(move || {
                perform_single_https_get(
                    &url_str,
                    accept_header,
                    max_bytes,
                    reject_if_oversized,
                    step_timeout,
                )
            }),
        )
        .await;

        let outcome = match hop_res {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) | Err(_) => return Err(FetchFailure::HostUnreachable),
        };

        match outcome {
            SingleHopOutcome::Ok { content_type, body } => {
                return Ok(FetchedResponse {
                    final_url: current_url,
                    content_type,
                    body,
                });
            }
            SingleHopOutcome::Redirect(location) => {
                if hop == MAX_REDIRECT_HOPS {
                    return Err(FetchFailure::NotFoundOrRejected);
                }
                let joined = current_url
                    .join(location.trim())
                    .map_err(|_| FetchFailure::NotFoundOrRejected)?;
                current_url = validate_public_https_url(joined.as_str())
                    .ok_or(FetchFailure::NotFoundOrRejected)?;
            }
            SingleHopOutcome::NotFoundOrRejected => return Err(FetchFailure::NotFoundOrRejected),
            SingleHopOutcome::TransportError => return Err(FetchFailure::HostUnreachable),
        }
    }

    Err(FetchFailure::NotFoundOrRejected)
}

fn perform_single_https_get(
    url_str: &str,
    accept_header: &str,
    max_bytes: usize,
    reject_if_oversized: bool,
    timeout: Duration,
) -> SingleHopOutcome {
    let tls_config = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls_config)
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(timeout))
        .timeout_recv_response(Some(timeout))
        .timeout_global(Some(timeout))
        .user_agent(SENDER_ICON_USER_AGENT)
        .build()
        .new_agent();

    let mut resp = match agent.get(url_str).header("Accept", accept_header).call() {
        Ok(resp) => resp,
        Err(_) => return SingleHopOutcome::TransportError,
    };

    let status = resp.status().as_u16();
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let Some(location) = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return SingleHopOutcome::NotFoundOrRejected;
        };
        return SingleHopOutcome::Redirect(location);
    }

    if !(200..=299).contains(&status) {
        return SingleHopOutcome::NotFoundOrRejected;
    }

    if reject_if_oversized
        && let Some(content_len) = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        && content_len > max_bytes
    {
        return SingleHopOutcome::NotFoundOrRejected;
    }

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let read_limit = if reject_if_oversized {
        max_bytes.saturating_add(1)
    } else {
        max_bytes
    };

    let mut body = Vec::new();
    if resp
        .body_mut()
        .as_reader()
        .take(read_limit as u64)
        .read_to_end(&mut body)
        .is_err()
    {
        return SingleHopOutcome::TransportError;
    }

    if body.is_empty() || (reject_if_oversized && body.len() > max_bytes) {
        return SingleHopOutcome::NotFoundOrRejected;
    }

    SingleHopOutcome::Ok { content_type, body }
}

// ============================================================================
// HTML `<head>` Icon `<link>` Discovery
// ============================================================================

/// Extracts and prioritizes public HTTPS icon URLs from `<link>` tags inside an HTML `<head>`.
///
/// Priority order: `apple-touch-icon` > high-resolution PNG/SVG `icon` > smaller `icon` >
/// `shortcut icon` / `favicon.ico`.
fn parse_html_icon_links(html: &str, base_url: &Url) -> Vec<Url> {
    let head_slice = slice_html_head(html);
    let mut scored: Vec<(u32, usize, Url)> = Vec::new();
    let bytes = head_slice.as_bytes();
    let mut i = 0usize;
    let mut seq = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &head_slice[i..];
        if rest.starts_with("<!--") {
            if let Some(end_rel) = rest[4..].find("-->") {
                i += 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }

        let Some(tag_end_rel) = find_tag_close(rest) else {
            break;
        };
        let tag_body = &rest[1..tag_end_rel];
        i += tag_end_rel + 1;

        let trimmed = tag_body.trim_start();
        if trimmed.len() < 4 || !trimmed.as_bytes()[..4].eq_ignore_ascii_case(b"link") {
            continue;
        }
        if let Some(next_ch) = trimmed[4..].chars().next()
            && !next_ch.is_ascii_whitespace()
            && next_ch != '/'
        {
            continue;
        }

        let attrs = parse_html_tag_attributes(&trimmed[4..]);
        let Some(rel_raw) = attrs.get("rel") else {
            continue;
        };
        let Some(href_raw) = attrs
            .get("href")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let rel_tokens: Vec<String> = rel_raw
            .split_ascii_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .collect();

        let is_apple_touch = rel_tokens
            .iter()
            .any(|t| t == "apple-touch-icon" || t == "apple-touch-icon-precomposed");
        let is_icon = rel_tokens.iter().any(|t| t == "icon");
        if !is_apple_touch && !is_icon {
            continue;
        }

        let decoded_href = decode_basic_attr_entities(href_raw);
        let Ok(joined) = base_url.join(decoded_href.trim()) else {
            continue;
        };
        let Some(valid_url) = validate_public_https_url(joined.as_str()) else {
            continue;
        };

        let mime = attrs
            .get("type")
            .map_or_else(String::new, |s| s.to_ascii_lowercase());
        let sizes = attrs
            .get("sizes")
            .map_or_else(String::new, |s| s.to_ascii_lowercase());
        let is_shortcut_only = !is_apple_touch && rel_tokens.iter().any(|t| t == "shortcut");

        let score =
            score_icon_candidate(is_apple_touch, is_shortcut_only, &valid_url, &mime, &sizes);
        scored.push((score, seq, valid_url));
        seq += 1;
    }

    // Sort highest score first, breaking ties by earliest document order.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, _, url) in scored {
        if seen.insert(url.as_str().to_owned()) {
            out.push(url);
        }
    }
    out
}

fn slice_html_head(html: &str) -> &str {
    let bytes = html.as_bytes();
    for marker in [b"</head>".as_slice(), b"<body".as_slice()] {
        if bytes.len() >= marker.len() {
            let last = bytes.len() - marker.len();
            let mut i = 0usize;
            while i <= last {
                if bytes[i..i + marker.len()].eq_ignore_ascii_case(marker) {
                    return &html[..i];
                }
                i += 1;
            }
        }
    }
    html
}

fn find_tag_close(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn parse_html_tag_attributes(attr_src: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let bytes = attr_src.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            break;
        }
        let name = attr_src[name_start..i].to_ascii_lowercase();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            attrs.insert(name, String::new());
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let value = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let val = attr_src[val_start..i].to_owned();
            if i < bytes.len() {
                i += 1;
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            attr_src[val_start..i].to_owned()
        };

        attrs.insert(name, value);
    }

    attrs
}

fn decode_basic_attr_entities(href: &str) -> String {
    href.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn url_path_extension_eq(url: &Url, ext: &str) -> bool {
    Path::new(url.path())
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

fn score_icon_candidate(
    is_apple_touch: bool,
    is_shortcut_only: bool,
    url: &Url,
    mime: &str,
    sizes: &str,
) -> u32 {
    let base: u32 = if is_apple_touch {
        300
    } else if is_shortcut_only
        && !mime.contains("png")
        && !mime.contains("svg")
        && !url_path_extension_eq(url, "png")
        && !url_path_extension_eq(url, "svg")
    {
        150
    } else {
        200
    };

    let format_bonus: u32 = if mime.contains("png") || url_path_extension_eq(url, "png") {
        40
    } else if mime.contains("svg") || url_path_extension_eq(url, "svg") {
        35
    } else if mime.contains("webp") || url_path_extension_eq(url, "webp") {
        30
    } else if mime.contains("jpeg")
        || mime.contains("jpg")
        || url_path_extension_eq(url, "jpg")
        || url_path_extension_eq(url, "jpeg")
    {
        20
    } else if mime.contains("icon") || url_path_extension_eq(url, "ico") {
        10
    } else {
        15
    };

    let size_bonus: u32 = if sizes.split_ascii_whitespace().any(|tok| tok == "any") {
        32
    } else {
        let mut best_dim: u32 = 0;
        for token in sizes.split_ascii_whitespace() {
            if let Some((w_str, h_str)) = token.split_once('x')
                && let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), h_str.parse::<u32>())
            {
                best_dim = best_dim.max(w.min(h));
            }
        }
        if (64..=256).contains(&best_dim) {
            35 + (best_dim.min(192) / 16)
        } else if best_dim > 256 {
            30
        } else if best_dim >= 32 {
            20
        } else if best_dim >= 16 {
            10
        } else {
            0
        }
    };

    base + format_bonus + size_bonus
}

// ============================================================================
// Pure-Rust Multi-Format Icon Decoder, ICO Extractor, Resizer & PNG Re-Encoder
// ============================================================================

#[derive(Debug, Clone)]
struct DecodedRgba {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

/// Decodes PNG, JPEG, GIF, WebP, SVG, or ICO bytes into a sanitized, metadata-free `80x80` PNG.
fn decode_and_sanitize_icon_to_png(raw: &[u8], content_type: Option<&str>) -> Option<Vec<u8>> {
    if raw.is_empty() || raw.len() > MAX_SENDER_ICON_BYTES {
        return None;
    }

    let is_ico = raw.len() >= 6 && raw[0] == 0 && raw[1] == 0 && raw[2] == 1 && raw[3] == 0;
    if is_ico {
        let decoded = decode_ico_to_rgba(raw)?;
        if decoded.width < MIN_RASTER_ICON_DIMENSION || decoded.height < MIN_RASTER_ICON_DIMENSION {
            return None;
        }
        let canvas = fit_rgba_to_square(&decoded, SENDER_ICON_SIZE);
        return encode_compressed_clean_png(SENDER_ICON_SIZE, SENDER_ICON_SIZE, &canvas);
    }

    let transcoded = sanitize_image_bytes(raw, content_type).ok()?;
    let min_dim = if transcoded.source_format == SourceImageFormat::Svg {
        MIN_SVG_ICON_DIMENSION
    } else {
        MIN_RASTER_ICON_DIMENSION
    };
    if transcoded.width < min_dim || transcoded.height < min_dim {
        return None;
    }

    if transcoded.width == SENDER_ICON_SIZE && transcoded.height == SENDER_ICON_SIZE {
        return Some(transcoded.clean_png);
    }

    let decoded = DecodedRgba {
        width: transcoded.width,
        height: transcoded.height,
        rgba: transcoded.rgba,
    };
    let canvas = fit_rgba_to_square(&decoded, SENDER_ICON_SIZE);
    encode_compressed_clean_png(SENDER_ICON_SIZE, SENDER_ICON_SIZE, &canvas)
}

/// Pure-Rust Windows `.ico` decoder supporting both PNG-in-ICO frames and uncompressed DIB BMP
/// (`BITMAPINFOHEADER`) frames at 32-bit, 24-bit, 8-bit, 4-bit, and 1-bit color depths with
/// AND-mask transparency.
fn decode_ico_to_rgba(bytes: &[u8]) -> Option<DecodedRgba> {
    if bytes.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([bytes[0], bytes[1]]);
    let image_type = u16::from_le_bytes([bytes[2], bytes[3]]);
    let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    if reserved != 0 || image_type != 1 || count == 0 {
        return None;
    }

    let capped_count = count.min(64);
    let mut entries: Vec<(u32, u16, bool, u32, usize, usize)> = Vec::with_capacity(capped_count);

    for idx in 0..capped_count {
        let off = 6 + idx * 16;
        if off + 16 > bytes.len() {
            break;
        }
        let width = if bytes[off] == 0 {
            256u32
        } else {
            u32::from(bytes[off])
        };
        let height = if bytes[off + 1] == 0 {
            256u32
        } else {
            u32::from(bytes[off + 1])
        };
        let bit_count = u16::from_le_bytes([bytes[off + 6], bytes[off + 7]]);
        let size = usize::try_from(u32::from_le_bytes([
            bytes[off + 8],
            bytes[off + 9],
            bytes[off + 10],
            bytes[off + 11],
        ]))
        .ok()?;
        let data_offset = usize::try_from(u32::from_le_bytes([
            bytes[off + 12],
            bytes[off + 13],
            bytes[off + 14],
            bytes[off + 15],
        ]))
        .ok()?;

        let end = data_offset.checked_add(size)?;
        if size == 0 || end > bytes.len() {
            continue;
        }
        let is_png = bytes[data_offset..end].starts_with(b"\x89PNG\r\n\x1a\n");
        let area = width.saturating_mul(height);
        entries.push((area, bit_count, is_png, height, data_offset, size));
    }

    // Prefer largest area, then highest bit depth, then PNG payloads.
    entries.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });

    for (_, _, is_png, entry_height, data_offset, size) in entries {
        let slice = &bytes[data_offset..data_offset + size];
        if is_png {
            if let Ok(transcoded) = sanitize_image_bytes(slice, Some("image/png")) {
                return Some(DecodedRgba {
                    width: transcoded.width,
                    height: transcoded.height,
                    rgba: transcoded.rgba,
                });
            }
        } else if let Some(decoded) = decode_ico_dib_bmp(slice, entry_height) {
            return Some(decoded);
        }
    }

    None
}

/// Decodes an uncompressed `BITMAPINFOHEADER` DIB BMP entry embedded inside an `.ico` container.
fn decode_ico_dib_bmp(entry: &[u8], expected_height: u32) -> Option<DecodedRgba> {
    if entry.len() < 40 {
        return None;
    }

    let header_size =
        usize::try_from(u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]])).ok()?;
    if header_size < 40 || header_size > entry.len() {
        return None;
    }

    let raw_w = i32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
    let raw_h = i32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
    if raw_w <= 0 || raw_w > 512 || raw_h == 0 {
        return None;
    }

    let width = raw_w as u32;
    let top_down = raw_h < 0;
    let abs_h = raw_h.unsigned_abs();
    // Per the ICO specification, DIB `biHeight` is twice the actual icon height (XOR + AND mask).
    let height = if expected_height > 0 && abs_h == expected_height.saturating_mul(2) {
        expected_height
    } else if abs_h >= 2 {
        abs_h / 2
    } else {
        abs_h
    };
    if height == 0 || height > 512 {
        return None;
    }

    let bit_count = u16::from_le_bytes([entry[14], entry[15]]);
    let compression = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]);
    if compression != 0 || !matches!(bit_count, 1 | 4 | 8 | 24 | 32) {
        return None;
    }

    let clr_used = usize::try_from(u32::from_le_bytes([
        entry[32], entry[33], entry[34], entry[35],
    ]))
    .ok()?;
    let palette_len = if bit_count <= 8 {
        if clr_used > 0 {
            clr_used.min(256)
        } else {
            1usize << bit_count
        }
    } else {
        clr_used.min(256)
    };

    let palette_bytes = palette_len.checked_mul(4)?;
    let xor_offset = header_size.checked_add(palette_bytes)?;
    let w_usize = usize::try_from(width).ok()?;
    let h_usize = usize::try_from(height).ok()?;
    let bits_per_row = w_usize.checked_mul(usize::from(bit_count))?;
    let xor_row_bytes = bits_per_row.div_ceil(32).checked_mul(4)?;
    let xor_size = xor_row_bytes.checked_mul(h_usize)?;
    let and_offset = xor_offset.checked_add(xor_size)?;
    if and_offset > entry.len() {
        return None;
    }

    let and_row_bytes = w_usize.div_ceil(32).checked_mul(4)?;
    let and_size = and_row_bytes.checked_mul(h_usize)?;
    let has_and_mask = and_offset
        .checked_add(and_size)
        .is_some_and(|end| end <= entry.len());

    let palette = &entry[header_size..xor_offset];
    let xor_data = &entry[xor_offset..and_offset];
    let and_data = if has_and_mask {
        Some(&entry[and_offset..and_offset + and_size])
    } else {
        None
    };

    let and_is_transparent = |x: usize, src_row: usize| -> bool {
        let Some(mask) = and_data else {
            return false;
        };
        let byte = mask[src_row * and_row_bytes + (x / 8)];
        ((byte >> (7 - (x & 7))) & 1) != 0
    };

    let mut rgba = vec![0u8; w_usize.checked_mul(h_usize)?.checked_mul(4)?];
    let mut any_nonzero_alpha = false;

    for y in 0..h_usize {
        let src_row = if top_down { y } else { h_usize - 1 - y };
        let row_base = src_row * xor_row_bytes;

        for x in 0..w_usize {
            let dst = (y * w_usize + x) * 4;
            let (r, g, b, a) = match bit_count {
                32 => {
                    let p = row_base + x * 4;
                    let alpha = xor_data[p + 3];
                    if alpha != 0 {
                        any_nonzero_alpha = true;
                    }
                    (xor_data[p + 2], xor_data[p + 1], xor_data[p], alpha)
                }
                24 => {
                    let p = row_base + x * 3;
                    let alpha = if and_is_transparent(x, src_row) {
                        0
                    } else {
                        255
                    };
                    (xor_data[p + 2], xor_data[p + 1], xor_data[p], alpha)
                }
                8 => {
                    let idx = usize::from(xor_data[row_base + x]);
                    let (r, g, b) = palette_rgb(palette, palette_len, idx);
                    let alpha = if and_is_transparent(x, src_row) {
                        0
                    } else {
                        255
                    };
                    (r, g, b, alpha)
                }
                4 => {
                    let byte = xor_data[row_base + (x / 2)];
                    let idx = usize::from(if (x & 1) == 0 { byte >> 4 } else { byte & 0x0F });
                    let (r, g, b) = palette_rgb(palette, palette_len, idx);
                    let alpha = if and_is_transparent(x, src_row) {
                        0
                    } else {
                        255
                    };
                    (r, g, b, alpha)
                }
                1 => {
                    let byte = xor_data[row_base + (x / 8)];
                    let idx = usize::from((byte >> (7 - (x & 7))) & 1);
                    let (r, g, b) = palette_rgb(palette, palette_len, idx);
                    let alpha = if and_is_transparent(x, src_row) {
                        0
                    } else {
                        255
                    };
                    (r, g, b, alpha)
                }
                _ => return None,
            };

            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = a;
        }
    }

    // Legacy 32-bit BGRX icons store zero in every alpha byte and rely on the 1-bit AND mask.
    if bit_count == 32 && !any_nonzero_alpha {
        for y in 0..h_usize {
            let src_row = if top_down { y } else { h_usize - 1 - y };
            for x in 0..w_usize {
                let dst = (y * w_usize + x) * 4;
                rgba[dst + 3] = if and_is_transparent(x, src_row) {
                    0
                } else {
                    255
                };
            }
        }
    }

    Some(DecodedRgba {
        width,
        height,
        rgba,
    })
}

fn palette_rgb(palette: &[u8], palette_len: usize, idx: usize) -> (u8, u8, u8) {
    if idx >= palette_len {
        return (0, 0, 0);
    }
    let off = idx * 4;
    (palette[off + 2], palette[off + 1], palette[off])
}

/// Scales `src` preserving aspect ratio into a centered `target_size x target_size` straight RGBA8
/// canvas using premultiplied-alpha area averaging (downscale) or bilinear interpolation (upscale).
fn fit_rgba_to_square(src: &DecodedRgba, target_size: u32) -> Vec<u8> {
    let t = target_size as usize;
    let mut canvas = vec![0u8; t * t * 4];
    if src.width == 0 || src.height == 0 {
        return canvas;
    }

    let scale = (target_size as f32 / src.width as f32).min(target_size as f32 / src.height as f32);
    let dst_w = ((src.width as f32 * scale).round() as u32).clamp(1, target_size) as usize;
    let dst_h = ((src.height as f32 * scale).round() as u32).clamp(1, target_size) as usize;
    let off_x = (t - dst_w) / 2;
    let off_y = (t - dst_h) / 2;

    let src_w = src.width as usize;
    let src_h = src.height as usize;
    let downscaling = src_w > dst_w || src_h > dst_h;

    for dy in 0..dst_h {
        for dx in 0..dst_w {
            let (r, g, b, a) = if downscaling {
                sample_box_premul(&src.rgba, src_w, src_h, dx, dy, dst_w, dst_h)
            } else {
                sample_bilinear_premul(&src.rgba, src_w, src_h, dx, dy, dst_w, dst_h)
            };
            let dst = ((off_y + dy) * t + (off_x + dx)) * 4;
            canvas[dst] = r;
            canvas[dst + 1] = g;
            canvas[dst + 2] = b;
            canvas[dst + 3] = a;
        }
    }

    canvas
}

fn sample_box_premul(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dx: usize,
    dy: usize,
    dst_w: usize,
    dst_h: usize,
) -> (u8, u8, u8, u8) {
    let x0 = (dx as f32) * (src_w as f32) / (dst_w as f32);
    let x1 = ((dx + 1) as f32) * (src_w as f32) / (dst_w as f32);
    let y0 = (dy as f32) * (src_h as f32) / (dst_h as f32);
    let y1 = ((dy + 1) as f32) * (src_h as f32) / (dst_h as f32);

    let ix0 = (x0.floor() as usize).min(src_w - 1);
    let ix1 = (x1.ceil() as usize).clamp(ix0 + 1, src_w);
    let iy0 = (y0.floor() as usize).min(src_h - 1);
    let iy1 = (y1.ceil() as usize).clamp(iy0 + 1, src_h);

    let mut pr = 0.0_f32;
    let mut pg = 0.0_f32;
    let mut pb = 0.0_f32;
    let mut pa = 0.0_f32;
    let mut w_sum = 0.0_f32;

    for sy in iy0..iy1 {
        let wy = ((sy + 1) as f32).min(y1) - (sy as f32).max(y0);
        if wy <= 0.0 {
            continue;
        }
        for sx in ix0..ix1 {
            let wx = ((sx + 1) as f32).min(x1) - (sx as f32).max(x0);
            let weight = wx * wy;
            if weight <= 0.0 {
                continue;
            }
            let idx = (sy * src_w + sx) * 4;
            let af = f32::from(rgba[idx + 3]) / 255.0;
            pr += f32::from(rgba[idx]) * af * weight;
            pg += f32::from(rgba[idx + 1]) * af * weight;
            pb += f32::from(rgba[idx + 2]) * af * weight;
            pa += af * weight;
            w_sum += weight;
        }
    }

    unpremul_rgba(pr, pg, pb, pa, w_sum)
}

fn sample_bilinear_premul(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dx: usize,
    dy: usize,
    dst_w: usize,
    dst_h: usize,
) -> (u8, u8, u8, u8) {
    let sx =
        ((dx as f32 + 0.5) * (src_w as f32) / (dst_w as f32) - 0.5).clamp(0.0, (src_w - 1) as f32);
    let sy =
        ((dy as f32 + 0.5) * (src_h as f32) / (dst_h as f32) - 0.5).clamp(0.0, (src_h - 1) as f32);

    let x0 = sx.floor() as usize;
    let y0 = sy.floor() as usize;
    let x1 = (x0 + 1).min(src_w - 1);
    let y1 = (y0 + 1).min(src_h - 1);
    let fx = sx - x0 as f32;
    let fy = sy - y0 as f32;

    let corners = [
        (x0, y0, (1.0 - fx) * (1.0 - fy)),
        (x1, y0, fx * (1.0 - fy)),
        (x0, y1, (1.0 - fx) * fy),
        (x1, y1, fx * fy),
    ];

    let mut pr = 0.0_f32;
    let mut pg = 0.0_f32;
    let mut pb = 0.0_f32;
    let mut pa = 0.0_f32;

    for (cx, cy, w) in corners {
        let idx = (cy * src_w + cx) * 4;
        let af = f32::from(rgba[idx + 3]) / 255.0;
        pr += f32::from(rgba[idx]) * af * w;
        pg += f32::from(rgba[idx + 1]) * af * w;
        pb += f32::from(rgba[idx + 2]) * af * w;
        pa += af * w;
    }

    unpremul_rgba(pr, pg, pb, pa, 1.0)
}

fn unpremul_rgba(pr: f32, pg: f32, pb: f32, pa: f32, weight_sum: f32) -> (u8, u8, u8, u8) {
    if weight_sum <= 0.0 {
        return (0, 0, 0, 0);
    }
    let alpha = (pa / weight_sum).clamp(0.0, 1.0);
    if alpha <= 0.001 {
        return (0, 0, 0, 0);
    }
    let inv = 1.0 / pa;
    let r = (pr * inv).round().clamp(0.0, 255.0) as u8;
    let g = (pg * inv).round().clamp(0.0, 255.0) as u8;
    let b = (pb * inv).round().clamp(0.0, 255.0) as u8;
    let a = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
    (r, g, b, a)
}

/// Encodes straight RGBA8 pixels into a compact, DEFLATE-compressed, metadata-free PNG by writing
/// a spec-compliant stored-block PNG and re-encoding it through
/// [`ecclesiamail_renderer::sanitize_image_bytes`].
fn encode_compressed_clean_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let uncompressed_png = encode_uncompressed_png(width, height, rgba)?;
    let transcoded = sanitize_image_bytes(&uncompressed_png, Some("image/png")).ok()?;
    Some(transcoded.clean_png)
}

/// Serializes straight RGBA8 pixels into a spec-compliant PNG using uncompressed RFC 1950/1951
/// zlib stored blocks.
fn encode_uncompressed_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let row_bytes = w.checked_mul(4)?;
    let expected = row_bytes.checked_mul(h)?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return None;
    }

    let raw_len = h.checked_mul(row_bytes.checked_add(1)?)?;
    let mut raw = Vec::with_capacity(raw_len);
    for row in rgba.chunks_exact(row_bytes) {
        raw.push(0u8); // Filter type 0 (None).
        raw.extend_from_slice(row);
    }

    let block_count = raw.len().div_ceil(65_535).max(1);
    let mut zlib = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    zlib.push(0x78); // CM=8 (DEFLATE), CINFO=7 (32K window).
    zlib.push(0x01); // FCHECK=1 so (0x78 * 256 + 0x01) % 31 == 0.

    if raw.is_empty() {
        zlib.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
        let last_idx = chunks.len() - 1;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            zlib.push(if idx == last_idx { 0x01 } else { 0x00 });
            let len = u16::try_from(chunk.len()).ok()?;
            let nlen = !len;
            zlib.extend_from_slice(&len.to_le_bytes());
            zlib.extend_from_slice(&nlen.to_le_bytes());
            zlib.extend_from_slice(chunk);
        }
    }

    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // Bit depth = 8.
    ihdr[9] = 6; // Color type = RGBA.
    ihdr[10] = 0; // Compression = deflate.
    ihdr[11] = 0; // Filter = adaptive.
    ihdr[12] = 0; // Interlace = none.
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);

    Some(png)
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_two_slices(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_two_slices(a: &[u8], b: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in a.iter().chain(b.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &byte in data {
        s1 = (s1 + u32::from(byte)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SenderIconStore>();
    assert_send_sync::<SenderIconFetchJob>();
    assert_send_sync::<SenderIconLookup>();
};

#[cfg(test)]
mod tests {
    use super::*;

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn create(label: &str) -> Self {
            let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "ecclesiamail_sender_icons_test_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp test dir created");
            Self(dir)
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn build_solid_png(width: u32, height: u32, rgba_pixel: [u8; 4]) -> Vec<u8> {
        let mut pixels = Vec::with_capacity((width * height * 4) as usize);
        for _ in 0..(width * height) {
            pixels.extend_from_slice(&rgba_pixel);
        }
        encode_uncompressed_png(width, height, &pixels).expect("valid uncompressed PNG")
    }

    fn build_ico_with_single_entry(
        width: u8,
        height: u8,
        bit_count: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut ico = Vec::with_capacity(6 + 16 + payload.len());
        ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // ICO type
        ico.extend_from_slice(&1u16.to_le_bytes()); // count = 1

        ico.push(width);
        ico.push(height);
        ico.push(0); // color count
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&bit_count.to_le_bytes());
        ico.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes()); // offset immediately after header + 1 entry
        ico.extend_from_slice(payload);
        ico
    }

    #[test]
    fn decodes_png_in_ico_and_reencodes_to_clean_80x80_png() {
        let png_32 = build_solid_png(32, 32, [20, 120, 230, 255]);
        let ico = build_ico_with_single_entry(32, 32, 32, &png_32);

        let decoded = decode_ico_to_rgba(&ico).expect("PNG-in-ICO decodes");
        assert_eq!(decoded.width, 32);
        assert_eq!(decoded.height, 32);
        assert_eq!(&decoded.rgba[0..4], &[20, 120, 230, 255]);

        let clean_png = decode_and_sanitize_icon_to_png(&ico, Some("image/x-icon"))
            .expect("ICO transcodes to 80x80 PNG");
        let verified = sanitize_image_bytes(&clean_png, Some("image/png"))
            .expect("output PNG decodes cleanly");
        assert_eq!(verified.width, SENDER_ICON_SIZE);
        assert_eq!(verified.height, SENDER_ICON_SIZE);
        let center = ((40 * SENDER_ICON_SIZE + 40) * 4) as usize;
        assert_eq!(&verified.rgba[center..center + 4], &[20, 120, 230, 255]);
    }

    #[test]
    fn decodes_32bit_bgra_dib_bmp_in_ico_bottom_up() {
        let w: u32 = 16;
        let h: u32 = 16;
        let mut dib = Vec::new();
        // BITMAPINFOHEADER (40 bytes)
        dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
        dib.extend_from_slice(&(w as i32).to_le_bytes()); // biWidth
        dib.extend_from_slice(&((h * 2) as i32).to_le_bytes()); // biHeight = 2 * h
        dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
        dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
        dib.extend_from_slice(&(w * h * 4).to_le_bytes()); // biSizeImage
        dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
        dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
        dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
        dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

        // Bottom-up BGRA rows: bottom half green, top half orange-red.
        for src_row in 0..h {
            let bgra = if src_row < h / 2 {
                [40u8, 200u8, 30u8, 255u8] // bottom rows (R=30, G=200, B=40)
            } else {
                [10u8, 90u8, 240u8, 255u8] // top rows (R=240, G=90, B=10)
            };
            for _ in 0..w {
                dib.extend_from_slice(&bgra);
            }
        }
        // 1-bit AND mask (4 bytes per row for 16px width, all opaque = 0).
        dib.extend_from_slice(&vec![0u8; (h * 4) as usize]);

        let ico = build_ico_with_single_entry(16, 16, 32, &dib);
        let decoded = decode_ico_to_rgba(&ico).expect("32-bit BGRA DIB ICO decodes");
        assert_eq!(decoded.width, 16);
        assert_eq!(decoded.height, 16);
        // Row 0 (top) should be orange-red RGBA(240, 90, 10, 255).
        assert_eq!(&decoded.rgba[0..4], &[240, 90, 10, 255]);
        // Row 15 (bottom) should be green RGBA(30, 200, 40, 255).
        let bottom_px = (15 * 16) * 4;
        assert_eq!(&decoded.rgba[bottom_px..bottom_px + 4], &[30, 200, 40, 255]);

        let clean_png = decode_and_sanitize_icon_to_png(&ico, Some("image/vnd.microsoft.icon"))
            .expect("DIB ICO encodes to 80x80 PNG");
        assert!(clean_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn rejects_tiny_tracking_pixels() {
        let tiny_png = build_solid_png(4, 4, [255, 0, 0, 255]);
        assert!(decode_and_sanitize_icon_to_png(&tiny_png, Some("image/png")).is_none());
    }

    #[test]
    fn parses_and_prioritizes_html_head_icon_links() {
        let html = r#"
            <!DOCTYPE html>
            <html>
            <head>
                <!-- <link rel="apple-touch-icon" href="/ignored-comment.png"> -->
                <link rel="shortcut icon" href="/favicon.ico">
                <link rel="icon" type="image/png" sizes="32x32" href="assets/icon-32.png">
                <link rel="icon" type="image/png" sizes="192x192" href="//cdn.rosemarysiemens.com/icon-192.png">
                <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
                <link rel="icon" href="http://insecure.example.com/bad.png">
                <link rel="icon" href="https://127.0.0.1/ssrf.png">
                <link rel="stylesheet" href="/site.css">
            </head>
            <body><link rel="apple-touch-icon" href="/body-ignored.png"></body>
            </html>
        "#;
        let base = Url::parse("https://rosemarysiemens.com/news/").expect("valid base URL");
        let urls: Vec<String> = parse_html_icon_links(html, &base)
            .into_iter()
            .map(|u| u.to_string())
            .collect();

        assert_eq!(
            urls,
            vec![
                "https://rosemarysiemens.com/apple-touch-icon.png",
                "https://cdn.rosemarysiemens.com/icon-192.png",
                "https://rosemarysiemens.com/news/assets/icon-32.png",
                "https://rosemarysiemens.com/favicon.ico",
            ]
        );
    }

    #[test]
    fn classifies_freemail_gravatar_and_org_subdomain_apex_fallbacks() {
        let (grav_key, grav_target) =
            classify_sender("Hannah <Hannah.Okojunu@YAHOO.COM>").expect("yahoo classifies");
        let expected_hash = sha256_hex_string("hannah.okojunu@yahoo.com");
        assert_eq!(grav_key, format!("gravatar:{expected_hash}"));
        assert_eq!(
            grav_target,
            FetchTarget::Gravatar {
                sha256_hex: expected_hash,
            }
        );

        let (org_key, org_target) = classify_sender("newsletter@mail.rosemarysiemens.com")
            .expect("org subdomain classifies");
        assert_eq!(org_key, "domain:mail.rosemarysiemens.com");
        assert_eq!(
            org_target,
            FetchTarget::Domain {
                hosts: vec![
                    "mail.rosemarysiemens.com".to_owned(),
                    "rosemarysiemens.com".to_owned(),
                    "www.rosemarysiemens.com".to_owned(),
                ],
            }
        );

        let (_, uk_target) =
            classify_sender("alerts@news.bbc.co.uk").expect("two-label suffix classifies");
        assert_eq!(
            uk_target,
            FetchTarget::Domain {
                hosts: vec![
                    "news.bbc.co.uk".to_owned(),
                    "bbc.co.uk".to_owned(),
                    "www.bbc.co.uk".to_owned(),
                ],
            }
        );
    }

    #[test]
    fn rejects_ssrf_and_non_https_urls() {
        let blocked = [
            "http://example.com/favicon.ico",
            "file:///etc/passwd",
            "data:image/png;base64,AAAA",
            "https://127.0.0.1/favicon.ico",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/icon.png",
            "https://192.168.1.1/icon.png",
            "https://100.64.0.1/icon.png",
            "https://[::1]/icon.png",
            "https://[fc00::1]/icon.png",
            "https://[fe80::1]/icon.png",
            "https://[::ffff:127.0.0.1]/icon.png",
            "https://localhost/icon.png",
            "https://intranet.local/icon.png",
            "https://user:pass@example.com/icon.png",
        ];
        for raw in blocked {
            assert!(
                validate_public_https_url(raw).is_none(),
                "expected URL to be rejected: {raw}"
            );
        }

        assert!(
            validate_public_https_url("https://rosemarysiemens.com/apple-touch-icon.png").is_some()
        );
    }

    #[test]
    fn disk_cache_roundtrip_handles_hits_misses_dedup_and_clear() {
        let tmp = TempTestDir::create("disk_roundtrip");
        let png_bytes = build_solid_png(SENDER_ICON_SIZE, SENDER_ICON_SIZE, [15, 110, 220, 255]);

        let (hit_key, _) =
            classify_sender("newsletter@rosemarysiemens.com").expect("valid hit sender");
        let (miss_key, _) =
            classify_sender("nobody@no-icon-domain.example").expect("valid miss sender");

        write_disk_png_cache(&tmp.0, &hit_key, &png_bytes);
        write_disk_miss_cache(&tmp.0, &miss_key);

        let store = SenderIconStore::new(Some(tmp.0.clone()));

        // Cached PNG hit returns a data URI and blocks duplicate fetches.
        match store.lookup_cached("newsletter@rosemarysiemens.com") {
            SenderIconLookup::Hit(uri) => {
                assert!(uri.as_str().starts_with("data:image/png;base64,"));
            }
            other => panic!("expected Hit from disk cache, got {other:?}"),
        }
        assert!(
            store
                .try_begin_fetch("newsletter@rosemarysiemens.com")
                .is_none()
        );

        // Cached `.miss` returns Miss within TTL and blocks duplicate fetches.
        assert_eq!(
            store.lookup_cached("nobody@no-icon-domain.example"),
            SenderIconLookup::Miss
        );
        assert!(
            store
                .try_begin_fetch("nobody@no-icon-domain.example")
                .is_none()
        );

        // Uncached domain transitions Unchecked -> Pending once and deduplicates callers.
        assert_eq!(
            store.lookup_cached("team@fresh-org.example"),
            SenderIconLookup::Unchecked
        );
        let job = store
            .try_begin_fetch("team@fresh-org.example")
            .expect("first caller claims fetch job");
        assert_eq!(job.cache_key(), "domain:fresh-org.example");
        assert_eq!(
            store.lookup_cached("support@fresh-org.example"),
            SenderIconLookup::Pending
        );
        assert!(
            store.try_begin_fetch("billing@fresh-org.example").is_none(),
            "duplicate domain fetch must be deduplicated"
        );

        // Clearing wipes both memory and disk cache files.
        store.clear_cache();
        assert_eq!(
            store.lookup_cached("newsletter@rosemarysiemens.com"),
            SenderIconLookup::Unchecked
        );
        assert_eq!(
            store.lookup_cached("nobody@no-icon-domain.example"),
            SenderIconLookup::Unchecked
        );
    }

    #[test]
    fn decodes_24bit_bgr_dib_bmp_in_ico_with_and_mask_transparency() {
        let w: u32 = 16;
        let h: u32 = 16;
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
        dib.extend_from_slice(&(w as i32).to_le_bytes()); // biWidth
        dib.extend_from_slice(&((h * 2) as i32).to_le_bytes()); // biHeight = 2 * h
        dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib.extend_from_slice(&24u16.to_le_bytes()); // biBitCount
        dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
        dib.extend_from_slice(&(w * h * 3).to_le_bytes()); // biSizeImage
        dib.extend_from_slice(&0i32.to_le_bytes());
        dib.extend_from_slice(&0i32.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());

        // Bottom-up 24-bit BGR pixels (16 * 3 = 48 bytes per row, 4-byte aligned).
        for _ in 0..(w * h) {
            dib.extend_from_slice(&[200u8, 100u8, 50u8]); // R=50, G=100, B=200
        }
        // Bottom-up 1-bit AND mask (4 bytes per row): src_row 15 (top row) transparent (0xFF),
        // src_row 0..15 opaque (0x00).
        for src_row in 0..h {
            if src_row == h - 1 {
                dib.extend_from_slice(&[0xFF, 0xFF, 0x00, 0x00]);
            } else {
                dib.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            }
        }

        let ico = build_ico_with_single_entry(16, 16, 24, &dib);
        let decoded = decode_ico_to_rgba(&ico).expect("24-bit DIB ICO decodes");
        assert_eq!(decoded.width, 16);
        assert_eq!(decoded.height, 16);
        // Top row (y = 0 -> src_row = 15) must be transparent.
        assert_eq!(&decoded.rgba[0..4], &[50, 100, 200, 0]);
        // Bottom row (y = 15 -> src_row = 0) must be opaque.
        let bottom_px = (15 * 16) * 4;
        assert_eq!(
            &decoded.rgba[bottom_px..bottom_px + 4],
            &[50, 100, 200, 255]
        );
    }

    #[test]
    fn transcodes_svg_favicon_to_clean_80x80_png() {
        let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" fill="#0071E3"/></svg>"##;
        let clean_png = decode_and_sanitize_icon_to_png(svg, Some("image/svg+xml"))
            .expect("SVG favicon rasterizes and normalizes to 80x80 PNG");
        let verified =
            sanitize_image_bytes(&clean_png, Some("image/png")).expect("PNG decodes cleanly");
        assert_eq!(verified.width, SENDER_ICON_SIZE);
        assert_eq!(verified.height, SENDER_ICON_SIZE);
    }

    #[test]
    fn png_crc32_matches_standard_iend_checksum() {
        assert_eq!(crc32_two_slices(b"IEND", &[]), 0xAE42_6082);
    }
}
