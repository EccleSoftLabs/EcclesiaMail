//! Token-bucket [`HydrationGate`] enforcing `<= 5 req/s`, `<= 1.5 GB/day` rolling bandwidth budget,
//! and strict `WiFi + AC + Nominal` power/network/thermal gating for Stage 2 bulk backfill.

use std::collections::VecDeque;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Hard request-rate ceiling (`<= 5 req/s`) protecting accounts against provider bans.
pub const MAX_REQUESTS_PER_SEC: u32 = 5;

/// Hard rolling 24-hour bandwidth ceiling (`1.5 GB/day` = `1_500_000_000` bytes),
/// staying safely below provider IMAP daily limits (e.g., 2.5 GB/day).
pub const DAILY_BANDWIDTH_BUDGET_BYTES: u64 = 1_500_000_000;

/// Rolling bandwidth accounting window duration in milliseconds (24 hours).
pub const ROLLING_DAY_WINDOW_MS: u64 = 86_400_000;

/// Active network transport classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NetworkKind {
    /// No active network connectivity.
    Offline,
    /// Metered cellular or hotspot connection.
    MeteredCellular,
    /// Unmetered Wi-Fi or wired Ethernet connection.
    UnmeteredWifi,
}

/// Active device power source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PowerSource {
    /// Connected to AC wall power.
    Ac,
    /// Running on battery power.
    Battery,
}

/// Active OS thermal pressure state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ThermalState {
    /// Normal operating temperature.
    Nominal,
    /// Elevated temperature; defer non-essential background work.
    Fair,
    /// High thermal load; pause background sync.
    Serious,
    /// Critical thermal throttling; halt all background work.
    Critical,
}

/// Snapshot of host device conditions inspected before bulk background sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceConditions {
    /// Current network connectivity type.
    pub network: NetworkKind,
    /// Current power source.
    pub power: PowerSource,
    /// Current OS thermal state.
    pub thermal: ThermalState,
}

impl DeviceConditions {
    /// Ideal desktop plugged-in conditions permitting Stage 2 bulk historical backfill.
    #[must_use]
    pub const fn ideal_desktop() -> Self {
        Self {
            network: NetworkKind::UnmeteredWifi,
            power: PowerSource::Ac,
            thermal: ThermalState::Nominal,
        }
    }

    /// Returns `true` iff conditions satisfy `UnmeteredWifi + Ac + Nominal`.
    #[must_use]
    pub const fn permits_bulk_backfill(&self) -> bool {
        matches!(self.network, NetworkKind::UnmeteredWifi)
            && matches!(self.power, PowerSource::Ac)
            && matches!(self.thermal, ThermalState::Nominal)
    }

    /// Returns `true` iff unmetered Wi-Fi is active (required for background image pre-caching).
    #[must_use]
    pub const fn permits_background_prefetch(&self) -> bool {
        matches!(self.network, NetworkKind::UnmeteredWifi)
            && !matches!(self.thermal, ThermalState::Critical)
    }
}

/// Reason a sync request was deferred by [`HydrationGate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum GateDeferral {
    /// Request token bucket exhausted; retry after `retry_after`.
    RateLimitExceeded {
        /// Minimum wait before the next token refills.
        retry_after: Duration,
    },
    /// Rolling 24-hour `1.5 GB` bandwidth cap reached.
    DailyBandwidthExhausted {
        /// Bytes already consumed in the trailing 24 hours.
        bytes_used_24h: u64,
        /// Configured daily cap in bytes.
        budget_bytes: u64,
    },
    /// Bulk Stage 2 backfill paused due to non-ideal network, battery, or thermal state.
    UnsuitableDeviceConditions {
        /// Observed conditions that failed the `WiFi + AC + Nominal` guard.
        conditions: DeviceConditions,
    },
}

/// Configurable policy parameters for [`HydrationGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationGateConfig {
    /// Maximum sustained requests per second (clamped to `1..=5`).
    pub max_requests_per_sec: u32,
    /// Maximum rolling 24-hour download budget in bytes (clamped to `<= 1.5 GB`).
    pub daily_bandwidth_budget_bytes: u64,
}

impl Default for HydrationGateConfig {
    fn default() -> Self {
        Self {
            max_requests_per_sec: MAX_REQUESTS_PER_SEC,
            daily_bandwidth_budget_bytes: DAILY_BANDWIDTH_BUDGET_BYTES,
        }
    }
}

/// Priority class of a sync operation checked against [`HydrationGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SyncPriority {
    /// Interactive foreground header sync or on-demand body read (Stages 0 & 1).
    Interactive,
    /// Background historical archive backfill (Stage 2, requires `WiFi + AC + Nominal`).
    BulkBackfill,
}

/// Token-bucket rate limiter, rolling 24h bandwidth accountant, and device condition guard.
#[derive(Debug, Clone)]
pub struct HydrationGate {
    config: HydrationGateConfig,
    /// Available request tokens stored in milli-tokens (`1000` = 1 request) for exact integer math.
    milli_tokens: u64,
    max_milli_tokens: u64,
    last_refill_ms: u64,
    /// Rolling 24-hour transfer ledger `(timestamp_ms, bytes)`.
    transfers: VecDeque<(u64, u64)>,
    rolling_bytes: u64,
}

impl HydrationGate {
    /// Creates a new [`HydrationGate`] initialized at monotonic timestamp `now_ms`.
    #[must_use]
    pub fn new(config: HydrationGateConfig, now_ms: u64) -> Self {
        let rate = config.max_requests_per_sec.clamp(1, MAX_REQUESTS_PER_SEC);
        let budget = config
            .daily_bandwidth_budget_bytes
            .min(DAILY_BANDWIDTH_BUDGET_BYTES);
        let max_milli = u64::from(rate) * 1_000;
        Self {
            config: HydrationGateConfig {
                max_requests_per_sec: rate,
                daily_bandwidth_budget_bytes: budget,
            },
            milli_tokens: max_milli,
            max_milli_tokens: max_milli,
            last_refill_ms: now_ms,
            transfers: VecDeque::new(),
            rolling_bytes: 0,
        }
    }

    /// Refills the request token bucket and evicts bandwidth records older than 24 hours.
    fn advance_clock(&mut self, now_ms: u64) {
        if now_ms > self.last_refill_ms {
            let elapsed_ms = now_ms - self.last_refill_ms;
            let added = elapsed_ms.saturating_mul(u64::from(self.config.max_requests_per_sec));
            self.milli_tokens = self
                .milli_tokens
                .saturating_add(added)
                .min(self.max_milli_tokens);
            self.last_refill_ms = now_ms;
        }
        let cutoff = now_ms.saturating_sub(ROLLING_DAY_WINDOW_MS);
        while let Some(&(ts, bytes)) = self.transfers.front() {
            if ts <= cutoff {
                self.transfers.pop_front();
                self.rolling_bytes = self.rolling_bytes.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }

    /// Returns total bytes downloaded in the rolling 24-hour window ending at `now_ms`.
    pub fn bytes_used_in_rolling_day(&mut self, now_ms: u64) -> u64 {
        self.advance_clock(now_ms);
        self.rolling_bytes
    }

    /// Returns remaining daily bandwidth bytes available at `now_ms`.
    pub fn remaining_daily_bytes(&mut self, now_ms: u64) -> u64 {
        let used = self.bytes_used_in_rolling_day(now_ms);
        self.config
            .daily_bandwidth_budget_bytes
            .saturating_sub(used)
    }

    /// Attempts to reserve permission for a single network request of `estimated_bytes`.
    ///
    /// - Enforces `WiFi + AC + Nominal` for [`SyncPriority::BulkBackfill`].
    /// - Enforces offline rejection for all priorities.
    /// - Enforces rolling `<= 1.5 GB/day` bandwidth cap.
    /// - Enforces `<= 5 req/s` token bucket.
    ///
    /// # Errors
    /// Returns [`GateDeferral`] describing why the request must be deferred.
    pub fn try_acquire(
        &mut self,
        priority: SyncPriority,
        estimated_bytes: u64,
        conditions: DeviceConditions,
        now_ms: u64,
    ) -> Result<(), GateDeferral> {
        self.advance_clock(now_ms);

        if matches!(conditions.network, NetworkKind::Offline) {
            return Err(GateDeferral::UnsuitableDeviceConditions { conditions });
        }
        if matches!(priority, SyncPriority::BulkBackfill) && !conditions.permits_bulk_backfill() {
            return Err(GateDeferral::UnsuitableDeviceConditions { conditions });
        }

        if self.rolling_bytes.saturating_add(estimated_bytes)
            > self.config.daily_bandwidth_budget_bytes
        {
            return Err(GateDeferral::DailyBandwidthExhausted {
                bytes_used_24h: self.rolling_bytes,
                budget_bytes: self.config.daily_bandwidth_budget_bytes,
            });
        }

        if self.milli_tokens < 1_000 {
            let deficit = 1_000 - self.milli_tokens;
            let rate = u64::from(self.config.max_requests_per_sec).max(1);
            let wait_ms = deficit.div_ceil(rate);
            return Err(GateDeferral::RateLimitExceeded {
                retry_after: Duration::from_millis(wait_ms),
            });
        }

        self.milli_tokens -= 1_000;
        Ok(())
    }

    /// Records actual downloaded payload bytes after a request completes.
    pub fn record_transfer_bytes(&mut self, bytes: u64, now_ms: u64) {
        self.advance_clock(now_ms);
        if bytes > 0 {
            self.transfers.push_back((now_ms, bytes));
            self.rolling_bytes = self.rolling_bytes.saturating_add(bytes);
        }
    }
}
