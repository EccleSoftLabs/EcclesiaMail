//! Local-first synchronization, privacy-preserving image pre-caching, CRDT state reconciliation,
//! Yjs live shared drafting, CalDAV/CardDAV codecs, contact dossier aggregation, multi-timezone
//! availability booking links, and zero-knowledge relay frames for EcclesiaMail.

pub mod availability;
pub mod caldav;
pub mod carddav;
pub mod collab;
pub mod dossier;
pub mod hydration;
pub mod ics;
pub mod image_prefetch;
pub mod outbox;
pub mod rate_limit;
pub mod reconcile;
pub mod relay;
pub mod unsubscribe;

use thiserror::Error;

/// Unified error type returned by synchronization, collaboration, DAV, and relay subsystems.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SyncError {
    /// Underlying email protocol error.
    #[error("protocol error: {0}")]
    Protocol(#[from] ecclesiamail_protocols::ProtocolError),

    /// Input parameter or policy constraint failed validation.
    #[error("invalid sync input: {0}")]
    InvalidInput(String),

    /// Operation deferred by rate limiter, daily bandwidth budget, or device power/thermal guard.
    #[error("sync operation deferred: {0}")]
    Deferred(String),

    /// Optimistic concurrency conflict or double-booking conflict.
    #[error("state conflict: {0}")]
    Conflict(String),

    /// Requested queued send, draft, slot, or resource was not found or already finalized.
    #[error("resource not found or already finalized: {0}")]
    NotFound(String),

    /// Cryptographic sealing, unsealing, or authentication failed.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Wire format parsing failed (XML, vCard, iCalendar, Yjs update, or relay frame).
    #[error("parse error: {0}")]
    Parse(String),

    /// Internal synchronization lock or transport failure.
    #[error("internal sync error: {0}")]
    Internal(String),
}

/// Convenience result alias for sync operations.
pub type SyncResult<T> = Result<T, SyncError>;
