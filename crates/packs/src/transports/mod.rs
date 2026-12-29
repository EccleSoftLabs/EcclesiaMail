//! Standalone out-of-process `.expack` transport workers.
//!
//! Each transport compiles into its own standalone pack binary (`ecclesiamail-pack-aster`,
//! `ecclesiamail-pack-tuta`, `ecclesiamail-pack-arti`) via `cargo xtask build-packs` and is
//! never bundled into the core `ecclesiamail` desktop executable:
//! - [`aster_protocol`]: Hybrid X3DH + Double Ratchet + ML-KEM-768 end-to-end messaging pack.
//! - [`tuta_protocol`]: Partner-gated TutaCrypt Entity REST pack (disabled by default).
//! - [`arti_image_proxy`]: Optional Tor-circuit image proxy pack with strict no-clearnet fallback.

pub mod arti_image_proxy;
pub mod aster_protocol;
pub mod tuta_protocol;
