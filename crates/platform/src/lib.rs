//! Operating-system integration services for EcclesiaMail.
//!
//! Provides:
//! - [`sandbox`]: OS-enforced process sandboxing (Windows Job Object + restricted token +
//!   cleared environment + isolated scratch directory + anonymous pipes; refuses unsandboxed
//!   execution on platforms without an active OS sandbox backend).
//! - [`associations`]: OS `mailto:`, `.eml`, `.mbox`, and `.ics` protocol/file-type registration
//!   and strict RFC 6068 `mailto:` URI parsing.
//! - [`mod@print`]: Native OS print job and HTML/text/raster-to-PDF print-spool helpers.
//! - [`app_icon`]: Native window icon binding (`RT_GROUP_ICON 1` default Carrier Dove and
//!   `11..=14` optional v4 bird icons), live OS-wide icon hot-swapping, and bundled `.ico`
//!   metadata verification.
//! - [`notifications`]: Native taskbar unread badge overlay and quiet-hours desktop notification
//!   dispatch.

pub mod app_icon;
pub mod associations;
pub mod notifications;
pub mod print;
pub mod sandbox;
