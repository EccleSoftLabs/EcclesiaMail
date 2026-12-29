//! Signed optional `.expack` pack verification, OS-sandboxed IPC, and standalone transport packs.
//!
//! Optional heavy runtimes and copyleft/EDR-sensitive transports ship exclusively as signed
//! `.expack` archives verified against a compiled-in Ed25519 trust anchor
//! ([`verify::PACKS_VERIFYING_KEY`]) and executed out-of-process inside
//! `ecclesiamail_platform::sandbox::SandboxedChild` over framed length-prefixed JSON-RPC OS pipes
//! (never localhost TCP ports).

pub mod ipc;
pub mod transports;
pub mod verify;
