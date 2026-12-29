//! Standalone out-of-process partner-gated Tuta transport pack binary (`tuta-transport.expack`).
//!
//! Starts disabled by default and refuses entity operations with `PartnerAuthorizationRequired`
//! unless an explicit vendor-authorized session config is active.

use std::process::ExitCode;

fn main() -> ExitCode {
    match ecclesiamail_packs::transports::tuta_protocol::run_stdio_worker() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ecclesiamail-pack-tuta error: {err}");
            ExitCode::FAILURE
        }
    }
}
