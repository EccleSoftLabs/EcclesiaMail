//! Standalone out-of-process Aster transport pack binary (`aster-transport.expack`).
//!
//! Designed to be launched exclusively inside `ecclesiamail_platform::sandbox::SandboxedChild`,
//! communicating over inherited stdin/stdout length-prefixed JSON-RPC pipes.

use std::process::ExitCode;

fn main() -> ExitCode {
    match ecclesiamail_packs::transports::aster_protocol::run_stdio_worker() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ecclesiamail-pack-aster error: {err}");
            ExitCode::FAILURE
        }
    }
}
