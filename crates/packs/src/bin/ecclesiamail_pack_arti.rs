//! Standalone out-of-process Tor-circuit image proxy pack binary (`arti-tor.expack`).
//!
//! Never downgrades to direct clearnet sockets when a CDN returns HTTP 403/429 over Tor.

use std::process::ExitCode;

fn main() -> ExitCode {
    match ecclesiamail_packs::transports::arti_image_proxy::run_stdio_worker() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ecclesiamail-pack-arti error: {err}");
            ExitCode::FAILURE
        }
    }
}
