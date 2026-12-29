//! Self-hostable zero-knowledge wake & E2EE CRDT store-and-forward relay (`ecclesiamail-relay`).
//!
//! Binds `127.0.0.1:7443` by default (behind a TLS reverse proxy). Non-loopback binds require an
//! authentication token supplied via environment variable (`--auth-token-env <VAR>`).

use std::env;
use std::process::ExitCode;

use ecclesiamail_cli::serve_tcp;

fn main() -> ExitCode {
    let mut bind_addr = "127.0.0.1:7443".to_owned();
    let mut auth_token_env: Option<String> = None;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                if let Some(val) = args.get(i + 1) {
                    bind_addr = val.clone();
                    i += 1;
                }
            }
            "--auth-token-env" => {
                if let Some(var) = args.get(i + 1) {
                    auth_token_env = Some(var.clone());
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let auth_token = match auth_token_env {
        Some(var_name) => match env::var(&var_name) {
            Ok(val) if !val.trim().is_empty() => Some(val),
            _ => {
                eprintln!(
                    "ecclesiamail-relay error: environment variable `{var_name}` is unset or empty"
                );
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(serve_tcp(&bind_addr, auth_token)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ecclesiamail-relay error: {err}");
            ExitCode::FAILURE
        }
    }
}
